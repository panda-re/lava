"""Report injected ATP distance from original seeds using an angr CFG.

The default seed backend is explicitly emulated, concrete angr replay, NOT native
coverage. Native instruction traces can instead be supplied as a JSON artifact.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from .analysis_common import RunSpec, check_output_path, identity, input_files, manifest_argv, sha256, write_json
from .atp_mapping import dwarf_ranges, resolve_atp
from .cfg import AngrCFG, shortest_paths, witness
from importlib.metadata import version
from .artifacts import (load_competition_manifest, competition_seed_inputs,
                        competition_variant_metadata)


def report_bug_placement(competition_manifest_path: str | Path,
                         competition_binary_path: str | Path,
                         original_seed_inputs: list[Path] | None,
                         run: RunSpec, *, variant_name: str = 'public',
                         max_steps: int = 100000, native_traces: str | Path | None = None,
                         cache_directory: str | Path | None = None) -> dict:
    """Measure a competition's logged ATP regions from the union of original seeds.

    Args:
        competition_manifest_path: Completed root/private competition manifest.
        competition_binary_path: Exact packaged public/private binary to analyze.
        original_seed_inputs: Explicit baseline, or None for the packaged original suite.
        run: Argv/environment for replay on that same binary.
        variant_name: Measured artifact variant; public is the research default.
        max_steps: Instruction-step limit for each emulated seed replay.
        native_traces: Optional matching native instruction-trace JSON artifact.
        cache_directory: Reuse graph, successful traces, DWARF rows and baseline distances.
    Returns:
        Graph, baseline provenance, and per-bug region distances or explicit failures.
    Raises:
        ValueError: Artifact identity, corpus, or execution settings are invalid.
    """
    competition_manifest_path = Path(competition_manifest_path).resolve()
    binary = Path(competition_binary_path).resolve()
    competition_manifest, competition_output_directory = load_competition_manifest(competition_manifest_path)
    variant_metadata = competition_variant_metadata(competition_manifest, competition_output_directory, binary, variant_name)
    binary_hash = sha256(binary)
    if Path(run.argv[0]).resolve() != binary:
        raise ValueError('argv[0] must identify the analyzed binary')
    if run.expected_exit != competition_manifest['expected_exit_code']:
        raise ValueError('Replay exit policy differs from the competition manifest')
    seeds = (competition_seed_inputs(competition_manifest, competition_output_directory, variant_name)
             if original_seed_inputs is None else sorted(Path(p).resolve() for p in original_seed_inputs))
    if not seeds or max_steps <= 0:
        raise ValueError('Original seeds and a positive replay step limit are required')
    graph = AngrCFG(binary, cache_directory=cache_directory)
    if native_traces is None:
        traces = [graph.trace(path, run, max_steps=max_steps) for path in seeds]
        backend = 'angr-concrete-emulated'
    else:
        artifact = json.loads(Path(native_traces).read_text())
        if artifact['binary_sha256'] != binary_hash or artifact['run'] != run.metadata():
            raise ValueError('Native trace binary/run specification mismatch')
        traces = artifact['traces']
        if sorted((row['input']['path'], row['input']['sha256']) for row in traces) != sorted(
                (str(path), sha256(path)) for path in seeds):
            raise ValueError('Native trace corpus mismatch')
        if artifact.get('address_kind') != 'main-object-relative-instruction':
            raise ValueError('Native traces require object-relative instruction addresses')
        for row in traces:
            blocks, unmapped = set(), []
            for offset in row['instructions']:
                block = graph.block(offset + graph.base)
                if block is None:
                    unmapped.append(offset)
                else:
                    blocks.add(graph.relative(block))
            row.update(blocks=sorted(blocks), unmapped_addresses=unmapped)
        backend = 'supplied-native-instruction-trace'
    complete = all(row['status'] == 'ok' and not row.get('unmapped_addresses') for row in traces)
    distances, parents = graph.baseline_distances(traces)
    rows = graph.cache.obtain('dwarf', {'binary_sha256': binary_hash,
                                      'pyelftools': version('pyelftools'),
                                      'reader_sha256': sha256(Path(__file__).with_name('atp_mapping.py'))},
                              lambda: dwarf_ranges(binary))

    def source_location(addr):
        linked = addr - graph.base + graph.linked_base
        matches = [row for row in rows if row['start'] <= linked < row['end']]
        return {key: matches[0][key] for key in ('file', 'line', 'column')} if matches else None

    bugs = []
    for bug in competition_manifest['bugs']:
        result = {key: bug.get(key) for key in ('id', 'key', 'tested', 'validated', 'atp')}
        mappings = variant_metadata['atp_mappings'].get(str(bug['id']), [])
        intervals = [row for mapping in mappings for row in resolve_atp(mapping, rows)]
        targets = set()
        for row in intervals:
            start, end = graph.dwarf_address(row['start']), graph.dwarf_address(row['end'])
            targets.update(addr for addr, node in graph.nodes.items()
                           if addr < end and addr + node.size > start)
        result['source_mappings'] = mappings
        result.update(target_blocks=sorted(graph.relative(addr) for addr in targets),
                      distance=None, witness=[])
        if not targets:
            result['status'] = 'unmapped_atp'
        elif len(mappings) != 1:
            result['status'] = 'ambiguous_atp'
            result['candidate_distances'] = [distances.get(addr) for addr in sorted(targets)]
        elif not complete:
            result['status'] = 'incomplete_baseline'
        else:
            reachable_targets = targets.intersection(distances)
            target = min(reachable_targets, key=lambda addr: (distances[addr], addr)) if reachable_targets else None
            result['region_distance_definition'] = 'minimum-directed-edges-to-any-block-in-mapped-region'
            if target is None:
                result['status'] = 'no_modeled_path'
            else:
                path = witness(target, parents)
                result.update(status='covered' if distances[target] == 0 else 'finite',
                              distance=distances[target],
                              witness=[{'offset': graph.relative(addr), 'source': source_location(addr),
                                        'function': graph.function_name(addr)}
                                       for addr in path],
                              witness_edges=[graph.edge_types.get((a, b), 'unknown')
                                             for a, b in zip(path, path[1:])])
        bugs.append(result)
    return {'format': 1, 'metric': 'competition-atp-region-cfg-distance-from-original-seeds',
            'manifest': identity(competition_manifest_path), 'variant': variant_name, 'binary': identity(binary), 'run': run.metadata(),
            'manifest_complete': competition_manifest.get('complete'), 'backend': backend,
            'baseline_kind': 'packaged-original-suite' if original_seed_inputs is None else 'explicit-seed-suite',
            'versions': graph.versions, 'baseline': traces, 'baseline_complete': complete,
            'cache': graph.cache.metadata(),
            'graph': {'nodes': len(graph.nodes), 'edges': sum(map(len, graph.adjacency.values())),
                      'node_ranges': [[graph.relative(addr), graph.nodes[addr].size]
                                      for addr in sorted(graph.nodes)],
                      'transitions': [[graph.relative(a), graph.relative(b), kind]
                                      for (a, b), kind in sorted(graph.edge_types.items())],
                      'unresolved_indirect_jumps': [graph.relative(a) for a in graph.unresolved],
                      'external_call_summaries': [[graph.relative(a), graph.relative(b)] for a, b in graph.summaries],
                      'auto_load_libs': False, 'normalize': True, 'resolve_indirect_jumps': True},
            'bugs': bugs,
            'limitations': ['Context-insensitive recovered CFG; unresolved transitions may omit paths.',
                            'External returning calls use one-edge summaries; application shared libraries are outside this graph.',
                            'Targets are LAVALOG value regions or post-logger payload regions, not reconstructed pristine ASTs.',
                            'Default replay is emulated with angr hooks, not native coverage.',
                            'Distance is structural and does not predict constraint-solving difficulty.']}


def main(argv: list[str] | None = None) -> None:
    """Run the coverage-distance CLI.

    Args:
        argv: Optional command arguments; defaults to the process arguments.
    Returns:
        None. Invalid artifacts or incomplete reports set a nonzero exit status.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--competition-manifest', required=True)
    parser.add_argument('--binary', required=True)
    parser.add_argument('--baseline', help='Override packaged original seeds with an explicit directory')
    parser.add_argument('--variant', choices=('public', 'private'), default='public')
    parser.add_argument('--argv-json', help='JSON argv array with {input_file}; defaults to manifest command')
    parser.add_argument('--install-dir', help='Required for manifest command substitution')
    parser.add_argument('--cwd', default=os.getcwd())
    parser.add_argument('--timeout', type=float, default=30)
    parser.add_argument('--max-steps', type=int, default=100000)
    parser.add_argument('--native-traces')
    parser.add_argument('--cache-dir', help='Persistent JSON graph/trace cache; opt-in')
    parser.add_argument('--output', required=True)
    args = parser.parse_args(argv)
    try:
        check_output_path(args.output, [args.baseline] if args.baseline else [])
        if Path(args.output).resolve() in {Path(args.competition_manifest).resolve(), Path(args.binary).resolve()}:
            raise ValueError('Report output cannot overwrite the manifest or binary')
        competition_manifest, competition_output_directory = load_competition_manifest(args.competition_manifest)
        check_output_path(args.output, [competition_output_directory / 'inputs',
                                       competition_output_directory / 'public' / 'inputs',
                                       competition_output_directory / 'private' / 'inputs'])
        if args.cache_dir:
            check_output_path(Path(args.cache_dir) / 'cache',
                              [competition_output_directory / prefix / 'inputs'
                               for prefix in ('', 'public', 'private')]
                              + ([args.baseline] if args.baseline else []))
        competition_install_directory = args.install_dir or (
            competition_output_directory / competition_manifest['variants'][args.variant]['install'])
        if args.argv_json:
            argv = tuple(json.loads(args.argv_json))
        else:
            argv = manifest_argv(competition_manifest['command'], competition_install_directory)
        environment = {}
        if competition_manifest.get('library_path'):
            environment['LD_LIBRARY_PATH'] = competition_manifest['library_path'].format(install_dir=competition_install_directory)
        run = RunSpec(argv, args.cwd, env=environment, timeout=args.timeout,
                      expected_exit=competition_manifest['expected_exit_code'])
        report = report_bug_placement(args.competition_manifest, args.binary,
                                      input_files(args.baseline) if args.baseline else None, run,
                                      variant_name=args.variant, max_steps=args.max_steps, native_traces=args.native_traces,
                                      cache_directory=args.cache_dir)
        write_json(args.output, report)
    except (ValueError, OSError, KeyError) as error:
        parser.exit(2, f'{error}\n')
    print(f"Reported {len(report['bugs'])} ATPs: {args.output}")
    if not report['baseline_complete'] or any(b['status'] in {'unmapped_atp', 'ambiguous_atp'} for b in report['bugs']):
        parser.exit(1)


if __name__ == '__main__':
    main()
