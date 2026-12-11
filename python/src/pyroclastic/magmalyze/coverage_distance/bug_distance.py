"""Report injected ATP distance from original seeds using an angr CFG.

The default seed backend is explicitly emulated, concrete angr replay, NOT native
coverage. Native instruction traces can instead be supplied as a JSON artifact.
"""
from __future__ import annotations

import argparse
from bisect import bisect_right
from collections import deque
import json
import os
from pathlib import Path
import time

from .analysis_common import RunSpec, check_output_path, identity, input_files, manifest_argv, sha256, write_json
from .atp_mapping import dwarf_ranges, resolve_atp
from .artifacts import (load_competition_manifest, competition_seed_inputs,
                        competition_variant_metadata)


def shortest_paths(adjacency: dict[int, set[int]], starts: set[int]):
    """Multi-source directed BFS: parent pointers also provide witness paths."""
    parents = {node: None for node in sorted(starts)}
    distances = {node: 0 for node in starts}
    queue = deque(sorted(starts))
    while queue:
        node = queue.popleft()
        for successor in sorted(adjacency.get(node, ())):
            if successor not in distances:
                parents[successor] = node
                distances[successor] = distances[node] + 1
                queue.append(successor)
    return distances, parents


def witness(node, parents):
    path = []
    while node is not None:
        path.append(node)
        node = parents[node]
    return list(reversed(path))


class AngrCFG:
    """One recovered binary graph reused for all seeds and bug entries."""
    def __init__(self, binary: str | Path):
        import angr
        import cle
        self.binary = Path(binary).resolve()
        self.project = angr.Project(str(self.binary), auto_load_libs=False)
        self.cfg = self.project.analyses.CFGFast(normalize=True, resolve_indirect_jumps=True)
        self.base = self.project.loader.main_object.mapped_base
        self.linked_base = self.project.loader.main_object.linked_base
        self.versions = {'angr': angr.__version__, 'cle': cle.__version__}
        self.nodes = {node.addr: node for node in self.cfg.graph.nodes()
                      if node.size and self.project.loader.main_object.contains_addr(node.addr)}
        self.starts = sorted(self.nodes)
        self.adjacency = {addr: set() for addr in self.nodes}
        self.edge_types = {}
        self.summaries = []
        import_stubs = set(getattr(self.project.loader.main_object, 'reverse_plt', {}))
        for source, target, data in self.cfg.graph.edges(data=True):
            if source.addr not in self.nodes or target.addr not in self.nodes:
                continue
            kind = data.get('jumpkind', 'unknown')
            if kind == 'Ijk_FakeRet':
                # Known application callees must be traversed; external hooks use
                # a declared one-edge call summary, never a hidden shortcut.
                internal_call = any(edge.get('jumpkind') == 'Ijk_Call' and dest.addr in self.nodes
                                    and dest.addr not in import_stubs
                                    and not self.project.is_hooked(dest.addr)
                                    for _, dest, edge in self.cfg.graph.out_edges(source, data=True))
                if internal_call:
                    continue
                self.summaries.append((source.addr, target.addr))
                kind = 'external-call-summary'
            self.adjacency[source.addr].add(target.addr)
            self.edge_types[(source.addr, target.addr)] = kind
        self.unresolved = sorted(int(addr) for addr in self.cfg.kb.unresolved_indirect_jumps)

    def block(self, addr):
        index = bisect_right(self.starts, addr) - 1
        if index >= 0:
            start = self.starts[index]
            if addr < start + self.nodes[start].size:
                return start
        return None

    def relative(self, addr):
        return addr - self.base

    def dwarf_address(self, addr):
        return addr - self.linked_base + self.base

    def trace(self, path: Path, run: RunSpec, *, max_steps=100000):
        """Concrete replay: reject symbolic target branches rather than choose a path."""
        import angr
        item = identity(path)
        command = run.command(path)
        symbolic_path = '/__lava_analysis_input__'
        command = [arg.replace(str(path.resolve()), symbolic_path) for arg in command]
        state = self.project.factory.full_init_state(
            args=command, fs={symbolic_path: angr.SimFile(symbolic_path, content=path.read_bytes(),
                                                       size=path.stat().st_size)},
            cwd=str(Path(run.cwd).resolve()), env={**os.environ, **run.env},
            add_options={angr.options.ZERO_FILL_UNCONSTRAINED_MEMORY,
                         angr.options.ZERO_FILL_UNCONSTRAINED_REGISTERS})
        manager = self.project.factory.simgr(state)
        blocks, edges, unmapped = set(), set(), set()
        previous, started, steps = None, time.monotonic(), 0
        status, error = 'ok', None
        while manager.active:
            if time.monotonic() - started > run.timeout or steps >= max_steps:
                status, error = 'incomplete', 'Replay timeout or step limit'
                break
            if len(manager.active) != 1:
                status, error = 'incomplete', 'Concrete replay forked; environment is underconstrained'
                break
            current = manager.active[0]
            addr = current.addr
            node = self.block(addr)
            if self.project.loader.main_object.contains_addr(addr):
                if node is None:
                    unmapped.add(addr)
                else:
                    blocks.add(node)
                    if previous is not None and node != previous:
                        edges.add((previous, node))
                    previous = node
            manager.step(num_inst=1)
            steps += 1
            if manager.errored or manager.unconstrained:
                status, error = 'incomplete', 'Emulation error or unconstrained instruction pointer'
                break
        exits = []
        for final in manager.deadended:
            for event in final.history.events:
                if event.type == 'terminate':
                    code = event.objects['exit_code']
                    if not final.solver.symbolic(code):
                        exits.append(final.solver.eval(code))
        if status == 'ok' and (not exits or any(code != run.expected_exit for code in exits)):
            status, error = 'incomplete', f'Unexpected/missing emulated exit code: {exits}'
        return {'input': item, 'status': status, 'error': error, 'steps': steps,
                'exit_codes': exits, 'blocks': sorted(self.relative(addr) for addr in blocks),
                'edges': sorted([self.relative(a), self.relative(b)] for a, b in edges),
                'unmapped_addresses': sorted(self.relative(addr) for addr in unmapped)}


def report_bug_placement(competition_manifest_path: str | Path,
                         competition_binary_path: str | Path,
                         original_seed_inputs: list[Path] | None,
                         run: RunSpec, *, variant_name: str = 'public',
                         max_steps: int = 100000, native_traces: str | Path | None = None) -> dict:
    """Measure a competition's logged ATP regions from the union of original seeds.

    Args:
        competition_manifest_path: Completed root/private competition manifest.
        competition_binary_path: Exact packaged public/private binary to analyze.
        original_seed_inputs: Explicit baseline, or None for the packaged original suite.
        run: Argv/environment for replay on that same binary.
        variant_name: Measured artifact variant; public is the research default.
        max_steps: Instruction-step limit for each emulated seed replay.
        native_traces: Optional matching native instruction-trace JSON artifact.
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
    graph = AngrCFG(binary)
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
    covered = {offset + graph.base for row in traces for offset in row['blocks']}
    distances, parents = shortest_paths(graph.adjacency, covered)
    rows = dwarf_ranges(binary)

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
                                        'function': graph.cfg.kb.functions.get(graph.nodes[addr].function_address).name
                                        if graph.cfg.kb.functions.get(graph.nodes[addr].function_address) else None}
                                       for addr in path],
                              witness_edges=[graph.edge_types.get((a, b), 'unknown')
                                             for a, b in zip(path, path[1:])])
        bugs.append(result)
    return {'format': 1, 'metric': 'competition-atp-region-cfg-distance-from-original-seeds',
            'manifest': identity(competition_manifest_path), 'variant': variant_name, 'binary': identity(binary), 'run': run.metadata(),
            'manifest_complete': competition_manifest.get('complete'), 'backend': backend,
            'baseline_kind': 'packaged-original-suite' if original_seed_inputs is None else 'explicit-seed-suite',
            'versions': graph.versions, 'baseline': traces, 'baseline_complete': complete,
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
                                      variant_name=args.variant, max_steps=args.max_steps, native_traces=args.native_traces)
        write_json(args.output, report)
    except (ValueError, OSError, KeyError) as error:
        parser.exit(2, f'{error}\n')
    print(f"Reported {len(report['bugs'])} ATPs: {args.output}")
    if not report['baseline_complete'] or any(b['status'] in {'unmapped_atp', 'ambiguous_atp'} for b in report['bugs']):
        parser.exit(1)


if __name__ == '__main__':
    main()
