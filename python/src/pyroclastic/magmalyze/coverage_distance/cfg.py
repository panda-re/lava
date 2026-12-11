"""Shared CFG recovery, concrete tracing, and reusable graph artifacts."""
from __future__ import annotations

from bisect import bisect_right
from collections import deque
from importlib.metadata import version
from pathlib import Path
from types import SimpleNamespace
import os
import time

from .analysis_common import RunSpec, identity, sha256
from .cache import AnalysisCache, execution_identity

CFG_OPTIONS = {'auto_load_libs': False, 'normalize': True, 'resolve_indirect_jumps': True}
EDGE_POLICY = 'directed-call-return-external-summary-v2'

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
    """One immutable binary graph, with optional persistent recovery/replay caches.

    Args:
        binary: The exact binary used for graph recovery and seed execution.
        cache_directory: Dedicated persistent cache, or None to disable reuse.
    """
    def __init__(self, binary: str | Path, *, cache_directory: str | Path | None = None):
        self.binary = Path(binary).resolve()
        self.cache = AnalysisCache(cache_directory)
        self.versions = {name: version(name) for name in ('angr', 'cle', 'pyvex', 'archinfo', 'claripy')}
        self.parameters = {'binary_sha256': sha256(self.binary), 'versions': self.versions,
                           'options': CFG_OPTIONS, 'edge_policy': EDGE_POLICY,
                           'implementation_sha256': sha256(Path(__file__))}
        self._binary_stat = self._stat()
        self._project = None
        data = self.cache.obtain('cfg', self.parameters, self._recover)
        self.base, self.linked_base = data['mapped_base'], data['linked_base']
        self.nodes = {offset + self.base: SimpleNamespace(size=size, function_name=name)
                      for offset, size, name in data['nodes']}
        self.starts = sorted(self.nodes)
        self.adjacency = {addr: set() for addr in self.nodes}
        self.edge_types = {}
        for source, target, kind in data['edges']:
            source, target = source + self.base, target + self.base
            self.adjacency[source].add(target)
            self.edge_types[(source, target)] = kind
        self.unresolved = [offset + self.base for offset in data['unresolved']]
        self.summaries = [(a + self.base, b + self.base) for a, b in data['summaries']]
        self.graph_key = self.cache.key('cfg', self.parameters)

    def _stat(self) -> tuple:
        value = self.binary.stat()
        return value.st_size, value.st_mtime_ns, value.st_ctime_ns

    @property
    def project(self):
        """Load angr only when a recovery miss or uncached seed needs execution."""
        if self._project is None:
            import angr
            self._project = angr.Project(str(self.binary), auto_load_libs=False)
        return self._project

    def _recover(self) -> dict:
        cfg = self.project.analyses.CFGFast(normalize=True, resolve_indirect_jumps=True)
        main_object = self.project.loader.main_object
        base = main_object.mapped_base
        nodes = {node.addr: node for node in cfg.graph.nodes()
                 if node.size and main_object.contains_addr(node.addr)}
        import_stubs = set(getattr(main_object, 'reverse_plt', {}))
        transitions, summaries = {}, []
        for source, target, data in cfg.graph.edges(data=True):
            if source.addr not in nodes or target.addr not in nodes:
                continue
            kind = data.get('jumpkind', 'unknown')
            if kind == 'Ijk_FakeRet':
                internal_call = any(edge.get('jumpkind') == 'Ijk_Call' and dest.addr in nodes
                                    and dest.addr not in import_stubs
                                    and not self.project.is_hooked(dest.addr)
                                    for _, dest, edge in cfg.graph.out_edges(source, data=True))
                if internal_call:
                    continue
                summaries.append([source.addr - base, target.addr - base])
                kind = 'external-call-summary'
            transitions[(source.addr - base, target.addr - base)] = kind
        records = []
        for addr, node in sorted(nodes.items()):
            function = cfg.kb.functions.get(node.function_address)
            records.append([addr - base, node.size, function.name if function else None])
        return {'mapped_base': base, 'linked_base': main_object.linked_base, 'nodes': records,
                'edges': [[a, b, kind] for (a, b), kind in sorted(transitions.items())],
                'unresolved': sorted(int(addr) - base for addr in cfg.kb.unresolved_indirect_jumps),
                'summaries': sorted(summaries)}

    def function_name(self, addr: int) -> str | None:
        """Return the cached function name without requiring an angr project."""
        return self.nodes[addr].function_name

    def baseline_distances(self, traces: list[dict]) -> tuple[dict, dict]:
        """Cache BFS tables by graph identity and the actual baseline block union.

        Args:
            traces: Seed observations with object-relative covered block starts.
        Returns:
            Absolute-address distance and parent tables for witness reconstruction.
        """
        covered = sorted({offset for trace in traces for offset in trace['blocks']})
        parameters = {'graph_key': self.graph_key, 'covered_blocks': covered}

        def compute():
            distances, parents = shortest_paths(self.adjacency, {offset + self.base for offset in covered})
            return [[addr - self.base, distances[addr],
                     parents[addr] - self.base if parents[addr] is not None else None]
                    for addr in sorted(distances)]

        complete = all(trace['status'] == 'ok' and not trace.get('unmapped_addresses') for trace in traces)
        records = self.cache.obtain('distances', parameters, compute) if complete else compute()
        return ({offset + self.base: distance for offset, distance, _ in records},
                {offset + self.base: parent + self.base if parent is not None else None
                 for offset, _, parent in records})

    def trace(self, path: Path, run: RunSpec, *, max_steps: int = 100000) -> dict:
        """Replay one seed or reuse its complete matching trace.

        Args:
            path: Concrete input; both path and content are part of the identity.
            run: Execution settings, including inherited environment identity.
            max_steps: Instruction-step budget; budget changes invalidate reuse.
        Returns:
            Coverage, execution cost proxies, and explicit completion diagnostics.
        """
        if self._stat() != self._binary_stat:
            raise ValueError('Binary changed during analysis; construct a new graph')
        parameters = {'graph_key': self.graph_key, 'binary_path': str(self.binary),
                      'input': identity(path), 'execution': execution_identity(run),
                      'max_steps': max_steps, 'backend': 'angr-concrete-emulated'}
        result = self.cache.load('traces', parameters)
        if result is not None:
            return {**result, 'cache_hit': True}
        result = self._trace_uncached(path, run, max_steps=max_steps)
        if result['status'] == 'ok' and not result['unmapped_addresses']:
            self.cache.store('traces', parameters, result)
        return {**result, 'cache_hit': False}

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

    def _trace_uncached(self, path: Path, run: RunSpec, *, max_steps=100000):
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
                'exit_codes': exits, 'elapsed_seconds': time.monotonic() - started, 'blocks': sorted(self.relative(addr) for addr in blocks),
                'edges': sorted([self.relative(a), self.relative(b)] for a, b in edges),
                'unmapped_addresses': sorted(self.relative(addr) for addr in unmapped)}


