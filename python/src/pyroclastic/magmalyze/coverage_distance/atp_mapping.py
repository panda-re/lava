"""Resolve competition LAVALOG source spans against matching binary DWARF."""
from __future__ import annotations

from bisect import bisect_right
from pathlib import Path
import re

from ...competition.replace_macros import TOKEN, replace_wrappers, strip_definitions, wrapper_calls
from .analysis_common import sha256

DIRECTIVE = re.compile(r'^\s*#\s*(?:line\s+)?(\d+)\s+"([^"]+)"')


class SourceCoordinates:
    """Convert physical offsets to compiler coordinates, honoring #line directives."""

    def __init__(self, source: str, source_path: Path, source_root: Path):
        self.source = source
        self.starts, self.locations = [], []
        offset, logical_line, filename = 0, 1, str(source_path.resolve())
        for line in source.splitlines(keepends=True):
            self.starts.append(offset)
            self.locations.append((filename, logical_line))
            directive = DIRECTIVE.match(line)
            if directive:
                logical_line, filename = int(directive[1]), directive[2]
                if not Path(filename).is_absolute():
                    filename = str((source_root / filename).resolve())
            else:
                logical_line += 1
            offset += len(line)

    def location(self, position: int) -> tuple[str, int, int]:
        """Return filename, line and UTF-8 byte column for an offset."""
        index = bisect_right(self.starts, position) - 1
        filename, line = self.locations[index]
        return filename, line, len(self.source[self.starts[index]:position].encode()) + 1


def _payload_span(source: str, call_end: int) -> tuple[int, int] | None:
    """Find the following payload in its containing block for LAVALOG(id, 1, 1)."""
    tokens = list(TOKEN.finditer(source, call_end))
    start, depth = None, 0
    directive_end = -1
    for token in tokens:
        value = token.group()
        if token.start() < directive_end:
            continue
        if value == '#':
            directive_end = source.find('\n', token.start())
            if directive_end < 0:
                directive_end = len(source)
            continue
        if value.isspace() or value.startswith(('/*', '//')) or (start is None and value == ';'):
            continue
        if value == '}' and depth == 0:
            return (start, token.start()) if start is not None else None
        if start is None:
            start = token.start()
        if value == '{':
            depth += 1
        elif value == '}':
            depth -= 1
    return None


def _location_record(source: str, source_path: Path, source_root: Path,
                     start: int, end: int, target_kind: str) -> dict:
    coordinates = SourceCoordinates(source, source_path, source_root)
    first, last = coordinates.location(start), coordinates.location(end)
    return {'file': first[0], 'line': first[1], 'column': first[2],
            'end_file': last[0], 'end_line': last[1], 'end_column': last[2],
            'physical_file': source_path.relative_to(source_root).as_posix(),
            'source_sha256': sha256(source_path), 'method': 'competition-lavalog',
            'target_kind': target_kind}


def competition_source_metadata(private_source_root: Path, public_source_root: Path,
                                bug_ids: list[int]) -> dict:
    """Map bug IDs to each variant's own final source coordinates.

    Args:
        private_source_root: Final source tree retaining LAVALOG calls.
        public_source_root: Final source tree with grading wrappers stripped.
        bug_ids: Validated competition IDs to record; no database is queried.
    Returns:
        Public/private mappings and explicit diagnostics for mismatched source.
    """
    private_source_root, public_source_root = private_source_root.resolve(), public_source_root.resolve()
    wanted = set(bug_ids)
    variants = {name: {'atp_mappings': {str(ident): [] for ident in wanted}, 'diagnostics': []}
                for name in ('public', 'private')}
    for private_path in sorted(private_source_root.rglob('*')):
        if not private_path.is_file() or private_path.suffix not in {'.c', '.h', '.cc', '.cpp', '.cxx'}:
            continue
        relative_path = private_path.relative_to(private_source_root)
        if any(part in {'.git', 'lava-install'} for part in relative_path.parts):
            continue
        private_text = private_path.read_text(errors='replace')
        calls = [call for call in wrapper_calls(private_text) if call['name'] == 'LAVALOG']
        if not calls:
            continue
        public_locations = []
        expected_public = replace_wrappers(strip_definitions(private_text), locations=public_locations)
        for call in calls:
            id_text = private_text[slice(*call['args'][0])].strip().rstrip('uUlL')
            try:
                ident = int(id_text, 16 if id_text.lower().startswith('0x') else 10)
            except ValueError:
                variants['private']['diagnostics'].append(f'Nonliteral LAVALOG ID: {relative_path}')
                continue
            if ident not in wanted:
                continue
            value = private_text[slice(*call['args'][1])].strip()
            span = _payload_span(private_text, call['end']) if value == '1' else (call['start'], call['end'])
            if span:
                variants['private']['atp_mappings'][str(ident)].append(_location_record(
                    private_text, private_path, private_source_root, *span,
                    'post-logger-payload' if value == '1' else 'logging-wrapper'))
        public_path = public_source_root / relative_path
        if not public_path.is_file() or public_path.read_text(errors='replace') != expected_public:
            variants['public']['diagnostics'].append(f'Stripped source mismatch: {relative_path}')
            continue
        for item in public_locations:
            ident = item['bug_id']
            if ident not in wanted:
                continue
            span = _payload_span(expected_public, item['call_end']) if item['payload_logger'] else (
                item['start'], item['end'])
            if span:
                variants['public']['atp_mappings'][str(ident)].append(_location_record(
                    expected_public, public_path, public_source_root, *span,
                    'post-logger-payload' if item['payload_logger'] else 'value-expression'))
    return variants


def dwarf_ranges(binary: str | Path) -> list[dict]:
    """Return instruction-address intervals with source rows from an ELF line table."""
    from elftools.elf.elffile import ELFFile

    def decode(value):
        return value.decode(errors='replace') if isinstance(value, bytes) else str(value)

    result = []
    with open(binary, 'rb') as stream:
        elf = ELFFile(stream)
        if not elf.has_dwarf_info():
            return result
        dwarf = elf.get_dwarf_info()
        for cu in dwarf.iter_CUs():
            program = dwarf.line_program_for_CU(cu)
            if program is None:
                continue
            comp_dir = decode(cu.get_top_DIE().attributes.get('DW_AT_comp_dir').value) if (
                'DW_AT_comp_dir' in cu.get_top_DIE().attributes) else str(Path(binary).resolve().parent)
            previous = None
            for entry in program.get_entries():
                state = entry.state
                if state is None:
                    continue
                if previous and state.address > previous.address:
                    files = program['file_entry']
                    file_index = previous.file - (0 if program.header.version >= 5 else 1)
                    file_entry = files[file_index]
                    name = decode(file_entry.name)
                    index = file_entry.dir_index
                    directories = program['include_directory']
                    if program.header.version >= 5:
                        directory = decode(directories[index]) if index < len(directories) else comp_dir
                    else:
                        directory = decode(directories[index - 1]) if index else comp_dir
                    path = Path(directory) / name
                    if not path.is_absolute():
                        path = Path(comp_dir) / path
                    result.append({'start': previous.address, 'end': state.address,
                                   'file': str(path.resolve()), 'line': previous.line,
                                   'column': previous.column})
                previous = None if state.end_sequence else state
    return result


def resolve_atp(mapping: dict, rows: list[dict]) -> list[dict]:
    """No nearest-line guessing. Return every matching address interval."""
    if mapping.get('end_file', mapping['file']) != mapping['file']:
        return []
    start = (mapping['line'], mapping['column'])
    end = (mapping['end_line'], mapping['end_column'])
    path = str(Path(mapping['file']).resolve())
    return [row for row in rows if row['file'] == path and row['column']
            and start <= (row['line'], row['column']) < end]
