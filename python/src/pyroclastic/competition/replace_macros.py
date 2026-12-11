"""Remove only LAVA grading definitions and expression wrappers from C/C++."""
import argparse
from bisect import bisect_right
from pathlib import Path
import re
import shutil

# Strings and comments are indivisible: macro-looking text inside them is data.
TOKEN = re.compile(r"""//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[A-Za-z_][A-Za-z_0-9]*|.""", re.S)
GUARD = re.compile(r'^\s*#\s*(?:ifdef|ifndef)\s+(LAVA_LOGGING|FULL_LAVA_LOGGING|DUA_LOGGING|LAVALOG)\s*$')
DEFINE = re.compile(r'^\s*#\s*define\s+(?:LAVALOG|DFLOG)\b')


def strip_definitions(source: str) -> str:
    """
    Remove our macro definitions and empty generated guards, preserving other code.
    Args:
        source: The source string to process.
    Returns:
        The string with macro definitions and empty guards removed.
    """
    lines = source.splitlines(keepends=True)
    kept = []
    index = 0
    while index < len(lines):
        line = lines[index]
        index += 1
        if DEFINE.match(line):
            while line.rstrip().endswith('\\') and index < len(lines):
                line = lines[index]
                index += 1
        else:
            kept.append(line)
    # Collapse a grading guard only if all it encloses is whitespace/else after
    # deleting definitions. Never discard application statements under any guard.
    stack = []
    remove = set()
    for index, line in enumerate(kept):
        if re.match(r'^\s*#\s*(if|ifdef|ifndef)\b', line):
            stack.append(index)
        elif re.match(r'^\s*#\s*endif\b', line) and stack:
            start = stack.pop()
            if GUARD.match(kept[start]):
                body = [kept[i] for i in range(start + 1, index) if i not in remove]
                if all(not x.strip() or re.match(r'^\s*#\s*else\s*$', x) for x in body):
                    remove.update(range(start, index + 1))
    return ''.join(line for i, line in enumerate(kept) if i not in remove)


def wrapper_calls(source: str) -> list[dict]:
    """Find token-aware wrapper spans without matching comments or definitions.

    Args:
        source: C/C++ source retaining competition grading wrappers.
    Returns:
        Call and argument character spans, including nested invocations.
    """
    tokens = list(TOKEN.finditer(source))
    directives = list(re.finditer(r'^[ \t]*#(?:[^\n]*\\\n)*[^\n]*(?:\n|$)', source, re.M))
    directive_starts = [match.start() for match in directives]
    calls = []
    for index, token in enumerate(tokens):
        name = token.group()
        if name not in ('LAVALOG', 'DFLOG'):
            continue
        directive = bisect_right(directive_starts, token.start()) - 1
        if directive >= 0 and token.start() < directives[directive].end():
            continue
        opening = index + 1
        while opening < len(tokens) and (tokens[opening].group().isspace()
                or tokens[opening].group().startswith(('/*', '//'))):
            opening += 1
        if opening == len(tokens) or tokens[opening].group() != '(':
            continue
        depth, end, starts, args = 1, opening + 1, tokens[opening].end(), []
        while end < len(tokens):
            value = tokens[end].group()
            if value == '(':
                depth += 1
            elif value == ')':
                depth -= 1
                if depth == 0:
                    args.append((starts, tokens[end].start()))
                    break
            elif value == ',' and depth == 1:
                args.append((starts, tokens[end].start()))
                starts = tokens[end].end()
            end += 1
        expected = 3 if name == 'LAVALOG' else 2
        if depth or len(args) != expected:
            raise ValueError(f'Malformed {name} wrapper')
        calls.append({'name': name, 'start': token.start(), 'end': tokens[end].end(),
                      'args': args})
    return calls


def replace_wrappers(source: str, *, locations: list | None = None) -> str:
    """Strip wrappers, optionally recording LAVALOG value spans in the OUTPUT.

    Locations are private metadata for matching bug IDs to stripped public source;
    they are never inserted into the public source text.

    Args:
        source: Source after grading macro definitions have been removed.
        locations: Optional list receiving bug IDs and stripped-source spans.
    Returns:
        Source with wrappers replaced by their original expression values.
    """
    output, cursor, written = [], 0, 0
    for call in wrapper_calls(source):
        if call['start'] < cursor:
            continue  # Nested value wrappers are handled by recursive rewriting.
        name = call['name']
        args = [source[start:end] for start, end in call['args']]
        nested = []
        if name == 'LAVALOG':
            value = replace_wrappers(args[1].strip(), locations=nested if locations is not None else None)
            replacement = '(' + value + ')'
            value_offset = 1
        else:
            prefix = '(data_flow[' + replace_wrappers(args[0].strip()) + '] = ('
            value = replace_wrappers(args[1].strip(), locations=nested if locations is not None else None)
            replacement = prefix + value + '))'
            value_offset = len(prefix)
        before = source[cursor:call['start']]
        base = written + len(before)
        if locations is not None:
            locations.extend({**item, 'start': base + value_offset + item['start'],
                              'end': base + value_offset + item['end'],
                              'call_end': base + value_offset + item['call_end']} for item in nested)
            if name == 'LAVALOG':
                literal = re.fullmatch(r'\s*(0[xX][0-9a-fA-F]+|[0-9]+)[uUlL]*\s*', args[0])
                if not literal:
                    raise ValueError('LAVALOG bug ID must be an integer literal for source mapping')
                locations.append({'bug_id': int(literal[1], 16 if literal[1].lower().startswith('0x') else 10),
                                  'start': base + 1, 'end': base + 1 + len(value),
                                  'call_end': base + len(replacement),
                                  'payload_logger': bool(re.fullmatch(r'\s*1[uUlL]*\s*', args[1]))
                                  and bool(re.fullmatch(r'\s*1[uUlL]*\s*', args[2]))})
        output.extend((before, replacement))
        written = base + len(replacement)
        cursor = call['end']
    output.append(source[cursor:])
    return ''.join(output)


def cleanup(source: str) -> str:
    """
    Preserve application code while removing LAVA grading macros.
    Args:
        source: The source string to process.
    Returns:
        The string with grading definitions and wrappers removed.
    """
    return replace_wrappers(strip_definitions(source))


def strip_file(
    source: str | Path,
    destination: str | Path | None = None,
) -> bool:
    """
    Strip one file, optionally copying it to a separate destination.
    Args:
        source: The path to the source file to strip.
        destination: The path to the destination file. If not provided, the source file is stripped in place.
    Returns:
        True if the file was modified, False otherwise.
    """
    source = Path(source)
    destination = Path(destination) if destination else source
    original = source.read_text(errors="replace")
    cleaned = cleanup(original)
    if cleaned != original:
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(cleaned)
    elif destination != source:
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, destination)
    return cleaned != original


def strip_tree(
    source_root: str | Path,
    destination_root: str | Path | None = None,
) -> list[str]:
    """
    Strip C-family sources under a tree and report changed relative paths.
    Args:
        source_root: The root directory to recursively search for source files.
        destination_root: The root directory to write stripped files to. If not provided, files are stripped in place.
    Returns:
        A list of relative paths to files that were modified during stripping.
    """
    source_root = Path(source_root)
    destination_root = Path(destination_root) if destination_root else source_root
    changed = []
    for source in sorted(source_root.rglob("*")):
        if not source.is_file():
            continue
        if source.suffix not in (".c", ".h", ".cc", ".cpp", ".cxx"):
            continue
        relative = source.relative_to(source_root)
        destination = destination_root / relative
        if strip_file(source, destination):
            changed.append(str(relative))
    return changed


def main(argv: list[str] | None = None) -> None:
    """CLI entry point for in-place or exported source stripping."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="+", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args(argv)
    for path in args.paths:
        if path.is_dir():
            strip_tree(path, args.output_dir / path.name if args.output_dir else path)
        elif path.is_file():
            strip_file(path, args.output_dir / path.name if args.output_dir else path)


if __name__ == "__main__":
    main()
