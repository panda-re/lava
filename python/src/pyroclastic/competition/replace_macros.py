"""Remove only LAVA grading definitions and expression wrappers from C/C++."""
import argparse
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


def replace_wrappers(source: str) -> str:
    """
    Replace balanced macro calls, including nested and multiline expressions.
    Args:
        source: The source string to process.
    Returns:
        The string with macro calls replaced.
    """
    tokens = list(TOKEN.finditer(source))
    index = 0
    output = []
    cursor = 0
    while index < len(tokens):
        token = tokens[index]
        name = token.group()
        if name not in ('LAVALOG', 'DFLOG'):
            index += 1
            continue
        opening = index + 1
        while opening < len(tokens) and tokens[opening].group().isspace():
            opening += 1
        if opening == len(tokens) or tokens[opening].group() != '(':
            index += 1
            continue
        depth, end, starts, args = 1, opening + 1, tokens[opening].end(), []
        while end < len(tokens):
            value = tokens[end].group()
            if value == '(':
                depth += 1
            elif value == ')':
                depth -= 1
                if depth == 0:
                    args.append(source[starts:tokens[end].start()])
                    break
            elif value == ',' and depth == 1:
                args.append(source[starts:tokens[end].start()])
                starts = tokens[end].end()
            end += 1
        expected = 3 if name == 'LAVALOG' else 2
        if depth or len(args) != expected:
            raise ValueError(f'Malformed {name} wrapper')
        if name == 'LAVALOG':
            replacement = '(' + replace_wrappers(args[1].strip()) + ')'
        else:
            replacement = '(data_flow[' + replace_wrappers(args[0].strip()) + '] = (' + replace_wrappers(args[1].strip()) + '))'
        output.extend((source[cursor:token.start()], replacement))
        cursor = tokens[end].end()
        index = end + 1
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
