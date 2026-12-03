#!/usr/bin/env python3
"""Check Python and shell script syntax without executing the scripts.

Usage: python3 verify_scripts.py [FILE_OR_DIRECTORY ...]
Use the Python version targeted by the project. Checks are syntax-only: they do
not resolve imports, execute code, or guarantee correct runtime behavior.
"""
import argparse
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tokenize

ROOT = Path(__file__).resolve().parent
EXCLUDED = {'.git', '.hg', '.svn', '__pycache__', '.pytest_cache', '.mypy_cache',
            '.venv', 'venv', 'node_modules', '.deps'}


def discover(paths):
    found = set()
    for path in paths:
        if path.is_symlink():
            raise ValueError(f'refusing to follow symlink: {path}')
        if path.is_file():
            if path.suffix not in ('.py', '.sh'):
                raise ValueError(f'not a Python or shell script: {path}')
            found.add(path.resolve())
        elif path.is_dir():
            def report_error(error):
                raise error
            for directory, dirs, files in os.walk(path, followlinks=False, onerror=report_error):
                dirs[:] = sorted(d for d in dirs if d not in EXCLUDED
                                 and not (Path(directory) / d).is_symlink())
                for name in files:
                    candidate = Path(directory) / name
                    if candidate.suffix in ('.py', '.sh') and not candidate.is_symlink():
                        found.add(candidate.resolve())
        else:
            raise ValueError(f'path does not exist: {path}')
    return sorted(found)


def check_python(path):
    try:
        with tokenize.open(str(path)) as script:
            source = script.read()
        compile(source, str(path), 'exec', dont_inherit=True)
    except (SyntaxError, UnicodeError, LookupError, OSError) as error:
        return str(error)
    return None


def shell_interpreter(path):
    with path.open('r', encoding='utf-8') as script:
        line = script.readline().strip()
    if not line.startswith('#!'):
        # CI shell fragments may not have a shebang; check Bash syntax only.
        return 'bash'
    parts = shlex.split(line[2:])
    if not parts:
        raise ValueError('empty shell shebang')
    name = Path(parts[0]).name
    if name == 'env':
        parts = parts[1:]
        if parts and parts[0] == '-S':
            parts = parts[1:]
        if not parts:
            raise ValueError('missing interpreter after env')
        name = Path(parts[0]).name
    if name not in ('sh', 'bash'):
        raise ValueError(f'unsupported shell interpreter: {name}')
    return name


def check_shell(path):
    try:
        interpreter = shell_interpreter(path)
        result = subprocess.run([interpreter, '-n', str(path)], text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                check=False)
    except (ValueError, OSError, UnicodeError) as error:
        return str(error)
    return (result.stderr.strip() or f'{interpreter} exited {result.returncode}') if result.returncode else None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('paths', nargs='*', type=Path,
                        help='Files or directories to inspect (default: repository root)')
    args = parser.parse_args(argv)
    try:
        scripts = discover(args.paths or [ROOT])
    except (OSError, ValueError) as error:
        print(f'Error: {error}', file=sys.stderr)
        return 2
    if not scripts:
        print('No Python or shell scripts found.', file=sys.stderr)
        return 2
    failures = []
    for path in scripts:
        error = check_python(path) if path.suffix == '.py' else check_shell(path)
        if error:
            failures.append((path, error))
    for path, error in failures:
        print(f'FAIL {path}: {error}', file=sys.stderr)
    py_count = sum(p.suffix == '.py' for p in scripts)
    print(f'Checked {py_count} Python and {len(scripts) - py_count} shell scripts '
          f'with Python {sys.version.split()[0]}: {len(failures)} failed.')
    print('Syntax only: imports and runtime behavior are not checked.')
    return 1 if failures else 0


if __name__ == '__main__':
    raise SystemExit(main())
