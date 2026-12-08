# Contributing to HCMA

Developer/contributor tools. These are not part of the product README; they exist to keep the
repository consistent.

## Review Spanish filenames and identifiers

Run `python3 architecture/scripts/detect_spanish_names.py` to list possible Spanish file and
directory names for manual review. The offline vocabulary can produce false positives and does not
identify every Spanish word. Use `--json` for JSON output, `--wordlist path/to/words.txt` to add
words, or pass a directory to scan another root. Version-control metadata, dependency directories,
and common caches are excluded; the script does not rename or change files.

Run `python3 architecture/scripts/detect_spanish_identifiers.py` to report possible Spanish Python
class names, functions, parameters, variables, and attributes. It accepts a root directory and
`--json`. The vocabulary heuristic can report repeated occurrences and false positives, or miss
identifiers; it does not change code. Use Python 3.12 or newer for all current source files.

## Check script syntax

Run `python3 verify_scripts.py` from the repository root to check all Python and shell scripts
without executing them. Pass paths to check selected files or directories. Use the Python version
targeted by the project (Python 3.12 or newer is needed to parse some existing files); the checker
uses the interpreter that runs it. Shell scripts use their `sh` or `bash` shebang; shell files
without a shebang are checked as Bash. Version-control metadata, dependencies, and common caches
are skipped. This checks syntax only, not imports or runtime behavior.
