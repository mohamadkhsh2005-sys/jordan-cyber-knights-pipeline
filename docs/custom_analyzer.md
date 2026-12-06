# Custom AST Static Analyzer (`custom_analyzer`)

## Overview
`custom_analyzer` is a static security analyzer for Python source files built on top of Python's `ast` module.
It inspects syntax trees without executing or importing target files, and produces JSON reports aligned with `contracts/report.example.json` (`schema_version: "1"`, `tool: "custom_analyzer"`).

## Supported Rules
- **`PY001` (`unsafe_execution`)**: Detects calls to `eval()` and `exec()`.
- **`PY002` (`command_execution`)**: Detects `subprocess` calls (`run`, `Popen`, `call`, `check_call`, `check_output`) configured with `shell=True`.

## Severity & Taint Behavior
The analyzer performs limited intra-function taint tracking across direct assignments from supported input sources (`input()` and basic Flask `request` access such as `request.args.get`, `request.form.get`, `request.get_json`, `request.values.get`) followed by direct variable-to-variable assignments within the same function:
- **Proven user-input flow (`HIGH` severity / `HIGH` confidence)**: Reported when tracked user input reaches a sensitive sink within the same function, with the variable flow recorded in `evidence`.
- **Sensitive function call without proven user-input flow (`MEDIUM` severity / `MEDIUM` confidence)**: Reported as a warning when a sensitive call (`eval`, `exec`, or `subprocess.*(..., shell=True)`) appears without an observed input-to-sink chain in that function.

## Limitations
- Static AST analysis only; it does not execute code, resolve dynamic imports, or follow cross-file/inter-procedural calls or complex object/container mutations.

## Running and Testing
From the repository root:

```bash
python3 -m custom_analyzer.cli path/to/file_or_dir --output custom_report.json
pytest tests/custom_analyzer
