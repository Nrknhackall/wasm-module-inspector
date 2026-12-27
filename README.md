# wasm-module-inspector

Read-only WebAssembly binary preamble and section boundary inspector. It reports version, section ids/names, offsets, sizes and custom-section names. It does not validate function bodies or execute modules.

## Requirements

Python 3.11 or newer. Standard library only.

## Usage

```powershell
python wasm_inspector.py module.wasm
python wasm_inspector.py module.wasm --json
```

Checks the `\0asm` preamble, version 1, unsigned LEB128 section lengths, section bounds, known section IDs, duplicate/order of recognized core sections, and UTF-8 custom-section names. It understands the data-count section's special ordering before code/data. Exit codes: 0 valid structure, 1 findings, 2 unreadable file.

## Tests

```powershell
python -m unittest -v
```

## License

MIT. See [LICENSE](LICENSE).
