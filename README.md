English | [中文](README_CN.md)

# B(l)utter

Flutter Android ARM64 (`libapp.so`) reverse engineering tool based on compiling the matching Dart AOT runtime.

Based on worawit/blutter:  
https://github.com/worawit/blutter

Maintained by [Techuouo520](https://github.com/Techuouo520).

## Features

- Supports Dart 3.13 / 3.14 single-snapshot binaries alongside legacy dual-snapshot binaries
- IL expression folding for `Map._fromLiteral` (including empty `{}` and cross-branch partial maps), `List` literals (`AllocateGrowableArray`), string interpolation (`_interpolate` / `_interpolateSingle`), `async`/`await`/`yield` suspension flow summaries, and calls with positional, named, and generic arguments
- Function signature inference that backfills parameter lists (including `{named}` params) and return types in function headers instead of `/* No info */`
- Anonymous closure tracking at `AllocateClosure` with entry addresses, captured `Context` slots, and `/* ctx.<name> */` annotations inside closure bodies
- Enhanced IDA 7/8/9 scripts: fast `addNames.py` (function boundary repair, names, function header comments, Object Pool `PP` comments, `.dart_pp_str` Shift+F12 strings with data Xrefs, closure Xrefs, folded comments), interactive `blutter_search.py` chooser, and optional `applyStructs.py`
- Reverse xref export (`xref_strings.json`, `xref_calls.json`) with a standalone `xref_query.py` CLI copied into the output directory

## Requirements

C++20 compiler (`MSVC` Visual Studio 2022/2026, `g++ >= 13`, or `clang >= 16`) and Python 3 (`pyelftools`, `requests`).

### Windows

```powershell
python scripts\init_env_win.py
```

Run from **x64 Native Tools Command Prompt**.

### Linux (Debian sid / trixie)

```bash
apt install python3-pyelftools python3-requests git cmake ninja-build build-essential pkg-config libicu-dev libcapstone-dev
```

### macOS

```bash
brew install cmake ninja pkg-config icu4c capstone
pip3 install pyelftools requests
```

## Usage

```bash
python blutter.py path/to/app/lib/arm64-v8a out_dir
```

Options:

| Option | Description |
|---|---|
| `--rebuild` | Force rebuild of the Blutter binary |
| `--vs-sln` | Generate a Visual Studio solution (`SEMIDBG`) |
| `--no-analysis` | Skip ARM64 code analysis |

Querying xrefs inside `out_dir`:

```bash
cd out_dir
python xref_query.py --str "service/finds/playlist"
python xref_query.py --func delPlaylist
python xref_query.py --callers delPlaylist --depth 3
python xref_query.py --frida delPlaylist
```

## Output

| Path | Description |
|---|---|
| `asm/` | Disassembled Dart functions with symbols and folded IL |
| `pp.txt` | Object Pool dump |
| `objs.txt` | Nested Object Pool dump |
| `blutter_frida.js` | Frida script template |
| `ida_script/addNames.py` | Function boundaries/names, header comments, `PP` comments, Shift+F12 strings, closure Xrefs, and folded comments |
| `ida_script/blutter_search.py` | Interactive IDA chooser for `xref_strings.json` and `xref_calls.json` with jump-to-EA |
| `ida_script/applyStructs.py` | Optional `DartThread` / `DartObjectPool` structs (IDA 7/8/9) |
| `xref_strings.json` | String -> referencing functions |
| `xref_calls.json` | Function -> `callers` / `callees` (`call` and `closure` edges) |
| `xref_query.py` | CLI helper for the two xref JSON files |

## Tests

```bash
python -m unittest discover -s tests -v
```

```bash
cmake -S tests -B build/regression-tests
cmake --build build/regression-tests --config Release
ctest --test-dir build/regression-tests -C Release --output-on-failure
```

See [tests/README.md](tests/README.md) for integration test options.

## Upstream

https://github.com/worawit/blutter

## License

MIT License. See [LICENSE](LICENSE).

## Bilibili

[Tech悠悠](https://space.bilibili.com/1934537611)

## Sponsor

USDT-TRC20:<br>
[TRKeWXWc1GL7ARE1sX5rBDcYg9yStFsmnU](https://tronscan.org/#/address/TRKeWXWc1GL7ARE1sX5rBDcYg9yStFsmnU)

USDT-Solana:<br>
[BrKPdDdF8NY8k1f4A7RfN1inSDsxZ2d1atDHvGLjp23G](https://solscan.io/account/BrKPdDdF8NY8k1f4A7RfN1inSDsxZ2d1atDHvGLjp23G)
