[English](README.md) | 中文

# B(l)utter

通过编译对应版本的 Dart AOT Runtime 来分析 Flutter Android ARM64（`libapp.so`）的逆向工具。

基于 worawit/blutter：  
https://github.com/worawit/blutter

由 [Techuouo520](https://github.com/Techuouo520) 维护。

## 特性

- 支持 Dart 3.13 / 3.14 单快照格式，同时兼容旧版双快照格式
- IL 表达式折叠：自动还原 `Map._fromLiteral`（含空 Map 与跨分支部分折叠）、`List` 字面量（`AllocateGrowableArray`）、字符串插值（`_interpolate` / `_interpolateSingle`）、`async`/`await`/`yield` 挂起阶段与流程摘要，以及带位置、命名、泛型参数的函数调用
- 函数签名回填：根据参数分析结果自动补全函数头参数（含命名参数 `{...}`）和返回类型，替代原本的 `/* No info */`
- 匿名闭包追踪：在 `AllocateClosure` 处标注闭包入口地址与捕获的 `Context` 槽位，并在闭包体内回标 `/* ctx.<name> */`
- IDA 脚本增强：兼容 IDA 7/8/9，包含高速 `addNames.py`（函数边界修复、函数名、函数头注释、Object Pool 注释、`.dart_pp_str` `Shift+F12` 字符串与交叉引用、闭包 Xref 与折叠注释）、交互式检索窗口 `blutter_search.py`，以及可选结构体脚本 `applyStructs.py`
- 反向索引与查询：导出字符串引用（`xref_strings.json`）与函数调用图（`xref_calls.json`），并在输出目录附带查询脚本 `xref_query.py`

## 环境要求

C++20 编译器（Visual Studio 2022/2026、`g++ >= 13` 或 `clang >= 16`）和 Python 3（`pyelftools`、`requests`）。

### Windows

```powershell
python scripts\init_env_win.py
```

在 **x64 Native Tools Command Prompt** 中运行。

### Linux（Debian sid / trixie）

```bash
apt install python3-pyelftools python3-requests git cmake ninja-build build-essential pkg-config libicu-dev libcapstone-dev
```

### macOS

```bash
brew install cmake ninja pkg-config icu4c capstone
pip3 install pyelftools requests
```

## 用法

```bash
python blutter.py path/to/app/lib/arm64-v8a out_dir
```

参数：

| 参数 | 说明 |
|---|---|
| `--rebuild` | 强制重新编译 Blutter 可执行文件 |
| `--vs-sln` | 生成 Visual Studio 调试工程（`SEMIDBG`） |
| `--no-analysis` | 跳过 ARM64 代码分析 |

在 `out_dir` 中查字符串和调用链：

```bash
cd out_dir
python xref_query.py --str "service/finds/playlist"
python xref_query.py --func delPlaylist
python xref_query.py --callers delPlaylist --depth 3
python xref_query.py --frida delPlaylist
```

## 输出

| 路径 | 说明 |
|---|---|
| `asm/` | 带符号汇编和折叠后的 IL 注释 |
| `pp.txt` | Object Pool 列表 |
| `objs.txt` | Object Pool 嵌套对象转储 |
| `blutter_frida.js` | Frida 脚本模板 |
| `ida_script/addNames.py` | 函数边界/名称、函数头注释、`PP` 注释、`Shift+F12` 字符串、闭包 Xref 和折叠注释 |
| `ida_script/blutter_search.py` | IDA 内交互式检索 `xref_strings.json` / `xref_calls.json` 并双击跳转 |
| `ida_script/applyStructs.py` | 可选的 `DartThread` / `DartObjectPool` 结构体（IDA 7/8/9） |
| `xref_strings.json` | 字符串 -> 引用函数 |
| `xref_calls.json` | 函数 -> `callers` / `callees`（含 `call` 和 `closure` 边） |
| `xref_query.py` | 查询上面两个 JSON 的命令行脚本 |

## 测试

```bash
python -m unittest discover -s tests -v
```

```bash
cmake -S tests -B build/regression-tests
cmake --build build/regression-tests --config Release
ctest --test-dir build/regression-tests -C Release --output-on-failure
```

集成测试环境变量见 [tests/README.md](tests/README.md)。

## 上游

https://github.com/worawit/blutter

## 协议

MIT License，见 [LICENSE](LICENSE)。

## Bilibili

[Tech悠悠](https://space.bilibili.com/1934537611)

## 赞助

USDT-TRC20:<br>
[TRKeWXWc1GL7ARE1sX5rBDcYg9yStFsmnU](https://tronscan.org/#/address/TRKeWXWc1GL7ARE1sX5rBDcYg9yStFsmnU)

USDT-Solana:<br>
[BrKPdDdF8NY8k1f4A7RfN1inSDsxZ2d1atDHvGLjp23G](https://solscan.io/account/BrKPdDdF8NY8k1f4A7RfN1inSDsxZ2d1atDHvGLjp23G)
