[English](README.md) | 中文

# B(l)utter

通过编译对应版本的 Dart AOT Runtime 来分析 Flutter Android ARM64（`libapp.so`）的逆向工具。

基于 worawit/blutter：  
https://github.com/worawit/blutter

由 [Techuouo520](https://github.com/Techuouo520) 维护。

## 本分支改动

- Dart 3.13+ 单快照支持（`_kDartSnapshotData` / `_kDartSnapshotText`），修复 Windows MSVC 编译问题（`/utf-8`、按需 `/Zc:preprocessor`、ICU 73）
- IL 折叠：`Map._fromLiteral`、`_StringBase._interpolate`（支持跨分支部分折叠）、`_interpolateSingle`，以及带位置/命名/泛型参数的调用摘要
- 匿名闭包追踪：`AllocateClosure` 处标注闭包入口和捕获的 `Context` 槽位，闭包体内回标 `/* ctx.<name> */`
- IDA 脚本拆分：`addNames.py` 只跑函数名、闭包 Xref 和折叠注释（批量写入期间暂停自动分析）；`applyStructs.py` 单独放结构体应用，兼容 IDA 7/8/9（`ida_typeinf`）
- 反向索引导出：生成 `xref_strings.json` 和 `xref_calls.json`，并将 `xref_query.py` 复制到输出目录
- 快照哈希不匹配提示、压缩指针 `Array::data_offset()` 派生、多层输出目录、空 `GetFunction()` 判空及回归测试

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
```

## 输出

| 路径 | 说明 |
|---|---|
| `asm/` | 带符号汇编和折叠后的 IL 注释 |
| `pp.txt` | Object Pool 列表 |
| `objs.txt` | Object Pool 嵌套对象转储 |
| `blutter_frida.js` | Frida 脚本模板 |
| `ida_script/addNames.py` | 函数名、匿名闭包 Xref 和折叠注释 |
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
