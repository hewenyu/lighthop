# core — C++20 客户端核心与纯 C ABI v1

`core` 以静态库 `lighthop_core` 提供客户端底层能力。外部调用方只依赖 `include/lighthop_core.h` 的纯 C ABI；线协议实现位于 `include/lighthop/wire.hpp` 与 `src/wire.cpp`，与 Go `internal/wire` 对称并共同读取 [protocol/wire-v1-vectors.json](../protocol/wire-v1-vectors.json)。

## C ABI v1（`include/lighthop_core.h`）

- 头文件仅依赖 `<stdint.h>`，可由 C11 翻译单元直接包含并链接；所有符号使用 `extern "C"`。
- `LH_ABI_VERSION` 为 `1u`，`LH_INVALID_HANDLE` 为 `(lh_handle_t)0`。
- `lh_handle_t` 编码 `(generation << 32) | slot`，`generation` 与 `slot` 均从 `1` 起算。
- 错误码：`LH_OK = 0`、`LH_ERR_INVALID_ARG = -1`、`LH_ERR_ABI_MISMATCH = -2`、`LH_ERR_OUT_OF_MEMORY = -3`、`LH_ERR_INTERNAL = -4`。
- `lh_engine_create` 要求 `config` 与 `out_engine` 非空、`config->struct_size >= 8`（尾部字段保留给兼容扩展）、`config->abi_version == LH_ABI_VERSION`；失败时将 `*out_engine` 置为 `NULL`。
- C++ 异常在 ABI 边界内捕获并转换为错误码，不跨越 `extern "C"` 边界；`lh_engine_destroy(NULL)` 返回 `LH_ERR_INVALID_ARG`。

## 内部组件

- `include/lighthop/handle_table.hpp`：线程安全代际句柄表模板 `HandleTable<T>`。`insert`、`get`、`erase`、`size` 均在互斥锁内执行；释放后复用 `slot` 时 `generation` 递增，旧代句柄查找失败；`generation` 达到 `UINT32_MAX` 时退役该槽位，永不回绕。
- `include/lighthop/wire.hpp`、`src/wire.cpp`：Wire v1 头部编解码、整帧校验与 `classify_datagram` 同端口 STUN 分流，字段逐字节大端读写；错误码与 Go 侧校验规则一一对应。

## 构建与测试

```sh
cmake -S core -B build/core -DCMAKE_BUILD_TYPE=Release
cmake --build build/core --config Release
ctest --test-dir build/core -C Release --output-on-failure --no-tests=error
```

测试通过返回码报告结果，不依赖 `assert()`，在 Release 构建下保持完整校验：

- `tests/c_abi_smoke_test.c`：以纯 `.c` 翻译单元编译链接 `lighthop_core.h`，验证 C11 兼容性。
- `tests/engine_abi_test.cpp`：校验 ABI 版本、参数与扩展 `struct_size`、生命周期，以及创建失败时置空输出指针。
- `tests/handle_table_test.cpp`：校验句柄编码、槽位复用代数递增、非法句柄、代际退役与多线程并发。
- `tests/wire_test.cpp`：经 CTest 传入 [protocol/wire-v1-vectors.json](../protocol/wire-v1-vectors.json) 路径并逐条校验。

工程命令与环境依赖见 [docs/development.md](../docs/development.md)。
