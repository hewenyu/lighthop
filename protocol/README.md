# protocol — 外层盲路由线协议（Wire v1）

本目录定义 Lighthop 的外层盲路由帧格式与同端口 STUN 分流规则。一份 UDP 数据报或一条 WSS 二进制消息恰承载一帧，整帧上限 **1200 字节**。Go `internal/wire` 与 C++ `lighthop::wire` 共用 [wire-v1-vectors.json](wire-v1-vectors.json) 校验契约；设计取舍见[决策笔记](../.agents/notes/implemented/architecture/2026-12-23-fixed-32b-outer-wire-header-and-stun-demux.md)。

## 固定 32 字节大端头部

所有多字节字段按大端（Big-Endian）逐字节读写，不对 C/C++ struct 做 `memcpy` 或指针强转。

| 字节偏移 | 长度 | 字段 | 规则 |
|---|---|---|---|
| `0..2` | 2B | `magic` | 固定 `0x4C 0x48`（ASCII `LH`）；首字节高两位为 `0b01`，与高两位为 `0b00` 的 RFC 5389 STUN 在同端口上无歧义分流 |
| `2..3` | 1B | `version` | 固定 `0x01`，其余版本拒绝 |
| `3..4` | 1B | `type` | 仅允许 `0x01 BindInit`、`0x02 BindCookie`、`0x03 BindProof`、`0x04 BindAck`、`0x10 HandshakeMsg1`、`0x11 HandshakeMsg2`、`0x20 E2eeData` |
| `4..20` | 16B | `session_tag` | 16 字节随机非全零会话路由标识；全零 16 字节拒绝 |
| `20..24` | 4B | `key_id` | 大端 `uint32`；`E2eeData` 必须 `>= 1`，其余 6 种类型必须为 `0` |
| `24..32` | 8B | `tx_seq` | 大端 `uint64`；`E2eeData` 必须 `>= 1`，其余 6 种类型必须为 `0` |

## 整帧边界

| 项目 | 规则 |
|---|---|
| 头部长度 | `32` 字节 |
| 整帧上限 | `1200` 字节（`MaxFrameBytes`） |
| 载荷上限 | `1168` 字节（`MaxPayloadBytes = 1200 - 32`） |
| AEAD Tag | `16` 字节（`E2eeData` 载荷下限） |
| 内层密文净荷上限 | `1152` 字节（`1168 - 16`） |
| 空包 | `0` 字节拒绝 |
| 非 `E2eeData` 载荷 | `1..1168` 字节，`0` 字节载荷拒绝 |
| `E2eeData` 载荷 | `16..1168` 字节，少于 `16` 字节 AEAD Tag 拒绝 |
| 截断头部 | 长度 `1..31` 字节拒绝 |
| 超长帧 | 大于 `1200` 字节拒绝 |

## 同端口 STUN 分流

`ClassifyDatagram` 按首字节高两位分流，不做回退：

- `(buf[0] & 0xC0) == 0x00`：按 RFC 5389 STUN 校验。要求长度 `>= 20`、`buf[4..8] == 0x2112A442`（Magic Cookie）、`msg_len = BE16(buf[2..4])` 为 4 的倍数且 `20 + msg_len == len`，并从偏移 `20` 顺序遍历 TLV 属性，属性长度 `BE16` 按 4 字节对齐后不得越界。合法结果为 `DatagramStun`；否则返回非法 STUN 错误，绝不回退为 Lighthop 帧解析。
- `(buf[0] & 0xC0) != 0x00`：按 Lighthop 整帧规则校验。合法结果为 `DatagramLighthop`；否则返回对应帧校验错误。

## 共享测试向量

[wire-v1-vectors.json](wire-v1-vectors.json) 由 Go `internal/wire/wire_test.go` 与 C++ `core/tests/wire_test.cpp` 直接读取。顶层字段为 `protocol`、`header_bytes`、`max_frame_bytes`、`max_payload_bytes`、`vectors`。每个向量含 `name` 与 `kind`：

| `kind` | 字段 | 断言 |
|---|---|---|
| `frame` | `type`、`type_name`、`session_tag`、`key_id`、`tx_seq`、`payload_hex`、`frame_hex` | 编码结果与 `frame_hex` 完全一致，解码与校验还原字段，分流结果为 `lighthop` |
| `invalid_frame` | `frame_hex`、`reason` | 整帧校验、解码与分流全部拒绝 |
| `datagram` | `datagram_hex`、`classify`（`stun` / `lighthop` / `invalid_stun` / `invalid_frame` / `empty`） | 分流结果与错误类型符合 `classify` |

`tx_seq` 在 JSON 中统一为十进制字符串，避免超出 `2^53` 的 64 位整数在 JSON 解析时丢失精度。向量覆盖 7 种合法类型的编解码往返、`tx_seq` 边界（`1`、`9007199254740993`、`18446744073709551615`）、整帧长度与截断边界、非法字段组合，以及合法与非法 STUN 包。
