# Agent Note: Fixed 32-byte big-endian outer wire header with same-port STUN demux over TLV headers or split ports

Status: implemented

## Problem

Lighthop 的中继节点（`Relay`）只做端到端加密密文的盲转发，必须能在不解密载荷的前提下识别会话路由、消息类型与帧边界；客户端又需要在同一 UDP 端口同时完成 NAT 穿透探测（RFC 5389 STUN）与会话数据传输，以穿越只放行单个端口的防火墙和 NAT。可变长 TLV 会扩大跨语言解析漂移面，明文地址字段会暴露拓扑元数据，而拆分 STUN 与数据端口会降低穿透成功率。

## Decision

`protocol/` 定义固定 32 字节大端（Big-Endian）外层头部 `WireHeaderV1`，由 Go `internal/wire` 与 C++ `lighthop::wire` 对称实现并共用 [protocol/wire-v1-vectors.json](../../../../protocol/wire-v1-vectors.json) 校验：

- **固定头部 32 字节**：`magic`（`0x4C 0x48`，ASCII `LH`）、`version`（`0x01`）、`type`（`0x01 BindInit`、`0x02 BindCookie`、`0x03 BindProof`、`0x04 BindAck`、`0x10 HandshakeMsg1`、`0x11 HandshakeMsg2`、`0x20 E2eeData`）、16 字节非全零 `session_tag`、大端 `uint32 key_id`、大端 `uint64 tx_seq`。`E2eeData` 要求 `key_id >= 1` 且 `tx_seq >= 1`；其余类型二者必须为 `0`。字段按字节偏移读写。
- **整帧边界**：一份 UDP 数据报或一条 WSS 二进制消息恰承载一帧，整帧上限 `1200` 字节，头部 `32` 字节、载荷上限 `1168` 字节、AEAD Tag `16` 字节、内层密文净荷上限 `1152` 字节。非 `E2eeData` 载荷为 `1..1168` 字节，`E2eeData` 载荷为 `16..1168` 字节。
- **同端口 STUN 分流**：首字节高两位为 `0b00` 时按 RFC 5389 校验（长度 `>= 20`、Magic Cookie `0x2112A442`、属性 4 字节对齐且不越界）；合法即 `DatagramStun`，否则返回非法 STUN 错误且不回退为 Lighthop 帧。`LH` 首字节 `0x4C` 与 `0b00` 无歧义。
- **共享向量**：`tx_seq` 以十进制字符串存储以避免 64 位精度丢失，覆盖 7 种类型往返、`UINT64_MAX` 上界、长度边界、非法字段组合与 STUN 分流用例。

## Alternatives considered

- **可变长 TLV 明文外层头。** Rejected: 增加 Go 与 C++ 状态化解析器和实现漂移风险。
- **在头部明文携带源或目的地址与路径信息。** Rejected: 暴露客户端网络拓扑与路由细节，违背盲中继隐私边界。
- **STUN 与 Lighthop 使用独立 UDP 端口。** Rejected: 严格 NAT 与单端口防火墙下穿透失败率更高。
- **JSON、CBOR 或 Protobuf 编码外层头。** Rejected: 每包解析开销与代码体积高于固定二进制头，不利于逐字节一致性验证。
- **首个数据报协商版本或类型。** Rejected: 增加额外往返延迟并引入连接建立抖动。

## Consequences

- Go `internal/wire` 与 C++ `wire_test` 对全部共享向量给出一致的编码字节、解码字段、校验与分流结果，篡改任一字节均断言失败。
- 单帧净荷上限为 `1152` 字节，大帧媒体由上层 `core/src/mux.cpp` 分片与重组。
- 未来头部字段扩展必须新增 `version`，不原地修改已发布的 v1 语义或向量。
