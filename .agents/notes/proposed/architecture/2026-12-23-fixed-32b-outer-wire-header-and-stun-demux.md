# Agent Note: Fixed 32-byte big-endian outer wire header with same-port STUN demux over TLV headers or split ports

Status: proposed

## Problem

Lighthop 的中继节点（`Relay`）只做端到端加密密文的盲转发，必须能在不解密载荷的前提下识别会话路由、消息类型与帧边界；客户端又需要在同一 UDP 端口同时完成 NAT 穿透探测（RFC 5389 STUN）与会话数据传输，以穿越只放行单个端口的防火墙和 NAT。若外层头部采用可变长 TLV，Go 与 C++ 两端都要维护状态化解析器，攻击面与跨语言漂移风险上升；若头部明文携带源或目的地址，既泄露用户拓扑元数据，也让盲中继承担路由语义；若把 STUN 与 Lighthop 拆到不同端口，穿透成功率和漫游体验都会下降。

## Proposal

在 `protocol/` 定义固定 32 字节大端（Big-Endian）外层头部 `WireHeaderV1`，由 Go `internal/wire` 与 C++ `lighthop::wire` 对称实现并共用 [protocol/wire-v1-vectors.json](../../../../protocol/wire-v1-vectors.json) 校验：

- **固定头部 32 字节**：`magic`（`0x4C 0x48`，ASCII `LH`）、`version`（`0x01`）、`type`（`0x01 BindInit`、`0x02 BindCookie`、`0x03 BindProof`、`0x04 BindAck`、`0x10 HandshakeMsg1`、`0x11 HandshakeMsg2`、`0x20 E2eeData`）、16 字节非全零 `session_tag`、大端 `uint32 key_id`、大端 `uint64 tx_seq`。`E2eeData` 要求 `key_id >= 1` 且 `tx_seq >= 1`；其余类型二者必须为 `0`。字段按字节偏移读写，不对 struct 直接 `memcpy` 或强转。
- **整帧边界**：一份 UDP 数据报或一条 WSS 二进制消息恰承载一帧，整帧上限 `1200` 字节，头部 `32` 字节、载荷上限 `1168` 字节、AEAD Tag `16` 字节、内层密文净荷上限 `1152` 字节。空包、截断头部与超长帧均拒绝；非 `E2eeData` 载荷为 `1..1168` 字节，`E2eeData` 载荷为 `16..1168` 字节。
- **同端口 STUN 分流**：首字节高两位为 `0b00` 时按 RFC 5389 校验（长度 `>= 20`、Magic Cookie `0x2112A442`、`msg_len` 为 4 的倍数且 `20 + msg_len == len`、TLV 属性按 4 字节对齐不越界）；合法即 `DatagramStun`，否则返回非法 STUN 错误且不回退为 Lighthop 帧。首字节高两位非 `0b00` 时按整帧规则校验为 `DatagramLighthop`，`LH` 首字节 `0x4C` 与 STUN 的 `0b00` 无歧义。
- **共享向量**：`protocol/wire-v1-vectors.json` 中的 `tx_seq` 使用十进制字符串避免 64 位精度丢失，覆盖 7 种类型往返、`tx_seq` 上界 `UINT64_MAX`、长度边界、非法字段组合与 STUN 分流用例。

## Alternatives considered

- **可变长 TLV 明文外层头。** Rejected: 需要跨 Go 与 C++ 维护一致的边界检查与状态机，解析成本与实现漂移风险高于固定偏移；固定 32 字节头部可直接按偏移校验。
- **在头部明文携带源或目的地址与路径信息。** Rejected: 暴露客户端网络拓扑与路由细节，违背盲中继只转发密文的隐私边界，也让中继依赖会话地址语义。
- **STUN 与 Lighthop 使用独立 UDP 端口。** Rejected: 多端口在严格 NAT 与仅放行单一端口的防火墙下穿透失败率更高，还会增加连接迁移与端口探测复杂度。
- **JSON、CBOR 或 Protobuf 编码外层头。** Rejected: 每个数据报都要解析自描述结构，开销与代码体积高于固定二进制头，且不利于跨语言逐字节一致性测试。
- **首个数据报协商版本或类型。** Rejected: 增加额外往返延迟，在 UDP 丢包和中继路径上引入连接建立抖动。

## Acceptance criteria

- 头部固定为 32 字节大端布局，Go 与 C++ 对全部共享向量给出完全一致的编码字节、解码字段、校验结果与分流结果。
- `ClassifyDatagram` 对非法 STUN 包返回 STUN 错误且不会将其当作 Lighthop 帧；对截断、超长、非法 magic、非法 version、未知 type、全零 `session_tag`、非法 `key_id` 与 `tx_seq`、载荷长度组合全部拒绝。
- 共享向量覆盖 7 种合法类型、`tx_seq` 的 `1`、`9007199254740993`、`18446744073709551615` 边界、`1200` 与 `1201` 字节帧长以及 `0..31` 字节截断。
- 反向验证篡改向量中任一字节后，Go `wire_test` 与 C++ `wire_test` 均断言失败。

## Risks

- 固定长度上限 `1200` 字节限定了单帧媒体净荷；大块媒体需要上层分片与重组，并由两端一致的拥塞控制处理丢包。
- `session_tag` 依赖随机源生成 16 字节非零值；碰撞概率要求两端使用加密安全随机数并在握手阶段校验。
- 扩展字段必须通过新 `version` 或兼容约定落地，不能在已发布的 v1 头部中原地改变语义。
