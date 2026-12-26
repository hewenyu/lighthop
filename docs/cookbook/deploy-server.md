# 部署 `lighthop-server` 控制服务端

本文档说明如何自托管部署 Go 控制服务端 `lighthop-server`（入口 `cmd/lighthop-server`，模块契约见 [internal/server/README.md](../../internal/server/README.md)）。

## 职责与网络边界

`lighthop-server` 仅承载账号鉴权、设备注册、在线状态、信令交换、中继目录分发与短期票据签发，**不转发音视频、输入或剪贴板数据流**。数据库、密码哈希与管理员撤销通道仅存在于本服务中，与独立中继节点 `lighthop-relay` 完全隔离。

## 构建二进制

`lighthop-server` 为纯 Go 零 CGO 单二进制，支持在任意平台交叉编译：

```sh
CGO_ENABLED=0 go build -o build/bin/lighthop-server ./cmd/lighthop-server
./build/bin/lighthop-server --version
```

## 配置文件示例

使用 `--validate-config` 校验 JSON 配置（未知字段会被严格拒绝）。

### SQLite（个人单机）

```json
{
  "listen_addr": "127.0.0.1:8443",
  "public_url": "https://control.example.com",
  "database": {
    "driver": "sqlite",
    "path": "/var/lib/lighthop/server.db"
  },
  "auth": {
    "allow_registration": false,
    "trusted_proxies": ["127.0.0.1/32", "::1/128"]
  },
  "admin": {
    "runtime_dir": "/run/lighthop"
  },
  "ticket_signing_seed_hex": "<64 位小写十六进制 32 字节 Ed25519 种子>",
  "relays": [
    {
      "id": "relay-cn-1",
      "name": "Primary Relay",
      "udp_addr": "relay.example.com:9444",
      "wss_url": "wss://relay.example.com:9443/relay/v1/ws",
      "mode": "private",
      "enabled": true,
      "max_bps": 20000000
    }
  ]
}
```

### PostgreSQL（团队或高并发）

将 `database` 替换为：

```json
{
  "driver": "postgres",
  "dsn": "postgres://lighthop:<password>@db.internal:5432/lighthop?sslmode=require"
}
```

## TLS 与反向代理

- **直接终止 TLS**：配置 `tls_cert_file` 与 `tls_key_file`（必须成对出现），`listen_addr` 设为 `0.0.0.0:8443`。
- **反向代理终止 TLS**：保持 `listen_addr` 监听 `127.0.0.1:8443`，配置 `public_url` 为外部 `https://` 地址，并在 `auth.trusted_proxies` 中显式列出代理 CIDR。未命中的来源地址一律拒绝采信 `X-Forwarded-For` / `X-Real-IP`。
- 客户端默认拒绝明文 `http://` 控制服务端；仅本地调试时显式开启 `allowInsecureHttp`。

## 票据签名种子与密钥轮换

- 生成 32 字节随机种子：`openssl rand -hex 32`。
- `ticket_signing_seed_hex` 仅用于签发 `lht1` 短期中继票据（供 `private` 模式中继离线验签）；将对应的 Ed25519 公钥配置给 `lighthop-relay` 的 `ticket_verify_pubkey_hex`。
- 轮换种子或重启 `lighthop-server` 不会中断已建立的端到端加密会话。

## 启动、健康检查与账号管理 CLI

```sh
./build/bin/lighthop-server --validate-config --config /etc/lighthop/server.json
./build/bin/lighthop-server serve --config /etc/lighthop/server.json
```

健康检查端点 `GET /healthz` 返回 HTTP `200`。

管理命令行严禁通过命令行参数传明文密码；非交互环境需传入 `--password-stdin`：

```sh
printf '%s\n' "$PASSWORD" | ./build/bin/lighthop-server user create --config /etc/lighthop/server.json --username alice --password-stdin
./build/bin/lighthop-server user list --config /etc/lighthop/server.json
./build/bin/lighthop-server user disable --config /etc/lighthop/server.json --username alice
./build/bin/lighthop-server user enable --config /etc/lighthop/server.json --username alice
printf '%s\n' "$NEW_PASSWORD" | ./build/bin/lighthop-server user passwd --config /etc/lighthop/server.json --username alice --password-stdin
```

## 本地即时吊销通道

- **POSIX**：`admin.runtime_dir`（或自动派生目录）为属主校验 `0700` 目录，内部 Unix Socket 权限 `0600`。
- **Windows**：使用受保护 DACL 的本地凭证文件保护 `127.0.0.1` Bearer Admin 端点。
- `user disable` 与 `user passwd` 提交事务后立即递增 `auth_version` 并通知运行中的 `lighthop-server`，实时踢除受影响用户的在线信令连接。
