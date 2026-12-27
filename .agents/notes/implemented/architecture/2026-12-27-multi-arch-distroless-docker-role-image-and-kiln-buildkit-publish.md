# Agent Note: Multi-arch distroless role image and Kiln BuildKit Docker Hub publish over dual-process or shell-based containers

Status: implemented

## Problem

Lighthop 控制服务端（`lighthop-server`）与独立盲转发中继（`lighthop-relay`）原本仅随 GitHub Release 分发平台独立二进制。自托管用户在 Linux `amd64` / `arm64` 主机上部署时缺少官方多架构容器镜像、开箱即用的 Docker Compose 模板与非 root 容器化健康检查方案；同时需要与现有 GitHub Release 二进制、桌面与移动端发版并行自动化，且不向构建阶段暴露 Docker Hub 凭据。

## Decision

1. **单镜像双独立二进制、单容器单角色运行**：通过 [deploy/Dockerfile](../../../../deploy/Dockerfile) 多阶段构建（`golang:1.27` 静态 `CGO_ENABLED=0` 编译，运行于 `gcr.io/distroless/static-debian12:nonroot` `65532:65532`），在镜像内仅放入隔离编译的 `lighthop-server`、`lighthop-relay` 与纯标准库入口 `lighthop-entrypoint`（[deploy/entrypoint/main.go](../../../../deploy/entrypoint/main.go)）。
2. **`syscall.Exec` 角色分发与内建回环健康检查**：`lighthop-entrypoint` 按首参 `server` 或 `relay` 透传原生 CLI 参数并以 `syscall.Exec` 原地替换为 PID 1，直接承接 `SIGTERM`/`SIGINT` 优雅退出；不提供在同一容器内同时拉起两个服务的模式。启动 `server` 前将属主为当前 UID 的 `admin.runtime_dir` 规范为 `0700` 以匹配 `ensurePrivateUnixDir`。内建 `healthcheck <server|relay> [--config <path>]` 子命令，根据配置中的 `listen_addr` 与 `tls_cert_file` 自动探测 `http://` 或 `https://127.0.0.1:<port>/healthz`，使 distroless 镜像无需引入 shell 或 `curl`。
3. **上下文白名单与 OCI 布局结构门禁**：根目录 [.dockerignore](../../../../.dockerignore) 采用 `*` 默认忽略加显式白名单；[deploy/verify-oci/main.go](../../../../deploy/verify-oci/main.go) 在每次 BuildKit 产出 OCI 目录后校验目标架构、`65532:65532` 非 root 用户、入口、CA 证书、`0700` 目录权限，并拒绝任何打入镜像的 `.json`/`.db`/`.key`/`.pem`/`.env` 文件。
4. **Kiln 原生 BuildKit 并行发布**：新增 [.kiln/workflows/docker.yml](../../../../.kiln/workflows/docker.yml)，PR 阶段在原生 `linux/arm64` 与 `linux/amd64` Runner 上执行 BuildKit OCI 构建与 `verify-oci` 校验（写入 [.kiln/merge.yml](../../../../.kiln/merge.yml) 必过项），仅 `v*` tag 通过 `docker-release` 环境由 Kiln Server 合并多架构 OCI index 并推送 `docker.io/${{ vars.DOCKERHUB_NAMESPACE }}/lighthop:<tag>`；`latest` 浮动标签仅随最新稳定版更新，预发布 tag 不覆盖 `latest`。同步在 `release.yml` 与 `Dockerfile` 通过 `-ldflags` 注入一致版本号，与 GitHub Release 并行发布。

## Alternatives considered

- **在 Docker Hub 拆分 `lighthop-server` 与 `lighthop-relay` 两个独立仓库。** 落选：增加仓库维护与多套标签同步成本；单镜像按角色显式启动且单容器仅运行一个进程，既保持部署与升级独立性，又简化拉取与版本对齐。
- **使用 Alpine 基础镜像搭配 shell 入口与 `curl`/`supervisord`。** 落选：增加无关系统包攻击面，且 `supervisord` 会违背控制面与中继面解耦、单容器单服务原则。
- **在 CI 构建容器内使用 `docker buildx build --push` 直接登录推送。** 落选：会将 registry 凭据暴露给执行构建代码的 Runner 步骤；Kiln `buildkit: true` 与 `publish.release.images` 将构建与凭据推送彻底隔离。

## Consequences

- `hewenyulucky/lighthop` 镜像支持 `linux/amd64` 与 `linux/arm64` 多架构，默认以非 root、只读根文件系统及 `no-new-privileges` 运行，保留系统 CA 证书且零内置密钥与数据库。
- [deploy/compose.yml](../../../../deploy/compose.yml) 与配置示例默认以 SQLite 快速启动，同时通过 `postgres` profile 支持 PostgreSQL，并覆盖单独部署、同机部署与分布式跨机部署四种拓扑及 `json-file` 日志轮转压缩（`10m`、`3` 份、`compress=true`）。
- 现有 `release.yml` 的 Server/Relay 多平台独立二进制与 Linux/Windows/Android/macOS DMG 发布流程保持不变，与 Docker 镜像共享同一 `v*` 版本号。
