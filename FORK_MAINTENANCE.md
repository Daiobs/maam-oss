# Daiobs/maam-oss — 长期演进开源 Fork 说明

本仓库基于开源项目 [ldjx7/multi-agent-account-manager](https://github.com/ldjx7/multi-agent-account-manager)（Apache-2.0，当前协议基线 `v0.9.15`）长期独立维护，默认开发分支为 **`oss-main`**。

定位原则：**按需 rebase 上游底层协议（吸收各平台协议与基础稳定性修复） + 独立长期演进业务中立、高并发、面向编排器的 Headless MCP 网关层**。

---

## 一、长期 Rebase 友好模块边界（分支 `oss-main`）

为将未来同步上游新版本的合并冲突降至最低，本 Fork 将绝大部分定制能力拆入独立子模块与独立工作流，对上游核心文件仅保留极简挂载点：

- `src-tauri/src/mcp_bridge/headless.rs`：Headless MCP 隔离会话工具族（`diehao_create_session`、`diehao_get_session_turn`、`diehao_resolve_session_approval`、`diehao_list_proxy_pools`）、隔离通道执行与去重、`Notify` 唤醒等待、零密钥结构化审计日志与专属单元测试。
- `src-tauri/src/protocol_muse/headless.rs`：Muse Headless 严格原单回查（`inspect_isolated_muse_session_turn`、`analyze_strict_muse_history_turn`）、会话级并发锁（`muse_session_lock`）、外链 HTML 网页下载过滤与专属单元测试。
- `src-tauri/src/session_manager/mcp_headless_bridge.rs`：MCP 定向只读桥接方法（O(1) 单账号查找、协议上下文解析、防抖后台异步媒体缓存清理）。
- `src-tauri/src/proxy_failover.rs`：静态代理池粘性保活与池内最小负载自动故障接管协调器。
- `.github/workflows/oss-release.yml`：独立干净开源发版流水线（替代上游 `release.yml`，不启用 `.pro-overlay`）。

---

## 二、相对上游的核心能力增量

1. **物理与数据目录 100% 隔离**
   - `productName = "叠号 OSS"`、`identifier = "com.daiobs.maam-oss"`、Windows 默认安装目录 `DiehaoOSS` 与独立数据目录 `%APPDATA%\com.daiobs.maam-oss`（macOS `~/Library/Application Support/com.daiobs.maam-oss`），绝不读取或修改官方版数据。
2. **延迟 Cookie 冷启动、灰号补探与 `.maam` 导入体验修复**
   - `webview_lifecycle.rs` 清理 `.deferred-sync-cookies.json` 前校验 `view_instance_id > 0`；Windows 多域名协议补充冷启动读取延迟 Cookie；保活/冷启动刷新放宽为 `auth_state != LoggedOut` 并在 `.maam` 批量导入首次探活残留 `Unknown` 时延迟 2s 自动补探 1 次；加载 `.maam` 且用户未手动取消时默认合并包内代理池。
3. **白名单自动更新（仅指向 `Daiobs/maam-oss`）+ 上游只读版本检查**
   - 内置「检查更新」指向 `Daiobs/maam-oss` `latest.json`（强制 64 位 SHA-256 校验与下载 URL 前缀白名单），禁用官方覆盖安装与官方热更新，并保留对上游最新正式版的只读检查。
4. **多号（50–100+）运行态调优与静态代理池故障自愈**
   - 可配置媒体缓存上限（默认 `4096 MB` / `2000` 文件）、协议探活并发数（默认 `12`）、冷启动轻量并发刷新开关、本地 MCP 任务缓存上限（默认 `500`）与 `defaultNewSession`；
   - `proxy_failover.rs` 提供 1.5s 波次防抖 + 可配失败阈值/冷却时长/回切策略，三通道（WebView / 协议 HTTP / WebSocket）同步生效，全池故障仍 `502` 绝不直连；
   - `protocol_muse.rs` 保活探活复连重试、`discover_muse_sub_action_id()` 单飞防风暴与轻量对话成功自动清除残留 `proxy:` 红标。
5. **高并发 Headless MCP 网关与内部工程加固（`v0.9.15-oss.4`）**
   - **原生隔离会话通道与断流精确原单回查**：支持 `diehao_create_session`、`diehao_get_session_turn`、`diehao_resolve_session_approval` 以及 `diehao_ask_account`/`diehao_start_task` 传入 `session_id` / `request_node_id` / `auto_approve`（零桌面污染、Fail-Closed `session_not_found`、跨重启精确 `request_node_id` 匹配、进程内防重、`pending_approval` 与 `content_refused` 透出）。
   - **200MB 流式分片附件直传**：Headless Muse 通道零整文件内存读取与 base64 膨胀，`upload_muse_local_file` 分片读盘与编码迁至 `spawn_blocking`。
   - **防外链 HTML 180s 盲下**：外部网页 `.html`/`.htm` 引用跳过 180s×2 下载，保留完整 URL 与元数据瞬返。
   - **同账号多会话真并发 + 投递前断线重连**：会话级 `Weak<Mutex>` 锁释放同账号多 `session_id` 并行吞吐；`/chat/subscribe` 与附件上传阶段遇瞬断自动清缓存重连 1 次。
   - **任务淘汰保护 + `Notify` 即时唤醒 + Keep-Alive + 零密钥审计**：优先保留未完成长任务、`tokio::sync::Notify` 替代 250ms 忙轮询、防抖后台异步媒体清理、O(1) 显式账号查找、回环 HTTP/1.1 Keep-Alive 与脱敏 `diagnostics.log` 审计。

---

## 三、云端构建（GitHub Actions）

- 使用 `.github/workflows/oss-release.yml`（不启用 `.pro-overlay`，基于 `src-tauri/tauri.desktop.conf.json` 干净开源构建），推送 `v*` Tag 默认构建 Windows x64 安装包（`workflow_dispatch` 可选勾选 `build_macos` 同步构建 macOS Universal DMG），产出：
  - `maam-oss-windows-x64-setup.exe`
  - `latest.json`（含 SHA-256 与文件大小）
  - `SHA256SUMS.txt`

---

## 四、按需同步上游底层协议

### 1. 只读巡检上游新版本与领先提交
```bash
node scripts/check-upstream-status.mjs
```

### 2. Rebase 上游新版本
```bash
git fetch upstream --tags
git checkout oss-main
git rebase upstream/main
```
