# Daiobs/maam-oss — 临时维护 Fork 说明

本仓库是开源项目 [ldjx7/multi-agent-account-manager](https://github.com/ldjx7/multi-agent-account-manager)（Apache-2.0，当前基线 `v0.9.15`）的**极简临时维护 Fork**，仅用于在上游尚未合入修复前解决以下痛点；**待上游官方正式修复 [Issue #129](https://github.com/ldjx7/multi-agent-account-manager/issues/129) 后，推荐切回官方长期稳定版**。

---

## 一、与上游的外科手术级差异（分支 `patch/issue-129-oss`）

1. **物理与数据目录 100% 隔离**
   - `src-tauri/tauri.conf.json`：`productName = "叠号 OSS"`、`identifier = "com.daiobs.maam-oss"`
   - `src-tauri/src/lib.rs`、`src-tauri/src/platform.rs`、`src-tauri/src/session_manager/mod.rs`、`src-tauri/nsis/installer.nsi`、`index.html`：统一隔离数据目录（Windows `%APPDATA%\com.daiobs.maam-oss`、macOS `~/Library/Application Support/com.daiobs.maam-oss`）、Windows 默认安装目录（`DiehaoOSS`）与 macOS Cue Relay Bundle ID，**绝不读取或修改官方版 `%APPDATA%\com.ldjx.accountmanager\`**。

2. **补丁 1（核心 · 修复上游 Issue #129、重启延迟 Cookie 与灰号补探）**
   - `src-tauri/src/session_manager/webview_lifecycle.rs`：在 `apply_detected_metadata` 清理 `.deferred-sync-cookies.json` 与协议缓存前增加 `view_instance_id > 0` 校验，避免后台协议探活（`view_instance_id == 0`）误删待落盘的同步 Cookie；`trigger_silent_sync` 放宽轻量账号与 Cue 探活筛选为 `auth_state != AuthState::LoggedOut`，确保待检测灰号自动补探。
   - `src-tauri/src/session_manager/auth_providers.rs`：在 Windows `read_multi_host_cookie_header`（Cue / 小豆）中补充 `!in_warm_pool` 时直读 `.deferred-sync-cookies.json` 的回落路径。
   - `src-tauri/src/session_manager/cloud_sync.rs` & `mod.rs`：`.maam` 批量导入后若账号 15s 首次探活超时或仍为 `AuthState::Unknown`，延迟 2 秒自动重试 1 次；冷启动异步并发刷新同样纳入 `auth_state != AuthState::LoggedOut` 灰号。

3. **补丁 2（修复导入 `.maam` 漏勾代理池坑）**
   - `src/main.ts` + `src-tauri/src/lib.rs` + `src-tauri/src/session_manager/cloud_sync.rs`：选择或粘贴 `.maam` 导入时，只要用户未手动取消勾选，若包内 `proxy_pools` 非空则自动合并导入；若用户手动取消勾选，则严格尊重用户选择。

4. **补丁 3（白名单自动更新仅指向 `Daiobs/maam-oss` + 保留上游只读追踪）**
   - `src-tauri/src/updater.rs` & `src-tauri/src/hot_update.rs` & `src/main.ts`：
     - 自动更新清单切换到 `Daiobs/maam-oss` `latest.json`（支持 `-oss.<N>` 修订号比较），Rust 底层硬白名单限制仅允许 `https://github.com/Daiobs/maam-oss/releases/download/...` 且**强制 64 位十六进制 SHA-256 校验**，彻底禁用官方覆盖安装、最低版本锁屏与官方前端热更新。
     - 保留对上游 `ldjx7/multi-agent-account-manager` 最新 Release 与 **Issue #129 状态**的只读检查及一键跳转。

5. **补丁 4（本地 MCP 通用脱敏元数据、P0/P1 修复与多号可配置运行参数）**
   - 100% 业务中立，全部新增配置带 `#[serde(default)]` 向下兼容官方与历史 `.maam`：
     - 修复 `mcp_bridge.rs` 自动选号将 `quota_percent`（剩余百分比）反排的 Bug，并默认优先避开视频冷却账号；修复 `accounts_proxy.rs` 视频冷却标记/清除误发 `"manager-state"` 事件导致前端不实时刷新的 Bug。
     - `diehao_get_task` / `diehao_list_accounts` / `diehao_list_proxy_pools` 改用定向只读读取，避免高频轮询时深拷贝全量 `ManagerSnapshot`；新增 `diehao_get_tasks`（批量查最多 100 个任务）与 `diehao_cancel_task`（取消执行中任务）。
     - `diehao_list_accounts` 透传脱敏字段 `proxy_pool_id` / `proxy_pool_name` / `group_name` / `lightweight_chat` / `video_quota_cooldown_until_ms`，支持 `proxy_pool_id` / `proxy_pool_name` / `group_name` / `exclude_video_cooldown` 过滤（`diehao_ask_account` / `diehao_start_task` 自动选号同样支持上述筛选）；新增只读工具 `diehao_list_proxy_pools`。
     - 可配置媒体缓存上限（`mediaCacheMaxMb` 默认 `4096`，范围 `512–32768`；`mediaCacheMaxFiles` 默认 `2000`，范围 `400–10000`）、后台协议探活并发数（`protocolProbeConcurrency` 默认 `12`，范围 `1–32`）与冷启动并发刷新轻量 Muse / Hark 开关（`startupRefreshLightweightMuse` 默认开启）。
     - 本地 MCP 支持配置异步任务缓存上限（`maxTasks` 默认 `500`，范围 `100–5000`）与独立新会话模式（`defaultNewSession` 默认关闭，同时在 `diehao_ask_account` / `diehao_start_task` 支持按次传 `new_session: boolean` 并接通 Muse 远端 `origin="fresh"` 独立会话）；默认启用 `raw_prompt: true`（跳过全局提示词注入与后置动作副作用）与显式指派账号不静默换号（`disable_auto_switch`），`diehao_get_task` / `diehao_get_tasks` 透传 `actual_account_uuid`、`switched_from_account_uuid` 与结构化 `error_kind`，媒体缓存落盘全面原子化。
     - 静态代理池故障自愈（`src-tauri/src/proxy_failover.rs`）：平时严格粘性走账号首选节点（`proxyPoolNodeId`），具备 1.5s 并发波次防抖与可配置连续失败阈值/冷却时长/回切策略（`poolAutoFailoverEnabled` / `poolFailoverThreshold` / `poolFailoverCooldownMins` / `poolFailoverRecoveryMode`），单节点持续故障时在同池内按实时最小负载分散自动接管（WebView / 协议 HTTP / WebSocket 三通道同步生效、全池故障仍 `502` 不直连），UI 与 MCP 均仅暴露严格脱敏运行态且支持一键重置冷却。
     - Muse 保活探活可靠性修复（`protocol_muse.rs`、`direct_chat.rs`、`mod.rs`、`webview_lifecycle.rs`）：`auth_check()` 复用 `post_muse_json_with_retry()`（遇 `EOF`/重置/超时/502-504 自动驱逐旧连接池并退避重试 2 次 + 透出真实错误原因）、`discover_muse_sub_action_id()` 增加全局单飞锁与 5 分钟冷却杜绝并发拉包风暴、轻量对话/MCP 成功回包自动清除残留 `proxy:` 红标。
     - 本地 MCP Headless 隔离会话通道（`protocol_muse.rs`、`mcp_bridge.rs`、`session_manager/{mod,media_cache}.rs`）：新增 `diehao_create_session`、`diehao_get_session_turn`、`diehao_resolve_session_approval` 并扩展 `diehao_ask_account` / `diehao_start_task` 支持 `session_id` / `request_node_id` / `auto_approve`；支持零桌面窗口污染的原生 Muse 多轮续接、失效/跨号 Fail-Closed `session_not_found`、跨重启无状态精确 `request_node_id` 回查（绝不兜底 `latest_turn`）、同单号进程内防重，以及 `pending_approval`、`content_refused` 与 CSV/文档 MIME 透出。

---

## 二、云端构建（GitHub Actions）

- 使用 `.github/workflows/release.yml`（不启用 `.pro-overlay`，基于 `src-tauri/tauri.desktop.conf.json` 干净开源构建），推送 `v*` Tag 默认构建 Windows x64 安装包（`workflow_dispatch` 可选勾选 `build_macos` 同步构建 macOS Universal DMG），自动产出：
  - `maam-oss-windows-x64-setup.exe`（Windows x64 NSIS 安装包）
  - `latest.json`（`Daiobs/maam-oss` 自动更新清单，含 SHA-256 与文件大小）
  - `SHA256SUMS.txt`（产物 SHA-256 校验值）

---

## 三、随时跟进上游与迁回官方版

### 1. 命令行只读检查上游状态
```bash
node scripts/check-upstream-status.mjs
```
（应用内点击「检查更新」同样会只读展示上游最新正式版与 Issue #129 状态。）

### 2. 若需基于上游新版 Rebase 补丁分支
```bash
git fetch upstream --tags
git checkout patch/issue-129-oss
git rebase upstream/main
```

### 3. 上游修复 Issue #129 后迁回官方长期稳定版
1. 在「叠号 OSS」内打开「多端加密同步 → 加密备份文件」，勾选代理池/全量配置，导出 `.maam` 备份文件。
2. 从上游 [Releases](https://github.com/ldjx7/multi-agent-account-manager/releases) 下载安装已修复 Issue #129 的官方正式版。
3. 在官方版中导入刚刚导出的 `.maam` 备份，验证正常后卸载「叠号 OSS」即可。
