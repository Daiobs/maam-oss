# Daiobs/maam-oss — 临时维护 Fork 说明

本仓库是开源项目 [ldjx7/multi-agent-account-manager](https://github.com/ldjx7/multi-agent-account-manager)（Apache-2.0）的**极简临时维护 Fork**，仅用于在上游尚未合入修复前解决以下痛点；**待上游官方正式修复 [Issue #129](https://github.com/ldjx7/multi-agent-account-manager/issues/129) 后，推荐切回官方长期稳定版**。

---

## 一、与上游的 4 项外科手术级差异（分支 `patch/issue-129-oss`）

1. **物理与数据目录 100% 隔离**
   - `src-tauri/tauri.conf.json`：`productName = "叠号 OSS"`、`identifier = "com.daiobs.maam-oss"`
   - `src-tauri/src/lib.rs`、`src-tauri/src/platform.rs`、`src-tauri/src/session_manager/mod.rs`、`src-tauri/nsis/installer.nsi`、`index.html`：统一隔离数据目录（Windows `%APPDATA%\com.daiobs.maam-oss`、macOS `~/Library/Application Support/com.daiobs.maam-oss`）、Windows 默认安装目录（`DiehaoOSS`）与 macOS Cue Relay Bundle ID，**绝不读取或修改官方版 `%APPDATA%\com.ldjx.accountmanager\`**。

2. **补丁 1（核心 · 修复上游 Issue #129 及重启后延迟 Cookie 读取）**
   - `src-tauri/src/session_manager/webview_lifecycle.rs`：在 `apply_detected_metadata` 清理 `.deferred-sync-cookies.json` 与协议缓存前增加 `view_instance_id > 0` 校验，避免后台协议探活（`view_instance_id == 0`）误删待落盘的同步 Cookie。
   - `src-tauri/src/session_manager/auth_providers.rs`：在 Windows `read_multi_host_cookie_header`（Cue / 小豆）中补充 `!in_warm_pool` 时直读 `.deferred-sync-cookies.json` 的回落路径，与 `direct_chat.rs`（Muse / Hark / Gemini / Dot）和额度同步保持一致，确保导入 `.maam` 及重启后无需切网页模式即可直接跑 MCP / 轻聊 / 群聊。

3. **补丁 2（修复导入 `.maam` 漏勾代理池坑）**
   - `src/main.ts` + `src-tauri/src/lib.rs` + `src-tauri/src/session_manager/cloud_sync.rs`：在「多端加密同步 → 加密备份文件」选择或粘贴 `.maam` 导入时，只要用户未手动取消勾选，UI 自动勾选代理/代理池开关并在解密后若包内 `proxy_pools` 非空则自动合并导入；若用户手动取消勾选，则严格尊重用户选择。

4. **补丁 3（禁用官方自动覆盖安装与前端热更新，保留只读上游追踪）**
   - `src-tauri/src/updater.rs` & `src-tauri/src/hot_update.rs` & `src/main.ts`：彻底禁用官方覆盖安装、最低版本锁屏与官方前端增量热更新，防止补丁被覆盖；同时保留「检查更新」面板对上游 `ldjx7/multi-agent-account-manager` 最新 Release 与 **Issue #129 状态**的只读检查及一键跳转。

5. **补丁 4（本地 MCP 通用只读代理池元数据透传与异步任务扩容 · `v0.9.13-oss.2`）**
   - 全部改动收敛在 `src-tauri/src/mcp_bridge.rs` 单文件（100% 业务中立，不改动 `store.json` / `.maam` 存档结构）：
     - `diehao_list_accounts` 透传脱敏字段 `proxy_pool_id` 与 `proxy_pool_name`，新增可选筛选参数 `proxy_pool_id`（精确）与 `proxy_pool_name`（大小写不敏感精确），绝不暴露代理地址、订阅或凭据。
     - 新增只读工具 `diehao_list_proxy_pools`（支持可选 `provider_id` 过滤），返回各代理池 `id` / `name` / `timezone` / `account_count` 以及 `unassigned_account_count`。
     - 将 `store_mcp_task` 本地 MCP 异步任务缓存上限由 `100` 扩展至 `MAX_LOCAL_MCP_TASKS = 500`。

---

## 二、云端构建（GitHub Actions）

- 使用 `.github/workflows/release.yml`（不启用 `.pro-overlay`，严格基于 `src-tauri/tauri.desktop.conf.json` 干净开源构建），自动产出：
  - `maam-oss-windows-x64-setup.exe`（Windows x64 NSIS 安装包）
  - `maam-oss-macos-universal.dmg`（macOS Apple Silicon + Intel 通用 DMG）
  - `maam-oss-macos-universal.app.tar.gz` 与 `SHA256SUMS.txt`
- 触发方式：推送 `v*` Tag（如 `v0.9.13-oss.1`）或在 Actions 页面手动运行 `Build OSS Desktop Installers`。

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
