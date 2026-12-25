# 隐私与网络请求说明（PRIVACY）

本文档列明叠号（`multi-agent-account-manager`）官方版与社区版的构建差异、出站网络请求清单、默认状态及验证方式。

## 一、官方版与社区版的区别

| 项目 | 社区版 (`account-manager-community-*`) | 官方版 (`account-manager-*`) |
| --- | --- | --- |
| 源码来源 | 仅本公开仓库（见 Release `SHA256SUMS.txt` 中的 `Source commit`） | 本公开仓库 + 构建时注入的私有扩展（Pro 功能） |
| `DIEHAO_SERVER_URL` | 未注入（空） | 已注入官方服务地址 |
| `DIEHAO_PRO_PUBLIC_KEY_B64` | 未注入（空） | 已注入 Pro 验签公钥 |
| `MAAM_RELAY_URL` | 未注入（空） | 已注入中转地址（如配置） |
| 私有 sidecar (`social-bridge`) | 不包含 | 包含 |
| 可选使用统计（遥测） | 无上报地址，功能隐藏 | **默认关闭**；仅在用户主动勾选后发送 |
| 校验方式 | `SHA256SUMS.txt` + 自行从公开源码编译 | `SHA256SUMS.txt` |

## 二、出站网络请求清单

| 类别 | 目标地址 / 域名 | 发送字段 | 默认状态 / 触发条件 | 关闭方式 | 加密 / 留存说明 |
| --- | --- | --- | --- | --- | --- |
| AI 平台连接 | 各平台官方域名（Muse / Hark / Cue / Dot / ChatGPT / Gemini / Claude 等） | 用户在相应平台内的登录 Cookie、请求正文与附件 | 仅用户添加/打开账号或发起对话时 | 不添加或移除对应账号 | 直连或经用户配置的代理，不经过叠号服务器 |
| 云同步 / WebDAV | 用户配置的自建服务 / WebDAV 地址，或官方同步服务（仅官方版） | 端到端加密密文、设备元信息 | 默认未登录 / 未启用 | 设置 → 云同步中退出或关闭 | 客户端 E2EE 加密，口令仅在本地保管，服务端不保存口令 |
| 可选使用统计（遥测） | 官方版 `${DIEHAO_SERVER_URL}/v1/telemetry/batch` | 当日轮换的临时匿名 ID（`day-<32位hex>`，不写盘）、版本号、平台、架构、语言、功能使用计数 | **默认关闭**（老版本升级时自动重置为关闭） | 设置 → 通用 → 取消勾选「可选使用统计」立即停止 | **不携带云账号 Bearer Token**，不含账号、Cookie、对话正文、提示词或代理地址；社区版无此请求 |
| 手动诊断日志上报 | 官方版 `${DIEHAO_SERVER_URL}/v1/diagnostics/report` | 临时 ID、版本、平台、用户选填简述、自动脱敏后的运行日志 | **仅用户手动点击**「一键上报日志」时 | 不点击即永不发送；支持先预览或仅导出本地文件 | 上传前自动剥离 Cookie、Token、密钥、邮箱、手机号与本机用户名 |
| 公告与赞助商 | 官方版 `${DIEHAO_SERVER_URL}/v1/announcements/latest`、`/v1/sponsors/latest` | 无个人数据（仅常规 HTTP 请求） | 官方版启动及定时拉取 | 可在设置中隐藏赞助商展示；社区版无此请求 | 仅下发公共配置 |
| 应用更新 / 前端热更新 / 站点适配 | GitHub Releases (`latest.json`)；官方版另有 `${DIEHAO_SERVER_URL}/v1/releases/latest` 等 | 无账号 Cookie 或对话数据 | 检查更新时 | 社区版仅查询公开 GitHub Releases | 产物附带 SHA-256 校验，热更新与适配器经 Ed25519 签名校验 |

## 三、如何自行核验

1. **校验安装包哈希**：下载 GitHub Release 中的 `SHA256SUMS.txt`，运行 `sha256sum -c SHA256SUMS.txt`（macOS 可用 `shasum -a 256 -c SHA256SUMS.txt`）。
2. **自行编译社区版**：克隆本公开仓库到对应 commit，不设置任何私有变量，直接执行：
   ```bash
   npm ci
   node scripts/fetch-sing-box.mjs
   npm run tauri -- build --config src-tauri/tauri.desktop.conf.json
   ```
3. **抓包确认遥测关闭**：在代理工具中观察客户端流量，在「可选使用统计」保持关闭时，不会产生任何 `/v1/telemetry/batch` 请求。
4. **验证云同步加密**：开启云同步后可抓包或查看自建服务端数据库，同步正文为密文，不含明文 Cookie 或聊天内容。
