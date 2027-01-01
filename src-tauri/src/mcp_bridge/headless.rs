use super::*;
use crate::providers::ProviderId;
use crate::storage::AccountKey;
use std::collections::HashSet;
use std::sync::OnceLock;
use tokio::sync::Notify;

static AUTO_SELECT_INFLIGHT: OnceLock<StdMutex<HashMap<String, u32>>> = OnceLock::new();

pub(super) struct AutoSelectReservation {
  account_uuid: String,
}

impl AutoSelectReservation {
  pub(super) fn acquire(account_uuid: &str) -> Self {
    let key = account_uuid.trim().to_string();
    let map = AUTO_SELECT_INFLIGHT.get_or_init(|| StdMutex::new(HashMap::new()));
    if let Ok(mut guard) = map.lock() {
      *guard.entry(key.clone()).or_insert(0) += 1;
    }
    Self { account_uuid: key }
  }
}

impl Drop for AutoSelectReservation {
  fn drop(&mut self) {
    if let Some(map) = AUTO_SELECT_INFLIGHT.get() {
      if let Ok(mut guard) = map.lock() {
        if let Some(cnt) = guard.get_mut(&self.account_uuid) {
          if *cnt <= 1 {
            guard.remove(&self.account_uuid);
          } else {
            *cnt -= 1;
          }
        }
      }
    }
  }
}

pub(super) fn build_capabilities_manifest(max_tasks: Option<usize>) -> Value {
  let effective_max_tasks = max_tasks.unwrap_or(crate::storage::DEFAULT_LOCAL_MCP_MAX_TASKS as usize);
  json!({
    "fork_version": crate::updater::current_fork_version_static(),
    "base_version": env!("CARGO_PKG_VERSION"),
    "server_time_ms": now_epoch_ms(),
    "mcp_protocol_version": "2024-11-05",
    "transport": {
      "keepalive_max_requests": 512,
      "tcp_nodelay": true,
      "http_max_body_bytes": 2 * 1024 * 1024,
      "unary_noise_ws_pool": true
    },
    "limits": {
      "isolated_muse_max_attachments": 12,
      "isolated_muse_max_attachment_bytes": 200 * 1024 * 1024,
      "isolated_muse_inline_image_max_bytes": 2 * 1024 * 1024,
      "isolated_muse_inline_total_image_bytes": 3 * 1024 * 1024,
      "default_max_attachments": 6,
      "default_max_attachment_bytes": 50 * 1024 * 1024,
      "max_media_per_turn": crate::session_manager::MAX_MCP_CACHED_MEDIA_ITEMS_PER_TURN,
      "max_batch_get_tasks": 100,
      "max_wait_ms": 25_000,
      "hard_timeout_secs_min": 60,
      "hard_timeout_secs_default": 480,
      "hard_timeout_secs_max": 1800,
      "workspace_read_default_bytes": 50 * 1024 * 1024,
      "workspace_read_max_bytes": 200 * 1024 * 1024,
      "workspace_read_timeout_default_secs": 45,
      "workspace_read_timeout_max_secs": 300,
      "workspace_list_max_depth": 4,
      "workspace_list_max_limit": 500,
      "history_limit_min": 10,
      "history_limit_default": 60,
      "history_limit_max": 200,
      "task_map_max_tasks": effective_max_tasks
    },
    "providers": {
      "muse": {
        "supports_isolated_sessions": true,
        "supports_workspace_list": true,
        "supports_workspace_read": true,
        "supports_workspace_turn_diff": true,
        "supports_turn_artifact_snapshots": true,
        "supports_strict_turn_inspection": true,
        "supports_approval_policies": ["off", "safe_once", "safe_always"],
        "supports_raw_approval_passthrough": true,
        "supports_structured_widgets": true,
        "supports_native_inline_images": true,
        "supports_raw_prompt_passthrough": true,
        "supports_inject_file_manifest_control": true,
        "supports_upload_dedup": true,
        "supports_remote_request_node_dedup": true,
        "capabilities": account_capabilities_for_provider("muse")
      }
    },
    "error_kinds": [
      "session_not_found",
      "approval_not_found",
      "workspace_file_not_found",
      "task_not_found",
      "turn_not_found",
      "history_truncated",
      "auth_expired",
      "video_quota_exhausted",
      "rate_limited",
      "vm_unallocated",
      "proxy_error",
      "timeout",
      "content_refused",
      "cancelled",
      "unknown_error"
    ]
  })
}

#[derive(Debug, Clone)]
pub(super) struct IsolatedSessionTaskState {
  pub(super) session_id: Option<String>,
  pub(super) request_node_id: String,
  pub(super) status: GroupReplyStatus,
  pub(super) done: bool,
  pub(super) content: String,
  pub(super) media: Vec<crate::session_manager::CachedMcpMediaItem>,
  pub(super) media_total_count: usize,
  pub(super) media_truncated: bool,
  pub(super) artifact_source: Option<&'static str>,
  pub(super) artifact_stale_warning: bool,
  pub(super) artifact_stale_reason: Option<&'static str>,
  pub(super) widgets: Vec<Value>,
  pub(super) pending_approval: Option<crate::storage::DirectApprovalRequest>,
  pub(super) error: Option<String>,
  pub(super) error_kind_override: Option<&'static str>,
  pub(super) video_quota_cooldown_until_ms: Option<u64>,
  pub(super) submitted: Option<bool>,
  pub(super) needs_verify: bool,
  pub(super) created_via_auto_new_session: bool,
  pub(super) cancelled: Arc<std::sync::atomic::AtomicBool>,
  pub(super) activity: Arc<crate::protocol_muse::MuseActivitySink>,
  pub(super) notify: Arc<Notify>,
}

impl IsolatedSessionTaskState {
  pub(super) fn new(
    session_id: Option<String>,
    request_node_id: String,
    submitted: Option<bool>,
  ) -> Self {
    Self {
      session_id,
      request_node_id,
      status: GroupReplyStatus::Sending,
      done: false,
      content: String::new(),
      media: Vec::new(),
      media_total_count: 0,
      media_truncated: false,
      artifact_source: None,
      artifact_stale_warning: false,
      artifact_stale_reason: None,
      widgets: Vec::new(),
      pending_approval: None,
      error: None,
      error_kind_override: None,
      video_quota_cooldown_until_ms: None,
      submitted,
      needs_verify: false,
      created_via_auto_new_session: false,
      cancelled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
      activity: Arc::new(crate::protocol_muse::MuseActivitySink::new("queued")),
      notify: Arc::new(Notify::new()),
    }
  }
}

fn json_arg_u64(args: &Value, key: &str) -> Option<u64> {
  let v = args.get(key)?;
  if let Some(u) = v.as_u64() {
    return Some(u);
  }
  if let Some(f) = v.as_f64() {
    if f.is_finite() && f >= 0.0 && f.fract() == 0.0 && f <= (u64::MAX as f64) {
      return Some(f as u64);
    }
  }
  None
}

pub(super) fn augment_and_append_tools(list: &mut Vec<Value>) {
  // Augment existing upstream tool schemas with Fork's business-neutral filtering & Headless session options.
  for tool in list.iter_mut() {
    let name = tool
      .get("name")
      .and_then(|v| v.as_str())
      .unwrap_or("")
      .to_string();
    let Some(props) = tool
      .get_mut("inputSchema")
      .and_then(|s| s.get_mut("properties"))
      .and_then(|p| p.as_object_mut())
    else {
      continue;
    };
    match name.as_str() {
      "diehao_list_accounts" => {
        props.insert(
          "proxy_pool_id".to_string(),
          json!({ "type": "string", "description": "可选，按代理池 ID 精确筛选。" }),
        );
        props.insert(
          "proxy_pool_name".to_string(),
          json!({ "type": "string", "description": "可选，按代理池名称大小写不敏感精确筛选。" }),
        );
        props.insert(
          "group_name".to_string(),
          json!({ "type": "string", "description": "可选，按账号分组名称大小写不敏感精确筛选。" }),
        );
        props.insert(
          "exclude_video_cooldown".to_string(),
          json!({ "type": "boolean", "description": "可选，为 true 时排除当前处于视频额度冷却期内的账号。" }),
        );
      }
      "diehao_ask_account" | "diehao_start_task" => {
        props.insert(
          "proxy_pool_id".to_string(),
          json!({ "type": "string", "description": "可选，自动选号时限定仅从指定代理池 ID 中优选。" }),
        );
        props.insert(
          "proxy_pool_name".to_string(),
          json!({ "type": "string", "description": "可选，自动选号时限定仅从指定代理池名称（大小写不敏感）中优选。" }),
        );
        props.insert(
          "group_name".to_string(),
          json!({ "type": "string", "description": "可选，自动选号时限定仅从指定账号分组（大小写不敏感）中优选。" }),
        );
        props.insert(
          "exclude_video_cooldown".to_string(),
          json!({ "type": "boolean", "description": "可选，为 true 时自动选号严格排除处于视频冷却期内的账号（默认也会自动优先避开冷却号）。" }),
        );
        props.insert(
          "attachment_paths".to_string(),
          json!({
            "type": "array",
            "maxItems": 12,
            "items": { "type": "string" },
            "description": "可选，本地附件文件绝对路径列表（Headless Muse 隔离通道最多 12 个、支持小图 <=2MB 原生内联视觉直传与大文件 200MB 流式分片直传+同 VM SHA-256 透明去重；其余通道上限 6 个 / 50MB）。"
          }),
        );
        props.insert(
          "new_session".to_string(),
          json!({
            "type": "boolean",
            "description": "可选，设为 true 时本次调用以独立新会话执行（Muse 走 Headless 隔离通道并在单次 Noise 连接中异步创建 origin=fresh 持久化会话，不污染桌面聊天窗）；省略时使用本地 MCP 设置中的默认值。不可与 session_id 同时为 true。"
          }),
        );
        props.insert(
          "session_id".to_string(),
          json!({
            "type": "string",
            "maxLength": 128,
            "description": "可选，显式指定要续接的远端持久化隔离会话 ID（例如 diehao_create_session 返回值）。传入后走 Headless 隔离会话通道（零桌面窗口污染、不拼本地历史、禁用自动换号），且必须同时指定 account_uuid 或 alias；若会话不存在或跨号不匹配直接返回 error_kind=session_not_found（绝不静默建聊或换号）。"
          }),
        );
        props.insert(
          "request_node_id".to_string(),
          json!({
            "type": "string",
            "maxLength": 128,
            "description": "可选，调用方生成的请求关联/防重幂等键（建议 UUID，不超过 128 字符），透传至远端会话 node_id。配合 session_id（或 new_session=true）使用 Headless 隔离会话通道；断流或重启后可凭 (account_uuid, session_id, request_node_id) 调用 diehao_get_session_turn 只读核查原单结果。省略时隔离通道自动生成 UUID 并在回执中返回。"
          }),
        );
        props.insert(
          "auto_approve".to_string(),
          json!({
            "type": "boolean",
            "description": "可选，仅 Headless 隔离会话通道生效：控制遇到远端审批挂起时是否自动放行非破坏性操作（默认为 safe_once 单次放行，不写入永久规则）；省略时跟随叠号全局自动审批开关；设为 false 可立即以 status=waiting_approval 及 pending_approval 返回交由调用方处理（并屏蔽桌面后台自动审批抢答）。"
          }),
        );
        props.insert(
          "auto_approve_policy".to_string(),
          json!({
            "type": "string",
            "enum": ["off", "safe_once", "safe_always"],
            "description": "可选，仅 Headless 隔离会话通道生效（优先级高于 auto_approve）：off=人工挂起等待审批；safe_once=仅自动放行非破坏性单次操作（拒绝永久 allow_always）；safe_always=允许安全项自动放行含持久规则。"
          }),
        );
        props.insert(
          "hard_timeout_secs".to_string(),
          json!({
            "type": "integer",
            "minimum": 60,
            "maximum": 1800,
            "default": 480,
            "description": "可选，仅 Headless 隔离会话通道生效：远端流式执行硬超时秒数（默认 480，范围 60~1800），适合长视频/长研究任务按需延长。"
          }),
        );
        props.insert(
          "raw_prompt".to_string(),
          json!({
            "type": "boolean",
            "default": true,
            "description": "可选，默认 true：跳过叠号全局笔记/桌面控制/画布系统提示词前缀注入与回复后置动作执行，确保提示词原样送达且不触发宿主机副作用；如需复用笔记/桌面控制能力可显式设为 false。"
          }),
        );
        props.insert(
          "inject_file_manifest".to_string(),
          json!({
            "type": "boolean",
            "default": true,
            "description": "可选，仅 Headless 隔离会话通道且存在 file_ref 附件时生效：默认 true（在提示词尾部追加已上传工作区文件路径清单以便兼容模型读取大文件）；设为 false 则严格零改写原样透传 prompt（<=2MB 图片已走原生内联 image 块，不触发清单注入）。"
          }),
        );
        props.insert(
          "disable_auto_switch".to_string(),
          json!({
            "type": "boolean",
            "description": "可选，禁用 Muse 视频额度耗尽时的内部静默换号。显式指定 account_uuid 或 alias 时默认 true；未指定具体账号时默认 false（跟随全局设置）。"
          }),
        );
        props.insert(
          "allow_thumbnail_fallback".to_string(),
          json!({
            "type": "boolean",
            "default": true,
            "description": "可选，仅 Headless 隔离会话通道生效：默认 true（图片原件拉取失败时允许回退缩略图，并在 media[].source_variant 中显式标记）；设为 false 则严格只取原件，原件失败时置 local_path=null 并返回 download_error。视频候选始终拒绝封面冒充原件。"
          }),
        );
      }
      "diehao_get_task" => {
        props.insert(
          "wait_ms".to_string(),
          json!({
            "type": "integer",
            "minimum": 0,
            "maximum": 25000,
            "default": 0,
            "description": "可选，无状态长轮询等待毫秒数（默认 0 立即返回，范围 0~25000）。任务仍在执行时将挂起直至任务终态/审批挂起/异步会话 ID 就绪或超时返回，避免客户端高频空轮询。"
          }),
        );
      }
      _ => {}
    }
  }

  let extra = vec![
    json!({
      "name": "diehao_get_capabilities",
      "description": "动态查询当前叠号 OSS 实例的真实版本（fork_version）、服务端时钟（server_time_ms）、真实附件/超时/轮询上限、各平台 Headless 原生能力标志及标准 error_kinds 列表，避免客户端硬编码上限或猜测能力。",
      "inputSchema": {
        "type": "object",
        "properties": {}
      }
    }),
    json!({
      "name": "diehao_list_proxy_pools",
      "description": "列出叠号中已配置的代理池只读元数据（ID、名称、时区与绑定账号数）及未绑定代理池的账号数（严格脱敏，不包含代理地址、订阅链接或任何凭证）。",
      "inputSchema": {
        "type": "object",
        "properties": {
          "provider_id": { "type": "string", "description": "可选，按平台筛选统计各代理池与未绑池的账号数（如 muse、hark、cue、xiaodou、dot、external）。" }
        }
      }
    }),
    json!({
      "name": "diehao_get_tasks",
      "description": "按 task_ids 批量查询多个异步任务的最新状态、结构化 activity 阶段信号、文本回复与已缓存媒体绝对路径（单次最多 100 个，支持可选 wait_ms 无状态长轮询）。",
      "inputSchema": {
        "type": "object",
        "properties": {
          "task_ids": {
            "type": "array",
            "minItems": 1,
            "maxItems": 100,
            "items": { "type": "string" },
            "description": "要批量查询的 task_id 列表（1~100 个，自动去重）。"
          },
          "wait_ms": {
            "type": "integer",
            "minimum": 0,
            "maximum": 25000,
            "default": 0,
            "description": "可选，无状态长轮询等待毫秒数（默认 0 立即返回，范围 0~25000）。默认只要批次内存在已完成任务（含轮询间隙刚完成任务）即立刻唤醒返回；若批次内混有调用方已知终态的 task_id，可通过 known_done_task_ids 显式排除以避免 0ms 空转。"
          },
          "known_done_task_ids": {
            "type": "array",
            "maxItems": 100,
            "items": { "type": "string" },
            "description": "可选，调用方已知处于终态的 task_id 列表；配合 wait_ms>0 使用时，这些已知终态任务不会立即唤醒长轮询，仅当其他在途任务状态推进或超时才返回。"
          }
        },
        "required": ["task_ids"]
      }
    }),
    json!({
      "name": "diehao_cancel_task",
      "description": "取消正在执行中的单聊、隔离会话或群聊异步任务（通过 diehao_start_task / diehao_ask_account / diehao_resolve_session_approval / diehao_send_group 提交的 task_id）。",
      "inputSchema": {
        "type": "object",
        "properties": {
          "task_id": { "type": "string", "description": "要取消的任务 ID。" }
        },
        "required": ["task_id"]
      }
    }),
    json!({
      "name": "diehao_create_session",
      "description": "在指定账号（当前支持 muse）上创建一个原生持久化独立会话（Headless，不触碰桌面聊天窗口），返回可长期复用的 session_id，供后续多轮续接与原单回查使用。",
      "inputSchema": {
        "type": "object",
        "properties": {
          "account_uuid": { "type": "string", "description": "可选，精确指定账号 UUID（建议显式指定）。" },
          "alias": { "type": "string", "description": "可选，按账号别名匹配。" },
          "provider_id": { "type": "string", "description": "可选，平台 ID（默认 muse）。" },
          "proxy_pool_id": { "type": "string", "description": "可选，自动选号时限定仅从指定代理池 ID 中优选。" },
          "proxy_pool_name": { "type": "string", "description": "可选，自动选号时限定仅从指定代理池名称中优选。" },
          "group_name": { "type": "string", "description": "可选，自动选号时限定仅从指定账号分组中优选。" },
          "exclude_video_cooldown": { "type": "boolean", "description": "可选，为 true 时自动选号排除视频冷却账号。" },
          "title": { "type": "string", "description": "可选，远端会话标题。" }
        }
      }
    }),
    json!({
      "name": "diehao_list_sessions",
      "description": "只读列出指定账号（当前支持 muse）云端 VM 中存在的持久化会话元数据列表（session_id、title、created_at、updated_at、status）。",
      "inputSchema": {
        "type": "object",
        "properties": {
          "account_uuid": { "type": "string", "description": "目标账号 UUID（与 alias 至少必填其一）。" },
          "alias": { "type": "string", "description": "目标账号别名（与 account_uuid 至少必填其一）。" },
          "provider_id": { "type": "string", "description": "可选，平台 ID（默认 muse）。" },
          "limit": { "type": "integer", "minimum": 1, "maximum": 200, "default": 50, "description": "可选，最多返回条数（默认 50，范围 1~200）。" },
          "include_deleted": { "type": "boolean", "description": "可选，是否包含已删除会话（默认 false）。" }
        }
      }
    }),
    json!({
      "name": "diehao_delete_session",
      "description": "删除指定账号（当前支持 muse）云端 VM 上的指定持久化会话（Fail-Closed：若远端 Daemon 不支持删除或会话不存在则返回明确错误）。",
      "inputSchema": {
        "type": "object",
        "properties": {
          "account_uuid": { "type": "string", "description": "目标账号 UUID（与 alias 至少必填其一）。" },
          "alias": { "type": "string", "description": "目标账号别名（与 account_uuid 至少必填其一）。" },
          "provider_id": { "type": "string", "description": "可选，平台 ID（默认 muse）。" },
          "session_id": { "type": "string", "description": "必填，要删除的远端会话 ID。" }
        },
        "required": ["session_id"]
      }
    }),
    json!({
      "name": "diehao_list_workspace_files",
      "description": "只读列出指定账号（当前支持 muse）云端 VM 中 workspace/ 沙箱目录内的文件与子目录元数据（path、name、is_dir、size_bytes、modified_at_ms），用于主动发现 Agent 在工作区创建的任意格式原件（含静默生成的子目录文件）。",
      "inputSchema": {
        "type": "object",
        "properties": {
          "account_uuid": { "type": "string", "description": "目标账号 UUID（与 alias 至少必填其一）。" },
          "alias": { "type": "string", "description": "目标账号别名（与 account_uuid 至少必填其一）。" },
          "provider_id": { "type": "string", "description": "可选，平台 ID（默认 muse）。" },
          "path": { "type": "string", "default": "workspace", "description": "可选，要列出的工作区目录路径（默认 workspace，严格限定在 workspace/ 沙箱内）。" },
          "recursive": { "type": "boolean", "default": true, "description": "可选，是否递归展开子目录（默认 true，自动跳过 .git / node_modules / __pycache__）。" },
          "max_depth": { "type": "integer", "minimum": 1, "maximum": 4, "default": 2, "description": "可选，递归最大深度（默认 2，范围 1~4）。" },
          "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 200, "description": "可选，最多返回条目数（默认 200，范围 1~500）。" },
          "timeout_secs": { "type": "integer", "minimum": 5, "maximum": 120, "default": 20, "description": "可选，总超时上限秒数（默认 20，范围 5~120）。" }
        }
      }
    }),
    json!({
      "name": "diehao_read_workspace_file",
      "description": "只读拉取指定账号（当前支持 muse）云端 VM 中 workspace/ 目录内的原始文件并落盘到本地 media_cache，返回原始字节对应的 local_path、sha256、captured_at_ms、mime_type、size_bytes 与可选 text_preview（支持任意 UTF-8 文本扩展名预览；严格限定 workspace/ 沙箱内，禁止路径穿越，不做 JSON 拆包）。",
      "inputSchema": {
        "type": "object",
        "properties": {
          "account_uuid": { "type": "string", "description": "目标账号 UUID（与 alias 至少必填其一）。" },
          "alias": { "type": "string", "description": "目标账号别名（与 account_uuid 至少必填其一）。" },
          "provider_id": { "type": "string", "description": "可选，平台 ID（默认 muse）。" },
          "remote_path": { "type": "string", "description": "必填，远端工作区文件路径（须位于 workspace/ 内，如 workspace/report.json 或 media[].remote_path）。" },
          "max_bytes": { "type": "integer", "minimum": 1024, "maximum": 209715200, "default": 52428800, "description": "可选，最大拉取字节数上限（默认 52428800 即 50MB，范围 1024~209715200）。" },
          "timeout_secs": { "type": "integer", "minimum": 5, "maximum": 300, "default": 45, "description": "可选，端到端读取超时上限秒数（默认 45，大文件可调大至 300）。" }
        },
        "required": ["remote_path"]
      }
    }),
    json!({
      "name": "diehao_get_session_turn",
      "description": "无状态只读核查指定账号、指定远端会话中某一精确 request_node_id 的落单与执行结果（跨重启、不依赖本地内存任务表、绝不兜底返回同会话其他轮次回复），用于断流/重启后的防重交与安全恢复。",
      "inputSchema": {
        "type": "object",
        "properties": {
          "account_uuid": { "type": "string", "description": "目标账号 UUID（与 alias 至少必填其一，严禁自动选号）。" },
          "alias": { "type": "string", "description": "目标账号别名（与 account_uuid 至少必填其一）。" },
          "provider_id": { "type": "string", "description": "可选，平台 ID（默认 muse）。" },
          "session_id": { "type": "string", "description": "必填，远端持久化会话 ID。" },
          "request_node_id": { "type": "string", "description": "必填，要精确核查的请求关联 node_id。" },
          "history_limit": { "type": "integer", "minimum": 10, "maximum": 200, "default": 60, "description": "可选，拉取远端会话历史事件条数上限（默认 60，范围 10~200）。" },
          "allow_thumbnail_fallback": { "type": "boolean", "description": "可选，默认 true；设为 false 则严格只拉取原件，拒绝图片回退缩略图并在 media[].download_error 中返回失败原因。" }
        },
        "required": ["session_id", "request_node_id"]
      }
    }),
    json!({
      "name": "diehao_resolve_session_approval",
      "description": "对 Headless 隔离会话中处于 waiting_approval 状态的远端审批请求提交决策（如 allow_once / allow_always / deny）并继续接收该轮回复（不触碰桌面聊天窗，并自动将恢复结果同步回写原挂起 task_id）。",
      "inputSchema": {
        "type": "object",
        "properties": {
          "account_uuid": { "type": "string", "description": "目标账号 UUID（与 alias 至少必填其一）。" },
          "alias": { "type": "string", "description": "目标账号别名（与 account_uuid 至少必填其一）。" },
          "provider_id": { "type": "string", "description": "可选，平台 ID（默认 muse）。" },
          "session_id": { "type": "string", "description": "必填，远端会话 ID。" },
          "request_node_id": { "type": "string", "description": "必填，原请求关联 node_id。" },
          "approval_id": { "type": "string", "description": "必填，pending_approval.approval_id。" },
          "decision": { "type": "string", "description": "必填，审批决策值（如 pending_approval.options[].decision 中的 allow_once / deny）。" },
          "message_revision": { "type": "number", "description": "可选，透传 pending_approval.message_revision。" },
          "allow_always_scope": { "type": "string", "description": "可选，透传 pending_approval.allow_always_scope。" },
          "auto_approve": { "type": "boolean", "description": "可选，恢复后若触发后续审批是否自动放行（默认 false，保持人工审核）。" },
          "auto_approve_policy": { "type": "string", "enum": ["off", "safe_once", "safe_always"], "description": "可选，恢复后的自动审批策略（默认 off）。" },
          "hard_timeout_secs": { "type": "number", "description": "可选，恢复阶段远端流式执行硬超时秒数（默认 480，范围 60~1800）。" },
          "allow_thumbnail_fallback": { "type": "boolean", "description": "可选，默认 true；设为 false 则严格只拉取原件，拒绝图片回退缩略图。" },
          "wait_timeout_secs": { "type": "number", "description": "可选，同步等待恢复完成的超时秒数（默认 90，范围 0~600；0 表示立即异步返回 task_id）。" }
        },
        "required": ["session_id", "request_node_id", "approval_id", "decision"]
      }
    }),
  ];
  list.extend(extra);
}

pub(super) fn list_proxy_pools_for_mcp(
  proxy_pools: &[ProxyPool],
  accounts: &[AccountRecord],
  provider_filter: Option<&str>,
) -> Value {
  let filtered_accounts: Vec<&AccountRecord> = accounts
    .iter()
    .filter(|a| {
      provider_filter
        .map(|p| a.provider_id.as_str().eq_ignore_ascii_case(p))
        .unwrap_or(true)
    })
    .collect();
  let pools: Vec<Value> = proxy_pools
    .iter()
    .map(|pool| {
      let account_count = filtered_accounts
        .iter()
        .filter(|a| a.proxy_pool_id.as_deref() == Some(pool.id.as_str()))
        .count();
      let failover_summary = crate::proxy_failover::get_pool_summary(&pool.id);
      json!({
        "id": pool.id,
        "name": pool.name,
        "timezone": pool.timezone,
        "account_count": account_count,
        "degraded_node_count": failover_summary.degraded_node_count,
        "active_failover_accounts": failover_summary.active_failover_accounts,
      })
    })
    .collect();
  let unassigned_account_count = filtered_accounts
    .iter()
    .filter(|a| resolve_proxy_pool_name(proxy_pools, a.proxy_pool_id.as_deref()).is_none())
    .count();
  json!({
    "count": pools.len(),
    "proxy_pools": pools,
    "unassigned_account_count": unassigned_account_count,
  })
}

pub(super) fn approval_to_mcp_json(ap: &crate::storage::DirectApprovalRequest) -> Value {
  let opts: Vec<Value> = ap
    .options
    .iter()
    .map(|o| {
      json!({
        "label": o.label,
        "decision": o.decision,
        "destructive": o.destructive,
      })
    })
    .collect();
  json!({
    "provider": ap.provider,
    "approval_id": ap.approval_id,
    "conversation_id": ap.conversation_id,
    "summary": ap.summary,
    "display_hint": ap.display_hint,
    "approval_type": ap.approval_type,
    "tool_name": ap.tool_name,
    "target_host": ap.target_host,
    "observed_command": ap.observed_command,
    "connector_slug": ap.connector_slug,
    "message_revision": ap.message_revision,
    "allow_always_scope": ap.allow_always_scope,
    "input_mode": ap.input_mode,
    "input_placeholder": ap.input_placeholder,
    "raw_approval": ap.raw_approval,
    "options": opts,
  })
}

pub(super) fn normalize_mcp_request_node_id(raw: Option<&str>) -> Result<Option<String>, String> {
  let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
    return Ok(None);
  };
  if trimmed.len() > 128 {
    return Err("request_node_id 长度不能超过 128 个字符".to_string());
  }
  if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
    return Err("request_node_id 不能包含控制字符".to_string());
  }
  Ok(Some(trimmed.to_string()))
}

pub(super) fn is_high_precision_content_refusal(content: &str) -> bool {
  let trimmed = content.trim();
  if trimmed.is_empty() || trimmed.chars().count() > 600 {
    return false;
  }
  let low = trimmed.to_ascii_lowercase();
  [
    "violates our content policy",
    "violates content policy",
    "against our usage policy",
    "against our safety policy",
    "against our content policy",
    "safety guidelines",
    "cannot fulfill this request",
    "can't fulfill this request",
    "cannot assist with this request",
    "cannot generate this content",
    "unable to generate this content",
    "i cannot help with that request",
    "content moderation",
    "harmful or illegal",
    "违反内容政策",
    "违反安全政策",
    "违反使用规范",
    "不符合安全规范",
    "安全政策限制",
    "内容安全限制",
    "涉及违规内容",
    "无法生成此类内容",
    "无法协助处理此类请求",
    "拒绝生成此类内容",
  ]
  .iter()
  .any(|kw| low.contains(kw))
}

pub(super) fn validate_isolated_session_args(
  provider_id: &str,
  explicit_account: bool,
  session_id: Option<&str>,
  request_node_id: Option<&str>,
  explicit_new_session: Option<bool>,
  effective_new_session: bool,
) -> Result<bool, String> {
  let has_sid = session_id.is_some_and(|s| !s.trim().is_empty());
  let has_nid = request_node_id.is_some_and(|s| !s.trim().is_empty());
  if has_sid && explicit_new_session == Some(true) {
    return Err("session_id 与 new_session=true 不能同时指定".to_string());
  }
  if has_sid && !explicit_account {
    return Err("指定 session_id 时必须同时指定 account_uuid 或 alias，防止跨账号误续".to_string());
  }
  if (has_sid || has_nid) && !provider_id.eq_ignore_ascii_case("muse") {
    return Err(format!(
      "平台「{provider_id}」暂不支持显式 session_id / request_node_id 隔离会话通道（当前支持 muse）"
    ));
  }
  if has_nid && !has_sid && !effective_new_session {
    return Err(
      "传入 request_node_id 时必须同时指定 session_id（续接已有会话）或 new_session=true（创建新隔离会话）"
        .to_string(),
    );
  }
  Ok(has_sid || has_nid || (provider_id.eq_ignore_ascii_case("muse") && effective_new_session))
}

fn has_delivered_media(m: &crate::storage::GroupMediaAttachment) -> bool {
  m.local_path
    .as_deref()
    .is_some_and(|p| !p.trim().is_empty())
    || m.url.starts_with("data:")
}

pub(super) fn classify_mcp_error_kind(
  provider_id: &str,
  status: GroupReplyStatus,
  error: Option<&str>,
  content: &str,
  media: &[crate::storage::GroupMediaAttachment],
) -> Option<&'static str> {
  if provider_id.eq_ignore_ascii_case("muse")
    && !media.iter().any(|m| m.kind == "video" && has_delivered_media(m))
    && (crate::protocol_muse::detect_muse_video_quota_exhausted(content)
      || error.is_some_and(crate::protocol_muse::detect_muse_video_quota_exhausted))
  {
    return Some("video_quota_exhausted");
  }
  match status {
    GroupReplyStatus::NeedsAuth => return Some("auth_expired"),
    GroupReplyStatus::Done => {
      if !media.iter().any(has_delivered_media) && is_high_precision_content_refusal(content) {
        return Some("content_refused");
      }
      return None;
    }
    GroupReplyStatus::Error => {}
    _ => return None,
  }
  let raw_err = error.unwrap_or("");
  let err_low = raw_err.trim().to_ascii_lowercase();
  if err_low.contains("approval_not_found") || raw_err.contains("审批不存在") {
    return Some("approval_not_found");
  }
  if err_low.contains("workspace_file_not_found")
    || raw_err.contains("工作区文件不存在")
    || raw_err.contains("工作区目录不存在")
  {
    return Some("workspace_file_not_found");
  }
  if err_low.contains("task_not_found") || raw_err.contains("未找到任务") {
    return Some("task_not_found");
  }
  if err_low.contains("session_not_found")
    || crate::protocol_muse::is_muse_session_not_found_error(raw_err)
  {
    return Some("session_not_found");
  }
  if err_low.contains("已取消")
    || err_low.contains("已手动停止")
    || err_low.contains("cancelled")
    || err_low.contains("canceled")
  {
    return Some("cancelled");
  }
  if err_low.contains("视频额度")
    || err_low.contains("video quota")
    || err_low.contains("weekly video")
  {
    return Some("video_quota_exhausted");
  }
  if err_low.contains("auth_expired")
    || crate::protocol_muse::contains_http_status_code(&err_low, "401")
    || err_low.contains("unauthorized")
    || err_low.contains("unauthenticated")
    || err_low.contains("session expired")
    || raw_err.contains("登录已过期")
    || raw_err.contains("未登录")
    || raw_err.contains("请重新登录")
    || raw_err.contains("缺少登录 cookie")
    || raw_err.contains("缺少 muse 登录 cookie")
    || raw_err.contains("缺少登录 Cookie")
    || raw_err.contains("缺少 Muse 登录 Cookie")
    || raw_err.contains("登录授权")
    || raw_err.contains("鉴权失败")
  {
    return Some("auth_expired");
  }
  if crate::protocol_muse::contains_http_status_code(&err_low, "429")
    || err_low.contains("rate limit")
    || err_low.contains("rate_limited")
    || err_low.contains("too many requests")
    || raw_err.contains("限流")
    || raw_err.contains("频率限制")
  {
    return Some("rate_limited");
  }
  if err_low.contains("vm_unallocated") || err_low.contains("vm 暂未分配") {
    return Some("vm_unallocated");
  }
  if err_low.contains("proxy")
    || err_low.contains("代理")
    || crate::protocol_muse::contains_http_status_code(&err_low, "451")
    || err_low.contains("地区不可用")
    || err_low.contains("地区限制")
    || err_low.contains("站点风控")
    || crate::protocol_muse::contains_http_status_code(&err_low, "502")
    || crate::protocol_muse::contains_http_status_code(&err_low, "503")
    || crate::protocol_muse::contains_http_status_code(&err_low, "504")
    || err_low.contains("bad gateway")
    || err_low.contains("service unavailable")
    || err_low.contains("gateway timeout")
    || err_low.contains("connection refused")
    || err_low.contains("connection reset")
    || err_low.contains("connect error")
    || err_low.contains("tunnel")
    || err_low.contains("dns")
    || err_low.contains("tls")
    || err_low.contains("ssl")
    || err_low.contains("broken pipe")
    || err_low.contains("unexpected eof")
    || err_low.contains("网络")
  {
    return Some("proxy_error");
  }
  if err_low.contains("timeout") || err_low.contains("timed out") || err_low.contains("超时") {
    return Some("timeout");
  }
  if err_low.contains("content policy")
    || err_low.contains("safety")
    || err_low.contains("nsfw")
    || err_low.contains("违规")
    || err_low.contains("敏感")
    || err_low.contains("拒绝生成")
    || err_low.contains("无法生成")
  {
    return Some("content_refused");
  }
  Some("unknown_error")
}

fn safe_id_prefix(raw: Option<&str>) -> String {
  let clean: String = raw
    .unwrap_or("")
    .trim()
    .chars()
    .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
    .take(8)
    .collect();
  if clean.is_empty() {
    "-".to_string()
  } else {
    clean
  }
}

pub(super) fn format_mcp_audit_line(
  tool_name: &str,
  args: &Value,
  duration_ms: u64,
  is_error: bool,
  error_kind: Option<&str>,
) -> String {
  let safe_tool: String = tool_name
    .trim()
    .chars()
    .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
    .take(48)
    .collect();
  let acct = safe_id_prefix(args.get("account_uuid").and_then(|v| v.as_str()));
  let sid = safe_id_prefix(args.get("session_id").and_then(|v| v.as_str()));
  let nid = safe_id_prefix(args.get("request_node_id").and_then(|v| v.as_str()));
  let raw_kind = error_kind
    .filter(|s| !s.is_empty())
    .unwrap_or(if is_error { "tool_error" } else { "none" });
  let safe_kind: String = raw_kind
    .trim()
    .chars()
    .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
    .take(32)
    .collect();
  let kind = if safe_kind.is_empty() {
    if is_error { "tool_error" } else { "none" }
  } else {
    safe_kind.as_str()
  };
  format!(
    "tool={} ms={} ok={} err_kind={} acct={} sid={} nid={}",
    if safe_tool.is_empty() { "-" } else { safe_tool.as_str() },
    duration_ms,
    !is_error,
    kind,
    acct,
    sid,
    nid
  )
}

pub(super) fn log_mcp_tool_audit(
  tool_name: &str,
  args: &Value,
  duration_ms: u64,
  is_error: bool,
  error_kind: Option<&str>,
) {
  let line = format_mcp_audit_line(tool_name, args, duration_ms, is_error, error_kind);
  crate::observability::log_event("INFO", "mcp", &line);
}

pub(super) async fn count_mcp_task_load_by_account(
  tasks: &LocalMcpTaskMap,
) -> (HashMap<String, u32>, HashMap<String, u32>) {
  let snapshot: Vec<(
    String,
    Option<String>,
    Option<String>,
    Option<Arc<tokio::sync::Mutex<IsolatedSessionTaskState>>>,
  )> = {
    let guard = tasks.lock().await;
    guard
      .values()
      .filter(|rec| rec.kind == "session")
      .map(|rec| {
        (
          rec.account_uuid.clone(),
          rec.session_id.clone(),
          rec.request_node_id.clone(),
          rec.isolated_state.clone(),
        )
      })
      .collect()
  };
  let mut active_counts: HashMap<String, u32> = HashMap::new();
  let mut waiting_counts: HashMap<String, u32> = HashMap::new();
  let mut seen_active_ptrs: HashSet<usize> = HashSet::new();
  let mut seen_active_turns: HashSet<(String, String, String)> = HashSet::new();
  let mut seen_waiting_turns: HashSet<(String, String, String)> = HashSet::new();
  for (acct_uuid, rec_sid, rec_rnid, st_opt) in snapshot {
    if let Some(st_arc) = st_opt {
      let st = st_arc.lock().await;
      let eff_sid = st
        .session_id
        .as_deref()
        .or(rec_sid.as_deref())
        .map(str::trim)
        .unwrap_or("");
      let eff_rnid = if !st.request_node_id.trim().is_empty() {
        st.request_node_id.trim()
      } else {
        rec_rnid.as_deref().map(str::trim).unwrap_or("")
      };
      if !st.done {
        let act_ptr = Arc::as_ptr(&st.activity) as usize;
        if !seen_active_ptrs.insert(act_ptr) {
          continue;
        }
        if !eff_sid.is_empty() && !eff_rnid.is_empty() {
          let turn_key = (acct_uuid.clone(), eff_sid.to_string(), eff_rnid.to_string());
          if !seen_active_turns.insert(turn_key) {
            continue;
          }
        }
        *active_counts.entry(acct_uuid).or_insert(0) += 1;
      } else if st.status == GroupReplyStatus::WaitingApproval {
        if !eff_sid.is_empty() && !eff_rnid.is_empty() {
          let turn_key = (acct_uuid.clone(), eff_sid.to_string(), eff_rnid.to_string());
          if !seen_waiting_turns.insert(turn_key) {
            continue;
          }
        }
        *waiting_counts.entry(acct_uuid).or_insert(0) += 1;
      }
    }
  }
  (active_counts, waiting_counts)
}

#[cfg_attr(not(test), allow(dead_code))]
pub(super) async fn count_active_mcp_tasks_by_account(
  tasks: &LocalMcpTaskMap,
) -> HashMap<String, u32> {
  count_mcp_task_load_by_account(tasks).await.0
}

pub(super) async fn count_active_mcp_tasks_with_reservations(
  tasks: &LocalMcpTaskMap,
) -> HashMap<String, u32> {
  let mut counts = count_mcp_task_load_by_account(tasks).await.0;
  if let Some(map) = AUTO_SELECT_INFLIGHT.get() {
    if let Ok(guard) = map.lock() {
      for (acct_uuid, reserved) in guard.iter() {
        *counts.entry(acct_uuid.clone()).or_insert(0) += *reserved;
      }
    }
  }
  counts
}

fn cached_media_items_to_mcp_json(
  app: &AppHandle,
  media: &[crate::session_manager::CachedMcpMediaItem],
) -> Vec<Value> {
  let cache_dir = app
    .path()
    .app_data_dir()
    .ok()
    .map(|d| d.join("media_cache"));
  media
    .iter()
    .map(|item| {
      let m = &item.attachment;
      let local_abs = m.local_path.as_deref().and_then(|lp| {
        let p = cache_dir.as_ref()?.join(lp);
        std::fs::metadata(&p)
          .ok()
          .filter(|meta| meta.is_file() && meta.len() > 0)
          .map(|_| p.to_string_lossy().into_owned())
      });
      json!({
        "kind": m.kind,
        "name": m.name,
        "mime_type": m.mime_type,
        "url": m.url,
        "remote_path": item.remote_path,
        "local_path": local_abs,
        "size_bytes": m.size_bytes,
        "sha256": item.sha256,
        "captured_at_ms": item.captured_at_ms,
        "text_preview": m.text_preview,
        "source_variant": item.source_variant,
        "discovery_source": item.discovery_source,
        "download_error": item.download_error,
      })
    })
    .collect()
}

#[allow(dead_code)]
pub(super) async fn find_existing_isolated_session_task(
  tasks: &LocalMcpTaskMap,
  account_uuid: &str,
  session_id: &str,
  request_node_id: &str,
) -> Option<LocalMcpTaskRecord> {
  let mut candidates: Vec<LocalMcpTaskRecord> = {
    let guard = tasks.lock().await;
    guard
      .values()
      .filter(|rec| {
        rec.kind == "session"
          && rec.account_uuid == account_uuid
          && rec.session_id.as_deref() == Some(session_id)
          && rec.request_node_id.as_deref() == Some(request_node_id)
      })
      .cloned()
      .collect()
  };
  candidates.sort_by(|a, b| {
    b.created_at_ms
      .cmp(&a.created_at_ms)
      .then_with(|| b.task_id.cmp(&a.task_id))
  });
  for rec in candidates {
    let should_dedup = if let Some(ref st_arc) = rec.isolated_state {
      let st = st_arc.lock().await;
      // Deduplicate if the turn is still in-flight, already submitted, or in needs_verify uncertainty.
      // Only allow fresh retry when we proved it failed BEFORE leaving the client (submitted == Some(false)).
      !st.done || st.submitted == Some(true) || st.needs_verify
    } else {
      false
    };
    if should_dedup {
      return Some(rec);
    }
  }
  None
}

/// Atomically checks for an existing dedup-eligible isolated session task for the
/// `(account_uuid, session_id, request_node_id)` triple and reserves `rec` inside
/// a single `tasks` lock critical section, eliminating the concurrent TOCTOU window.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) async fn try_reserve_isolated_session_task(
  tasks: &LocalMcpTaskMap,
  rec: LocalMcpTaskRecord,
  max_tasks: usize,
) -> Result<(), LocalMcpTaskRecord> {
  try_reserve_isolated_session_task_scoped(tasks, rec, max_tasks, false, true).await
}

/// Atomically checks for an existing dedup-eligible isolated session task and reserves `rec`
/// inside a single `tasks` lock critical section, eliminating the concurrent TOCTOU window.
pub(super) async fn try_reserve_isolated_session_task_scoped(
  tasks: &LocalMcpTaskMap,
  rec: LocalMcpTaskRecord,
  max_tasks: usize,
  caller_supplied_request_node_id: bool,
  explicit_account: bool,
) -> Result<(), LocalMcpTaskRecord> {
  let target_acct = rec.account_uuid.as_str();
  let target_sid = rec.session_id.as_deref();
  let target_nid = rec.request_node_id.as_deref();
  let cross_account_auto_dedup =
    caller_supplied_request_node_id && !explicit_account && target_sid.is_none();
  let mut guard = tasks.lock().await;
  if let Some(nid) = target_nid {
    let mut matching: Vec<&LocalMcpTaskRecord> = guard
      .values()
      .filter(|existing| {
        if existing.kind != "session"
          || existing.provider_id != rec.provider_id
          || existing.request_node_id.as_deref() != Some(nid)
        {
          return false;
        }
        if cross_account_auto_dedup {
          return true;
        }
        if existing.account_uuid != target_acct {
          return false;
        }
        match target_sid {
          Some(sid) => existing.session_id.as_deref() == Some(sid),
          // For new_session=true (target_sid=None), match same-node tasks on this account:
          // either still creating session (None) or caller-supplied idempotency key already created one.
          None => caller_supplied_request_node_id || existing.session_id.is_none(),
        }
      })
      .collect();
    // Deterministic newest-first preference (e.g. approval resume task over older waiting_approval).
    matching.sort_by(|a, b| {
      b.created_at_ms
        .cmp(&a.created_at_ms)
        .then_with(|| b.task_id.cmp(&a.task_id))
    });
    for existing in matching {
      if let Some(ref st_arc) = existing.isolated_state {
        let st = st_arc.lock().await;
        if cross_account_auto_dedup && !st.created_via_auto_new_session {
          continue;
        }
        if !st.done || st.submitted == Some(true) || st.needs_verify {
          return Err(existing.clone());
        }
      }
    }
  }
  insert_and_evict_mcp_task_locked(&mut guard, rec, max_tasks);
  Ok(())
}

struct ResolvedRecoveredTurnArtifacts {
  batch: crate::session_manager::CachedMcpMediaBatch,
  widgets: Vec<Value>,
  artifact_source: Option<&'static str>,
  artifact_stale_warning: bool,
  artifact_stale_reason: Option<&'static str>,
}

/// Unified artifact & widget resolver shared by BOTH remote idempotent replay (`send_studio_muse_request`)
/// and history recovery (`diehao_get_session_turn`):
/// 1. Prefers an intact immutable `turn_snapshot` whenever present and valid (zero cross-session overwrite risk).
/// 2. Detects SHA-256 drift against prior snapshots AND cross-session ownership conflicts in `McpTurnArtifactStore`.
/// 3. Never overwrites a prior snapshot without cryptographic SHA-256 verification, and never forges a new
///    `workspace/` `turn_snapshot` from retroactive `live_vm` reads.
/// 4. Consistently merges persisted snapshot widgets with live history widgets.
#[allow(clippy::too_many_arguments)]
async fn resolve_recovered_turn_artifacts(
  mgr: &SessionManager,
  account_uuid: &str,
  session_id: &str,
  request_node_id: &str,
  is_latest_turn: bool,
  turn_completed_at_ms: Option<u64>,
  allow_thumbnail_fallback: bool,
  prior_snapshot: Option<&crate::session_manager::McpTurnArtifactSnapshot>,
  live_media: Vec<crate::protocol_muse::MuseStudioMediaItem>,
  live_widgets: Vec<Value>,
) -> ResolvedRecoveredTurnArtifacts {
  let merged_widgets = if let Some(snap) = prior_snapshot {
    crate::protocol_muse::merge_raw_widgets(&snap.widgets, &live_widgets)
  } else {
    live_widgets
  };

  if let Some(snap) = prior_snapshot {
    if mgr.is_turn_snapshot_media_usable(snap, allow_thumbnail_fallback) {
      let batch = mgr.snapshot_to_cached_media_batch(snap);
      return ResolvedRecoveredTurnArtifacts {
        batch,
        widgets: merged_widgets,
        artifact_source: Some("turn_snapshot"),
        artifact_stale_warning: false,
        artifact_stale_reason: None,
      };
    }
  }

  let mut batch = mgr.cache_studio_media_items_for_mcp(live_media).await;
  if batch.items.is_empty() {
    if let Some(snap) = prior_snapshot.filter(|s| !s.items.is_empty()) {
      let fallback_batch = mgr.snapshot_to_cached_media_batch(snap);
      return ResolvedRecoveredTurnArtifacts {
        batch: fallback_batch,
        widgets: merged_widgets,
        artifact_source: Some("turn_snapshot"),
        artifact_stale_warning: true,
        artifact_stale_reason: Some("turn_snapshot_cache_evicted"),
      };
    }
    return ResolvedRecoveredTurnArtifacts {
      batch,
      widgets: merged_widgets,
      artifact_source: None,
      artifact_stale_warning: false,
      artifact_stale_reason: None,
    };
  }

  let mut stale_warning = false;
  let mut stale_reason: Option<&'static str> = None;

  if let Some(snap) = prior_snapshot.filter(|s| !s.items.is_empty()) {
    let mut snap_hashes: HashMap<String, &str> = HashMap::new();
    let mut snap_ws_hashed_paths: HashSet<String> = HashSet::new();
    for it in &snap.items {
      let Some(rp) = it.remote_path.as_deref() else {
        continue;
      };
      let canon_ws = crate::session_manager::canonical_workspace_remote_path(rp);
      let key = canon_ws
        .clone()
        .unwrap_or_else(|| rp.trim().to_string());
      if key.is_empty() {
        continue;
      }
      if let Some(sha) = it.sha256.as_deref().filter(|s| !s.is_empty()) {
        snap_hashes.insert(key.clone(), sha);
        if let Some(ws_key) = canon_ws {
          snap_ws_hashed_paths.insert(ws_key);
        }
      }
    }
    let mut matched_ws_paths: HashSet<String> = HashSet::new();
    let mut has_unverified_ws = false;

    for item in &batch.items {
      let Some(rp) = item.remote_path.as_deref() else {
        continue;
      };
      let canon_ws = crate::session_manager::canonical_workspace_remote_path(rp);
      let lookup_key = canon_ws
        .clone()
        .unwrap_or_else(|| rp.trim().to_string());
      if lookup_key.is_empty() {
        continue;
      }
      if let Some(&orig_sha) = snap_hashes.get(&lookup_key) {
        if item.sha256.as_deref() == Some(orig_sha) {
          if let Some(ws_key) = canon_ws {
            matched_ws_paths.insert(ws_key);
          }
        } else {
          stale_warning = true;
          stale_reason = Some("sha256_mismatch_with_turn_snapshot");
          break;
        }
      } else if let Some(ref ws_key) = canon_ws {
        has_unverified_ws = true;
        if mgr.has_conflicting_workspace_snapshot_owner(
          account_uuid,
          session_id,
          request_node_id,
          ws_key,
          item.sha256.as_deref(),
          turn_completed_at_ms,
        ) {
          stale_warning = true;
          stale_reason = Some("cross_session_workspace_overwritten");
          break;
        }
      }
    }

    // Preserve any snapshot items not present in live history (e.g. `workspace_diff`-only files),
    // keeping intact cached siblings and flagging eviction when a sibling lost its local cache file.
    let mut batch_keys: HashSet<String> = HashSet::new();
    for item in &batch.items {
      if let Some(rp) = item.remote_path.as_deref() {
        let key = crate::session_manager::canonical_workspace_remote_path(rp)
          .unwrap_or_else(|| rp.trim().to_string());
        if !key.is_empty() {
          batch_keys.insert(key);
        }
      } else if !item.attachment.url.trim().is_empty() {
        batch_keys.insert(item.attachment.url.trim().to_string());
      }
    }
    let snap_batch = mgr.snapshot_to_cached_media_batch(snap);
    let mut has_evicted_snap_item = false;
    for snap_item in snap_batch.items {
      let snap_key = snap_item
        .remote_path
        .as_deref()
        .and_then(|rp| {
          let k = crate::session_manager::canonical_workspace_remote_path(rp)
            .unwrap_or_else(|| rp.trim().to_string());
          (!k.is_empty()).then_some(k)
        })
        .or_else(|| {
          let u = snap_item.attachment.url.trim();
          (!u.is_empty()).then(|| u.to_string())
        });
      if snap_key.as_deref().is_some_and(|k| batch_keys.contains(k)) {
        continue;
      }
      let snap_usable = snap_item.download_error.is_none()
        && (allow_thumbnail_fallback || snap_item.source_variant.as_deref() != Some("thumbnail"))
        && (snap_item.attachment.local_path.is_some()
          || snap_item.attachment.url.starts_with("http"));
      if snap_usable {
        if let (Some(ws_key), Some(sha)) = (
          snap_item
            .remote_path
            .as_deref()
            .and_then(crate::session_manager::canonical_workspace_remote_path),
          snap_item.sha256.as_deref().filter(|s| !s.is_empty()),
        ) {
          if snap_hashes.get(&ws_key) == Some(&sha) {
            matched_ws_paths.insert(ws_key);
          }
        }
      } else {
        has_evicted_snap_item = true;
      }
      if let Some(k) = snap_key {
        batch_keys.insert(k);
      }
      batch.items.push(snap_item);
    }
    batch.total_count = batch.total_count.max(batch.items.len());

    if !stale_warning && !is_latest_turn && has_unverified_ws {
      stale_warning = true;
      stale_reason = Some("live_workspace_non_latest_turn");
    }
    if !stale_warning && has_evicted_snap_item {
      stale_warning = true;
      stale_reason = Some("turn_snapshot_cache_evicted");
    }

    // Only refresh evicted cache filenames on an existing snapshot when every recorded
    // workspace SHA-256 cryptographically matched (never overwrite on `is_latest_turn` alone!),
    // preserving the original `snap.captured_at_ms` so LRU & temporal conflict checks stay invariant.
    let has_any_ws = batch.items.iter().any(|it| {
      it.remote_path
        .as_deref()
        .and_then(crate::session_manager::canonical_workspace_remote_path)
        .is_some()
    });
    let can_refresh_evicted_snapshot = !stale_warning
      && !has_unverified_ws
      && !has_evicted_snap_item
      && matched_ws_paths.len() == snap_ws_hashed_paths.len()
      && (!snap_ws_hashed_paths.is_empty() || !has_any_ws);
    if can_refresh_evicted_snapshot {
      mgr.refresh_mcp_turn_artifact_snapshot_preserving_timestamp(
        account_uuid,
        session_id,
        request_node_id,
        &batch,
        &merged_widgets,
        snap.captured_at_ms,
      );
    }
  } else {
    // No prior media snapshot exists: check cross-session conflicts and non-latest staleness.
    // NEVER forge a new `workspace/` turn_snapshot from retroactive `live_vm` recovery.
    for item in &batch.items {
      if let Some(ws_key) = item
        .remote_path
        .as_deref()
        .and_then(crate::session_manager::canonical_workspace_remote_path)
      {
        if mgr.has_conflicting_workspace_snapshot_owner(
          account_uuid,
          session_id,
          request_node_id,
          &ws_key,
          item.sha256.as_deref(),
          turn_completed_at_ms,
        ) {
          stale_warning = true;
          stale_reason = Some("cross_session_workspace_overwritten");
          break;
        }
      }
    }
    if !stale_warning
      && !is_latest_turn
      && batch.items.iter().any(|it| {
        it.remote_path
          .as_deref()
          .and_then(crate::session_manager::canonical_workspace_remote_path)
          .is_some()
      })
    {
      stale_warning = true;
      stale_reason = Some("live_workspace_non_latest_turn");
    }
  }

  ResolvedRecoveredTurnArtifacts {
    batch,
    widgets: merged_widgets,
    artifact_source: Some("live_vm"),
    artifact_stale_warning: stale_warning,
    artifact_stale_reason: stale_reason,
  }
}

#[allow(clippy::too_many_arguments)]
async fn apply_studio_outcome_to_isolated_state(
  app: &AppHandle,
  mgr: &Arc<SessionManager>,
  account_uuid: &str,
  allow_thumbnail_fallback: bool,
  state_arc: &Arc<tokio::sync::Mutex<IsolatedSessionTaskState>>,
  mirrored_states: &[Arc<tokio::sync::Mutex<IsolatedSessionTaskState>>],
  outcome: crate::protocol_muse::MuseStudioOutcome,
) {
  // Fast exit if the shared cancellation flag was tripped before outcome application.
  let shared_cancelled = Arc::clone(&state_arc.lock().await.cancelled);
  if shared_cancelled.load(std::sync::atomic::Ordering::Acquire) {
    return;
  }
  let mut notifies: Vec<Arc<Notify>> = Vec::with_capacity(1 + mirrored_states.len());
  match outcome {
    crate::protocol_muse::MuseStudioOutcome::Completed {
      session_id,
      request_node_id,
      text,
      media,
      widgets,
      from_remote_history,
      is_latest_turn,
      turn_completed_at_ms,
    } => {
      let resolved = if from_remote_history {
        let prior_snapshot =
          mgr.lookup_mcp_turn_artifact_snapshot(account_uuid, &session_id, &request_node_id);
        resolve_recovered_turn_artifacts(
          mgr,
          account_uuid,
          &session_id,
          &request_node_id,
          is_latest_turn,
          turn_completed_at_ms,
          allow_thumbnail_fallback,
          prior_snapshot.as_ref(),
          media,
          widgets,
        )
        .await
      } else {
        let cached_batch = mgr.cache_studio_media_items_for_mcp(media).await;
        if shared_cancelled.load(std::sync::atomic::Ordering::Acquire) {
          return;
        }
        mgr.record_mcp_turn_artifact_snapshot(
          account_uuid,
          &session_id,
          &request_node_id,
          &cached_batch,
          &widgets,
        );
        let src = if !cached_batch.items.is_empty() {
          Some("turn_snapshot")
        } else {
          None
        };
        ResolvedRecoveredTurnArtifacts {
          batch: cached_batch,
          widgets,
          artifact_source: src,
          artifact_stale_warning: false,
          artifact_stale_reason: None,
        }
      };
      if shared_cancelled.load(std::sync::atomic::Ordering::Acquire) {
        return;
      }
      let has_delivered_video = resolved
        .batch
        .items
        .iter()
        .any(|m| m.attachment.kind == "video" && has_delivered_media(&m.attachment));
      let mut video_quota_cooldown_until_ms = None;
      if has_delivered_video {
        mgr.mark_muse_video_delivery_succeeded(app, account_uuid).await;
      } else if crate::protocol_muse::detect_muse_video_quota_exhausted(&text) {
        video_quota_cooldown_until_ms =
          Some(mgr.mark_muse_video_quota_cooldown(app, account_uuid).await);
      }
      for target in std::iter::once(state_arc).chain(mirrored_states.iter()) {
        let mut st = target.lock().await;
        if st.cancelled.load(std::sync::atomic::Ordering::Acquire)
          || (st.done && st.error_kind_override == Some("cancelled"))
        {
          continue;
        }
        st.session_id = Some(session_id.clone());
        st.request_node_id = request_node_id.clone();
        st.status = GroupReplyStatus::Done;
        st.done = true;
        st.content = text.clone();
        st.media = resolved.batch.items.clone();
        st.media_total_count = resolved.batch.total_count;
        st.media_truncated = resolved.batch.truncated;
        st.artifact_source = resolved.artifact_source;
        st.artifact_stale_warning = resolved.artifact_stale_warning;
        st.artifact_stale_reason = resolved.artifact_stale_reason;
        st.widgets = resolved.widgets.clone();
        st.pending_approval = None;
        st.error = None;
        st.error_kind_override = None;
        st.video_quota_cooldown_until_ms = video_quota_cooldown_until_ms;
        st.submitted = Some(true);
        st.needs_verify = false;
        st.activity.set_phase("done");
        notifies.push(Arc::clone(&st.notify));
      }
    }
    crate::protocol_muse::MuseStudioOutcome::NeedsApproval {
      session_id,
      request_node_id,
      approval,
    } => {
      for target in std::iter::once(state_arc).chain(mirrored_states.iter()) {
        let mut st = target.lock().await;
        if st.cancelled.load(std::sync::atomic::Ordering::Acquire)
          || (st.done && st.error_kind_override == Some("cancelled"))
        {
          continue;
        }
        st.session_id = Some(session_id.clone());
        st.request_node_id = request_node_id.clone();
        st.status = GroupReplyStatus::WaitingApproval;
        st.done = true;
        st.pending_approval = Some(approval.clone());
        st.error = None;
        st.error_kind_override = None;
        st.submitted = Some(true);
        st.needs_verify = false;
        st.activity.set_phase("waiting_approval");
        notifies.push(Arc::clone(&st.notify));
      }
    }
    crate::protocol_muse::MuseStudioOutcome::ApprovalNotFound(msg) => {
      for target in std::iter::once(state_arc).chain(mirrored_states.iter()) {
        let mut st = target.lock().await;
        if st.cancelled.load(std::sync::atomic::Ordering::Acquire)
          || (st.done && st.error_kind_override == Some("cancelled"))
        {
          continue;
        }
        st.status = GroupReplyStatus::Error;
        st.done = true;
        st.error = Some(msg.clone());
        st.error_kind_override = Some("approval_not_found");
        if st.submitted == Some(true) {
          // Preserve submitted=true on already-submitted mirrored turns so callers inspect
          // rather than blindly resubmitting the original prompt.
          st.needs_verify = true;
        } else {
          st.submitted = Some(false);
          st.needs_verify = false;
        }
        st.activity.set_phase("error");
        notifies.push(Arc::clone(&st.notify));
      }
    }
    crate::protocol_muse::MuseStudioOutcome::SessionNotFound(msg) => {
      for target in std::iter::once(state_arc).chain(mirrored_states.iter()) {
        let mut st = target.lock().await;
        if st.cancelled.load(std::sync::atomic::Ordering::Acquire)
          || (st.done && st.error_kind_override == Some("cancelled"))
        {
          continue;
        }
        st.status = GroupReplyStatus::Error;
        st.done = true;
        st.error = Some(msg.clone());
        st.error_kind_override = Some("session_not_found");
        if st.submitted == Some(true) {
          st.needs_verify = true;
        } else {
          st.submitted = Some(false);
          st.needs_verify = false;
        }
        st.activity.set_phase("error");
        notifies.push(Arc::clone(&st.notify));
      }
    }
    crate::protocol_muse::MuseStudioOutcome::NeedsAuth(msg) => {
      for target in std::iter::once(state_arc).chain(mirrored_states.iter()) {
        let mut st = target.lock().await;
        if st.cancelled.load(std::sync::atomic::Ordering::Acquire)
          || (st.done && st.error_kind_override == Some("cancelled"))
        {
          continue;
        }
        st.status = GroupReplyStatus::NeedsAuth;
        st.done = true;
        st.error = Some(msg.clone());
        st.error_kind_override = Some("auth_expired");
        if st.submitted == Some(true) {
          st.needs_verify = true;
        } else {
          st.submitted = Some(false);
          st.needs_verify = false;
        }
        st.activity.set_phase("error");
        notifies.push(Arc::clone(&st.notify));
      }
    }
    crate::protocol_muse::MuseStudioOutcome::FailedBeforeSubmit(msg) => {
      for target in std::iter::once(state_arc).chain(mirrored_states.iter()) {
        let mut st = target.lock().await;
        if st.cancelled.load(std::sync::atomic::Ordering::Acquire)
          || (st.done && st.error_kind_override == Some("cancelled"))
        {
          continue;
        }
        st.status = GroupReplyStatus::Error;
        st.done = true;
        st.error = Some(msg.clone());
        st.error_kind_override = None;
        st.submitted = Some(false);
        st.needs_verify = false;
        st.activity.set_phase("error");
        notifies.push(Arc::clone(&st.notify));
      }
    }
    crate::protocol_muse::MuseStudioOutcome::NeedsVerify {
      session_id,
      request_node_id,
      reason,
    } => {
      for target in std::iter::once(state_arc).chain(mirrored_states.iter()) {
        let mut st = target.lock().await;
        if st.cancelled.load(std::sync::atomic::Ordering::Acquire)
          || (st.done && st.error_kind_override == Some("cancelled"))
        {
          continue;
        }
        st.session_id = Some(session_id.clone());
        st.request_node_id = request_node_id.clone();
        st.status = GroupReplyStatus::Error;
        st.done = true;
        st.error = Some(reason.clone());
        st.error_kind_override = None;
        st.submitted = None;
        st.needs_verify = true;
        st.activity.set_phase("error");
        notifies.push(Arc::clone(&st.notify));
      }
    }
  };
  for notify in notifies {
    notify.notify_waiters();
  }
}

fn spawn_isolated_progress_forwarder(
  state_arc: Arc<tokio::sync::Mutex<IsolatedSessionTaskState>>,
  mirrored_states: Vec<Arc<tokio::sync::Mutex<IsolatedSessionTaskState>>>,
  mut prog_rx: tokio::sync::mpsc::UnboundedReceiver<String>,
) -> tauri::async_runtime::JoinHandle<()> {
  tauri::async_runtime::spawn(async move {
    let mut last_emit = std::time::Instant::now()
      .checked_sub(Duration::from_secs(1))
      .unwrap_or_else(std::time::Instant::now);
    let mut latest_text: Option<String> = None;
    while let Some(partial) = prog_rx.recv().await {
      latest_text = Some(partial);
      if last_emit.elapsed() >= Duration::from_millis(120) {
        if let Some(txt) = latest_text.take() {
          last_emit = std::time::Instant::now();
          for target in std::iter::once(&state_arc).chain(mirrored_states.iter()) {
            let mut st = target.lock().await;
            if !st.done {
              st.status = GroupReplyStatus::Streaming;
              st.content = txt.clone();
            }
          }
        }
      }
    }
    if let Some(txt) = latest_text {
      for target in std::iter::once(&state_arc).chain(mirrored_states.iter()) {
        let mut st = target.lock().await;
        if !st.done {
          st.status = GroupReplyStatus::Streaming;
          st.content = txt.clone();
        }
      }
    }
  })
}

async fn await_explicit_cancel_only(cancel_rx: oneshot::Receiver<()>) {
  // Only an explicit `Ok(())` from `diehao_cancel_task` triggers cancellation.
  // If `cancel_tx` is dropped due to LocalMcpTaskMap hard-cap eviction, NEVER abort an in-flight task.
  if cancel_rx.await.is_err() {
    std::future::pending::<()>().await;
  }
}

fn spawn_isolated_muse_session_task(
  app: AppHandle,
  mgr: Arc<SessionManager>,
  tasks: LocalMcpTaskMap,
  task_id: String,
  params: crate::protocol_muse::MuseStudioSendParams,
  state_arc: Arc<tokio::sync::Mutex<IsolatedSessionTaskState>>,
  cancel_rx: oneshot::Receiver<()>,
) {
  let account_uuid = params.account_uuid.clone();
  let sent_cookie = params.cookie_header.clone();
  let sent_proxy = params.proxy_url.clone();
  tauri::async_runtime::spawn(async move {
    let (prog_tx, prog_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let fwd_handle =
      spawn_isolated_progress_forwarder(Arc::clone(&state_arc), Vec::new(), prog_rx);
    let st_before = Arc::clone(&state_arc);
    let tasks_before = Arc::clone(&tasks);
    let tid_before = task_id.clone();
    let on_before_send = move |resolved_sid: String, resolved_nid: String| async move {
      let notify_opt = {
        let mut st = st_before.lock().await;
        let newly_resolved_sid = st.session_id.is_none();
        st.session_id = Some(resolved_sid.clone());
        st.request_node_id = resolved_nid.clone();
        st.submitted = Some(true);
        newly_resolved_sid.then(|| Arc::clone(&st.notify))
      };
      {
        let mut guard = tasks_before.lock().await;
        if let Some(rec) = guard.get_mut(&tid_before) {
          rec.session_id = Some(resolved_sid);
          rec.request_node_id = Some(resolved_nid);
        }
      }
      if let Some(notify) = notify_opt {
        notify.notify_waiters();
      }
      Ok(())
    };
    let cancel_fut = await_explicit_cancel_only(cancel_rx);
    tokio::pin!(cancel_fut);
    let allow_thumbnail_fallback = params.allow_thumbnail_fallback;
    let outcome_opt = tokio::select! {
      _ = &mut cancel_fut => None,
      res = crate::protocol_muse::send_studio_muse_request(
        params,
        Some(prog_tx.clone()),
        on_before_send,
      ) => Some(res),
    };
    if matches!(
      outcome_opt,
      Some(crate::protocol_muse::MuseStudioOutcome::NeedsAuth(_))
    ) {
      mgr.on_headless_muse_needs_auth(&app, &account_uuid, &sent_cookie, sent_proxy.as_ref());
    } else {
      let muse_key = AccountKey {
        provider_id: ProviderId::muse(),
        uuid: account_uuid.clone(),
      };
      let _ = mgr
        .persist_rotated_muse_cookie_if_any(&app, &muse_key, &sent_cookie, sent_proxy.as_ref())
        .await;
    }
    drop(prog_tx);
    let Some(outcome) = outcome_opt else {
      fwd_handle.abort();
      let notify = {
        let mut st = state_arc.lock().await;
        if !st.done {
          st.status = GroupReplyStatus::Error;
          st.done = true;
          st.error = Some("已手动停止".to_string());
          st.error_kind_override = Some("cancelled");
          st.activity.set_phase("error");
        }
        Arc::clone(&st.notify)
      };
      notify.notify_waiters();
      return;
    };
    let _ = fwd_handle.await;
    apply_studio_outcome_to_isolated_state(
      &app,
      &mgr,
      &account_uuid,
      allow_thumbnail_fallback,
      &state_arc,
      &[],
      outcome,
    )
    .await;
  });
}

#[allow(clippy::too_many_arguments)]
fn spawn_isolated_muse_approval_resume_task(
  app: AppHandle,
  mgr: Arc<SessionManager>,
  account_uuid: String,
  proxy_url: Option<url::Url>,
  cookie_header: String,
  session_id: String,
  request_node_id: String,
  approval_id: String,
  decision: String,
  message_revision: Option<i64>,
  allow_always_scope: Option<String>,
  hard_timeout_secs: u64,
  allow_thumbnail_fallback: bool,
  auto_approve_policy: crate::protocol_muse::MuseAutoApprovePolicy,
  state_arc: Arc<tokio::sync::Mutex<IsolatedSessionTaskState>>,
  mirrored_states: Vec<Arc<tokio::sync::Mutex<IsolatedSessionTaskState>>>,
  cancel_rx: oneshot::Receiver<()>,
) {
  tauri::async_runtime::spawn(async move {
    let activity_sink = Arc::clone(&state_arc.lock().await.activity);
    let (prog_tx, prog_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let fwd_handle = spawn_isolated_progress_forwarder(
      Arc::clone(&state_arc),
      mirrored_states.clone(),
      prog_rx,
    );
    let cancel_fut = await_explicit_cancel_only(cancel_rx);
    tokio::pin!(cancel_fut);
    let outcome_opt = tokio::select! {
      _ = &mut cancel_fut => None,
      res = crate::protocol_muse::resolve_studio_muse_approval_and_resume(
        &account_uuid,
        proxy_url.as_ref(),
        &cookie_header,
        &session_id,
        &request_node_id,
        &approval_id,
        &decision,
        message_revision,
        allow_always_scope.as_deref(),
        hard_timeout_secs,
        allow_thumbnail_fallback,
        200 * 1024 * 1024,
        None,
        auto_approve_policy,
        Some(prog_tx.clone()),
        Some(activity_sink),
      ) => Some(res),
    };
    if matches!(
      outcome_opt,
      Some(crate::protocol_muse::MuseStudioOutcome::NeedsAuth(_))
    ) {
      mgr.on_headless_muse_needs_auth(&app, &account_uuid, &cookie_header, proxy_url.as_ref());
    } else {
      let muse_key = AccountKey {
        provider_id: ProviderId::muse(),
        uuid: account_uuid.clone(),
      };
      let _ = mgr
        .persist_rotated_muse_cookie_if_any(&app, &muse_key, &cookie_header, proxy_url.as_ref())
        .await;
    }
    drop(prog_tx);
    let Some(outcome) = outcome_opt else {
      fwd_handle.abort();
      let mut notifies = Vec::with_capacity(1 + mirrored_states.len());
      for target in std::iter::once(&state_arc).chain(mirrored_states.iter()) {
        let mut st = target.lock().await;
        if !st.done {
          st.status = GroupReplyStatus::Error;
          st.done = true;
          st.error = Some("已手动停止".to_string());
          st.error_kind_override = Some("cancelled");
          st.activity.set_phase("error");
        }
        notifies.push(Arc::clone(&st.notify));
      }
      for n in notifies {
        n.notify_waiters();
      }
      return;
    };
    let _ = fwd_handle.await;
    apply_studio_outcome_to_isolated_state(
      &app,
      &mgr,
      &account_uuid,
      allow_thumbnail_fallback,
      &state_arc,
      &mirrored_states,
      outcome,
    )
    .await;
  });
}

pub(super) async fn snapshot_session_task(app: &AppHandle, rec: &LocalMcpTaskRecord) -> Option<Value> {
  let st_arc = rec.isolated_state.as_ref()?;
  let (
    done,
    status,
    session_id,
    request_node_id,
    submitted,
    needs_verify,
    content,
    media,
    media_total_count,
    media_truncated,
    artifact_source,
    artifact_stale_warning,
    artifact_stale_reason,
    widgets,
    pending_approval,
    error,
    error_kind,
    video_quota_cooldown_until_ms,
    activity,
  ) = {
    let st = st_arc.lock().await;
    let attachments: Vec<crate::storage::GroupMediaAttachment> =
      st.media.iter().map(|m| m.attachment.clone()).collect();
    let error_kind = st.error_kind_override.or_else(|| {
      classify_mcp_error_kind(
        &rec.provider_id,
        st.status,
        st.error.as_deref(),
        &st.content,
        &attachments,
      )
    });
    (
      st.done,
      st.status,
      st.session_id.clone(),
      st.request_node_id.clone(),
      st.submitted,
      st.needs_verify,
      st.content.clone(),
      st.media.clone(),
      st.media_total_count,
      st.media_truncated,
      st.artifact_source,
      st.artifact_stale_warning,
      st.artifact_stale_reason,
      st.widgets.clone(),
      st.pending_approval.clone(),
      st.error.clone(),
      error_kind,
      st.video_quota_cooldown_until_ms,
      st.activity.snapshot(),
    )
  };
  // Lock is released BEFORE any std::fs::metadata calls inside cached_media_items_to_mcp_json.
  let media_json = cached_media_items_to_mcp_json(app, &media);
  Some(json!({
    "task_id": rec.task_id,
    "kind": "session",
    "done": done,
    "status": status_to_str(status),
    "session_id": session_id.as_deref().or(rec.session_id.as_deref()),
    "request_node_id": request_node_id,
    "submitted": submitted,
    "needs_verify": needs_verify,
    "activity": {
      "phase": activity.phase,
      "activity_code": activity.activity_code,
      "active_subagents": activity.active_subagents,
      "active_tool": activity.active_tool,
      "last_event_at_ms": activity.last_event_at_ms,
    },
    "account": {
      "provider_id": rec.provider_id,
      "account_uuid": rec.account_uuid,
      "alias": rec.account_alias,
    },
    "actual_account_uuid": rec.account_uuid,
    "actual_account_alias": rec.account_alias,
    "switched_from_account_uuid": Value::Null,
    "content": content,
    "media": media_json,
    "media_total_count": media_total_count,
    "media_truncated": media_truncated,
    "artifact_source": artifact_source,
    "artifact_stale_warning": artifact_stale_warning,
    "artifact_stale_reason": artifact_stale_reason,
    "widgets": widgets,
    "pending_approval": pending_approval.as_ref().map(approval_to_mcp_json),
    "error": error,
    "error_kind": error_kind,
    "video_quota_cooldown_until_ms": video_quota_cooldown_until_ms,
  }))
}

pub(super) async fn cancel_session_task(rec: &LocalMcpTaskRecord) -> (bool, Option<&'static str>) {
  if let Some(ref st_arc) = rec.isolated_state {
    let (cancelled, reason, notify) = {
      let mut st = st_arc.lock().await;
      if st.done {
        let r = if st.status == GroupReplyStatus::WaitingApproval {
          "waiting_approval_requires_deny_decision"
        } else {
          "already_done"
        };
        (false, Some(r), None)
      } else {
        st.cancelled.store(true, std::sync::atomic::Ordering::Release);
        st.status = GroupReplyStatus::Error;
        st.done = true;
        st.error = Some("已手动停止".to_string());
        st.error_kind_override = Some("cancelled");
        st.activity.set_phase("error");
        (true, None, Some(Arc::clone(&st.notify)))
      }
    };
    if cancelled {
      if let Some(ref cancel_holder) = rec.cancel_tx {
        if let Ok(mut guard) = cancel_holder.lock() {
          if let Some(tx) = guard.take() {
            let _ = tx.send(());
          }
        }
      }
      if let Some(n) = notify {
        n.notify_waiters();
      }
    }
    return (cancelled, reason);
  }
  (false, Some("already_done"))
}

async fn wait_for_isolated_session_task(
  app: &AppHandle,
  mgr: &SessionManager,
  rec: &LocalMcpTaskRecord,
  wait_secs: u64,
) -> Value {
  let deadline = tokio::time::Instant::now() + Duration::from_secs(wait_secs);
  let notify_opt = match rec.isolated_state {
    Some(ref st_arc) => Some(Arc::clone(&st_arc.lock().await.notify)),
    None => None,
  };
  let Some(notify) = notify_opt else {
    return snapshot_task_result(app, mgr, rec).await;
  };
  loop {
    let notified = notify.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();
    let cur = snapshot_task_result(app, mgr, rec).await;
    if cur.get("done").and_then(|v| v.as_bool()).unwrap_or(false)
      || tokio::time::Instant::now() >= deadline
    {
      return cur;
    }
    tokio::select! {
      _ = &mut notified => {}
      _ = tokio::time::sleep_until(deadline) => {
        return snapshot_task_result(app, mgr, rec).await;
      }
    }
  }
}

#[allow(clippy::too_many_arguments)]
async fn resolve_account_fast_or_filtered(
  mgr: &SessionManager,
  tasks: Option<&LocalMcpTaskMap>,
  uid_arg: Option<&str>,
  alias_arg: Option<&str>,
  pid_arg: Option<&str>,
  pool_id_arg: Option<&str>,
  pool_name_arg: Option<&str>,
  group_name_arg: Option<&str>,
  exclude_video_cooldown: bool,
) -> Result<AccountRecord, String> {
  if let Some(uid) = uid_arg.map(str::trim).filter(|s| !s.is_empty()) {
    return mgr
      .get_account_by_uuid_for_mcp(uid)
      .await
      .ok_or_else(|| format!("未找到 UUID 为「{uid}」的账号"));
  }
  let (accounts, _providers, proxy_pools, _external_agents) =
    mgr.get_accounts_and_pools_for_mcp().await;
  let active_counts = match tasks {
    Some(t) if alias_arg.map(str::trim).is_none_or(str::is_empty) => {
      Some(count_active_mcp_tasks_with_reservations(t).await)
    }
    _ => None,
  };
  let acc = resolve_target_account_with_load(
    &accounts,
    &proxy_pools,
    uid_arg,
    alias_arg,
    pid_arg,
    pool_id_arg,
    pool_name_arg,
    group_name_arg,
    exclude_video_cooldown,
    now_epoch_ms(),
    active_counts.as_ref(),
  )?;
  Ok(acc.clone())
}

pub(super) async fn try_execute_headless_tool(
  app: &AppHandle,
  mgr: &Arc<SessionManager>,
  tasks: &LocalMcpTaskMap,
  tool_name: &str,
  args: &Value,
  exclude_key: Option<&crate::storage::AccountKey>,
) -> Option<Result<Value, String>> {
  match tool_name {
    "diehao_get_capabilities" => Some(exec_get_capabilities(mgr).await),
    "diehao_list_proxy_pools" => Some(exec_list_proxy_pools(mgr, args).await),
    "diehao_create_session" => Some(exec_create_session(app, mgr, tasks, args, exclude_key).await),
    "diehao_list_sessions" => Some(exec_list_sessions(app, mgr, args).await),
    "diehao_delete_session" => Some(exec_delete_session(app, mgr, args).await),
    "diehao_list_workspace_files" => Some(exec_list_workspace_files(app, mgr, args).await),
    "diehao_read_workspace_file" => Some(exec_read_workspace_file(app, mgr, args).await),
    "diehao_get_session_turn" => Some(exec_get_session_turn(app, mgr, args).await),
    "diehao_resolve_session_approval" => {
      Some(exec_resolve_session_approval(app, mgr, tasks, args).await)
    }
    "diehao_get_tasks" => Some(exec_get_tasks(app, mgr, tasks, args).await),
    "diehao_cancel_task" => Some(exec_cancel_task(app, mgr, tasks, args).await),
    _ => None,
  }
}

async fn exec_get_capabilities(mgr: &Arc<SessionManager>) -> Result<Value, String> {
  let max_tasks = {
    let locked = mgr.inner.lock().await;
    crate::storage::normalize_local_mcp_max_tasks(locked.store.settings.local_mcp.max_tasks)
      as usize
  };
  Ok(build_capabilities_manifest(Some(max_tasks)))
}

pub(super) async fn exec_get_task(
  app: &AppHandle,
  mgr: &Arc<SessionManager>,
  tasks: &LocalMcpTaskMap,
  args: &Value,
) -> Result<Value, String> {
  let task_id = args
    .get("task_id")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .ok_or_else(|| "缺少必填参数 task_id".to_string())?;
  let wait_ms = json_arg_u64(args, "wait_ms")
    .unwrap_or(0)
    .min(25_000);
  let rec = tasks
    .lock()
    .await
    .get(task_id)
    .cloned()
    .ok_or_else(|| format!("未找到任务「{task_id}」"))?;
  if wait_ms == 0 {
    return Ok(snapshot_task_result(app, mgr, &rec).await);
  }
  let deadline = tokio::time::Instant::now() + Duration::from_millis(wait_ms);
  if let Some(ref st_arc) = rec.isolated_state {
    let (initial_sid_missing, notify) = {
      let st = st_arc.lock().await;
      (st.session_id.is_none(), Arc::clone(&st.notify))
    };
    loop {
      let notified = notify.notified();
      tokio::pin!(notified);
      notified.as_mut().enable();
      let cur = snapshot_task_result(app, mgr, &rec).await;
      let is_done = cur.get("done").and_then(|v| v.as_bool()).unwrap_or(false);
      let sid_now_present = initial_sid_missing
        && cur
          .get("session_id")
          .and_then(|v| v.as_str())
          .is_some_and(|s| !s.is_empty());
      if is_done || sid_now_present || tokio::time::Instant::now() >= deadline {
        return Ok(cur);
      }
      tokio::select! {
        _ = &mut notified => {}
        _ = tokio::time::sleep_until(deadline) => {
          return Ok(snapshot_task_result(app, mgr, &rec).await);
        }
      }
    }
  }
  loop {
    let cur = snapshot_task_result(app, mgr, &rec).await;
    if cur.get("done").and_then(|v| v.as_bool()).unwrap_or(false)
      || tokio::time::Instant::now() >= deadline
    {
      return Ok(cur);
    }
    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
    tokio::time::sleep(rem.min(Duration::from_millis(250))).await;
  }
}

async fn exec_list_proxy_pools(mgr: &Arc<SessionManager>, args: &Value) -> Result<Value, String> {
  let (accounts, _providers, proxy_pools, _external_agents) =
    mgr.get_accounts_and_pools_for_mcp().await;
  let provider_filter = args
    .get("provider_id")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty());
  Ok(list_proxy_pools_for_mcp(
    &proxy_pools,
    &accounts,
    provider_filter,
  ))
}

async fn exec_create_session(
  app: &AppHandle,
  mgr: &Arc<SessionManager>,
  tasks: &LocalMcpTaskMap,
  args: &Value,
  exclude_key: Option<&crate::storage::AccountKey>,
) -> Result<Value, String> {
  let uid_arg = args.get("account_uuid").and_then(|v| v.as_str());
  let alias_arg = args.get("alias").and_then(|v| v.as_str());
  let pid_arg = args
    .get("provider_id")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .or(Some("muse"));
  let pool_id_arg = args.get("proxy_pool_id").and_then(|v| v.as_str());
  let pool_name_arg = args.get("proxy_pool_name").and_then(|v| v.as_str());
  let group_name_arg = args.get("group_name").and_then(|v| v.as_str());
  let exclude_video_cooldown = args
    .get("exclude_video_cooldown")
    .and_then(|v| v.as_bool())
    .unwrap_or(false);
  let title = args
    .get("title")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .unwrap_or("");
  let acc = resolve_account_fast_or_filtered(
    mgr,
    Some(tasks),
    uid_arg,
    alias_arg,
    pid_arg,
    pool_id_arg,
    pool_name_arg,
    group_name_arg,
    exclude_video_cooldown,
  )
  .await?;
  if !acc.provider_id.is_muse() {
    return Err(format!(
      "平台「{}」暂不支持 diehao_create_session 原生隔离会话（当前支持 muse）",
      acc.provider_id.as_str()
    ));
  }
  if exclude_key.is_some_and(|ex| ex.provider_id == acc.provider_id && ex.uuid == acc.uuid) {
    return Err("不能递归调用当前正在执行内置大脑的账号".to_string());
  }
  let ctx = mgr
    .resolve_muse_protocol_context_for_mcp(app, &acc.uuid)
    .await?;
  if ctx.account.auth_state == AuthState::LoggedOut || ctx.cookie_header.trim().is_empty() {
    return Err("目标 Muse 账号未登录或缺少登录 Cookie，请先完成登录授权".to_string());
  }
  let sid = match crate::protocol_muse::create_isolated_muse_session(
    &ctx.account.uuid,
    ctx.proxy_url.as_ref(),
    &ctx.cookie_header,
    title,
  )
  .await
  {
    Ok(sid) => sid,
    Err(err) => {
      if classify_mcp_error_kind("muse", GroupReplyStatus::Error, Some(&err), "", &[])
        == Some("auth_expired")
      {
        mgr.on_headless_muse_needs_auth(
          app,
          &ctx.account.uuid,
          &ctx.cookie_header,
          ctx.proxy_url.as_ref(),
        );
      }
      return Err(err);
    }
  };
  let muse_key = AccountKey {
    provider_id: ProviderId::muse(),
    uuid: ctx.account.uuid.clone(),
  };
  let _ = mgr
    .persist_rotated_muse_cookie_if_any(app, &muse_key, &ctx.cookie_header, ctx.proxy_url.as_ref())
    .await;
  Ok(json!({
    "ok": true,
    "session_id": sid,
    "title": if title.is_empty() { Value::Null } else { Value::String(title.to_string()) },
    "provider_id": "muse",
    "account_uuid": ctx.account.uuid,
    "alias": ctx.account.alias,
    "account": {
      "provider_id": "muse",
      "account_uuid": ctx.account.uuid,
      "alias": ctx.account.alias,
    }
  }))
}

async fn exec_list_sessions(
  app: &AppHandle,
  mgr: &Arc<SessionManager>,
  args: &Value,
) -> Result<Value, String> {
  let uid_arg = args.get("account_uuid").and_then(|v| v.as_str());
  let alias_arg = args.get("alias").and_then(|v| v.as_str());
  let pid_arg = args
    .get("provider_id")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .or(Some("muse"));
  let explicit_account = uid_arg.is_some_and(|s| !s.trim().is_empty())
    || alias_arg.is_some_and(|s| !s.trim().is_empty());
  if !explicit_account {
    return Err("diehao_list_sessions 必须显式指定 account_uuid 或 alias".to_string());
  }
  let limit = json_arg_u64(args, "limit")
    .unwrap_or(50)
    .clamp(1, 200) as usize;
  let include_deleted = args
    .get("include_deleted")
    .and_then(|v| v.as_bool())
    .unwrap_or(false);
  let acc = resolve_account_fast_or_filtered(
    mgr, None, uid_arg, alias_arg, pid_arg, None, None, None, false,
  )
  .await?;
  if !acc.provider_id.is_muse() {
    return Err(format!(
      "平台「{}」暂不支持 diehao_list_sessions（当前支持 muse）",
      acc.provider_id.as_str()
    ));
  }
  let ctx = mgr.resolve_muse_protocol_context_for_mcp(app, &acc.uuid).await?;
  if ctx.account.auth_state == AuthState::LoggedOut || ctx.cookie_header.trim().is_empty() {
    return Err("目标 Muse 账号未登录或缺少登录 Cookie".to_string());
  }
  let mut data = match crate::protocol_muse::list_isolated_muse_sessions(
    &ctx.account.uuid,
    ctx.proxy_url.as_ref(),
    &ctx.cookie_header,
    limit,
    include_deleted,
  )
  .await
  {
    Ok(v) => v,
    Err(err) => {
      if classify_mcp_error_kind("muse", GroupReplyStatus::Error, Some(&err), "", &[])
        == Some("auth_expired")
      {
        mgr.on_headless_muse_needs_auth(
          app,
          &ctx.account.uuid,
          &ctx.cookie_header,
          ctx.proxy_url.as_ref(),
        );
      }
      return Err(err);
    }
  };
  let muse_key = AccountKey {
    provider_id: ProviderId::muse(),
    uuid: ctx.account.uuid.clone(),
  };
  let _ = mgr
    .persist_rotated_muse_cookie_if_any(app, &muse_key, &ctx.cookie_header, ctx.proxy_url.as_ref())
    .await;
  if let Some(obj) = data.as_object_mut() {
    obj.insert(
      "account".to_string(),
      json!({
        "provider_id": "muse",
        "account_uuid": ctx.account.uuid,
        "alias": ctx.account.alias,
      }),
    );
  }
  Ok(data)
}

async fn exec_delete_session(
  app: &AppHandle,
  mgr: &Arc<SessionManager>,
  args: &Value,
) -> Result<Value, String> {
  let uid_arg = args.get("account_uuid").and_then(|v| v.as_str());
  let alias_arg = args.get("alias").and_then(|v| v.as_str());
  let pid_arg = args
    .get("provider_id")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .or(Some("muse"));
  let explicit_account = uid_arg.is_some_and(|s| !s.trim().is_empty())
    || alias_arg.is_some_and(|s| !s.trim().is_empty());
  if !explicit_account {
    return Err("diehao_delete_session 必须显式指定 account_uuid 或 alias".to_string());
  }
  let session_id = args
    .get("session_id")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .ok_or_else(|| "缺少必填参数 session_id".to_string())?;
  let acc = resolve_account_fast_or_filtered(
    mgr, None, uid_arg, alias_arg, pid_arg, None, None, None, false,
  )
  .await?;
  if !acc.provider_id.is_muse() {
    return Err(format!(
      "平台「{}」暂不支持 diehao_delete_session（当前支持 muse）",
      acc.provider_id.as_str()
    ));
  }
  let ctx = mgr.resolve_muse_protocol_context_for_mcp(app, &acc.uuid).await?;
  if ctx.account.auth_state == AuthState::LoggedOut || ctx.cookie_header.trim().is_empty() {
    return Err("目标 Muse 账号未登录或缺少登录 Cookie".to_string());
  }
  let mut data = match crate::protocol_muse::delete_isolated_muse_session(
    &ctx.account.uuid,
    ctx.proxy_url.as_ref(),
    &ctx.cookie_header,
    session_id,
  )
  .await
  {
    Ok(v) => v,
    Err(err) => {
      if classify_mcp_error_kind("muse", GroupReplyStatus::Error, Some(&err), "", &[])
        == Some("auth_expired")
      {
        mgr.on_headless_muse_needs_auth(
          app,
          &ctx.account.uuid,
          &ctx.cookie_header,
          ctx.proxy_url.as_ref(),
        );
      }
      return Err(err);
    }
  };
  let muse_key = AccountKey {
    provider_id: ProviderId::muse(),
    uuid: ctx.account.uuid.clone(),
  };
  let _ = mgr
    .persist_rotated_muse_cookie_if_any(app, &muse_key, &ctx.cookie_header, ctx.proxy_url.as_ref())
    .await;
  if let Some(obj) = data.as_object_mut() {
    obj.insert(
      "account".to_string(),
      json!({
        "provider_id": "muse",
        "account_uuid": ctx.account.uuid,
        "alias": ctx.account.alias,
      }),
    );
  }
  Ok(data)
}

async fn exec_list_workspace_files(
  app: &AppHandle,
  mgr: &Arc<SessionManager>,
  args: &Value,
) -> Result<Value, String> {
  let uid_arg = args.get("account_uuid").and_then(|v| v.as_str());
  let alias_arg = args.get("alias").and_then(|v| v.as_str());
  let pid_arg = args
    .get("provider_id")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .or(Some("muse"));
  let explicit_account = uid_arg.is_some_and(|s| !s.trim().is_empty())
    || alias_arg.is_some_and(|s| !s.trim().is_empty());
  if !explicit_account {
    return Err("diehao_list_workspace_files 必须显式指定 account_uuid 或 alias".to_string());
  }
  let path_arg = args.get("path").and_then(|v| v.as_str());
  let recursive = args
    .get("recursive")
    .and_then(|v| v.as_bool())
    .unwrap_or(true);
  let max_depth = json_arg_u64(args, "max_depth")
    .unwrap_or(2)
    .clamp(1, 4) as usize;
  let limit = json_arg_u64(args, "limit")
    .unwrap_or(200)
    .clamp(1, 500) as usize;
  let timeout_secs = json_arg_u64(args, "timeout_secs");
  let acc = resolve_account_fast_or_filtered(
    mgr, None, uid_arg, alias_arg, pid_arg, None, None, None, false,
  )
  .await?;
  if !acc.provider_id.is_muse() {
    return Err(format!(
      "平台「{}」暂不支持 diehao_list_workspace_files（当前支持 muse）",
      acc.provider_id.as_str()
    ));
  }
  let ctx = mgr.resolve_muse_protocol_context_for_mcp(app, &acc.uuid).await?;
  if ctx.account.auth_state == AuthState::LoggedOut || ctx.cookie_header.trim().is_empty() {
    return Err("目标 Muse 账号未登录或缺少登录 Cookie".to_string());
  }
  let res = match crate::protocol_muse::list_isolated_muse_workspace_files(
    &ctx.account.uuid,
    ctx.proxy_url.as_ref(),
    &ctx.cookie_header,
    path_arg,
    recursive,
    max_depth,
    limit,
    timeout_secs,
  )
  .await
  {
    Ok(v) => v,
    Err(err) => {
      if classify_mcp_error_kind("muse", GroupReplyStatus::Error, Some(&err), "", &[])
        == Some("auth_expired")
      {
        mgr.on_headless_muse_needs_auth(
          app,
          &ctx.account.uuid,
          &ctx.cookie_header,
          ctx.proxy_url.as_ref(),
        );
      }
      return Err(err);
    }
  };
  let muse_key = AccountKey {
    provider_id: ProviderId::muse(),
    uuid: ctx.account.uuid.clone(),
  };
  let _ = mgr
    .persist_rotated_muse_cookie_if_any(app, &muse_key, &ctx.cookie_header, ctx.proxy_url.as_ref())
    .await;
  Ok(json!({
    "ok": true,
    "root_path": res.root_path,
    "count": res.count,
    "truncated": res.truncated,
    "entries": res.entries,
    "account": {
      "provider_id": "muse",
      "account_uuid": ctx.account.uuid,
      "alias": ctx.account.alias,
    }
  }))
}

async fn exec_read_workspace_file(
  app: &AppHandle,
  mgr: &Arc<SessionManager>,
  args: &Value,
) -> Result<Value, String> {
  let uid_arg = args.get("account_uuid").and_then(|v| v.as_str());
  let alias_arg = args.get("alias").and_then(|v| v.as_str());
  let pid_arg = args
    .get("provider_id")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .or(Some("muse"));
  let explicit_account = uid_arg.is_some_and(|s| !s.trim().is_empty())
    || alias_arg.is_some_and(|s| !s.trim().is_empty());
  if !explicit_account {
    return Err("diehao_read_workspace_file 必须显式指定 account_uuid 或 alias".to_string());
  }
  let remote_path = args
    .get("remote_path")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .ok_or_else(|| "缺少必填参数 remote_path".to_string())?;
  let max_bytes = json_arg_u64(args, "max_bytes")
    .unwrap_or(50 * 1024 * 1024)
    .clamp(1024, 200 * 1024 * 1024) as usize;
  let timeout_secs = json_arg_u64(args, "timeout_secs");
  let acc = resolve_account_fast_or_filtered(
    mgr, None, uid_arg, alias_arg, pid_arg, None, None, None, false,
  )
  .await?;
  if !acc.provider_id.is_muse() {
    return Err(format!(
      "平台「{}」暂不支持 diehao_read_workspace_file（当前支持 muse）",
      acc.provider_id.as_str()
    ));
  }
  let ctx = mgr.resolve_muse_protocol_context_for_mcp(app, &acc.uuid).await?;
  if ctx.account.auth_state == AuthState::LoggedOut || ctx.cookie_header.trim().is_empty() {
    return Err("目标 Muse 账号未登录或缺少登录 Cookie".to_string());
  }
  let file = match crate::protocol_muse::read_isolated_muse_workspace_file(
    &ctx.account.uuid,
    ctx.proxy_url.as_ref(),
    &ctx.cookie_header,
    remote_path,
    max_bytes,
    timeout_secs,
  )
  .await
  {
    Ok(f) => f,
    Err(err) => {
      if classify_mcp_error_kind("muse", GroupReplyStatus::Error, Some(&err), "", &[])
        == Some("auth_expired")
      {
        mgr.on_headless_muse_needs_auth(
          app,
          &ctx.account.uuid,
          &ctx.cookie_header,
          ctx.proxy_url.as_ref(),
        );
      }
      return Err(err);
    }
  };
  let muse_key = AccountKey {
    provider_id: ProviderId::muse(),
    uuid: ctx.account.uuid.clone(),
  };
  let _ = mgr
    .persist_rotated_muse_cookie_if_any(app, &muse_key, &ctx.cookie_header, ctx.proxy_url.as_ref())
    .await;
  let cached = mgr
    .cache_single_workspace_file_for_mcp(
      file.remote_path.clone(),
      file.name.clone(),
      file.mime_type.clone(),
      file.bytes,
    )
    .await?;
  Ok(json!({
    "ok": true,
    "remote_path": file.remote_path,
    "name": file.name,
    "mime_type": cached.mime_type,
    "size_bytes": cached.size_bytes,
    "sha256": cached.sha256,
    "captured_at_ms": cached.captured_at_ms,
    "local_path": cached.local_path,
    "text_preview": cached.text_preview,
    "account": {
      "provider_id": "muse",
      "account_uuid": ctx.account.uuid,
      "alias": ctx.account.alias,
    }
  }))
}

async fn exec_get_session_turn(
  app: &AppHandle,
  mgr: &Arc<SessionManager>,
  args: &Value,
) -> Result<Value, String> {
  let uid_arg = args.get("account_uuid").and_then(|v| v.as_str());
  let alias_arg = args.get("alias").and_then(|v| v.as_str());
  let pid_arg = args
    .get("provider_id")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .or(Some("muse"));
  let explicit_account = uid_arg.is_some_and(|s| !s.trim().is_empty())
    || alias_arg.is_some_and(|s| !s.trim().is_empty());
  if !explicit_account {
    return Err("diehao_get_session_turn 必须显式指定 account_uuid 或 alias".to_string());
  }
  let session_id = args
    .get("session_id")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .ok_or_else(|| "缺少必填参数 session_id".to_string())?;
  let request_node_id = normalize_mcp_request_node_id(
    args.get("request_node_id").and_then(|v| v.as_str()),
  )?
  .ok_or_else(|| "缺少必填参数 request_node_id".to_string())?;
  let history_limit = json_arg_u64(args, "history_limit")
    .unwrap_or(60)
    .clamp(10, 200) as usize;
  let allow_thumbnail_fallback = args
    .get("allow_thumbnail_fallback")
    .and_then(|v| v.as_bool())
    .unwrap_or(true);
  let acc = resolve_account_fast_or_filtered(
    mgr,
    None,
    uid_arg,
    alias_arg,
    pid_arg,
    None,
    None,
    None,
    false,
  )
  .await?;
  if !acc.provider_id.is_muse() {
    return Err(format!(
      "平台「{}」暂不支持 diehao_get_session_turn（当前支持 muse）",
      acc.provider_id.as_str()
    ));
  }
  let ctx = mgr
    .resolve_muse_protocol_context_for_mcp(app, &acc.uuid)
    .await?;
  let account_json = json!({
    "provider_id": "muse",
    "account_uuid": ctx.account.uuid,
    "alias": ctx.account.alias,
  });
  if ctx.account.auth_state == AuthState::LoggedOut || ctx.cookie_header.trim().is_empty() {
    return Ok(json!({
      "kind": "session_turn",
      "session_id": session_id,
      "request_node_id": request_node_id,
      "account": account_json,
      "found": false,
      "submitted": Value::Null,
      "done": true,
      "status": "needs_auth",
      "content": "",
      "media": [],
      "widgets": [],
      "pending_approval": Value::Null,
      "error": "目标 Muse 账号未登录或缺少登录 Cookie",
      "error_kind": "auth_expired",
      "history_event_count": 0,
      "history_truncated": false,
    }));
  }
  let prior_snapshot =
    mgr.lookup_mcp_turn_artifact_snapshot(&ctx.account.uuid, session_id, &request_node_id);
  let snapshot_usable = prior_snapshot
    .as_ref()
    .is_some_and(|snap| mgr.is_turn_snapshot_media_usable(snap, allow_thumbnail_fallback));
  let mut inspect_res = crate::protocol_muse::inspect_isolated_muse_session_turn_with_options(
    &ctx.account.uuid,
    ctx.proxy_url.as_ref(),
    &ctx.cookie_header,
    session_id,
    &request_node_id,
    history_limit,
    allow_thumbnail_fallback,
    200 * 1024 * 1024,
    snapshot_usable,
  )
  .await;
  // Guard against TOCTOU LRU cache eviction during the history RTT when media download was skipped.
  if snapshot_usable
    && matches!(
      inspect_res,
      crate::protocol_muse::MuseStrictTurnOutcome::Found {
        status: crate::protocol_muse::MuseStrictTurnStatus::Done,
        ..
      }
    )
    && !prior_snapshot
      .as_ref()
      .is_some_and(|snap| mgr.is_turn_snapshot_media_usable(snap, allow_thumbnail_fallback))
  {
    inspect_res = crate::protocol_muse::inspect_isolated_muse_session_turn_with_options(
      &ctx.account.uuid,
      ctx.proxy_url.as_ref(),
      &ctx.cookie_header,
      session_id,
      &request_node_id,
      history_limit,
      allow_thumbnail_fallback,
      200 * 1024 * 1024,
      false,
    )
    .await;
  }
  if matches!(
    inspect_res,
    crate::protocol_muse::MuseStrictTurnOutcome::NeedsAuth(_)
  ) {
    mgr.on_headless_muse_needs_auth(
      app,
      &ctx.account.uuid,
      &ctx.cookie_header,
      ctx.proxy_url.as_ref(),
    );
  } else {
    let muse_key = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: ctx.account.uuid.clone(),
    };
    let _ = mgr
      .persist_rotated_muse_cookie_if_any(app, &muse_key, &ctx.cookie_header, ctx.proxy_url.as_ref())
      .await;
  }
  match inspect_res {
    crate::protocol_muse::MuseStrictTurnOutcome::Found {
      status,
      session_id: sid,
      request_node_id: nid,
      is_latest_turn,
      turn_completed_at_ms,
      text,
      media,
      widgets,
      pending_approval,
      history_event_count,
      history_truncated,
    } => {
      let (status_str, reply_status, done) = match status {
        crate::protocol_muse::MuseStrictTurnStatus::InProgress => {
          ("in_progress", GroupReplyStatus::Streaming, false)
        }
        crate::protocol_muse::MuseStrictTurnStatus::WaitingApproval => {
          ("waiting_approval", GroupReplyStatus::WaitingApproval, true)
        }
        crate::protocol_muse::MuseStrictTurnStatus::Done => ("done", GroupReplyStatus::Done, true),
      };
      let resolved = if done && reply_status == GroupReplyStatus::Done {
        resolve_recovered_turn_artifacts(
          mgr,
          &ctx.account.uuid,
          &sid,
          &nid,
          is_latest_turn,
          turn_completed_at_ms,
          allow_thumbnail_fallback,
          prior_snapshot.as_ref(),
          media,
          widgets,
        )
        .await
      } else {
        let merged_w = if let Some(ref snap) = prior_snapshot {
          crate::protocol_muse::merge_raw_widgets(&snap.widgets, &widgets)
        } else {
          widgets
        };
        ResolvedRecoveredTurnArtifacts {
          batch: crate::session_manager::CachedMcpMediaBatch::default(),
          widgets: merged_w,
          artifact_source: None,
          artifact_stale_warning: false,
          artifact_stale_reason: None,
        }
      };
      let cached_attachments: Vec<crate::storage::GroupMediaAttachment> =
        resolved.batch.items.iter().map(|m| m.attachment.clone()).collect();
      let media_json = cached_media_items_to_mcp_json(app, &resolved.batch.items);
      let has_delivered_video = cached_attachments
        .iter()
        .any(|m| m.kind == "video" && has_delivered_media(m));
      let error_kind =
        classify_mcp_error_kind("muse", reply_status, None, &text, &cached_attachments);
      let mut video_quota_cooldown_until_ms = None;
      if reply_status == GroupReplyStatus::Done && has_delivered_video {
        mgr
          .mark_muse_video_delivery_succeeded(app, &ctx.account.uuid)
          .await;
      } else if reply_status == GroupReplyStatus::Done && error_kind == Some("video_quota_exhausted")
      {
        video_quota_cooldown_until_ms = Some(
          mgr
            .mark_muse_video_quota_cooldown(app, &ctx.account.uuid)
            .await,
        );
      }
      Ok(json!({
        "kind": "session_turn",
        "session_id": sid,
        "request_node_id": nid,
        "is_latest_turn": is_latest_turn,
        "account": account_json,
        "found": true,
        "submitted": true,
        "done": done,
        "status": status_str,
        "content": text,
        "media": media_json,
        "media_total_count": resolved.batch.total_count,
        "media_truncated": resolved.batch.truncated,
        "artifact_source": resolved.artifact_source,
        "artifact_stale_warning": resolved.artifact_stale_warning,
        "artifact_stale_reason": resolved.artifact_stale_reason,
        "widgets": resolved.widgets,
        "pending_approval": pending_approval.as_ref().map(approval_to_mcp_json),
        "error": Value::Null,
        "error_kind": error_kind,
        "video_quota_cooldown_until_ms": video_quota_cooldown_until_ms,
        "history_event_count": history_event_count,
        "history_truncated": history_truncated,
      }))
    }
    crate::protocol_muse::MuseStrictTurnOutcome::NotFound {
      session_id: sid,
      request_node_id: nid,
      history_event_count,
      history_truncated,
    } => Ok(json!({
      "kind": "session_turn",
      "session_id": sid,
      "request_node_id": nid,
      "account": account_json,
      "found": false,
      "submitted": if history_truncated { Value::Null } else { Value::Bool(false) },
      "done": true,
      "status": "not_found",
      "content": "",
      "media": [],
      "widgets": [],
      "pending_approval": Value::Null,
      "error": Value::Null,
      "error_kind": if history_truncated { "history_truncated" } else { "turn_not_found" },
      "history_event_count": history_event_count,
      "history_truncated": history_truncated,
    })),
    crate::protocol_muse::MuseStrictTurnOutcome::SessionNotFound {
      session_id: sid,
      request_node_id: nid,
      reason,
    } => Ok(json!({
      "kind": "session_turn",
      "session_id": sid,
      "request_node_id": nid,
      "account": account_json,
      "found": false,
      "submitted": false,
      "done": true,
      "status": "session_not_found",
      "content": "",
      "media": [],
      "widgets": [],
      "pending_approval": Value::Null,
      "error": reason,
      "error_kind": "session_not_found",
      "history_event_count": 0,
      "history_truncated": false,
    })),
    crate::protocol_muse::MuseStrictTurnOutcome::NeedsAuth(msg) => Ok(json!({
      "kind": "session_turn",
      "session_id": session_id,
      "request_node_id": request_node_id,
      "account": account_json,
      "found": false,
      "submitted": Value::Null,
      "done": true,
      "status": "needs_auth",
      "content": "",
      "media": [],
      "widgets": [],
      "pending_approval": Value::Null,
      "error": msg,
      "error_kind": "auth_expired",
      "history_event_count": 0,
      "history_truncated": false,
    })),
    crate::protocol_muse::MuseStrictTurnOutcome::TransportError(msg) => {
      let error_kind =
        classify_mcp_error_kind("muse", GroupReplyStatus::Error, Some(&msg), "", &[]);
      Ok(json!({
        "kind": "session_turn",
        "session_id": session_id,
        "request_node_id": request_node_id,
        "account": account_json,
        "found": false,
        "submitted": Value::Null,
        "done": false,
        "status": "error",
        "content": "",
        "media": [],
        "widgets": [],
        "pending_approval": Value::Null,
        "error": msg,
        "error_kind": error_kind,
        "history_event_count": 0,
        "history_truncated": false,
      }))
    }
  }
}

async fn exec_resolve_session_approval(
  app: &AppHandle,
  mgr: &Arc<SessionManager>,
  tasks: &LocalMcpTaskMap,
  args: &Value,
) -> Result<Value, String> {
  let uid_arg = args.get("account_uuid").and_then(|v| v.as_str());
  let alias_arg = args.get("alias").and_then(|v| v.as_str());
  let pid_arg = args
    .get("provider_id")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .or(Some("muse"));
  let explicit_account = uid_arg.is_some_and(|s| !s.trim().is_empty())
    || alias_arg.is_some_and(|s| !s.trim().is_empty());
  if !explicit_account {
    return Err("diehao_resolve_session_approval 必须显式指定 account_uuid 或 alias".to_string());
  }
  let session_id = args
    .get("session_id")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .ok_or_else(|| "缺少必填参数 session_id".to_string())?
    .to_string();
  let request_node_id = normalize_mcp_request_node_id(
    args.get("request_node_id").and_then(|v| v.as_str()),
  )?
  .ok_or_else(|| "缺少必填参数 request_node_id".to_string())?;
  let approval_id = args
    .get("approval_id")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .ok_or_else(|| "缺少必填参数 approval_id".to_string())?
    .to_string();
  let decision = args
    .get("decision")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .ok_or_else(|| "缺少必填参数 decision".to_string())?
    .to_string();
  let message_revision = args.get("message_revision").and_then(|v| v.as_i64());
  let allow_always_scope = args
    .get("allow_always_scope")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(ToString::to_string);
  let allow_thumbnail_fallback = args
    .get("allow_thumbnail_fallback")
    .and_then(|v| v.as_bool())
    .unwrap_or(true);
  let hard_timeout_secs = args
    .get("hard_timeout_secs")
    .and_then(|v| v.as_u64())
    .unwrap_or(480)
    .clamp(60, 1800);
  let auto_approve_policy = crate::protocol_muse::MuseAutoApprovePolicy::from_opt_str_and_bool(
    args.get("auto_approve_policy").and_then(|v| v.as_str()),
    args.get("auto_approve").and_then(|v| v.as_bool()),
    false,
  )?;
  let acc = resolve_account_fast_or_filtered(
    mgr,
    None,
    uid_arg,
    alias_arg,
    pid_arg,
    None,
    None,
    None,
    false,
  )
  .await?;
  if !acc.provider_id.is_muse() {
    return Err(format!(
      "平台「{}」暂不支持 diehao_resolve_session_approval（当前支持 muse）",
      acc.provider_id.as_str()
    ));
  }
  let ctx = mgr
    .resolve_muse_protocol_context_for_mcp(app, &acc.uuid)
    .await?;
  if ctx.account.auth_state == AuthState::LoggedOut || ctx.cookie_header.trim().is_empty() {
    return Err("目标 Muse 账号未登录或缺少登录 Cookie".to_string());
  }
  let max_tasks = {
    let locked = mgr.inner.lock().await;
    crate::storage::normalize_local_mcp_max_tasks(locked.store.settings.local_mcp.max_tasks)
      as usize
  };
  let wait_secs = json_arg_u64(args, "wait_timeout_secs")
    .unwrap_or(90)
    .min(600);
  let task_id = format!("mcp_{}", uuid::Uuid::new_v4().simple());
  let state_arc = Arc::new(tokio::sync::Mutex::new(IsolatedSessionTaskState::new(
    Some(session_id.clone()),
    request_node_id.clone(),
    Some(true),
  )));
  let shared_activity = Arc::clone(&state_arc.lock().await.activity);
  let shared_cancelled = Arc::clone(&state_arc.lock().await.cancelled);
  let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
  let shared_cancel_tx = Arc::new(StdMutex::new(Some(cancel_tx)));
  let rec = LocalMcpTaskRecord {
    task_id: task_id.clone(),
    kind: "session".to_string(),
    provider_id: "muse".to_string(),
    account_uuid: ctx.account.uuid.clone(),
    account_alias: ctx.account.alias.clone(),
    group_id: String::new(),
    user_msg_id: String::new(),
    assistant_msg_id: String::new(),
    session_id: Some(session_id.clone()),
    request_node_id: Some(request_node_id.clone()),
    isolated_state: Some(Arc::clone(&state_arc)),
    cancel_tx: Some(Arc::clone(&shared_cancel_tx)),
    created_at_ms: now_epoch_ms(),
  };

  // Atomic dedup + mirror binding under tasks lock:
  // - If a resume for this exact (account, session, node) is already in-flight, deduplicate onto it.
  // - Otherwise bind shared_cancel_tx & shared_activity onto any mirrored WaitingApproval records
  //   so cancelling EITHER the original task_id OR the resume task_id aborts the live task.
  let mut active_mirrors: Vec<Arc<tokio::sync::Mutex<IsolatedSessionTaskState>>> = Vec::new();
  let dedup_existing: Option<LocalMcpTaskRecord> = {
    let mut guard = tasks.lock().await;
    let mut matching_keys: Vec<(String, u64)> = guard
      .values()
      .filter(|existing| {
        existing.kind == "session"
          && existing.account_uuid == ctx.account.uuid
          && existing.session_id.as_deref() == Some(session_id.as_str())
          && existing.request_node_id.as_deref() == Some(request_node_id.as_str())
      })
      .map(|e| (e.task_id.clone(), e.created_at_ms))
      .collect();
    // Deterministic newest-first ordering.
    matching_keys.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.0.cmp(&a.0)));
    let mut found_inflight: Option<LocalMcpTaskRecord> = None;
    for (tid, _) in &matching_keys {
      if let Some(existing) = guard.get(tid) {
        if let Some(ref st_arc) = existing.isolated_state {
          let st = st_arc.lock().await;
          if !st.done {
            found_inflight = Some(existing.clone());
            break;
          }
        }
      }
    }
    if found_inflight.is_none() {
      for (tid, _) in &matching_keys {
        if let Some(existing) = guard.get_mut(tid) {
          if let Some(ref st_arc) = existing.isolated_state {
            let mut st = st_arc.lock().await;
            let approval_matches = st
              .pending_approval
              .as_ref()
              .is_none_or(|pa| pa.approval_id == approval_id);
            if st.status == GroupReplyStatus::WaitingApproval && approval_matches {
              st.status = GroupReplyStatus::Sending;
              st.done = false;
              st.pending_approval = None;
              st.error = None;
              st.error_kind_override = None;
              st.cancelled = Arc::clone(&shared_cancelled);
              st.activity = Arc::clone(&shared_activity);
              st.activity.set_phase("connecting");
              drop(st);
              existing.cancel_tx = Some(Arc::clone(&shared_cancel_tx));
              active_mirrors.push(Arc::clone(st_arc));
            }
          }
        }
      }
      insert_and_evict_mcp_task_locked(&mut guard, rec.clone(), max_tasks);
    }
    found_inflight
  };
  if let Some(existing_rec) = dedup_existing {
    if wait_secs == 0 {
      return Ok(json!({
        "task_id": existing_rec.task_id,
        "kind": "session",
        "status": "deduplicated",
        "deduplicated": true,
        "session_id": session_id,
        "request_node_id": request_node_id,
        "account": {
          "provider_id": "muse",
          "account_uuid": existing_rec.account_uuid,
          "alias": existing_rec.account_alias,
        }
      }));
    }
    let mut cur = wait_for_isolated_session_task(app, mgr, &existing_rec, wait_secs).await;
    if let Some(obj) = cur.as_object_mut() {
      obj.insert("deduplicated".to_string(), Value::Bool(true));
    }
    return Ok(cur);
  }
  spawn_isolated_muse_approval_resume_task(
    app.clone(),
    Arc::clone(mgr),
    ctx.account.uuid.clone(),
    ctx.proxy_url,
    ctx.cookie_header,
    session_id.clone(),
    request_node_id.clone(),
    approval_id,
    decision,
    message_revision,
    allow_always_scope,
    hard_timeout_secs,
    allow_thumbnail_fallback,
    auto_approve_policy,
    state_arc,
    active_mirrors,
    cancel_rx,
  );
  if wait_secs == 0 {
    return Ok(json!({
      "task_id": task_id,
      "kind": "session",
      "status": "submitted",
      "session_id": session_id,
      "request_node_id": request_node_id,
      "account": {
        "provider_id": "muse",
        "account_uuid": rec.account_uuid,
        "alias": rec.account_alias,
      }
    }));
  }
  Ok(wait_for_isolated_session_task(app, mgr, &rec, wait_secs).await)
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn execute_isolated_muse_ask_or_start(
  app: &AppHandle,
  mgr: &Arc<SessionManager>,
  tasks: &LocalMcpTaskMap,
  tool_name: &str,
  args: &Value,
  prompt: &str,
  pid: String,
  target_uuid: String,
  target_alias: String,
  explicit_account: bool,
  session_id_arg: Option<String>,
  request_node_id_arg: Option<String>,
  attachments: Option<Vec<crate::protocol_client::DirectUploadAttachment>>,
  max_tasks: usize,
  auto_select_guard: Option<AutoSelectReservation>,
) -> Result<Value, String> {
  let ctx = mgr
    .resolve_muse_protocol_context_for_mcp(app, &target_uuid)
    .await?;
  if ctx.account.auth_state == AuthState::LoggedOut || ctx.cookie_header.trim().is_empty() {
    return Err("目标 Muse 账号未登录或缺少登录 Cookie，请先完成登录授权".to_string());
  }
  let caller_supplied_request_node_id = request_node_id_arg.is_some();
  let effective_node_id =
    request_node_id_arg.unwrap_or_else(|| uuid::Uuid::new_v4().hyphenated().to_string());
  let auto_approve_policy = crate::protocol_muse::MuseAutoApprovePolicy::from_opt_str_and_bool(
    args.get("auto_approve_policy").and_then(|v| v.as_str()),
    args.get("auto_approve").and_then(|v| v.as_bool()),
    ctx.default_auto_approve,
  )?;
  let hard_timeout_secs = json_arg_u64(args, "hard_timeout_secs")
    .unwrap_or(480)
    .clamp(60, 1800);
  let allow_thumbnail_fallback = args
    .get("allow_thumbnail_fallback")
    .and_then(|v| v.as_bool())
    .unwrap_or(true);
  let inject_file_manifest = args
    .get("inject_file_manifest")
    .and_then(|v| v.as_bool())
    .unwrap_or(true);
  let task_id = format!("mcp_{}", uuid::Uuid::new_v4().simple());
  let mut init_state = IsolatedSessionTaskState::new(
    session_id_arg.clone(),
    effective_node_id.clone(),
    None,
  );
  init_state.created_via_auto_new_session = !explicit_account && session_id_arg.is_none();
  let state_arc = Arc::new(tokio::sync::Mutex::new(init_state));
  let activity_sink = Arc::clone(&state_arc.lock().await.activity);
  let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
  let rec = LocalMcpTaskRecord {
    task_id: task_id.clone(),
    kind: "session".to_string(),
    provider_id: pid,
    account_uuid: target_uuid.clone(),
    account_alias: target_alias,
    group_id: String::new(),
    user_msg_id: String::new(),
    assistant_msg_id: String::new(),
    session_id: session_id_arg.clone(),
    request_node_id: Some(effective_node_id.clone()),
    isolated_state: Some(Arc::clone(&state_arc)),
    cancel_tx: Some(Arc::new(StdMutex::new(Some(cancel_tx)))),
    created_at_ms: now_epoch_ms(),
  };
  let reserve_res = try_reserve_isolated_session_task_scoped(
    tasks,
    rec.clone(),
    max_tasks,
    caller_supplied_request_node_id,
    explicit_account,
  )
  .await;
  // Task is now recorded in `tasks` (or deduplicated), so release the transient auto-select guard.
  drop(auto_select_guard);
  if let Err(existing_rec) = reserve_res {
    let (existing_sid, existing_status, existing_done, existing_needs_verify) =
      match existing_rec.isolated_state {
        Some(ref st_arc) => {
          let st = st_arc.lock().await;
          (
            st.session_id.clone().or_else(|| existing_rec.session_id.clone()),
            status_to_str(st.status),
            st.done,
            st.needs_verify,
          )
        }
        None => (existing_rec.session_id.clone(), "pending", false, false),
      };
    if tool_name == "diehao_start_task" {
      return Ok(json!({
        "task_id": existing_rec.task_id,
        "kind": "session",
        "status": "deduplicated",
        "deduplicated": true,
        "task_status": existing_status,
        "done": existing_done,
        "needs_verify": existing_needs_verify,
        "session_id": existing_sid,
        "request_node_id": effective_node_id,
        "account": {
          "provider_id": existing_rec.provider_id,
          "account_uuid": existing_rec.account_uuid,
          "alias": existing_rec.account_alias,
        }
      }));
    }
    let wait_secs = args
      .get("wait_timeout_secs")
      .and_then(|v| v.as_u64())
      .unwrap_or(90)
      .clamp(5, 600);
    let mut cur = wait_for_isolated_session_task(app, mgr, &existing_rec, wait_secs).await;
    if let Some(obj) = cur.as_object_mut() {
      obj.insert("deduplicated".to_string(), Value::Bool(true));
    }
    return Ok(cur);
  }
  let should_skip_remote_dedup_media_download: Option<
    Arc<dyn Fn(&str, &str) -> bool + Send + Sync>,
  > = if caller_supplied_request_node_id {
    let mgr_check = Arc::clone(mgr);
    let acct_check = target_uuid.clone();
    Some(Arc::new(move |sid: &str, nid: &str| {
      mgr_check
        .lookup_mcp_turn_artifact_snapshot(&acct_check, sid, nid)
        .is_some_and(|snap| mgr_check.is_turn_snapshot_media_usable(&snap, allow_thumbnail_fallback))
    }))
  } else {
    None
  };
  let params = crate::protocol_muse::MuseStudioSendParams {
    account_uuid: target_uuid,
    proxy_url: ctx.proxy_url,
    cookie_header: ctx.cookie_header,
    session_id: session_id_arg.clone(),
    session_title: String::new(),
    request_node_id: effective_node_id.clone(),
    prompt: prompt.to_string(),
    attachments: attachments.unwrap_or_default(),
    hard_timeout_secs,
    allow_thumbnail_fallback,
    max_media_bytes: 200 * 1024 * 1024,
    auto_approve_policy,
    expected_media_kind: None,
    inject_file_manifest,
    should_skip_remote_dedup_media_download,
    activity_sink: Some(activity_sink),
  };
  spawn_isolated_muse_session_task(
    app.clone(),
    Arc::clone(mgr),
    Arc::clone(tasks),
    task_id.clone(),
    params,
    state_arc,
    cancel_rx,
  );

  if tool_name == "diehao_start_task" {
    return Ok(json!({
      "task_id": task_id,
      "kind": "session",
      "status": "submitted",
      "deduplicated": false,
      "session_id": session_id_arg,
      "request_node_id": effective_node_id,
      "account": {
        "provider_id": rec.provider_id,
        "account_uuid": rec.account_uuid,
        "alias": rec.account_alias,
      }
    }));
  }
  let wait_secs = args
    .get("wait_timeout_secs")
    .and_then(|v| v.as_u64())
    .unwrap_or(90)
    .clamp(5, 600);
  Ok(wait_for_isolated_session_task(app, mgr, &rec, wait_secs).await)
}

async fn exec_get_tasks(
  app: &AppHandle,
  mgr: &Arc<SessionManager>,
  tasks: &LocalMcpTaskMap,
  args: &Value,
) -> Result<Value, String> {
  let raw_ids = args
    .get("task_ids")
    .and_then(|v| v.as_array())
    .ok_or_else(|| "缺少必填参数 task_ids（数组）".to_string())?;
  if raw_ids.is_empty() {
    return Err("task_ids 不能为空".to_string());
  }
  if raw_ids.len() > 100 {
    return Err("单次最多批量查询 100 个任务".to_string());
  }
  let wait_ms = json_arg_u64(args, "wait_ms")
    .unwrap_or(0)
    .min(25_000);
  let known_done_ids: HashSet<String> = args
    .get("known_done_task_ids")
    .and_then(|v| v.as_array())
    .map(|arr| {
      arr
        .iter()
        .take(100)
        .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
        .map(ToString::to_string)
        .collect()
    })
    .unwrap_or_default();
  let mut clean_ids: Vec<String> = Vec::with_capacity(raw_ids.len());
  let mut seen_ids: HashSet<String> = HashSet::with_capacity(raw_ids.len());
  for item in raw_ids {
    let tid = item
      .as_str()
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .ok_or_else(|| "task_ids 中包含无效的任务 ID".to_string())?;
    if seen_ids.insert(tid.to_string()) {
      clean_ids.push(tid.to_string());
    }
  }
  let recs: Vec<(String, Option<LocalMcpTaskRecord>)> = {
    let guard = tasks.lock().await;
    clean_ids
      .into_iter()
      .map(|tid| {
        let rec = guard.get(&tid).cloned();
        (tid, rec)
      })
      .collect()
  };

  let mut missing_sid_indices: HashSet<usize> = HashSet::new();
  if wait_ms > 0 {
    for (idx, (_, rec_opt)) in recs.iter().enumerate() {
      if let Some(rec) = rec_opt {
        if let Some(ref st_arc) = rec.isolated_state {
          let st = st_arc.lock().await;
          if st.session_id.is_none() {
            missing_sid_indices.insert(idx);
          }
        }
      }
    }
  }

  let deadline = (wait_ms > 0).then(|| tokio::time::Instant::now() + Duration::from_millis(wait_ms));
  loop {
    let mut notifies: Vec<Arc<Notify>> = Vec::new();
    let mut has_non_isolated_pending = false;
    if deadline.is_some() {
      for (tid, rec_opt) in &recs {
        if let Some(rec) = rec_opt {
          if let Some(ref st_arc) = rec.isolated_state {
            // Register notify even for WaitingApproval tasks in case they resume during wait;
            // skip only tasks explicitly declared known-done by caller.
            if !known_done_ids.contains(tid) {
              notifies.push(Arc::clone(&st_arc.lock().await.notify));
            }
          } else if !known_done_ids.contains(tid) {
            has_non_isolated_pending = true;
          }
        }
      }
    }
    let mut futs: Vec<_> = notifies
      .iter()
      .map(|n| {
        let mut fut = Box::pin(n.notified());
        fut.as_mut().enable();
        fut
      })
      .collect();

    let mut results: Vec<Value> = Vec::with_capacity(recs.len());
    let mut done_count = 0usize;
    let mut wakeup_done_count = 0usize;
    let mut sid_newly_resolved = false;
    for (idx, (tid, rec_opt)) in recs.iter().enumerate() {
      if let Some(rec) = rec_opt {
        let item = snapshot_task_result(app, mgr, rec).await;
        let is_done = item.get("done").and_then(|v| v.as_bool()).unwrap_or(false);
        if is_done {
          done_count += 1;
          if !known_done_ids.contains(tid) {
            wakeup_done_count += 1;
          }
        }
        if missing_sid_indices.contains(&idx)
          && item
            .get("session_id")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.is_empty())
        {
          sid_newly_resolved = true;
        }
        results.push(item);
      } else {
        done_count += 1;
        if !known_done_ids.contains(tid) {
          wakeup_done_count += 1;
        }
        results.push(json!({
          "task_id": tid,
          "found": false,
          "done": true,
          "status": "not_found",
          "error": format!("未找到任务「{tid}」"),
          "error_kind": "task_not_found",
        }));
      }
    }

    let total = results.len();
    let pending_count = total.saturating_sub(done_count);
    let Some(dl) = deadline else {
      return Ok(json!({
        "count": total,
        "done_count": done_count,
        "pending_count": pending_count,
        "tasks": results,
      }));
    };
    // Wake immediately when all tasks are done, any non-known-done task is done (including
    // tasks that completed in the inter-poll gap), a session_id resolved, or deadline elapsed.
    if pending_count == 0
      || wakeup_done_count > 0
      || sid_newly_resolved
      || tokio::time::Instant::now() >= dl
    {
      return Ok(json!({
        "count": total,
        "done_count": done_count,
        "pending_count": pending_count,
        "tasks": results,
      }));
    }
    if futs.is_empty() {
      let rem = dl.saturating_duration_since(tokio::time::Instant::now());
      tokio::time::sleep(rem.min(Duration::from_millis(250))).await;
    } else {
      let wake_cap = if has_non_isolated_pending {
        dl.min(tokio::time::Instant::now() + Duration::from_millis(250))
      } else {
        dl
      };
      let wait_any = futures_util::future::select_all(std::mem::take(&mut futs));
      tokio::select! {
        _ = wait_any => {}
        _ = tokio::time::sleep_until(wake_cap) => {}
      }
    }
  }
}

async fn exec_cancel_task(
  app: &AppHandle,
  mgr: &Arc<SessionManager>,
  tasks: &LocalMcpTaskMap,
  args: &Value,
) -> Result<Value, String> {
  let task_id = args
    .get("task_id")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .ok_or_else(|| "缺少必填参数 task_id".to_string())?;
  let rec = tasks
    .lock()
    .await
    .get(task_id)
    .cloned()
    .ok_or_else(|| format!("未找到任务「{task_id}」"))?;
  let (cancelled, reason) = if rec.kind == "session" {
    let res = cancel_session_task(&rec).await;
    if res.0 {
      // Synchronously cancel any mirrored sibling tasks sharing the same live activity sink.
      if let Some(ref primary_st) = rec.isolated_state {
        let primary_act_ptr = Arc::as_ptr(&primary_st.lock().await.activity) as usize;
        let siblings: Vec<LocalMcpTaskRecord> = {
          let guard = tasks.lock().await;
          guard
            .values()
            .filter(|other| other.task_id != rec.task_id && other.kind == "session")
            .cloned()
            .collect()
        };
        for sib in siblings {
          if let Some(ref sib_st_arc) = sib.isolated_state {
            let same_act = Arc::as_ptr(&sib_st_arc.lock().await.activity) as usize == primary_act_ptr;
            if same_act {
              let _ = cancel_session_task(&sib).await;
            }
          }
        }
      }
    }
    res
  } else if rec.kind == "direct" {
    let _ = mgr
      .cancel_direct_message(app, &rec.provider_id, &rec.account_uuid, &rec.assistant_msg_id)
      .await?;
    (true, None)
  } else {
    let _ = mgr.stop_group_relay(app, rec.group_id.clone()).await?;
    (true, None)
  };
  let updated = snapshot_task_result(app, mgr, &rec).await;
  let mut payload = json!({
    "task_id": task_id,
    "cancelled": cancelled,
    "task": updated,
  });
  if let Some(r) = reason {
    if let Some(obj) = payload.as_object_mut() {
      obj.insert("reason".to_string(), Value::String(r.to_string()));
    }
  }
  Ok(payload)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn diehao_list_accounts_and_proxy_pools_filter_and_sanitize_strictly() {
    let make_acc = |provider_id: crate::providers::ProviderId,
                    uuid: &str,
                    alias: &str,
                    auth_state: AuthState,
                    proxy_pool_id: Option<&str>| AccountRecord {
      provider_id,
      uuid: uuid.to_string(),
      alias: alias.to_string(),
      account_email: None,
      group_name: None,
      created_at_ms: 0,
      auto_alias: false,
      proxy_url: Some("http://accuser:accpass@127.0.0.1:7890".to_string()),
      proxy_via_relay: false,
      proxy_relay_url: None,
      proxy_skip_system_proxy: false,
      proxy_pool_id: proxy_pool_id.map(ToString::to_string),
      proxy_pool_node_id: None,
      proxy_session_nonce: Some("secret-nonce".to_string()),
      timezone: None,
      avatar_url: None,
      quota_text: None,
      quota_percent: None,
      quota_detail: None,
      auth_state,
      auth_updated_at_ms: 0,
      credential_updated_at_ms: None,
      cookie_expires_at_ms: None,
      cookie_session_only: false,
      lightweight_chat: false,
      cue_agents: vec![],
      active_cue_agent_uid: None,
      video_quota_cooldown_until_ms: None,
      video_quota_cooldown_cleared_at_ms: None,
    };

    let pools = vec![
      ProxyPool {
        id: "pool-id-1".to_string(),
        name: "Pool Alpha".to_string(),
        proxies: vec!["http://pooluser:poolpass@10.20.30.40:8080".to_string()],
        timezone: Some("Asia/Tokyo".to_string()),
        subscription_url: Some("https://sub.example.invalid/secret-sub-token".to_string()),
        node_filter: Some("JP".to_string()),
        subscription_nodes: vec![crate::storage::SubscriptionNode {
          id: "sub-node-1".to_string(),
          name: "secret-node".to_string(),
          protocol: "vless".to_string(),
          server: "edge.example.invalid".to_string(),
          port: 443,
          outbound: json!({ "uuid": "sub-secret-uuid" }),
          enabled: true,
        }],
        subscription_updated_at_ms: Some(1000),
        bypass_tun: true,
        dynamic_rotating: false,
        updated_at_ms: 1000,
      },
      ProxyPool {
        id: "pool-id-2".to_string(),
        name: "Pool Beta".to_string(),
        proxies: vec!["socks5://beta:secret@10.20.30.41:1080".to_string()],
        timezone: None,
        subscription_url: None,
        node_filter: None,
        subscription_nodes: vec![],
        subscription_updated_at_ms: None,
        bypass_tun: true,
        dynamic_rotating: true,
        updated_at_ms: 2000,
      },
    ];

    let accounts = vec![
      make_acc(crate::providers::ProviderId::muse(), "u-1", "a1", AuthState::Authenticated, Some("pool-id-1")),
      make_acc(crate::providers::ProviderId::muse(), "u-2", "a2", AuthState::LoggedOut, Some("pool-id-1")),
      make_acc(crate::providers::ProviderId::hark(), "u-3", "a3", AuthState::Authenticated, Some("pool-id-2")),
      make_acc(crate::providers::ProviderId::muse(), "u-4", "a4", AuthState::Authenticated, None),
      make_acc(crate::providers::ProviderId::muse(), "u-5", "a5", AuthState::Authenticated, Some("pool-deleted")),
    ];

    let all = list_accounts_for_mcp(
      &accounts,
      &[],
      &pools,
      None,
      false,
      None,
      None,
      None,
      false,
      10_000,
      None,
    );
    assert_eq!(all.len(), 5);
    assert_eq!(all[0]["proxy_pool_id"], "pool-id-1");
    assert_eq!(all[0]["proxy_pool_name"], "Pool Alpha");
    assert_eq!(all[0]["proxy_failover_active"], false);
    assert_eq!(all[0]["lightweight_chat"], false);
    assert!(all[3]["proxy_pool_id"].is_null());
    assert!(all[3]["proxy_pool_name"].is_null());
    assert_eq!(all[4]["proxy_pool_id"], "pool-deleted");
    assert!(all[4]["proxy_pool_name"].is_null());

    let by_id = list_accounts_for_mcp(
      &accounts,
      &[],
      &pools,
      None,
      true,
      Some("pool-id-1"),
      None,
      None,
      false,
      10_000,
      None,
    );
    assert_eq!(by_id.len(), 1);
    assert_eq!(by_id[0]["account_uuid"], "u-1");

    let by_name = list_accounts_for_mcp(
      &accounts,
      &[],
      &pools,
      None,
      false,
      None,
      Some("pool alpha"),
      None,
      false,
      10_000,
      None,
    );
    assert_eq!(by_name.len(), 2);
    let partial_miss = list_accounts_for_mcp(
      &accounts,
      &[],
      &pools,
      None,
      false,
      None,
      Some("alpha"),
      None,
      false,
      10_000,
      None,
    );
    assert_eq!(partial_miss.len(), 0);

    let pools_all = list_proxy_pools_for_mcp(&pools, &accounts, None);
    assert_eq!(pools_all["count"], 2);
    assert_eq!(pools_all["proxy_pools"][0]["id"], "pool-id-1");
    assert_eq!(pools_all["proxy_pools"][0]["name"], "Pool Alpha");
    assert_eq!(pools_all["proxy_pools"][0]["timezone"], "Asia/Tokyo");
    assert_eq!(pools_all["proxy_pools"][0]["account_count"], 2);
    assert_eq!(pools_all["proxy_pools"][0]["degraded_node_count"], 0);
    assert_eq!(pools_all["proxy_pools"][0]["active_failover_accounts"], 0);
    assert_eq!(pools_all["proxy_pools"][1]["id"], "pool-id-2");
    assert_eq!(pools_all["proxy_pools"][1]["name"], "Pool Beta");
    assert!(pools_all["proxy_pools"][1]["timezone"].is_null());
    assert_eq!(pools_all["proxy_pools"][1]["account_count"], 1);
    assert_eq!(pools_all["unassigned_account_count"], 2);

    let raw_pools = pools_all.to_string().to_lowercase();
    for forbidden in [
      "pooluser",
      "poolpass",
      "10.20.30.40",
      "10.20.30.41",
      "subscription_url",
      "sub.example.invalid",
      "secret-sub-token",
      "subscription_nodes",
      "sub-secret-uuid",
      "edge.example.invalid",
      "\"proxies\"",
      "node_filter",
    ] {
      assert!(!raw_pools.contains(forbidden), "proxy_pools leaked {forbidden}");
    }

    let pools_muse = list_proxy_pools_for_mcp(&pools, &accounts, Some("muse"));
    assert_eq!(pools_muse["proxy_pools"][0]["account_count"], 2);
    assert_eq!(pools_muse["proxy_pools"][1]["account_count"], 0);
    assert_eq!(pools_muse["unassigned_account_count"], 2);
  }

  #[test]
  fn resolve_target_account_prefers_highest_remaining_quota_and_skips_cooled() {
    let make_muse = |uuid: &str,
                     alias: &str,
                     quota_percent: Option<u8>,
                     cooldown_until: Option<u64>,
                     pool_id: Option<&str>,
                     group_name: Option<&str>| AccountRecord {
      provider_id: crate::providers::ProviderId::muse(),
      uuid: uuid.to_string(),
      alias: alias.to_string(),
      account_email: None,
      group_name: group_name.map(ToString::to_string),
      created_at_ms: 1,
      auto_alias: false,
      proxy_url: None,
      proxy_via_relay: false,
      proxy_relay_url: None,
      proxy_skip_system_proxy: false,
      proxy_pool_id: pool_id.map(ToString::to_string),
      proxy_pool_node_id: None,
      proxy_session_nonce: None,
      timezone: None,
      avatar_url: None,
      quota_text: None,
      quota_percent,
      quota_detail: None,
      auth_state: AuthState::Authenticated,
      auth_updated_at_ms: 0,
      credential_updated_at_ms: None,
      cookie_expires_at_ms: None,
      cookie_session_only: false,
      lightweight_chat: true,
      cue_agents: vec![],
      active_cue_agent_uid: None,
      video_quota_cooldown_until_ms: cooldown_until,
      video_quota_cooldown_cleared_at_ms: None,
    };

    let pools = vec![
      ProxyPool {
        id: "p1".to_string(),
        name: "Pool One".to_string(),
        proxies: vec![],
        timezone: None,
        subscription_url: None,
        node_filter: None,
        subscription_nodes: vec![],
        subscription_updated_at_ms: None,
        bypass_tun: true,
        dynamic_rotating: false,
        updated_at_ms: 1,
      },
      ProxyPool {
        id: "p2".to_string(),
        name: "Pool Two".to_string(),
        proxies: vec![],
        timezone: None,
        subscription_url: None,
        node_filter: None,
        subscription_nodes: vec![],
        subscription_updated_at_ms: None,
        bypass_tun: true,
        dynamic_rotating: false,
        updated_at_ms: 2,
      },
    ];

    let now = 10_000u64;
    let accounts = vec![
      make_muse("u-empty", "Empty", Some(0), None, Some("p1"), Some("GrpA")),
      make_muse("u-cooled-full", "CooledFull", Some(100), Some(now + 60_000), Some("p1"), Some("GrpA")),
      make_muse("u-mid", "Mid", Some(60), None, Some("p1"), Some("GrpA")),
      make_muse("u-high", "High", Some(95), None, Some("p2"), Some("GrpB")),
    ];

    let picked = resolve_target_account(
      &accounts,
      &pools,
      None,
      None,
      Some("muse"),
      None,
      None,
      None,
      false,
      now,
    )
    .expect("pick best muse");
    assert_eq!(picked.uuid, "u-high");

    let picked_p1 = resolve_target_account(
      &accounts,
      &pools,
      None,
      None,
      Some("muse"),
      None,
      Some("pool one"),
      None,
      false,
      now,
    )
    .expect("pick best in pool one");
    assert_eq!(picked_p1.uuid, "u-mid");

    let picked_grpb = resolve_target_account(
      &accounts,
      &pools,
      None,
      None,
      Some("muse"),
      None,
      None,
      Some("grpb"),
      false,
      now,
    )
    .expect("pick best in GrpB");
    assert_eq!(picked_grpb.uuid, "u-high");

    let grpa_no_cool = list_accounts_for_mcp(
      &accounts,
      &[],
      &pools,
      Some("muse"),
      true,
      None,
      None,
      Some("grpa"),
      true,
      now,
      None,
    );
    let uuids: Vec<&str> = grpa_no_cool
      .iter()
      .filter_map(|v| v["account_uuid"].as_str())
      .collect();
    assert_eq!(uuids, vec!["u-empty", "u-mid"]);
    assert_eq!(grpa_no_cool[0]["lightweight_chat"], true);

    let only_cooled = vec![make_muse(
      "u-only-cool",
      "OnlyCool",
      Some(100),
      Some(now + 60_000),
      Some("p1"),
      Some("OnlyCoolGrp"),
    )];
    assert!(resolve_target_account(
      &only_cooled,
      &pools,
      None,
      None,
      Some("muse"),
      None,
      None,
      Some("OnlyCoolGrp"),
      true,
      now,
    )
    .is_err());
  }

  #[tokio::test]
  async fn store_mcp_task_protects_inflight_session_tasks_from_eviction() {
    let tasks: LocalMcpTaskMap = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    // Insert 1 old in-flight isolated session task (created_at_ms = 1, done = false).
    let inflight_st = Arc::new(tokio::sync::Mutex::new(IsolatedSessionTaskState::new(
      Some("sid-long".to_string()),
      "nid-long".to_string(),
      Some(true),
    )));
    store_mcp_task(
      &tasks,
      LocalMcpTaskRecord {
        task_id: "mcp_inflight_old".to_string(),
        kind: "session".to_string(),
        provider_id: "muse".to_string(),
        account_uuid: "u-1".to_string(),
        account_alias: "a1".to_string(),
        group_id: String::new(),
        user_msg_id: String::new(),
        assistant_msg_id: String::new(),
        session_id: Some("sid-long".to_string()),
        request_node_id: Some("nid-long".to_string()),
        isolated_state: Some(inflight_st),
        cancel_tx: None,
        created_at_ms: 1,
      },
      100,
    )
    .await;

    // Insert 150 newer completed session tasks (cap = 100).
    for idx in 2..=151u64 {
      let mut st = IsolatedSessionTaskState::new(
        Some("sid-short".to_string()),
        format!("nid-{idx}"),
        Some(true),
      );
      st.done = true;
      st.status = GroupReplyStatus::Done;
      store_mcp_task(
        &tasks,
        LocalMcpTaskRecord {
          task_id: format!("mcp_done_{idx:04}"),
          kind: "session".to_string(),
          provider_id: "muse".to_string(),
          account_uuid: "u-1".to_string(),
          account_alias: "a1".to_string(),
          group_id: String::new(),
          user_msg_id: String::new(),
          assistant_msg_id: String::new(),
          session_id: Some("sid-short".to_string()),
          request_node_id: Some(format!("nid-{idx}")),
          isolated_state: Some(Arc::new(tokio::sync::Mutex::new(st))),
          cancel_tx: None,
          created_at_ms: idx,
        },
        100,
      )
      .await;
    }

    let guard = tasks.lock().await;
    assert_eq!(guard.len(), 100);
    assert!(
      guard.contains_key("mcp_inflight_old"),
      "in-flight session task must survive eviction when completed tasks exist"
    );
    assert!(!guard.contains_key("mcp_done_0002"));
    assert!(guard.contains_key("mcp_done_0151"));
    drop(guard);

    // Safety ceiling: 250 in-flight tasks with cap=100 must cap at 2*cap = 200.
    for idx in 200..450u64 {
      let st = Arc::new(tokio::sync::Mutex::new(IsolatedSessionTaskState::new(
        Some("sid-burst".to_string()),
        format!("nid-burst-{idx}"),
        Some(true),
      )));
      store_mcp_task(
        &tasks,
        LocalMcpTaskRecord {
          task_id: format!("mcp_burst_{idx:04}"),
          kind: "session".to_string(),
          provider_id: "muse".to_string(),
          account_uuid: "u-1".to_string(),
          account_alias: "a1".to_string(),
          group_id: String::new(),
          user_msg_id: String::new(),
          assistant_msg_id: String::new(),
          session_id: Some("sid-burst".to_string()),
          request_node_id: Some(format!("nid-burst-{idx}")),
          isolated_state: Some(st),
          cancel_tx: None,
          created_at_ms: idx,
        },
        100,
      )
      .await;
    }
    assert_eq!(tasks.lock().await.len(), 200);
  }

  #[test]
  fn load_local_attachments_streaming_avoids_base64_allocation() {
    let tmp_path = std::env::temp_dir().join(format!(
      "maam_oss_stream_att_test_{}.txt",
      uuid::Uuid::new_v4().simple()
    ));
    let payload = "hello streaming attachment payload";
    std::fs::write(&tmp_path, payload).expect("write temp file");
    let args = json!({ "attachment_paths": [tmp_path.to_string_lossy()] });

    let streamed = load_local_attachments_for_mcp(&args, true)
      .expect("streaming load should succeed")
      .expect("non-empty attachments");
    assert_eq!(streamed.len(), 1);
    assert!(streamed[0].data_base64.is_empty(), "streaming mode must not base64-encode");
    assert_eq!(streamed[0].size, payload.len());
    assert_eq!(
      streamed[0].local_path.as_deref(),
      Some(tmp_path.to_string_lossy().as_ref())
    );

    let legacy = load_local_attachments_for_mcp(&args, false)
      .expect("legacy load should succeed")
      .expect("non-empty attachments");
    assert_eq!(legacy.len(), 1);
    assert!(!legacy[0].data_base64.is_empty(), "legacy mode must keep base64");
    assert!(legacy[0].local_path.is_none());

    let _ = std::fs::remove_file(&tmp_path);
  }

  #[tokio::test]
  async fn isolated_session_notify_wakes_waiter_immediately() {
    let state_arc = Arc::new(tokio::sync::Mutex::new(IsolatedSessionTaskState::new(
      Some("sid-n".to_string()),
      "nid-n".to_string(),
      Some(true),
    )));
    let notify = Arc::clone(&state_arc.lock().await.notify);
    let st_bg = Arc::clone(&state_arc);
    let started = std::time::Instant::now();
    tokio::spawn(async move {
      tokio::time::sleep(Duration::from_millis(20)).await;
      let n = {
        let mut st = st_bg.lock().await;
        st.done = true;
        st.status = GroupReplyStatus::Done;
        Arc::clone(&st.notify)
      };
      n.notify_waiters();
    });

    let notified = notify.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();
    if !state_arc.lock().await.done {
      tokio::time::timeout(Duration::from_secs(2), notified)
        .await
        .expect("notify should wake promptly");
    }
    assert!(state_arc.lock().await.done);
    assert!(started.elapsed() < Duration::from_millis(500));
  }

  #[test]
  fn mcp_audit_log_format_contains_zero_secrets() {
    let args = json!({
      "account_uuid": "12345678-aaaa-bbbb-cccc-dddddddddddd",
      "session_id": "sess9876543210",
      "request_node_id": "nodeABCDEF123456",
      "prompt": "TOP_SECRET_USER_PROMPT_NEVER_LOG",
      "alias": "real.user@example.com",
      "attachment_paths": ["C:\\secret\\private.pdf"]
    });
    let line = format_mcp_audit_line("diehao_ask_account", &args, 42, false, None);
    assert!(line.contains("tool=diehao_ask_account"));
    assert!(line.contains("ms=42"));
    assert!(line.contains("ok=true"));
    assert!(line.contains("err_kind=none"));
    assert!(line.contains("acct=12345678"));
    assert!(line.contains("sid=sess9876"));
    assert!(line.contains("nid=nodeABCD"));
    for forbidden in [
      "TOP_SECRET_USER_PROMPT",
      "real.user@example.com",
      "private.pdf",
      "dddddddddddd",
      "543210",
    ] {
      assert!(!line.contains(forbidden), "audit log leaked {forbidden}");
    }
  }

  #[tokio::test]
  async fn http_keep_alive_reader_handles_multiple_requests_on_one_socket() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
      let (mut sock, _) = listener.accept().await.unwrap();
      let mut pending = Vec::new();
      let mut bodies = Vec::new();
      for idx in 0..4 {
        let timeout = if idx == 0 {
          Duration::from_secs(5)
        } else {
          Duration::from_secs(2)
        };
        let Some((req_line, headers, body)) =
          read_http_request_buffered(&mut sock, &mut pending, timeout)
            .await
            .unwrap()
        else {
          break;
        };
        let wants_close = headers
          .get("connection")
          .is_some_and(|v| v.to_ascii_lowercase().contains("close"));
        let keep_alive = !wants_close && !req_line.trim_end().ends_with("HTTP/1.0");
        bodies.push(String::from_utf8(body).unwrap());
        write_http_response(&mut sock, "200 OK", r#"{"ok":true}"#, keep_alive)
          .await
          .unwrap();
        if !keep_alive {
          break;
        }
      }
      bodies
    });

    let mut client = TcpStream::connect(addr).await.unwrap();
    // Send request 1 and request 2 pipelined in a single write, then request 3 with Connection: close.
    let req1 = "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 7\r\n\r\n{\"n\":1}";
    let req2 = "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 7\r\n\r\n{\"n\":2}";
    let req3 = "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 7\r\nConnection: close\r\n\r\n{\"n\":3}";
    client.write_all(format!("{req1}{req2}").as_bytes()).await.unwrap();
    client.flush().await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    client.write_all(req3.as_bytes()).await.unwrap();
    client.flush().await.unwrap();

    let mut resp_all = Vec::new();
    client.read_to_end(&mut resp_all).await.unwrap();
    let resp_str = String::from_utf8(resp_all).unwrap();
    assert_eq!(resp_str.matches(r#"{"ok":true}"#).count(), 3);
    assert!(resp_str.contains("Connection: keep-alive"));
    assert!(resp_str.contains("Connection: close"));

    let bodies = server.await.unwrap();
    assert_eq!(bodies, vec![r#"{"n":1}"#, r#"{"n":2}"#, r#"{"n":3}"#]);
  }

  #[test]
  fn mcp_direct_tool_schemas_expose_new_session_option() {
    let tools = diehao_tools_to_mcp_list();
    for name in ["diehao_ask_account", "diehao_start_task"] {
      let tool = tools
        .iter()
        .find(|t| t["name"] == name)
        .unwrap_or_else(|| panic!("missing tool {name}"));
      for prop in ["new_session", "raw_prompt", "disable_auto_switch", "auto_approve"] {
        assert_eq!(
          tool["inputSchema"]["properties"][prop]["type"],
          json!("boolean"),
          "{name} must expose boolean {prop} option"
        );
      }
      for prop in ["session_id", "request_node_id"] {
        assert_eq!(
          tool["inputSchema"]["properties"][prop]["type"],
          json!("string"),
          "{name} must expose string {prop} option"
        );
      }
    }
  }

  #[test]
  fn validate_isolated_session_args_enforces_fail_closed_invariants() {
    assert_eq!(
      validate_isolated_session_args("muse", false, None, None, None, false),
      Ok(false)
    );
    assert_eq!(
      validate_isolated_session_args("muse", false, None, None, Some(true), true),
      Ok(true)
    );
    assert_eq!(
      validate_isolated_session_args("hark", false, None, None, Some(true), true),
      Ok(false)
    );
    assert_eq!(
      validate_isolated_session_args("muse", true, Some("sid-1"), Some("nid-1"), None, false),
      Ok(true)
    );
    assert!(
      validate_isolated_session_args("muse", true, Some("sid-1"), None, Some(true), true).is_err()
    );
    assert!(
      validate_isolated_session_args("muse", false, Some("sid-1"), None, None, false).is_err()
    );
    assert_eq!(
      validate_isolated_session_args("muse", true, None, Some("nid-1"), Some(true), true),
      Ok(true)
    );
    assert!(
      validate_isolated_session_args("muse", true, None, Some("nid-1"), Some(false), false).is_err()
    );
    assert!(
      validate_isolated_session_args("hark", true, Some("sid-1"), None, None, false).is_err()
    );

    assert_eq!(
      normalize_mcp_request_node_id(Some("  req-123  ")).unwrap().as_deref(),
      Some("req-123")
    );
    assert_eq!(normalize_mcp_request_node_id(Some("   ")).unwrap(), None);
    assert!(normalize_mcp_request_node_id(Some("bad\nline")).is_err());
    let too_long = "a".repeat(129);
    assert!(normalize_mcp_request_node_id(Some(&too_long)).is_err());
  }

  #[tokio::test]
  async fn find_existing_isolated_session_task_deduplicates_inflight_submitted_and_needs_verify() {
    let tasks: LocalMcpTaskMap = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let mk = |tid: &str, nid: &str, done: bool, submitted: Option<bool>, needs_verify: bool| {
      let mut st = IsolatedSessionTaskState::new(Some("sid-a".to_string()), nid.to_string(), submitted);
      st.done = done;
      st.status = if done {
        GroupReplyStatus::Done
      } else {
        GroupReplyStatus::Streaming
      };
      st.needs_verify = needs_verify;
      LocalMcpTaskRecord {
        task_id: tid.to_string(),
        kind: "session".to_string(),
        provider_id: "muse".to_string(),
        account_uuid: "acc-1".to_string(),
        account_alias: "M1".to_string(),
        group_id: String::new(),
        user_msg_id: String::new(),
        assistant_msg_id: String::new(),
        session_id: Some("sid-a".to_string()),
        request_node_id: Some(nid.to_string()),
        isolated_state: Some(Arc::new(tokio::sync::Mutex::new(st))),
        cancel_tx: None,
        created_at_ms: 1,
      }
    };
    {
      let mut g = tasks.lock().await;
      g.insert("t_inflight".into(), mk("t_inflight", "nid-inflight", false, None, false));
      g.insert("t_done".into(), mk("t_done", "nid-done", true, Some(true), false));
      g.insert("t_verify".into(), mk("t_verify", "nid-verify", true, None, true));
      g.insert("t_failed_pre".into(), mk("t_failed_pre", "nid-pre", true, Some(false), false));
    }

    assert_eq!(
      find_existing_isolated_session_task(&tasks, "acc-1", "sid-a", "nid-inflight")
        .await
        .map(|r| r.task_id),
      Some("t_inflight".to_string())
    );
    assert_eq!(
      find_existing_isolated_session_task(&tasks, "acc-1", "sid-a", "nid-done")
        .await
        .map(|r| r.task_id),
      Some("t_done".to_string())
    );
    assert_eq!(
      find_existing_isolated_session_task(&tasks, "acc-1", "sid-a", "nid-verify")
        .await
        .map(|r| r.task_id),
      Some("t_verify".to_string())
    );
    assert!(
      find_existing_isolated_session_task(&tasks, "acc-1", "sid-a", "nid-pre")
        .await
        .is_none()
    );
    assert!(
      find_existing_isolated_session_task(&tasks, "acc-2", "sid-a", "nid-done")
        .await
        .is_none()
    );
  }

  #[test]
  fn classify_mcp_error_kind_handles_quota_proxy_auth_and_normal_replies() {
    let empty_media: Vec<crate::storage::GroupMediaAttachment> = Vec::new();
    let video_media = vec![crate::storage::GroupMediaAttachment {
      kind: "video".to_string(),
      url: String::new(),
      mime_type: Some("video/mp4".to_string()),
      name: Some("out.mp4".to_string()),
      local_path: Some("abc.mp4".to_string()),
      text_preview: None,
      size_bytes: Some(1024),
      sync_blob_sha256: None,
    }];

    assert_eq!(
      classify_mcp_error_kind("muse", GroupReplyStatus::Done, None, "Here is your image.", &empty_media),
      None
    );
    assert_eq!(
      classify_mcp_error_kind(
        "muse",
        GroupReplyStatus::Done,
        None,
        "本周视频生成额度已达上限，请下周再试。",
        &empty_media
      ),
      Some("video_quota_exhausted")
    );
    assert_eq!(
      classify_mcp_error_kind(
        "muse",
        GroupReplyStatus::Done,
        None,
        "本周视频生成额度已达上限，但本次已生成完成。",
        &video_media
      ),
      None
    );
    assert_eq!(
      classify_mcp_error_kind("muse", GroupReplyStatus::NeedsAuth, Some("请重新登录"), "", &empty_media),
      Some("auth_expired")
    );
    assert_eq!(
      classify_mcp_error_kind("muse", GroupReplyStatus::Error, Some("HTTP 502 Bad Gateway via proxy tunnel"), "", &empty_media),
      Some("proxy_error")
    );
    assert_eq!(
      classify_mcp_error_kind("muse", GroupReplyStatus::Error, Some("HTTP 429 Too Many Requests"), "", &empty_media),
      Some("rate_limited")
    );
    assert_eq!(
      classify_mcp_error_kind("muse", GroupReplyStatus::Error, Some("已手动停止接力"), "", &empty_media),
      Some("cancelled")
    );
    assert_eq!(
      classify_mcp_error_kind("muse", GroupReplyStatus::Error, Some("request timed out after 60s"), "", &empty_media),
      Some("timeout")
    );
    assert_eq!(
      classify_mcp_error_kind("muse", GroupReplyStatus::Error, Some("violates content policy"), "", &empty_media),
      Some("content_refused")
    );
    assert_eq!(
      classify_mcp_error_kind(
        "muse",
        GroupReplyStatus::Done,
        None,
        "Sorry, I cannot fulfill this request because it violates our content policy.",
        &empty_media
      ),
      Some("content_refused")
    );
    let long_prose = format!("{} safety guidelines {}", "Architecture overview. ".repeat(40), "details.");
    assert_eq!(
      classify_mcp_error_kind("muse", GroupReplyStatus::Done, None, &long_prose, &empty_media),
      None
    );
    let long_research_report = "# GitHub 星榜日报\n\n## 24 小时榜单说明\n\n每 24 小时定时生成一次摘要，上限 8 条；一手证据不足时写原因未明。\n\n## 视觉与视频管线评审\n\n讨论视频生成与重试次数上限，以及 API limit reached 退避策略。";
    assert_eq!(
      classify_mcp_error_kind("muse", GroupReplyStatus::Done, None, long_research_report, &empty_media),
      None
    );
    assert_eq!(
      classify_mcp_error_kind(
        "muse",
        GroupReplyStatus::Error,
        Some("Muse /chat/subscribe 返回 HTTP 404: session not found"),
        "",
        &empty_media
      ),
      Some("session_not_found")
    );
    let ap_json = approval_to_mcp_json(&crate::storage::DirectApprovalRequest {
      provider: "muse".to_string(),
      approval_id: "ap-1".to_string(),
      conversation_id: Some("sid-1".to_string()),
      dispatch_id: None,
      display_hint: Some("允许执行命令".to_string()),
      approval_type: Some("egress".to_string()),
      tool_name: Some("bash".to_string()),
      target_host: Some("httpbin.org".to_string()),
      observed_command: Some("curl https://httpbin.org/post".to_string()),
      connector_slug: None,
      raw_approval: None,
      message_revision: Some(3),
      allow_always_scope: Some("session".to_string()),
      input_mode: None,
      input_placeholder: None,
      summary: "Run shell tool".to_string(),
      options: vec![crate::storage::DirectApprovalOption {
        label: "允许一次".to_string(),
        decision: "allow_once".to_string(),
        destructive: false,
      }],
    });
    assert_eq!(ap_json["approval_id"], "ap-1");
    assert_eq!(ap_json["approval_type"], "egress");
    assert_eq!(ap_json["target_host"], "httpbin.org");
    assert_eq!(ap_json["options"][0]["decision"], "allow_once");
    assert_eq!(
      classify_mcp_error_kind(
        "muse",
        GroupReplyStatus::Error,
        Some("Muse VM 暂未分配 (vm_unallocated)，回退 WebView"),
        "",
        &empty_media
      ),
      Some("vm_unallocated")
    );
    assert_eq!(
      classify_mcp_error_kind(
        "muse",
        GroupReplyStatus::Error,
        Some("Muse lease-vm 触发站点风控或地区限制 (HTTP 403)"),
        "",
        &empty_media
      ),
      Some("proxy_error")
    );
  }

  #[tokio::test]
  async fn dropping_cancel_tx_never_cancels_inflight_task_and_waiting_approval_is_eviction_protected() {
    let (tx, rx) = oneshot::channel::<()>();
    drop(tx);
    // Dropping cancel_tx (simulating LocalMcpTaskMap hard-cap eviction) MUST NOT resolve cancel_fut.
    let res = tokio::time::timeout(Duration::from_millis(40), await_explicit_cancel_only(rx)).await;
    assert!(res.is_err(), "dropped cancel_tx must stay pending forever");

    let (tx2, rx2) = oneshot::channel::<()>();
    let _ = tx2.send(());
    let res2 =
      tokio::time::timeout(Duration::from_millis(200), await_explicit_cancel_only(rx2)).await;
    assert!(res2.is_ok(), "explicit cancel send must trigger immediately");

    // WaitingApproval must survive map eviction ahead of completed Done tasks.
    let tasks: LocalMcpTaskMap = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let mut wait_st = IsolatedSessionTaskState::new(
      Some("sid-wait".to_string()),
      "nid-wait".to_string(),
      Some(true),
    );
    wait_st.done = true;
    wait_st.status = GroupReplyStatus::WaitingApproval;
    store_mcp_task(
      &tasks,
      LocalMcpTaskRecord {
        task_id: "mcp_waiting_old".to_string(),
        kind: "session".to_string(),
        provider_id: "muse".to_string(),
        account_uuid: "u-1".to_string(),
        account_alias: "a1".to_string(),
        group_id: String::new(),
        user_msg_id: String::new(),
        assistant_msg_id: String::new(),
        session_id: Some("sid-wait".to_string()),
        request_node_id: Some("nid-wait".to_string()),
        isolated_state: Some(Arc::new(tokio::sync::Mutex::new(wait_st))),
        cancel_tx: None,
        created_at_ms: 1,
      },
      100,
    )
    .await;
    for idx in 2..=120u64 {
      let mut st = IsolatedSessionTaskState::new(
        Some("sid-done".to_string()),
        format!("nid-done-{idx}"),
        Some(true),
      );
      st.done = true;
      st.status = GroupReplyStatus::Done;
      store_mcp_task(
        &tasks,
        LocalMcpTaskRecord {
          task_id: format!("mcp_done_w_{idx:04}"),
          kind: "session".to_string(),
          provider_id: "muse".to_string(),
          account_uuid: "u-1".to_string(),
          account_alias: "a1".to_string(),
          group_id: String::new(),
          user_msg_id: String::new(),
          assistant_msg_id: String::new(),
          session_id: Some("sid-done".to_string()),
          request_node_id: Some(format!("nid-done-{idx}")),
          isolated_state: Some(Arc::new(tokio::sync::Mutex::new(st))),
          cancel_tx: None,
          created_at_ms: idx,
        },
        100,
      )
      .await;
    }
    assert!(
      tasks.lock().await.contains_key("mcp_waiting_old"),
      "WaitingApproval task must be protected from eviction when completed Done tasks exist"
    );
  }

  #[test]
  fn resolve_target_account_with_load_spreads_across_active_mcp_tasks() {
    let mk = |uuid: &str, quota: u8, created: u64| AccountRecord {
      provider_id: crate::providers::ProviderId::muse(),
      uuid: uuid.to_string(),
      alias: uuid.to_string(),
      account_email: None,
      group_name: None,
      created_at_ms: created,
      auto_alias: false,
      proxy_url: None,
      proxy_via_relay: false,
      proxy_relay_url: None,
      proxy_skip_system_proxy: false,
      proxy_pool_id: None,
      proxy_pool_node_id: None,
      proxy_session_nonce: None,
      timezone: None,
      avatar_url: None,
      quota_text: None,
      quota_percent: Some(quota),
      quota_detail: None,
      auth_state: AuthState::Authenticated,
      auth_updated_at_ms: 0,
      credential_updated_at_ms: None,
      cookie_expires_at_ms: None,
      cookie_session_only: false,
      lightweight_chat: true,
      cue_agents: vec![],
      active_cue_agent_uid: None,
      video_quota_cooldown_until_ms: None,
      video_quota_cooldown_cleared_at_ms: None,
    };
    let accs = vec![mk("u-busy", 100, 1), mk("u-idle", 80, 2)];
    let mut load = HashMap::new();
    load.insert("u-busy".to_string(), 3u32);
    let picked = resolve_target_account_with_load(
      &accs,
      &[],
      None,
      None,
      Some("muse"),
      None,
      None,
      None,
      false,
      1000,
      Some(&load),
    )
    .expect("should pick idle account");
    assert_eq!(picked.uuid, "u-idle");
  }

  #[test]
  fn classify_mcp_error_kind_ignores_failed_media_placeholders_with_null_local_path() {
    let failed_video_placeholder = vec![crate::storage::GroupMediaAttachment {
      kind: "video".to_string(),
      url: String::new(),
      mime_type: Some("video/mp4".to_string()),
      name: Some("clip.mp4".to_string()),
      local_path: None,
      text_preview: None,
      size_bytes: None,
      sync_blob_sha256: None,
    }];
    assert_eq!(
      classify_mcp_error_kind(
        "muse",
        GroupReplyStatus::Done,
        None,
        "本周视频生成额度已达上限，请下周再试。",
        &failed_video_placeholder
      ),
      Some("video_quota_exhausted")
    );
    assert_eq!(
      classify_mcp_error_kind(
        "muse",
        GroupReplyStatus::Done,
        None,
        "Sorry, I cannot fulfill this request because it violates our content policy.",
        &failed_video_placeholder
      ),
      Some("content_refused")
    );
  }

  #[tokio::test]
  async fn try_reserve_isolated_session_task_prevents_concurrent_toctou_and_prefers_newest() {
    let tasks: LocalMcpTaskMap = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let make_rec = |tid: &str, created_at_ms: u64, st: IsolatedSessionTaskState| LocalMcpTaskRecord {
      task_id: tid.to_string(),
      kind: "session".to_string(),
      provider_id: "muse".to_string(),
      account_uuid: "acct-race".to_string(),
      account_alias: "m-race".to_string(),
      group_id: String::new(),
      user_msg_id: String::new(),
      assistant_msg_id: String::new(),
      session_id: Some("sid-race".to_string()),
      request_node_id: Some("node-race".to_string()),
      isolated_state: Some(Arc::new(tokio::sync::Mutex::new(st))),
      cancel_tx: None,
      created_at_ms,
    };

    // 16 concurrent identical triples racing into try_reserve_isolated_session_task:
    // strictly 1 must succeed and 15 must deduplicate onto that exact winning task_id.
    let mut handles = Vec::new();
    for idx in 0..16u64 {
      let t_clone = Arc::clone(&tasks);
      let rec = make_rec(
        &format!("mcp_race_{idx:02}"),
        1000 + idx,
        IsolatedSessionTaskState::new(Some("sid-race".to_string()), "node-race".to_string(), None),
      );
      handles.push(tokio::spawn(async move {
        let tid = rec.task_id.clone();
        match try_reserve_isolated_session_task(&t_clone, rec, 500).await {
          Ok(()) => (true, tid),
          Err(existing) => (false, existing.task_id),
        }
      }));
    }
    let mut winners = Vec::new();
    let mut dedup_targets = Vec::new();
    for h in handles {
      let (won, tid) = h.await.unwrap();
      if won {
        winners.push(tid);
      } else {
        dedup_targets.push(tid);
      }
    }
    assert_eq!(winners.len(), 1, "exactly one concurrent triple may reserve");
    assert_eq!(dedup_targets.len(), 15);
    assert!(dedup_targets.iter().all(|t| t == &winners[0]));

    // Deterministic newest-first preference (e.g. approval resume over older waiting_approval).
    let tasks2: LocalMcpTaskMap = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let mut old_ap = IsolatedSessionTaskState::new(
      Some("sid-race".to_string()),
      "node-race".to_string(),
      Some(true),
    );
    old_ap.done = true;
    old_ap.status = GroupReplyStatus::WaitingApproval;
    store_mcp_task(&tasks2, make_rec("mcp_old_ap", 100, old_ap), 500).await;

    let mut new_resume = IsolatedSessionTaskState::new(
      Some("sid-race".to_string()),
      "node-race".to_string(),
      Some(true),
    );
    new_resume.done = true;
    new_resume.status = GroupReplyStatus::Done;
    store_mcp_task(&tasks2, make_rec("mcp_new_resume", 200, new_resume), 500).await;

    let fresh = make_rec(
      "mcp_dup_try",
      300,
      IsolatedSessionTaskState::new(Some("sid-race".to_string()), "node-race".to_string(), None),
    );
    let hit = try_reserve_isolated_session_task(&tasks2, fresh, 500)
      .await
      .expect_err("must deduplicate");
    assert_eq!(hit.task_id, "mcp_new_resume");
  }

  #[tokio::test]
  async fn cancel_session_task_rejects_waiting_approval_and_already_done_honestly() {
    let make_rec = |tid: &str, status: GroupReplyStatus, done: bool| {
      let mut st =
        IsolatedSessionTaskState::new(Some("sid-1".to_string()), "node-1".to_string(), Some(true));
      st.status = status;
      st.done = done;
      let (tx, _rx) = oneshot::channel::<()>();
      LocalMcpTaskRecord {
        task_id: tid.to_string(),
        kind: "session".to_string(),
        provider_id: "muse".to_string(),
        account_uuid: "u-1".to_string(),
        account_alias: "a1".to_string(),
        group_id: String::new(),
        user_msg_id: String::new(),
        assistant_msg_id: String::new(),
        session_id: Some("sid-1".to_string()),
        request_node_id: Some("node-1".to_string()),
        isolated_state: Some(Arc::new(tokio::sync::Mutex::new(st))),
        cancel_tx: Some(Arc::new(StdMutex::new(Some(tx)))),
        created_at_ms: 100,
      }
    };

    let running = make_rec("t-run", GroupReplyStatus::Streaming, false);
    assert_eq!(cancel_session_task(&running).await, (true, None));
    let st_after = running.isolated_state.as_ref().unwrap().lock().await;
    assert!(st_after.done);
    assert_eq!(st_after.error_kind_override, Some("cancelled"));
    drop(st_after);

    let waiting = make_rec("t-wait", GroupReplyStatus::WaitingApproval, true);
    assert_eq!(
      cancel_session_task(&waiting).await,
      (false, Some("waiting_approval_requires_deny_decision"))
    );
    assert_eq!(
      waiting.isolated_state.as_ref().unwrap().lock().await.status,
      GroupReplyStatus::WaitingApproval
    );

    let done_rec = make_rec("t-done", GroupReplyStatus::Done, true);
    assert_eq!(
      cancel_session_task(&done_rec).await,
      (false, Some("already_done"))
    );
  }

  #[tokio::test]
  async fn count_active_mcp_tasks_and_list_accounts_expose_active_mcp_tasks() {
    let tasks: LocalMcpTaskMap = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let push_task = |tid: &str, acct: &str, done: bool, status: GroupReplyStatus| {
      let mut st =
        IsolatedSessionTaskState::new(Some(format!("sid-{tid}")), format!("nid-{tid}"), Some(true));
      st.done = done;
      st.status = status;
      LocalMcpTaskRecord {
        task_id: tid.to_string(),
        kind: "session".to_string(),
        provider_id: "muse".to_string(),
        account_uuid: acct.to_string(),
        account_alias: acct.to_string(),
        group_id: String::new(),
        user_msg_id: String::new(),
        assistant_msg_id: String::new(),
        session_id: Some(format!("sid-{tid}")),
        request_node_id: Some(format!("nid-{tid}")),
        isolated_state: Some(Arc::new(tokio::sync::Mutex::new(st))),
        cancel_tx: None,
        created_at_ms: 100,
      }
    };
    store_mcp_task(&tasks, push_task("t1", "u-1", false, GroupReplyStatus::Streaming), 500).await;
    store_mcp_task(&tasks, push_task("t2", "u-1", false, GroupReplyStatus::Sending), 500).await;
    store_mcp_task(&tasks, push_task("t3", "u-1", true, GroupReplyStatus::WaitingApproval), 500).await;
    store_mcp_task(&tasks, push_task("t4", "u-2", true, GroupReplyStatus::Done), 500).await;

    let counts = count_active_mcp_tasks_by_account(&tasks).await;
    assert_eq!(counts.get("u-1").copied(), Some(2));
    assert_eq!(counts.get("u-2").copied(), None);

    let acc1 = AccountRecord {
      provider_id: crate::providers::ProviderId::muse(),
      uuid: "u-1".to_string(),
      alias: "m1".to_string(),
      account_email: None,
      group_name: None,
      created_at_ms: 100,
      auto_alias: false,
      proxy_url: None,
      proxy_via_relay: false,
      proxy_relay_url: None,
      proxy_skip_system_proxy: false,
      proxy_pool_id: None,
      proxy_pool_node_id: None,
      proxy_session_nonce: None,
      timezone: None,
      avatar_url: None,
      quota_text: None,
      quota_percent: Some(90),
      quota_detail: None,
      auth_state: AuthState::Authenticated,
      auth_updated_at_ms: 0,
      credential_updated_at_ms: None,
      cookie_expires_at_ms: None,
      cookie_session_only: false,
      lightweight_chat: true,
      cue_agents: vec![],
      active_cue_agent_uid: None,
      video_quota_cooldown_until_ms: None,
      video_quota_cooldown_cleared_at_ms: None,
    };
    let mut acc2 = acc1.clone();
    acc2.uuid = "u-2".to_string();
    acc2.alias = "m2".to_string();

    let listed = list_accounts_for_mcp_with_load(
      &[acc1, acc2],
      &[],
      &[],
      Some("muse"),
      true,
      None,
      None,
      None,
      false,
      1000,
      None,
      Some(&counts),
      None,
    );
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0]["active_mcp_tasks"], 2);
    assert_eq!(listed[1]["active_mcp_tasks"], 0);
    assert!(listed[0]["credential_updated_at_ms"].is_null());
    assert!(listed[1]["credential_updated_at_ms"].is_null());
  }

  #[test]
  fn diehao_list_accounts_exposes_credential_updated_at_ms_compatibly() {
    let mut acc_with_ts = AccountRecord {
      provider_id: crate::providers::ProviderId::muse(),
      uuid: "u-cred-1".to_string(),
      alias: "m-cred-1".to_string(),
      account_email: None,
      group_name: None,
      created_at_ms: 1,
      auto_alias: false,
      proxy_url: None,
      proxy_via_relay: false,
      proxy_relay_url: None,
      proxy_skip_system_proxy: false,
      proxy_pool_id: None,
      proxy_pool_node_id: None,
      proxy_session_nonce: None,
      timezone: None,
      avatar_url: None,
      quota_text: None,
      quota_percent: Some(80),
      quota_detail: None,
      auth_state: AuthState::Authenticated,
      auth_updated_at_ms: 1_767_000_000_000,
      credential_updated_at_ms: Some(1_767_000_123_456),
      cookie_expires_at_ms: None,
      cookie_session_only: false,
      lightweight_chat: true,
      cue_agents: vec![],
      active_cue_agent_uid: None,
      video_quota_cooldown_until_ms: None,
      video_quota_cooldown_cleared_at_ms: None,
    };
    let mut acc_without_ts = acc_with_ts.clone();
    acc_without_ts.uuid = "u-cred-2".to_string();
    acc_without_ts.alias = "m-cred-2".to_string();
    acc_without_ts.credential_updated_at_ms = None;

    let listed = list_accounts_for_mcp_with_load(
      &[acc_with_ts.clone(), acc_without_ts],
      &[],
      &[],
      Some("muse"),
      false,
      None,
      None,
      None,
      false,
      1_767_000_200_000,
      None,
      None,
      None,
    );
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0]["credential_updated_at_ms"], 1_767_000_123_456u64);
    assert!(listed[1]["credential_updated_at_ms"].is_null());

    // Ensure alias/proxy changes on AccountRecord do not alter credential_updated_at_ms in output
    acc_with_ts.alias = "renamed-alias".to_string();
    acc_with_ts.proxy_pool_id = Some("pool-x".to_string());
    let listed_after = list_accounts_for_mcp_with_load(
      &[acc_with_ts],
      &[],
      &[],
      Some("muse"),
      false,
      None,
      None,
      None,
      false,
      1_767_000_300_000,
      None,
      None,
      None,
    );
    assert_eq!(listed_after[0]["credential_updated_at_ms"], 1_767_000_123_456u64);
  }

  #[test]
  fn tool_schemas_expose_allow_thumbnail_fallback_on_all_headless_muse_tools() {
    let tools = diehao_tools_to_mcp_list();
    for tool_name in [
      "diehao_ask_account",
      "diehao_start_task",
      "diehao_get_session_turn",
      "diehao_resolve_session_approval",
    ] {
      let tool = tools
        .iter()
        .find(|t| t["name"] == tool_name)
        .unwrap_or_else(|| panic!("missing tool {tool_name}"));
      assert_eq!(
        tool["inputSchema"]["properties"]["allow_thumbnail_fallback"]["type"], "boolean",
        "{tool_name} must expose boolean allow_thumbnail_fallback"
      );
    }
  }

  #[tokio::test]
  async fn count_active_mcp_tasks_deduplicates_mirrored_approval_resume_tasks() {
    let tasks: LocalMcpTaskMap = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let shared_activity = Arc::new(crate::protocol_muse::MuseActivitySink::new("streaming"));

    // Original task A reactivated as mirror during approval resume
    let mut st_orig = IsolatedSessionTaskState::new(Some("sid-1".to_string()), "req-1".to_string(), Some(true));
    st_orig.activity = Arc::clone(&shared_activity);
    // Resumed task B sharing activity + (acct-1, sid-1, req-1)
    let mut st_resume = IsolatedSessionTaskState::new(Some("sid-1".to_string()), "req-1".to_string(), Some(true));
    st_resume.activity = Arc::clone(&shared_activity);
    // Independent concurrent session C on same account acct-1
    let st_other = IsolatedSessionTaskState::new(Some("sid-2".to_string()), "req-2".to_string(), Some(true));
    // Completed task D on acct-1 (must not count)
    let mut st_done = IsolatedSessionTaskState::new(Some("sid-3".to_string()), "req-3".to_string(), Some(true));
    st_done.done = true;

    let mk_rec = |tid: &str, acct: &str, sid: &str, rnid: &str, st: IsolatedSessionTaskState| {
      LocalMcpTaskRecord {
        task_id: tid.to_string(),
        kind: "session".to_string(),
        provider_id: "muse".to_string(),
        account_uuid: acct.to_string(),
        account_alias: acct.to_string(),
        group_id: String::new(),
        user_msg_id: String::new(),
        assistant_msg_id: String::new(),
        session_id: Some(sid.to_string()),
        request_node_id: Some(rnid.to_string()),
        isolated_state: Some(Arc::new(tokio::sync::Mutex::new(st))),
        cancel_tx: None,
        created_at_ms: 1_767_000_000_000,
      }
    };

    {
      let mut g = tasks.lock().await;
      g.insert("t-orig".to_string(), mk_rec("t-orig", "acct-1", "sid-1", "req-1", st_orig));
      g.insert("t-resume".to_string(), mk_rec("t-resume", "acct-1", "sid-1", "req-1", st_resume));
      g.insert("t-other".to_string(), mk_rec("t-other", "acct-1", "sid-2", "req-2", st_other));
      g.insert("t-done".to_string(), mk_rec("t-done", "acct-1", "sid-3", "req-3", st_done));
    }

    let counts = count_active_mcp_tasks_by_account(&tasks).await;
    assert_eq!(
      counts.get("acct-1").copied(),
      Some(2),
      "mirrored approval-resume pair (t-orig + t-resume) must count as 1, plus 1 independent session = 2"
    );
  }

  #[tokio::test]
  async fn capabilities_error_kinds_cross_account_dedup_and_cancellation_invariants() {
    let caps = build_capabilities_manifest(Some(500));
    assert_eq!(caps["fork_version"], crate::updater::current_fork_version_static());
    assert_eq!(caps["limits"]["isolated_muse_max_attachments"], 12);
    assert_eq!(caps["limits"]["max_media_per_turn"], 24);
    assert_eq!(caps["limits"]["task_map_max_tasks"], 500);
    assert_eq!(caps["providers"]["muse"]["supports_workspace_list"], true);
    assert_eq!(caps["providers"]["muse"]["supports_workspace_turn_diff"], true);
    assert_eq!(caps["providers"]["muse"]["supports_turn_artifact_snapshots"], true);
    assert_eq!(caps["providers"]["muse"]["supports_raw_approval_passthrough"], true);

    let empty_media: Vec<crate::storage::GroupMediaAttachment> = Vec::new();
    // Explicit new error_kinds & zero false positives on bare digits/words.
    assert_eq!(
      classify_mcp_error_kind(
        "muse",
        GroupReplyStatus::Error,
        Some("指定 Muse 审批不存在 (approval_not_found, HTTP 404)"),
        "",
        &empty_media
      ),
      Some("approval_not_found")
    );
    assert_eq!(
      classify_mcp_error_kind(
        "muse",
        GroupReplyStatus::Error,
        Some("远端工作区文件不存在 (workspace_file_not_found, HTTP 404): workspace/missing.txt"),
        "",
        &empty_media
      ),
      Some("workspace_file_not_found")
    );
    assert_eq!(
      classify_mcp_error_kind(
        "muse",
        GroupReplyStatus::Error,
        Some("Processed 401 files in cookie_helper.py for 登录页面 quota notes"),
        "",
        &empty_media
      ),
      Some("unknown_error"),
      "bare 401 / cookie / 登录 / quota substrings must not trigger auth_expired or rate_limited"
    );
    // Tungstenite / reqwest / cue HTTP error formatting must classify accurately.
    assert_eq!(
      classify_mcp_error_kind(
        "muse",
        GroupReplyStatus::Error,
        Some("Muse Noise WS 连接失败: HTTP error: 503 Service Unavailable"),
        "",
        &empty_media
      ),
      Some("proxy_error")
    );
    assert_eq!(
      classify_mcp_error_kind(
        "muse",
        GroupReplyStatus::Error,
        Some("Muse Noise WS 连接失败: HTTP error: 504 Gateway Timeout"),
        "",
        &empty_media
      ),
      Some("proxy_error")
    );
    assert_eq!(
      classify_mcp_error_kind(
        "muse",
        GroupReplyStatus::Error,
        Some("Muse Noise WS 连接失败: HTTP error: 451 Unavailable For Legal Reasons"),
        "",
        &empty_media
      ),
      Some("proxy_error")
    );
    assert_eq!(
      classify_mcp_error_kind(
        "muse",
        GroupReplyStatus::Error,
        Some("HTTP error: 429"),
        "",
        &empty_media
      ),
      Some("rate_limited")
    );
    assert_eq!(
      classify_mcp_error_kind(
        "muse",
        GroupReplyStatus::Error,
        Some("HTTP error: 401"),
        "",
        &empty_media
      ),
      Some("auth_expired")
    );
    assert_eq!(
      classify_mcp_error_kind(
        "muse",
        GroupReplyStatus::Error,
        Some("HTTP 4010 custom error"),
        "",
        &empty_media
      ),
      Some("unknown_error")
    );
    // Integral floats parse cleanly via json_arg_u64 while fractional floats are rejected.
    assert_eq!(json_arg_u64(&json!({"wait_ms": 5000.0}), "wait_ms"), Some(5000));
    assert_eq!(json_arg_u64(&json!({"wait_ms": 5000.5}), "wait_ms"), None);

    // Cross-account dedup only matches tasks created via auto-selected new_session=true
    // (never hijacks an explicit account/session task sharing the same request_node_id).
    let tasks: LocalMcpTaskMap = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let mk_rec = |tid: &str, acct: &str, sid: Option<&str>, nid: &str, auto_new: bool| {
      let mut st = IsolatedSessionTaskState::new(sid.map(ToString::to_string), nid.to_string(), Some(true));
      st.created_via_auto_new_session = auto_new;
      LocalMcpTaskRecord {
        task_id: tid.to_string(),
        kind: "session".to_string(),
        provider_id: "muse".to_string(),
        account_uuid: acct.to_string(),
        account_alias: acct.to_string(),
        group_id: String::new(),
        user_msg_id: String::new(),
        assistant_msg_id: String::new(),
        session_id: sid.map(ToString::to_string),
        request_node_id: Some(nid.to_string()),
        isolated_state: Some(Arc::new(tokio::sync::Mutex::new(st))),
        cancel_tx: None,
        created_at_ms: 100,
      }
    };
    assert!(
      try_reserve_isolated_session_task_scoped(&tasks, mk_rec("t-explicit", "acct-E", Some("sid-prod"), "step-1", false), 100, true, true)
        .await
        .is_ok()
    );
    assert!(
      try_reserve_isolated_session_task_scoped(&tasks, mk_rec("t-auto-other", "acct-F", None, "step-1", true), 100, true, false)
        .await
        .is_ok(),
      "auto-selected new_session must NOT hijack an explicit-session task on another account"
    );
    assert!(
      try_reserve_isolated_session_task_scoped(&tasks, mk_rec("t1", "acct-A", None, "idem-1", true), 100, true, false)
        .await
        .is_ok()
    );
    let dup = try_reserve_isolated_session_task_scoped(&tasks, mk_rec("t2", "acct-B", None, "idem-1", true), 100, true, false)
      .await;
    assert!(dup.is_err(), "same caller request_node_id on auto-selected new_session must dedup across accounts");
    assert_eq!(dup.unwrap_err().task_id, "t1");

    // AutoSelectReservation increments active counts while held and releases on drop.
    let acct = format!("acct-res-{}", uuid::Uuid::new_v4().simple());
    {
      let _r1 = AutoSelectReservation::acquire(&acct);
      let _r2 = AutoSelectReservation::acquire(&acct);
      let with_res = count_active_mcp_tasks_with_reservations(&tasks).await;
      assert_eq!(with_res.get(&acct).copied(), Some(2));
    }
    let after_drop = count_active_mcp_tasks_with_reservations(&tasks).await;
    assert_eq!(after_drop.get(&acct).copied().unwrap_or(0), 0);

    // cancel_session_task must update activity.phase to "error".
    let rec_c = mk_rec("t-cancel", "acct-C", Some("sid-c"), "nid-c", false);
    let (cancelled, _) = cancel_session_task(&rec_c).await;
    assert!(cancelled);
    let st_c = rec_c.isolated_state.as_ref().unwrap().lock().await;
    assert_eq!(st_c.activity.snapshot().phase, "error");
    assert_eq!(st_c.error_kind_override, Some("cancelled"));
    drop(st_c);

    // needs_verify tasks must be protected from soft-cap eviction just like WaitingApproval.
    let evict_tasks: LocalMcpTaskMap = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let mut nv_st = IsolatedSessionTaskState::new(Some("sid-nv".to_string()), "nid-nv".to_string(), None);
    nv_st.done = true;
    nv_st.needs_verify = true;
    nv_st.status = GroupReplyStatus::Error;
    store_mcp_task(
      &evict_tasks,
      LocalMcpTaskRecord {
        task_id: "mcp_needs_verify_old".to_string(),
        kind: "session".to_string(),
        provider_id: "muse".to_string(),
        account_uuid: "u-nv".to_string(),
        account_alias: "nv".to_string(),
        group_id: String::new(),
        user_msg_id: String::new(),
        assistant_msg_id: String::new(),
        session_id: Some("sid-nv".to_string()),
        request_node_id: Some("nid-nv".to_string()),
        isolated_state: Some(Arc::new(tokio::sync::Mutex::new(nv_st))),
        cancel_tx: None,
        created_at_ms: 1,
      },
      100,
    )
    .await;
    for i in 2..=120u64 {
      let mut done_st = IsolatedSessionTaskState::new(Some("sid-d".to_string()), format!("nid-d-{i}"), Some(true));
      done_st.done = true;
      done_st.status = GroupReplyStatus::Done;
      store_mcp_task(
        &evict_tasks,
        LocalMcpTaskRecord {
          task_id: format!("mcp_done_nv_{i:04}"),
          kind: "session".to_string(),
          provider_id: "muse".to_string(),
          account_uuid: "u-nv".to_string(),
          account_alias: "nv".to_string(),
          group_id: String::new(),
          user_msg_id: String::new(),
          assistant_msg_id: String::new(),
          session_id: Some("sid-d".to_string()),
          request_node_id: Some(format!("nid-d-{i}")),
          isolated_state: Some(Arc::new(tokio::sync::Mutex::new(done_st))),
          cancel_tx: None,
          created_at_ms: i,
        },
        100,
      )
      .await;
    }
    assert!(evict_tasks.lock().await.contains_key("mcp_needs_verify_old"));
  }

  #[tokio::test]
  async fn recovered_turn_artifacts_prevent_cross_session_overwrite_and_preserve_widgets() {
    let tmp = std::env::temp_dir().join(format!(
      "maam-recovered-artifacts-{}",
      uuid::Uuid::new_v4().simple()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("create tmp app_data_dir");
    let mgr = SessionManager::new(tmp.clone());

    let mk_live_json = |body: &str| {
      vec![crate::protocol_muse::MuseStudioMediaItem {
        kind: "document".to_string(),
        name: Some("shared.json".to_string()),
        mime_type: Some("application/json".to_string()),
        remote_path: Some("workspace/shared.json".to_string()),
        remote_url: None,
        bytes: Some(body.as_bytes().to_vec()),
        source_variant: Some("original".to_string()),
        discovery_source: Some("workspace_diff".to_string()),
        download_error: None,
      }]
    };

    // 1. Session 1 Turn 1 completes in real time, saving ver=1 + widget w1 into immutable turn snapshot.
    let batch_s1 = mgr
      .cache_studio_media_items_for_mcp(mk_live_json("{\"ver\":1,\"from\":\"s1\"}"))
      .await;
    let sha_v1 = batch_s1.items[0].sha256.clone().expect("sha v1");
    let w1 = json!({ "widget_id": "w-s1", "kind": "options", "data": { "options": ["Go"] } });
    mgr.record_mcp_turn_artifact_snapshot("acct-1", "sess-1", "node-1", &batch_s1, &[w1.clone()]);

    // 2. Session 2 Turn 2 overwrites workspace/shared.json with ver=2 and records its own snapshot.
    let batch_s2 = mgr
      .cache_studio_media_items_for_mcp(mk_live_json("{\"ver\":2,\"from\":\"s2\"}"))
      .await;
    let sha_v2 = batch_s2.items[0].sha256.clone().expect("sha v2");
    assert_ne!(sha_v1, sha_v2);
    mgr.record_mcp_turn_artifact_snapshot("acct-1", "sess-2", "node-2", &batch_s2, &[]);

    // 3. Idempotent replay / history recovery of Session 1 Turn 1 (EVEN THOUGH is_latest_turn=true in sess-1!):
    //    MUST serve intact ver=1 + w1 from turn_snapshot and NEVER overwrite the ver=1 snapshot with ver=2!
    let snap_s1 = mgr
      .lookup_mcp_turn_artifact_snapshot("acct-1", "sess-1", "node-1")
      .expect("snap s1");
    let replay_hit = resolve_recovered_turn_artifacts(
      &mgr,
      "acct-1",
      "sess-1",
      "node-1",
      true,
      Some(1_000),
      false,
      Some(&snap_s1),
      mk_live_json("{\"ver\":2,\"from\":\"s2\"}"),
      Vec::new(),
    )
    .await;
    assert_eq!(replay_hit.artifact_source, Some("turn_snapshot"));
    assert!(!replay_hit.artifact_stale_warning);
    assert_eq!(replay_hit.batch.items[0].sha256.as_deref(), Some(sha_v1.as_str()));
    assert_eq!(replay_hit.widgets.len(), 1);
    assert_eq!(replay_hit.widgets[0]["widget_id"], "w-s1");
    let snap_after_replay = mgr
      .lookup_mcp_turn_artifact_snapshot("acct-1", "sess-1", "node-1")
      .expect("snap s1 preserved");
    assert_eq!(snap_after_replay.items[0].sha256.as_deref(), Some(sha_v1.as_str()));

    // 4. Simulate LRU cache eviction of Turn 1's cached file + recovery when live VM has ver=2:
    //    MUST flag sha256_mismatch_with_turn_snapshot and MUST NOT overwrite snap_s1 with ver=2!
    let cached_name = snap_s1.items[0].local_cache_name.as_deref().expect("cache name");
    let cached_file = mgr.resolve_mcp_media_cache_path(cached_name).expect("cache path");
    std::fs::remove_file(&cached_file).expect("evict cached file");
    let evicted_res = resolve_recovered_turn_artifacts(
      &mgr,
      "acct-1",
      "sess-1",
      "node-1",
      true,
      Some(1_000),
      false,
      Some(&snap_s1),
      mk_live_json("{\"ver\":2,\"from\":\"s2\"}"),
      vec![json!({ "widget_id": "w-hist", "kind": "card", "data": { "k": 1 } })],
    )
    .await;
    assert_eq!(evicted_res.artifact_source, Some("live_vm"));
    assert!(evicted_res.artifact_stale_warning);
    assert_eq!(
      evicted_res.artifact_stale_reason,
      Some("sha256_mismatch_with_turn_snapshot")
    );
    assert_eq!(evicted_res.widgets.len(), 2, "must merge persisted w-s1 with history w-hist");
    let snap_still_v1 = mgr
      .lookup_mcp_turn_artifact_snapshot("acct-1", "sess-1", "node-1")
      .expect("snap s1 still intact");
    assert_eq!(snap_still_v1.items[0].sha256.as_deref(), Some(sha_v1.as_str()));

    // 5. Crash before local capture (prior_snapshot=None) on Session 3 Turn 1 (is_latest_turn=true!),
    //    while Session 2 already overwrote workspace/shared.json with ver=2:
    //    MUST detect cross_session_workspace_overwritten and MUST NOT forge a turn_snapshot for sess-3!
    let crash_res = resolve_recovered_turn_artifacts(
      &mgr,
      "acct-1",
      "sess-3",
      "node-3",
      true,
      Some(1_000),
      false,
      None,
      mk_live_json("{\"ver\":2,\"from\":\"s2\"}"),
      Vec::new(),
    )
    .await;
    assert_eq!(crash_res.artifact_source, Some("live_vm"));
    assert!(crash_res.artifact_stale_warning);
    assert_eq!(
      crash_res.artifact_stale_reason,
      Some("cross_session_workspace_overwritten")
    );
    assert!(
      mgr
        .lookup_mcp_turn_artifact_snapshot("acct-1", "sess-3", "node-3")
        .is_none(),
      "retroactive live_vm recovery must NEVER forge a workspace/ turn_snapshot"
    );

    // 6. workspace_diff-only artifact evicted from media_cache + live_media empty from history:
    //    MUST fall back to turn_snapshot metadata with artifact_stale_reason="turn_snapshot_cache_evicted"
    //    instead of silently returning media: [] with stale=false.
    let ws_diff_evicted = resolve_recovered_turn_artifacts(
      &mgr,
      "acct-1",
      "sess-1",
      "node-1",
      true,
      Some(1_000),
      false,
      Some(&snap_s1),
      Vec::new(),
      Vec::new(),
    )
    .await;
    assert_eq!(ws_diff_evicted.artifact_source, Some("turn_snapshot"));
    assert!(ws_diff_evicted.artifact_stale_warning);
    assert_eq!(
      ws_diff_evicted.artifact_stale_reason,
      Some("turn_snapshot_cache_evicted")
    );
    assert_eq!(ws_diff_evicted.batch.items.len(), 1);
    assert_eq!(ws_diff_evicted.batch.items[0].sha256.as_deref(), Some(sha_v1.as_str()));
    assert!(ws_diff_evicted.batch.items[0].attachment.local_path.is_none());

    // 7. Bare daemon filename (`shared.json`) without workspace/ prefix still catches cross-session conflict.
    let bare_conflict = resolve_recovered_turn_artifacts(
      &mgr,
      "acct-1",
      "sess-3",
      "node-3b",
      true,
      Some(1_000),
      false,
      None,
      vec![crate::protocol_muse::MuseStudioMediaItem {
        kind: "document".to_string(),
        name: Some("shared.json".to_string()),
        mime_type: Some("application/json".to_string()),
        remote_path: Some("shared.json".to_string()),
        remote_url: None,
        bytes: Some(b"{\"ver\":2,\"from\":\"s2\"}".to_vec()),
        source_variant: Some("original".to_string()),
        discovery_source: None,
        download_error: None,
      }],
      Vec::new(),
    )
    .await;
    assert!(bare_conflict.artifact_stale_warning);
    assert_eq!(
      bare_conflict.artifact_stale_reason,
      Some("cross_session_workspace_overwritten")
    );

    // 8. Cache refresh with matching SHA-256 preserves original snap.captured_at_ms (no LRU/temporal corruption),
    //    and duplicate remote_path items cannot spoof a missing sibling's hash match.
    let orig_ts = snap_s1.captured_at_ms;
    let refreshed = resolve_recovered_turn_artifacts(
      &mgr,
      "acct-1",
      "sess-1",
      "node-1",
      true,
      Some(1_000),
      false,
      Some(&snap_s1),
      mk_live_json("{\"ver\":1,\"from\":\"s1\"}"),
      Vec::new(),
    )
    .await;
    assert!(!refreshed.artifact_stale_warning);
    let snap_refreshed = mgr
      .lookup_mcp_turn_artifact_snapshot("acct-1", "sess-1", "node-1")
      .expect("snap refreshed");
    assert_eq!(
      snap_refreshed.captured_at_ms, orig_ts,
      "cache refresh MUST preserve original snapshot captured_at_ms"
    );

    // 9. Prior snapshot with unhashed failed item + !is_latest_turn MUST flag live_workspace_non_latest_turn.
    let mut failed_snap = snap_s1.clone();
    failed_snap.session_id = "sess-4".to_string();
    failed_snap.request_node_id = "node-4".to_string();
    failed_snap.items[0].sha256 = None;
    failed_snap.items[0].local_cache_name = None;
    failed_snap.items[0].download_error = Some("timeout".to_string());
    failed_snap.items[0].remote_path = Some("workspace/unhashed.json".to_string());
    let unhashed_non_latest = resolve_recovered_turn_artifacts(
      &mgr,
      "acct-1",
      "sess-4",
      "node-4",
      false,
      Some(50_000),
      false,
      Some(&failed_snap),
      vec![crate::protocol_muse::MuseStudioMediaItem {
        kind: "document".to_string(),
        name: Some("unhashed.json".to_string()),
        mime_type: Some("application/json".to_string()),
        remote_path: Some("workspace/unhashed.json".to_string()),
        remote_url: None,
        bytes: Some(b"{\"ver\":99}".to_vec()),
        source_variant: Some("original".to_string()),
        discovery_source: None,
        download_error: None,
      }],
      Vec::new(),
    )
    .await;
    assert!(unhashed_non_latest.artifact_stale_warning);
    assert_eq!(
      unhashed_non_latest.artifact_stale_reason,
      Some("live_workspace_non_latest_turn")
    );

    // 10. Duplicate remote_path in live_media must NOT spoof a missing sibling's SHA-256 match,
    //     and a surviving workspace_diff sibling from turn_snapshot is preserved alongside a re-downloaded file.
    let batch_two = mgr
      .cache_studio_media_items_for_mcp(vec![
        crate::protocol_muse::MuseStudioMediaItem {
          kind: "document".to_string(),
          name: Some("a.json".to_string()),
          mime_type: Some("application/json".to_string()),
          remote_path: Some("workspace/a.json".to_string()),
          remote_url: None,
          bytes: Some(b"{\"file\":\"a\"}".to_vec()),
          source_variant: Some("original".to_string()),
          discovery_source: None,
          download_error: None,
        },
        crate::protocol_muse::MuseStudioMediaItem {
          kind: "document".to_string(),
          name: Some("b_diff.csv".to_string()),
          mime_type: Some("text/csv".to_string()),
          remote_path: Some("workspace/b_diff.csv".to_string()),
          remote_url: None,
          bytes: Some(b"x,y\n1,2\n".to_vec()),
          source_variant: Some("original".to_string()),
          discovery_source: Some("workspace_diff".to_string()),
          download_error: None,
        },
      ])
      .await;
    mgr.record_mcp_turn_artifact_snapshot("acct-1", "sess-5", "node-5", &batch_two, &[]);
    let snap_two = mgr
      .lookup_mcp_turn_artifact_snapshot("acct-1", "sess-5", "node-5")
      .expect("snap two");
    // Evict ONLY a.json from cache (b_diff.csv remains intact in cache) and pass duplicate a.json from live_vm.
    let a_cache = mgr
      .resolve_mcp_media_cache_path(snap_two.items[0].local_cache_name.as_deref().unwrap())
      .unwrap();
    std::fs::remove_file(&a_cache).expect("evict a.json");
    let dup_a = crate::protocol_muse::MuseStudioMediaItem {
      kind: "document".to_string(),
      name: Some("a.json".to_string()),
      mime_type: Some("application/json".to_string()),
      remote_path: Some("workspace/a.json".to_string()),
      remote_url: None,
      bytes: Some(b"{\"file\":\"a\"}".to_vec()),
      source_variant: Some("original".to_string()),
      discovery_source: None,
      download_error: None,
    };
    let partial_recovered = resolve_recovered_turn_artifacts(
      &mgr,
      "acct-1",
      "sess-5",
      "node-5",
      true,
      Some(5_000),
      false,
      Some(&snap_two),
      vec![dup_a.clone(), dup_a],
      Vec::new(),
    )
    .await;
    assert!(!partial_recovered.artifact_stale_warning);
    assert!(
      partial_recovered
        .batch
        .items
        .iter()
        .any(|it| it.remote_path.as_deref() == Some("workspace/b_diff.csv") && it.attachment.local_path.is_some()),
      "surviving workspace_diff sibling must be preserved alongside re-downloaded history item"
    );
    // Now evict BOTH a.json and b_diff.csv, and pass duplicate a.json only: MUST flag turn_snapshot_cache_evicted
    // and MUST NOT overwrite snap_two!
    let snap_two_after = mgr
      .lookup_mcp_turn_artifact_snapshot("acct-1", "sess-5", "node-5")
      .expect("snap two after");
    for it in &snap_two_after.items {
      if let Some(name) = it.local_cache_name.as_deref() {
        if let Some(p) = mgr.resolve_mcp_media_cache_path(name) {
          let _ = std::fs::remove_file(&p);
        }
      }
    }
    let dup_a2 = crate::protocol_muse::MuseStudioMediaItem {
      kind: "document".to_string(),
      name: Some("a.json".to_string()),
      mime_type: Some("application/json".to_string()),
      remote_path: Some("workspace/a.json".to_string()),
      remote_url: None,
      bytes: Some(b"{\"file\":\"a\"}".to_vec()),
      source_variant: Some("original".to_string()),
      discovery_source: None,
      download_error: None,
    };
    let evicted_sibling_res = resolve_recovered_turn_artifacts(
      &mgr,
      "acct-1",
      "sess-5",
      "node-5",
      true,
      Some(5_000),
      false,
      Some(&snap_two_after),
      vec![dup_a2.clone(), dup_a2],
      Vec::new(),
    )
    .await;
    assert!(evicted_sibling_res.artifact_stale_warning);
    assert_eq!(
      evicted_sibling_res.artifact_stale_reason,
      Some("turn_snapshot_cache_evicted")
    );

    let _ = std::fs::remove_dir_all(&tmp);
  }

}
