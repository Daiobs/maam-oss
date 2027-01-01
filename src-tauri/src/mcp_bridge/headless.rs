use super::*;
use crate::providers::ProviderId;
use crate::storage::AccountKey;
use std::collections::HashSet;
use tokio::sync::Notify;

#[derive(Debug, Clone)]
pub(super) struct IsolatedSessionTaskState {
  pub(super) session_id: Option<String>,
  pub(super) request_node_id: String,
  pub(super) status: GroupReplyStatus,
  pub(super) done: bool,
  pub(super) content: String,
  pub(super) media: Vec<crate::session_manager::CachedMcpMediaItem>,
  pub(super) pending_approval: Option<crate::storage::DirectApprovalRequest>,
  pub(super) error: Option<String>,
  pub(super) error_kind_override: Option<&'static str>,
  pub(super) video_quota_cooldown_until_ms: Option<u64>,
  pub(super) submitted: Option<bool>,
  pub(super) needs_verify: bool,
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
      pending_approval: None,
      error: None,
      error_kind_override: None,
      video_quota_cooldown_until_ms: None,
      submitted,
      needs_verify: false,
      activity: Arc::new(crate::protocol_muse::MuseActivitySink::new("queued")),
      notify: Arc::new(Notify::new()),
    }
  }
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
            "items": { "type": "string" },
            "description": "可选，本地附件文件绝对路径列表（Headless Muse 隔离通道最多 12 个、支持 200MB 流式分片直传与同 VM SHA-256 透明去重；其余通道上限 6 个 / 50MB）。"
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
            "description": "可选，显式指定要续接的远端持久化隔离会话 ID（例如 diehao_create_session 返回值）。传入后走 Headless 隔离会话通道（零桌面窗口污染、不拼本地历史、禁用自动换号），且必须同时指定 account_uuid 或 alias；若会话不存在或跨号不匹配直接返回 error_kind=session_not_found（绝不静默建聊或换号）。"
          }),
        );
        props.insert(
          "request_node_id".to_string(),
          json!({
            "type": "string",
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
            "type": "number",
            "description": "可选，仅 Headless 隔离会话通道生效：远端流式执行硬超时秒数（默认 480，范围 60~1800），适合长视频/长研究任务按需延长。"
          }),
        );
        props.insert(
          "raw_prompt".to_string(),
          json!({
            "type": "boolean",
            "description": "可选，默认 true：跳过叠号全局笔记/桌面控制/画布系统提示词前缀注入与回复后置动作执行，确保提示词原样送达且不触发宿主机副作用；如需复用笔记/桌面控制能力可显式设为 false。"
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
            "description": "可选，仅 Headless 隔离会话通道生效：默认 true（图片原件拉取失败时允许回退缩略图，并在 media[].source_variant 中显式标记）；设为 false 则严格只取原件，原件失败时置 local_path=null 并返回 download_error。视频候选始终拒绝封面冒充原件。"
          }),
        );
      }
      "diehao_get_task" => {
        props.insert(
          "wait_ms".to_string(),
          json!({
            "type": "number",
            "description": "可选，无状态长轮询等待毫秒数（默认 0 立即返回，范围 0~25000）。任务仍在执行时将挂起直至任务终态/审批挂起/异步会话 ID 就绪或超时返回，避免客户端高频空轮询。"
          }),
        );
      }
      _ => {}
    }
  }

  let extra = vec![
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
            "items": { "type": "string" },
            "description": "要批量查询的 task_id 列表（1~100 个）。"
          },
          "wait_ms": {
            "type": "number",
            "description": "可选，无状态长轮询等待毫秒数（默认 0 立即返回，范围 0~25000）。当批量中尚无已完成任务时挂起，任一任务到达终态/审批挂起或异步会话 ID 就绪即刻唤醒返回。"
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
          "limit": { "type": "number", "description": "可选，最多返回条数（默认 50，范围 1~200）。" },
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
      "name": "diehao_read_workspace_file",
      "description": "只读拉取指定账号（当前支持 muse）云端 VM 中 workspace/ 目录内的原始文件并落盘到本地 media_cache，返回原始字节对应的 local_path、mime_type、size_bytes 与可选 text_preview（严格限定 workspace/ 沙箱内，禁止路径穿越，不做 JSON 拆包）。",
      "inputSchema": {
        "type": "object",
        "properties": {
          "account_uuid": { "type": "string", "description": "目标账号 UUID（与 alias 至少必填其一）。" },
          "alias": { "type": "string", "description": "目标账号别名（与 account_uuid 至少必填其一）。" },
          "provider_id": { "type": "string", "description": "可选，平台 ID（默认 muse）。" },
          "remote_path": { "type": "string", "description": "必填，远端工作区文件路径（须位于 workspace/ 内，如 workspace/report.json 或 media[].remote_path）。" },
          "max_bytes": { "type": "number", "description": "可选，最大拉取字节数上限（默认 52428800 即 50MB，范围 1024~209715200）。" }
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
          "history_limit": { "type": "number", "description": "可选，拉取远端会话历史事件条数上限（默认 60，范围 10~200）。" },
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
  if err_low.contains("401")
    || err_low.contains("unauthorized")
    || err_low.contains("cookie")
    || err_low.contains("登录")
    || err_low.contains("授权")
    || err_low.contains("session expired")
  {
    return Some("auth_expired");
  }
  if err_low.contains("429")
    || err_low.contains("rate limit")
    || err_low.contains("too many requests")
    || err_low.contains("限流")
    || err_low.contains("频率")
    || err_low.contains("quota")
  {
    return Some("rate_limited");
  }
  if err_low.contains("vm_unallocated") || err_low.contains("vm 暂未分配") {
    return Some("vm_unallocated");
  }
  if err_low.contains("proxy")
    || err_low.contains("代理")
    || err_low.contains("451")
    || err_low.contains("地区不可用")
    || err_low.contains("地区限制")
    || err_low.contains("站点风控")
    || err_low.contains("502")
    || err_low.contains("503")
    || err_low.contains("504")
    || err_low.contains("bad gateway")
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

pub(super) async fn count_active_mcp_tasks_by_account(
  tasks: &LocalMcpTaskMap,
) -> HashMap<String, u32> {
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
  let mut counts: HashMap<String, u32> = HashMap::new();
  let mut seen_activity_ptrs: HashSet<usize> = HashSet::new();
  let mut seen_turn_keys: HashSet<(String, String, String)> = HashSet::new();
  for (acct_uuid, rec_sid, rec_rnid, st_opt) in snapshot {
    if let Some(st_arc) = st_opt {
      let st = st_arc.lock().await;
      if !st.done {
        // Approval-resume mirrors share the same `Arc<MuseActivitySink>` and
        // `(account_uuid, session_id, request_node_id)` with the original task; count once.
        let act_ptr = Arc::as_ptr(&st.activity) as usize;
        if !seen_activity_ptrs.insert(act_ptr) {
          continue;
        }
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
        if !eff_sid.is_empty() && !eff_rnid.is_empty() {
          let turn_key = (acct_uuid.clone(), eff_sid.to_string(), eff_rnid.to_string());
          if !seen_turn_keys.insert(turn_key) {
            continue;
          }
        }
        *counts.entry(acct_uuid).or_insert(0) += 1;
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
        "source_variant": item.source_variant,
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
pub(super) async fn try_reserve_isolated_session_task(
  tasks: &LocalMcpTaskMap,
  rec: LocalMcpTaskRecord,
  max_tasks: usize,
) -> Result<(), LocalMcpTaskRecord> {
  let target_acct = rec.account_uuid.as_str();
  let target_sid = rec.session_id.as_deref();
  let target_nid = rec.request_node_id.as_deref();
  let mut guard = tasks.lock().await;
  if let Some(nid) = target_nid {
    let mut matching: Vec<&LocalMcpTaskRecord> = guard
      .values()
      .filter(|existing| {
        existing.kind == "session"
          && existing.account_uuid == target_acct
          && existing.request_node_id.as_deref() == Some(nid)
          && match target_sid {
            Some(sid) => existing.session_id.as_deref() == Some(sid),
            None => true,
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
        if !st.done || st.submitted == Some(true) || st.needs_verify {
          return Err(existing.clone());
        }
      }
    }
  }
  insert_and_evict_mcp_task_locked(&mut guard, rec, max_tasks);
  Ok(())
}

async fn apply_studio_outcome_to_isolated_state(
  app: &AppHandle,
  mgr: &Arc<SessionManager>,
  account_uuid: &str,
  state_arc: &Arc<tokio::sync::Mutex<IsolatedSessionTaskState>>,
  mirrored_states: &[Arc<tokio::sync::Mutex<IsolatedSessionTaskState>>],
  outcome: crate::protocol_muse::MuseStudioOutcome,
) {
  let mut notifies: Vec<Arc<Notify>> = Vec::with_capacity(1 + mirrored_states.len());
  let mut apply_to_all = |f: &dyn Fn(&mut IsolatedSessionTaskState)| {
    // helper placeholder replaced by explicit async loop below
    let _ = f;
  };
  let _ = &mut apply_to_all;
  match outcome {
    crate::protocol_muse::MuseStudioOutcome::Completed {
      session_id,
      request_node_id,
      text,
      media,
    } => {
      let cached = mgr.cache_studio_media_items_for_mcp(media).await;
      let has_delivered_video = cached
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
        st.session_id = Some(session_id.clone());
        st.request_node_id = request_node_id.clone();
        st.status = GroupReplyStatus::Done;
        st.done = true;
        st.content = text.clone();
        st.media = cached.clone();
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
    crate::protocol_muse::MuseStudioOutcome::SessionNotFound(msg) => {
      for target in std::iter::once(state_arc).chain(mirrored_states.iter()) {
        let mut st = target.lock().await;
        st.status = GroupReplyStatus::Error;
        st.done = true;
        st.error = Some(msg.clone());
        st.error_kind_override = Some("session_not_found");
        st.submitted = Some(false);
        st.needs_verify = false;
        st.activity.set_phase("error");
        notifies.push(Arc::clone(&st.notify));
      }
    }
    crate::protocol_muse::MuseStudioOutcome::NeedsAuth(msg) => {
      for target in std::iter::once(state_arc).chain(mirrored_states.iter()) {
        let mut st = target.lock().await;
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
    apply_studio_outcome_to_isolated_state(&app, &mgr, &account_uuid, &state_arc, &[], outcome)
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
        st.status = GroupReplyStatus::Error;
        st.done = true;
        st.error = Some("已手动停止".to_string());
        st.error_kind_override = Some("cancelled");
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
      Some(count_active_mcp_tasks_by_account(t).await)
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
    "diehao_list_proxy_pools" => Some(exec_list_proxy_pools(mgr, args).await),
    "diehao_create_session" => Some(exec_create_session(app, mgr, tasks, args, exclude_key).await),
    "diehao_list_sessions" => Some(exec_list_sessions(app, mgr, args).await),
    "diehao_delete_session" => Some(exec_delete_session(app, mgr, args).await),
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
  let wait_ms = args
    .get("wait_ms")
    .and_then(|v| v.as_u64())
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
  let limit = args
    .get("limit")
    .and_then(|v| v.as_u64())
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
  let max_bytes = args
    .get("max_bytes")
    .and_then(|v| v.as_u64())
    .unwrap_or(50 * 1024 * 1024)
    .clamp(1024, 200 * 1024 * 1024) as usize;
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
  let (local_path, resolved_mime, size_bytes, text_preview) = mgr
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
    "mime_type": resolved_mime,
    "size_bytes": size_bytes,
    "local_path": local_path,
    "text_preview": text_preview,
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
  let history_limit = args
    .get("history_limit")
    .and_then(|v| v.as_u64())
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
      "pending_approval": Value::Null,
      "error": "目标 Muse 账号未登录或缺少登录 Cookie",
      "error_kind": "auth_expired",
      "history_event_count": 0,
      "history_truncated": false,
    }));
  }
  let inspect_res = crate::protocol_muse::inspect_isolated_muse_session_turn(
    &ctx.account.uuid,
    ctx.proxy_url.as_ref(),
    &ctx.cookie_header,
    session_id,
    &request_node_id,
    history_limit,
    allow_thumbnail_fallback,
    200 * 1024 * 1024,
  )
  .await;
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
      text,
      media,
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
      let cached_media = if done && reply_status == GroupReplyStatus::Done {
        mgr.cache_studio_media_items_for_mcp(media).await
      } else {
        Vec::new()
      };
      let cached_attachments: Vec<crate::storage::GroupMediaAttachment> =
        cached_media.iter().map(|m| m.attachment.clone()).collect();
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
        "account": account_json,
        "found": true,
        "submitted": true,
        "done": done,
        "status": status_str,
        "content": text,
        "media": cached_media_items_to_mcp_json(app, &cached_media),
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
  let wait_secs = args
    .get("wait_timeout_secs")
    .and_then(|v| v.as_u64())
    .unwrap_or(90)
    .min(600);
  let task_id = format!("mcp_{}", uuid::Uuid::new_v4().simple());
  let state_arc = Arc::new(tokio::sync::Mutex::new(IsolatedSessionTaskState::new(
    Some(session_id.clone()),
    request_node_id.clone(),
    Some(true),
  )));
  let shared_activity = Arc::clone(&state_arc.lock().await.activity);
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
    let mut found_inflight: Option<LocalMcpTaskRecord> = None;
    for existing in guard.values() {
      if existing.kind == "session"
        && existing.account_uuid == ctx.account.uuid
        && existing.session_id.as_deref() == Some(session_id.as_str())
        && existing.request_node_id.as_deref() == Some(request_node_id.as_str())
      {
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
      for existing in guard.values_mut() {
        if existing.kind == "session"
          && existing.account_uuid == ctx.account.uuid
          && existing.session_id.as_deref() == Some(session_id.as_str())
          && existing.request_node_id.as_deref() == Some(request_node_id.as_str())
        {
          if let Some(ref st_arc) = existing.isolated_state {
            let mut st = st_arc.lock().await;
            if st.status == GroupReplyStatus::WaitingApproval {
              st.status = GroupReplyStatus::Sending;
              st.done = false;
              st.pending_approval = None;
              st.error = None;
              st.error_kind_override = None;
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
  session_id_arg: Option<String>,
  request_node_id_arg: Option<String>,
  attachments: Option<Vec<crate::protocol_client::DirectUploadAttachment>>,
  max_tasks: usize,
) -> Result<Value, String> {
  let ctx = mgr
    .resolve_muse_protocol_context_for_mcp(app, &target_uuid)
    .await?;
  if ctx.account.auth_state == AuthState::LoggedOut || ctx.cookie_header.trim().is_empty() {
    return Err("目标 Muse 账号未登录或缺少登录 Cookie，请先完成登录授权".to_string());
  }
  let effective_node_id =
    request_node_id_arg.unwrap_or_else(|| uuid::Uuid::new_v4().hyphenated().to_string());
  let auto_approve_policy = crate::protocol_muse::MuseAutoApprovePolicy::from_opt_str_and_bool(
    args.get("auto_approve_policy").and_then(|v| v.as_str()),
    args.get("auto_approve").and_then(|v| v.as_bool()),
    ctx.default_auto_approve,
  )?;
  let hard_timeout_secs = args
    .get("hard_timeout_secs")
    .and_then(|v| v.as_u64())
    .unwrap_or(480)
    .clamp(60, 1800);
  let allow_thumbnail_fallback = args
    .get("allow_thumbnail_fallback")
    .and_then(|v| v.as_bool())
    .unwrap_or(true);
  let task_id = format!("mcp_{}", uuid::Uuid::new_v4().simple());
  let state_arc = Arc::new(tokio::sync::Mutex::new(IsolatedSessionTaskState::new(
    session_id_arg.clone(),
    effective_node_id.clone(),
    None,
  )));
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
  if let Err(existing_rec) = try_reserve_isolated_session_task(tasks, rec.clone(), max_tasks).await
  {
    let existing_sid = match existing_rec.isolated_state {
      Some(ref st) => st.lock().await.session_id.clone(),
      None => existing_rec.session_id.clone(),
    };
    if tool_name == "diehao_start_task" {
      return Ok(json!({
        "task_id": existing_rec.task_id,
        "kind": "session",
        "status": "deduplicated",
        "deduplicated": true,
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
  let wait_ms = args
    .get("wait_ms")
    .and_then(|v| v.as_u64())
    .unwrap_or(0)
    .min(25_000);
  let mut clean_ids: Vec<String> = Vec::with_capacity(raw_ids.len());
  for item in raw_ids {
    let tid = item
      .as_str()
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .ok_or_else(|| "task_ids 中包含无效的任务 ID".to_string())?;
    clean_ids.push(tid.to_string());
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
          if st_arc.lock().await.session_id.is_none() {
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
      for (_, rec_opt) in &recs {
        if let Some(rec) = rec_opt {
          if let Some(ref st_arc) = rec.isolated_state {
            notifies.push(Arc::clone(&st_arc.lock().await.notify));
          } else {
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
    let mut sid_newly_resolved = false;
    for (idx, (tid, rec_opt)) in recs.iter().enumerate() {
      if let Some(rec) = rec_opt {
        let item = snapshot_task_result(app, mgr, rec).await;
        if item.get("done").and_then(|v| v.as_bool()).unwrap_or(false) {
          done_count += 1;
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
        results.push(json!({
          "task_id": tid,
          "found": false,
          "done": true,
          "status": "not_found",
          "error": format!("未找到任务「{tid}」"),
        }));
      }
    }

    let Some(dl) = deadline else {
      let total = results.len();
      return Ok(json!({
        "count": total,
        "done_count": done_count,
        "pending_count": total.saturating_sub(done_count),
        "tasks": results,
      }));
    };
    if done_count > 0 || sid_newly_resolved || tokio::time::Instant::now() >= dl {
      let total = results.len();
      return Ok(json!({
        "count": total,
        "done_count": done_count,
        "pending_count": total.saturating_sub(done_count),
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
    cancel_session_task(&rec).await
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
}
