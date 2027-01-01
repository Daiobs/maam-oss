use super::*;
use std::sync::Weak;

static MUSE_ISOLATED_SESSION_LOCKS: OnceLock<Mutex<HashMap<String, Weak<tokio::sync::Mutex<()>>>>> =
  OnceLock::new();
static HEADLESS_MANUAL_APPROVAL_ACCOUNTS: OnceLock<Mutex<HashMap<String, usize>>> =
  OnceLock::new();
static HEADLESS_MANUAL_ACTIVE_SESSIONS: OnceLock<Mutex<HashMap<String, usize>>> =
  OnceLock::new();
static HEADLESS_MANUAL_WAITING_SESSIONS: OnceLock<Mutex<HashMap<String, Instant>>> =
  OnceLock::new();
static HEADLESS_MANUAL_WAITING_APPROVALS: OnceLock<Mutex<HashMap<String, Instant>>> =
  OnceLock::new();

const HEADLESS_MANUAL_WAITING_TTL: Duration = Duration::from_secs(1800);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MuseAutoApprovePolicy {
  Off,
  SafeOnce,
  SafeAlways,
}

impl MuseAutoApprovePolicy {
  pub(crate) fn from_opt_str_and_bool(
    policy_str: Option<&str>,
    auto_approve_bool: Option<bool>,
    default_auto_approve: bool,
  ) -> Result<Self, String> {
    if let Some(raw) = policy_str.map(str::trim).filter(|s| !s.is_empty()) {
      return match raw.to_ascii_lowercase().as_str() {
        "off" | "manual" | "none" | "false" => Ok(Self::Off),
        "safe_once" | "once" => Ok(Self::SafeOnce),
        "safe_always" | "always" => Ok(Self::SafeAlways),
        other => Err(format!(
          "不支持的 auto_approve_policy「{other}」（仅支持 off / safe_once / safe_always）"
        )),
      };
    }
    let enabled = auto_approve_bool.unwrap_or(default_auto_approve);
    if enabled {
      // Safe default: prevent automatic permanent VM-wide allow_always pollution unless explicitly requested.
      Ok(Self::SafeOnce)
    } else {
      Ok(Self::Off)
    }
  }
}

fn epoch_now_ms() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_millis() as u64)
    .unwrap_or(0)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MuseActivitySnapshot {
  pub phase: String,
  pub activity_code: Option<String>,
  pub active_subagents: u64,
  pub active_tool: Option<String>,
  pub last_event_at_ms: u64,
}

impl Default for MuseActivitySnapshot {
  fn default() -> Self {
    Self {
      phase: "queued".to_string(),
      activity_code: None,
      active_subagents: 0,
      active_tool: None,
      last_event_at_ms: epoch_now_ms(),
    }
  }
}

#[derive(Debug)]
pub(crate) struct MuseActivitySink {
  inner: Mutex<MuseActivitySnapshot>,
}

impl MuseActivitySink {
  pub(crate) fn new(initial_phase: &str) -> Self {
    Self {
      inner: Mutex::new(MuseActivitySnapshot {
        phase: initial_phase.to_string(),
        activity_code: None,
        active_subagents: 0,
        active_tool: None,
        last_event_at_ms: epoch_now_ms(),
      }),
    }
  }

  pub(crate) fn snapshot(&self) -> MuseActivitySnapshot {
    self
      .inner
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .clone()
  }

  pub(crate) fn set_phase(&self, phase: &str) {
    let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
    g.phase = phase.to_string();
    if matches!(phase, "done" | "error" | "waiting_approval") {
      g.active_tool = None;
      g.active_subagents = 0;
    }
    g.last_event_at_ms = epoch_now_ms();
  }

  pub(crate) fn update_stream_activity(
    &self,
    phase: &str,
    activity_code: Option<&str>,
    active_subagents: Option<u64>,
    active_tool: Option<Option<&str>>,
  ) {
    let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
    g.phase = phase.to_string();
    if let Some(code) = activity_code {
      let clean = code.trim();
      g.activity_code = (!clean.is_empty()).then(|| clean.to_string());
    }
    if let Some(sub) = active_subagents {
      g.active_subagents = sub;
    }
    if let Some(tool_opt) = active_tool {
      g.active_tool = tool_opt
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    }
    g.last_event_at_ms = epoch_now_ms();
  }
}

pub(super) struct HeadlessManualApprovalAccountGuard {
  account_key: Option<String>,
}

impl HeadlessManualApprovalAccountGuard {
  pub(super) fn acquire(account_uuid: &str, enabled: bool) -> Self {
    let clean = account_uuid.trim().to_ascii_lowercase();
    if !enabled || clean.is_empty() {
      return Self { account_key: None };
    }
    let map = HEADLESS_MANUAL_APPROVAL_ACCOUNTS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut g = map.lock().unwrap_or_else(|e| e.into_inner());
    *g.entry(clean.clone()).or_insert(0) += 1;
    Self {
      account_key: Some(clean),
    }
  }
}

impl Drop for HeadlessManualApprovalAccountGuard {
  fn drop(&mut self) {
    let Some(ref key) = self.account_key else {
      return;
    };
    if let Some(map) = HEADLESS_MANUAL_APPROVAL_ACCOUNTS.get() {
      let mut g = map.lock().unwrap_or_else(|e| e.into_inner());
      if let Some(cnt) = g.get_mut(key) {
        if *cnt <= 1 {
          g.remove(key);
        } else {
          *cnt -= 1;
        }
      }
    }
  }
}

pub(super) struct HeadlessManualApprovalSessionGuard {
  session_id: Option<String>,
}

impl HeadlessManualApprovalSessionGuard {
  pub(super) fn acquire(session_id: &str, enabled: bool) -> Self {
    let clean = session_id.trim().to_string();
    if !enabled || clean.is_empty() {
      return Self { session_id: None };
    }
    let map = HEADLESS_MANUAL_ACTIVE_SESSIONS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut g = map.lock().unwrap_or_else(|e| e.into_inner());
    *g.entry(clean.clone()).or_insert(0) += 1;
    Self {
      session_id: Some(clean),
    }
  }
}

impl Drop for HeadlessManualApprovalSessionGuard {
  fn drop(&mut self) {
    let Some(ref sid) = self.session_id else {
      return;
    };
    if let Some(map) = HEADLESS_MANUAL_ACTIVE_SESSIONS.get() {
      let mut g = map.lock().unwrap_or_else(|e| e.into_inner());
      if let Some(cnt) = g.get_mut(sid) {
        if *cnt <= 1 {
          g.remove(sid);
        } else {
          *cnt -= 1;
        }
      }
    }
  }
}

pub(crate) fn has_active_headless_manual_approval_for_account(account_uuid: &str) -> bool {
  let clean = account_uuid.trim().to_ascii_lowercase();
  if clean.is_empty() {
    return false;
  }
  HEADLESS_MANUAL_APPROVAL_ACCOUNTS
    .get()
    .and_then(|map| map.lock().ok())
    .and_then(|g| g.get(&clean).copied())
    .is_some_and(|cnt| cnt > 0)
}

fn insert_bounded_waiting_map(map: &Mutex<HashMap<String, Instant>>, key: String, now: Instant) {
  let mut g = map.lock().unwrap_or_else(|e| e.into_inner());
  g.retain(|_, ts| ts.elapsed() < HEADLESS_MANUAL_WAITING_TTL);
  while g.len() >= 512 && !g.contains_key(&key) {
    if let Some(oldest) = g.iter().min_by_key(|(_, ts)| **ts).map(|(k, _)| k.clone()) {
      g.remove(&oldest);
    } else {
      break;
    }
  }
  g.insert(key, now);
}

pub(crate) fn mark_headless_manual_waiting_approval(
  session_id: Option<&str>,
  approval_id: Option<&str>,
) {
  let now = Instant::now();
  if let Some(sid) = session_id.map(str::trim).filter(|s| !s.is_empty()) {
    let map = HEADLESS_MANUAL_WAITING_SESSIONS.get_or_init(|| Mutex::new(HashMap::new()));
    insert_bounded_waiting_map(map, sid.to_string(), now);
  }
  if let Some(aid) = approval_id.map(str::trim).filter(|s| !s.is_empty()) {
    let map = HEADLESS_MANUAL_WAITING_APPROVALS.get_or_init(|| Mutex::new(HashMap::new()));
    insert_bounded_waiting_map(map, aid.to_string(), now);
  }
}

pub(crate) fn clear_headless_manual_waiting_approval(
  session_id: Option<&str>,
  approval_id: Option<&str>,
) {
  if let Some(sid) = session_id.map(str::trim).filter(|s| !s.is_empty()) {
    if let Some(map) = HEADLESS_MANUAL_WAITING_SESSIONS.get() {
      if let Ok(mut g) = map.lock() {
        g.remove(sid);
      }
    }
  }
  if let Some(aid) = approval_id.map(str::trim).filter(|s| !s.is_empty()) {
    if let Some(map) = HEADLESS_MANUAL_WAITING_APPROVALS.get() {
      if let Ok(mut g) = map.lock() {
        g.remove(aid);
      }
    }
  }
}

fn is_session_manual_approval_protected(sid: &str) -> bool {
  if sid.is_empty() {
    return false;
  }
  if let Some(map) = HEADLESS_MANUAL_ACTIVE_SESSIONS.get() {
    if let Ok(g) = map.lock() {
      if g.get(sid).copied().unwrap_or(0) > 0 {
        return true;
      }
    }
  }
  if let Some(map) = HEADLESS_MANUAL_WAITING_SESSIONS.get() {
    if let Ok(mut g) = map.lock() {
      g.retain(|_, ts| ts.elapsed() < HEADLESS_MANUAL_WAITING_TTL);
      if g.contains_key(sid) {
        return true;
      }
    }
  }
  false
}

pub(super) fn is_headless_manual_approval_protected_for_sessions(
  approval_id: &str,
  session_ids: &[String],
  fallback_session_id: Option<&str>,
) -> bool {
  let aid = approval_id.trim();
  if !aid.is_empty() {
    if let Some(map) = HEADLESS_MANUAL_WAITING_APPROVALS.get() {
      if let Ok(mut g) = map.lock() {
        g.retain(|_, ts| ts.elapsed() < HEADLESS_MANUAL_WAITING_TTL);
        if g.contains_key(aid) {
          return true;
        }
      }
    }
  }
  for sid in session_ids {
    if is_session_manual_approval_protected(sid.trim()) {
      return true;
    }
  }
  if let Some(sid) = fallback_session_id.map(str::trim).filter(|s| !s.is_empty()) {
    if is_session_manual_approval_protected(sid) {
      return true;
    }
  }
  false
}

#[cfg(test)]
pub(super) fn is_headless_manual_approval_protected(
  approval_id: &str,
  session_id: Option<&str>,
) -> bool {
  is_headless_manual_approval_protected_for_sessions(approval_id, &[], session_id)
}

pub(crate) fn sanitize_muse_workspace_rel_path(raw: &str) -> Result<String, String> {
  let trimmed = raw.trim();
  if trimmed.is_empty() {
    return Err("缺少必填参数 remote_path".to_string());
  }
  if trimmed.len() > 512 {
    return Err("remote_path 路径过长（上限 512 字符）".to_string());
  }
  if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
    return Err("remote_path 包含非法控制字符".to_string());
  }
  let normalized = trimmed.replace('\\', "/");
  let stripped = normalized
    .strip_prefix("sandbox://")
    .unwrap_or(&normalized)
    .trim_start_matches('/');
  let stripped = stripped
    .strip_prefix("home/hatch/")
    .unwrap_or(stripped)
    .trim_start_matches('/');
  if stripped.contains(':') || stripped.contains('%') || stripped.starts_with('~') {
    return Err("remote_path 包含不允许的协议、盘符或编码转义字符".to_string());
  }
  let mut segs: Vec<&str> = Vec::new();
  for seg in stripped.split('/') {
    if seg.is_empty() {
      continue;
    }
    if seg == "." || seg == ".." {
      return Err("remote_path 禁止路径穿越（. / ..）".to_string());
    }
    segs.push(seg);
  }
  if segs.len() < 2 || segs[0] != "workspace" {
    return Err("remote_path 必须位于 workspace/ 目录内（例如 workspace/report.json）".to_string());
  }
  Ok(segs.join("/"))
}

#[derive(Debug, Clone)]
pub(crate) struct MuseWorkspaceFileResult {
  pub remote_path: String,
  pub name: String,
  pub mime_type: Option<String>,
  pub bytes: Vec<u8>,
}

pub(crate) async fn list_isolated_muse_sessions(
  account_uuid: &str,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  limit: usize,
  include_deleted: bool,
) -> Result<Value, String> {
  if cookie_header.trim().is_empty() {
    return Err("缺少 Muse 登录 Cookie".to_string());
  }
  let clamped = limit.clamp(1, 200);
  let client = build_protocol_http_client(proxy_url, 25)?;
  let mut conn =
    match connect_muse_noise_for_account(&client, proxy_url, cookie_header, account_uuid).await {
    ProtocolOutcome::Ok(c) => c,
    ProtocolOutcome::NeedsAuth(m) | ProtocolOutcome::FallbackWebView(m) => return Err(m),
    ProtocolOutcome::NeedsApproval { .. } => {
      return Err("建立 Muse 连接前存在待审批请求".to_string());
    }
  };
  let (st, list_val) = conn
    .unary_json(SERVICE_DAEMON, "GET", "/api/session/list", &[], Duration::from_secs(12))
    .await?;
  if st == 401 || st == 403 {
    return Err("Muse 登录已过期".to_string());
  }
  if !(200..300).contains(&st) {
    let detail = format_muse_fs_error_detail(&list_val);
    return Err(if detail.is_empty() {
      format!("拉取 Muse 会话列表失败 (HTTP {st})")
    } else {
      format!("拉取 Muse 会话列表失败 (HTTP {st}): {detail}")
    });
  }
  let root = unwrap_muse_api_result(&list_val)
    .map_err(|detail| format!("拉取 Muse 会话列表失败: {detail}"))?;
  let rows = root
    .get("sessions")
    .or_else(|| root.get("data").and_then(|d| d.get("sessions")))
    .and_then(|v| v.as_array())
    .or_else(|| root.as_array())
    .cloned()
    .unwrap_or_default();
  let mut sessions = Vec::new();
  for row in rows {
    let deleted = row.get("deleted").and_then(|v| v.as_bool()).unwrap_or(false);
    if deleted && !include_deleted {
      continue;
    }
    let Some(sid) = extract_muse_session_id(&row) else {
      continue;
    };
    let title = row
      .get("title")
      .or_else(|| row.get("name"))
      .and_then(|v| v.as_str())
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .map(ToString::to_string);
    let created_at = row.get("created_at").or_else(|| row.get("createdAt")).cloned();
    let updated_at = row.get("updated_at").or_else(|| row.get("updatedAt")).cloned();
    let lifecycle = row.get("lifecycle").and_then(|v| v.as_str()).map(ToString::to_string);
    let origin = row.get("origin").and_then(|v| v.as_str()).map(ToString::to_string);
    let status = row.get("status").and_then(|v| v.as_str()).map(ToString::to_string);
    sessions.push(serde_json::json!({
      "session_id": sid,
      "title": title,
      "created_at": created_at,
      "updated_at": updated_at,
      "lifecycle": lifecycle,
      "origin": origin,
      "status": status,
      "deleted": deleted,
    }));
    if sessions.len() >= clamped {
      break;
    }
  }
  let has_more = root
    .get("has_more")
    .or_else(|| root.get("hasMore"))
    .and_then(|v| v.as_bool())
    .unwrap_or(false);
  Ok(serde_json::json!({
    "count": sessions.len(),
    "has_more": has_more,
    "sessions": sessions,
  }))
}

fn validate_muse_session_id_path_safe(raw: &str) -> Result<String, String> {
  let clean = raw.trim();
  if clean.is_empty() {
    return Err("缺少必填参数 session_id".to_string());
  }
  if clean.len() > 128
    || clean == "."
    || clean == ".."
    || clean.contains('/')
    || clean.contains('\\')
    || clean.bytes().any(|b| b < 0x20 || b == 0x7f)
  {
    return Err("session_id 包含非法路径或控制字符".to_string());
  }
  Ok(clean.to_string())
}

pub(crate) async fn delete_isolated_muse_session(
  account_uuid: &str,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  session_id: &str,
) -> Result<Value, String> {
  if cookie_header.trim().is_empty() {
    return Err("缺少 Muse 登录 Cookie".to_string());
  }
  let clean_sid_owned = validate_muse_session_id_path_safe(session_id)?;
  let clean_sid = clean_sid_owned.as_str();
  let client = build_protocol_http_client(proxy_url, 25)?;
  let mut conn =
    match connect_muse_noise_for_account(&client, proxy_url, cookie_header, account_uuid).await {
    ProtocolOutcome::Ok(c) => c,
    ProtocolOutcome::NeedsAuth(m) | ProtocolOutcome::FallbackWebView(m) => return Err(m),
    ProtocolOutcome::NeedsApproval { .. } => {
      return Err("建立 Muse 连接前存在待审批请求".to_string());
    }
  };
  let body_simple = serde_json::json!({ "session_id": clean_sid }).to_string();
  let body_rpc = serde_json::json!({
    "method": "/api/session/delete",
    "params": { "session_id": clean_sid }
  })
  .to_string();
  let encoded_sid = percent_encode_path_segment(clean_sid);
  let delete_path = format!("/api/session/{encoded_sid}");
  let attempts: [(&str, &str, &[u8]); 3] = [
    ("POST", "/session/delete", body_simple.as_bytes()),
    ("POST", "/api/session/delete", body_rpc.as_bytes()),
    ("DELETE", delete_path.as_str(), &[]),
  ];
  let mut last_status = 0u64;
  let mut last_detail = String::new();
  for (verb, path, body) in attempts {
    match conn
      .unary_json(SERVICE_DAEMON, verb, path, body, Duration::from_secs(12))
      .await
    {
      Ok((st, _)) if st == 401 || st == 403 => {
        return Err("Muse 登录已过期".to_string());
      }
      Ok((st, val)) if (200..300).contains(&st) => {
        if let Err(detail) = unwrap_muse_api_result(&val) {
          if is_muse_session_not_found_error(&detail) {
            return Err(format!("指定 Muse 会话不存在或已删除 (session_not_found): {detail}"));
          }
          last_status = st;
          last_detail = detail;
          continue;
        }
        return Ok(serde_json::json!({
          "ok": true,
          "deleted": true,
          "session_id": clean_sid,
          "endpoint": path,
        }));
      }
      Ok((st, val)) => {
        let detail = format_muse_fs_error_detail(&val);
        if is_muse_session_not_found_error(&detail) {
          return Err(format!("指定 Muse 会话不存在或已删除 (session_not_found): {detail}"));
        }
        last_status = st;
        last_detail = detail;
      }
      Err(err) => {
        return Err(format!("删除 Muse 会话连接失败: {err}"));
      }
    }
  }
  Err(if last_detail.is_empty() {
    format!("Muse Daemon 暂不支持远端删除会话或返回 HTTP {last_status}")
  } else {
    format!("Muse Daemon 删除会话失败 (HTTP {last_status}): {last_detail}")
  })
}

pub(crate) async fn read_isolated_muse_workspace_file(
  account_uuid: &str,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  raw_remote_path: &str,
  max_bytes: usize,
) -> Result<MuseWorkspaceFileResult, String> {
  if cookie_header.trim().is_empty() {
    return Err("缺少 Muse 登录 Cookie".to_string());
  }
  let rel = sanitize_muse_workspace_rel_path(raw_remote_path)?;
  let clamped_max = max_bytes.clamp(1024, MUSE_MAX_LOCAL_STREAM_BYTES as usize);
  let client = build_protocol_http_client(proxy_url, 25)?;
  let mut conn =
    match connect_muse_noise_for_account(&client, proxy_url, cookie_header, account_uuid).await {
    ProtocolOutcome::Ok(c) => c,
    ProtocolOutcome::NeedsAuth(m) | ProtocolOutcome::FallbackWebView(m) => return Err(m),
    ProtocolOutcome::NeedsApproval { .. } => {
      return Err("建立 Muse 连接前存在待审批请求".to_string());
    }
  };
  let encoded_rel = rel
    .split('/')
    .filter(|seg| !seg.is_empty())
    .map(percent_encode_path_segment)
    .collect::<Vec<_>>()
    .join("/");
  let raw_endpoint = format!("/fs/raw/{encoded_rel}");
  let total_timeout = if clamped_max > 50 * 1024 * 1024 {
    Duration::from_secs(240)
  } else {
    Duration::from_secs(120)
  };
  let mut last_err: String;
  match conn
    .unary_raw_with_idle_timeout(
      SERVICE_DAEMON,
      "GET",
      &raw_endpoint,
      &[],
      Duration::from_secs(30),
      total_timeout,
    )
    .await
  {
    Ok((st, _)) if st == 401 || st == 403 => return Err("Muse 登录已过期".to_string()),
    Ok((st, bytes)) if (200..300).contains(&st) => {
      if bytes.len() > clamped_max {
        return Err(format!(
          "远端文件体积 ({} bytes) 超过上限 ({clamped_max} bytes)",
          bytes.len()
        ));
      }
      if let Some((payload, magic_mime)) = extract_muse_raw_file_bytes(bytes, clamped_max) {
        let name = rel.rsplit('/').next().unwrap_or("file").to_string();
        let mime_type = magic_mime.or_else(|| infer_mime_from_ext(&name).map(ToString::to_string));
        return Ok(MuseWorkspaceFileResult {
          remote_path: rel,
          name,
          mime_type,
          bytes: payload,
        });
      }
      last_err = format!("远端文件为空: {rel}");
    }
    Ok((404, _)) => return Err(format!("远端工作区文件不存在 (HTTP 404): {rel}")),
    Ok((st, _)) => {
      last_err = format!("GET {raw_endpoint} 返回 HTTP {st}");
    }
    Err(err) => return Err(format!("读取远端工作区文件失败: {err}")),
  }
  let abs_fs_path = format!("/{rel}");
  for candidate_path in [&abs_fs_path, &rel] {
    let read_body = serde_json::json!({ "path": candidate_path }).to_string();
    match conn
      .unary_raw_with_idle_timeout(
        SERVICE_DAEMON,
        "POST",
        "/fs/read",
        read_body.as_bytes(),
        Duration::from_secs(30),
        total_timeout,
      )
      .await
    {
      Ok((st, _)) if st == 401 || st == 403 => return Err("Muse 登录已过期".to_string()),
      Ok((st, bytes)) if (200..300).contains(&st) => {
        if let Some((payload, mime)) = extract_muse_fs_read_envelope_bytes(bytes, clamped_max) {
          let name = rel.rsplit('/').next().unwrap_or("file").to_string();
          let mime_type = mime.or_else(|| infer_mime_from_ext(&name).map(ToString::to_string));
          return Ok(MuseWorkspaceFileResult {
            remote_path: rel.clone(),
            name,
            mime_type,
            bytes: payload,
          });
        }
      }
      Ok((404, _)) => return Err(format!("远端工作区文件不存在 (HTTP 404): {rel}")),
      Ok((st, _)) => {
        last_err = format!("POST /fs/read 返回 HTTP {st}");
      }
      Err(err) => return Err(format!("读取远端工作区文件失败: {err}")),
    }
  }
  Err(if last_err.is_empty() {
    format!("读取远端工作区文件失败: {rel}")
  } else {
    last_err
  })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MuseStrictTurnStatus {
  InProgress,
  WaitingApproval,
  Done,
}

#[derive(Debug, Clone)]
pub(crate) enum MuseStrictTurnOutcome {
  Found {
    status: MuseStrictTurnStatus,
    session_id: String,
    request_node_id: String,
    text: String,
    media: Vec<MuseStudioMediaItem>,
    pending_approval: Option<DirectApprovalRequest>,
    history_event_count: usize,
    history_truncated: bool,
  },
  NotFound {
    session_id: String,
    request_node_id: String,
    history_event_count: usize,
    history_truncated: bool,
  },
  SessionNotFound {
    session_id: String,
    request_node_id: String,
    reason: String,
  },
  NeedsAuth(String),
  TransportError(String),
}

pub(super) fn muse_session_lock(
  account_uuid: &str,
  session_id: Option<&str>,
) -> Arc<tokio::sync::Mutex<()>> {
  let acct = account_uuid.trim().to_ascii_lowercase();
  let key = match session_id.map(str::trim).filter(|s| !s.is_empty()) {
    Some(sid) => format!("{acct}::sid::{sid}"),
    None => format!("{acct}::__new__"),
  };
  let map = MUSE_ISOLATED_SESSION_LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
  let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
  if guard.len() > 128 {
    guard.retain(|_, weak| weak.strong_count() > 0);
  }
  if let Some(existing) = guard.get(&key).and_then(|w| w.upgrade()) {
    return existing;
  }
  let created = Arc::new(tokio::sync::Mutex::new(()));
  guard.insert(key, Arc::downgrade(&created));
  created
}

pub(super) fn is_html_webpage_http_url(url: &str, mime_type: Option<&str>) -> bool {
  if mime_type
    .map(str::trim)
    .is_some_and(|m| m.to_ascii_lowercase().starts_with("text/html"))
  {
    return true;
  }
  let clean = url
    .trim()
    .split(['?', '#'])
    .next()
    .unwrap_or("")
    .trim_end_matches('/')
    .to_ascii_lowercase();
  clean.ends_with(".html") || clean.ends_with(".htm")
}

pub(super) fn muse_session_list_contains(list_val: &Value, target_sid: &str) -> Option<bool> {
  let clean_target = target_sid.trim();
  if clean_target.is_empty() {
    return Some(false);
  }
  let root = unwrap_muse_api_result(list_val).ok()?;
  let rows = root
    .get("sessions")
    .or_else(|| root.get("data").and_then(|d| d.get("sessions")))
    .and_then(|v| v.as_array())
    .or_else(|| root.as_array())?;
  let found_active = rows.iter().any(|row| {
    let is_deleted = row.get("deleted").and_then(|v| v.as_bool()) == Some(true);
    !is_deleted
      && extract_muse_session_id(row).is_some_and(|sid| sid.trim() == clean_target)
  });
  if found_active {
    return Some(true);
  }
  let has_more = root
    .get("has_more")
    .or_else(|| root.get("hasMore"))
    .and_then(|v| v.as_bool())
    == Some(true)
    || root
      .get("next_cursor")
      .or_else(|| root.get("nextCursor"))
      .and_then(|v| v.as_str())
      .is_some_and(|s| !s.trim().is_empty());
  if has_more {
    None
  } else {
    Some(false)
  }
}

pub(super) async fn verify_muse_session_exists_in_list(
  conn: &mut MuseNoiseConn,
  session_id: &str,
) -> Result<Option<bool>, String> {
  let (st, list_val) = conn
    .unary_json(SERVICE_DAEMON, "GET", "/api/session/list", &[], Duration::from_secs(10))
    .await?;
  if st == 401 || st == 403 {
    return Err("auth_expired".to_string());
  }
  if !(200..300).contains(&st) {
    return Ok(None);
  }
  Ok(muse_session_list_contains(&list_val, session_id))
}

pub(super) struct StrictTurnAnalysis {
  pub(super) found: bool,
  pub(super) is_latest_turn: bool,
  pub(super) still_in_progress: bool,
  pub(super) text: String,
  pub(super) cands: Vec<MuseMediaCandidate>,
  pub(super) history_event_count: usize,
  pub(super) history_truncated: bool,
}

pub(super) fn analyze_strict_muse_history_turn(
  hist_val: &Value,
  request_node_id: &str,
  history_limit: usize,
) -> StrictTurnAnalysis {
  let all_entries = muse_history_entries_sorted(hist_val);
  let history_event_count = all_entries.len();
  let history_truncated = history_event_count >= history_limit;
  let clean_nid = request_node_id.trim();
  let Some((_, turn_entries, is_latest_turn)) =
    muse_history_turn_window_with_meta(hist_val, clean_nid)
  else {
    return StrictTurnAnalysis {
      found: false,
      is_latest_turn: false,
      still_in_progress: false,
      text: String::new(),
      cands: Vec::new(),
      history_event_count,
      history_truncated,
    };
  };
  let last_asst_in_progress = is_latest_turn
    && turn_entries
      .iter()
      .rev()
      .find(|ev| {
        let payload = ev.get("payload").unwrap_or(ev);
        history_entry_role(ev) == "assistant" && !is_muse_subagent_event(ev, payload)
      })
      .is_some_and(|ev| {
        let payload = ev.get("payload").unwrap_or(ev);
        let status_low = payload
          .get("status")
          .or_else(|| ev.get("status"))
          .and_then(|v| v.as_str())
          .map(|s| s.trim().to_ascii_lowercase())
          .unwrap_or_default();
        matches!(
          status_low.as_str(),
          "streaming" | "pending" | "in_progress" | "running" | "generating"
        ) || muse_message_done_has_pending_work(payload)
      });
  let (raw_text, cands) = collect_studio_candidates_and_text_from_entries(turn_entries);
  let text = strip_muse_sandbox_markdown_placeholders(&raw_text);
  let still_in_progress =
    is_latest_turn && (last_asst_in_progress || (text.trim().is_empty() && cands.is_empty()));
  StrictTurnAnalysis {
    found: true,
    is_latest_turn,
    still_in_progress,
    text,
    cands,
    history_event_count,
    history_truncated,
  }
}

pub(crate) async fn inspect_isolated_muse_session_turn(
  account_uuid: &str,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  session_id: &str,
  request_node_id: &str,
  history_limit: usize,
  allow_thumbnail_fallback: bool,
  max_media_bytes: usize,
) -> MuseStrictTurnOutcome {
  if cookie_header.trim().is_empty() {
    return MuseStrictTurnOutcome::NeedsAuth("缺少 Muse 登录 Cookie".to_string());
  }
  let clean_sid = session_id.trim();
  let clean_nid = request_node_id.trim();
  if clean_sid.is_empty() || clean_nid.is_empty() {
    return MuseStrictTurnOutcome::TransportError(
      "缺少 session_id 或 request_node_id，无法核对远端回合".to_string(),
    );
  }
  let clamped_limit = history_limit.clamp(10, 200);
  let client = match build_protocol_http_client(proxy_url, 25) {
    Ok(c) => c,
    Err(e) => return MuseStrictTurnOutcome::TransportError(e),
  };
  let mut conn =
    match connect_muse_noise_for_account(&client, proxy_url, cookie_header, account_uuid).await {
    ProtocolOutcome::Ok(c) => c,
    ProtocolOutcome::NeedsAuth(m) => return MuseStrictTurnOutcome::NeedsAuth(m),
    ProtocolOutcome::FallbackWebView(m) => return MuseStrictTurnOutcome::TransportError(m),
    ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
  };

  let hist_path = muse_history_path_with_limit(Some(clean_sid), clamped_limit);
  let hist_val = match conn
    .unary_json(SERVICE_DAEMON, "GET", &hist_path, &[], Duration::from_secs(12))
    .await
  {
    Ok((st, _)) if st == 401 || st == 403 => {
      return MuseStrictTurnOutcome::NeedsAuth("Muse 登录已过期".to_string());
    }
    Ok((st, val)) if st == 404 => {
      let detail = format_muse_fs_error_detail(&val);
      return MuseStrictTurnOutcome::SessionNotFound {
        session_id: clean_sid.to_string(),
        request_node_id: clean_nid.to_string(),
        reason: if detail.is_empty() {
          format!("指定 Muse 会话不存在或不属于当前账号 (session_id={clean_sid}, HTTP 404)")
        } else {
          format!("指定 Muse 会话不存在或不属于当前账号 (HTTP 404): {detail}")
        },
      };
    }
    Ok((st, val)) if (200..300).contains(&st) => {
      if let Err(detail) = unwrap_muse_api_result(&val) {
        if is_muse_session_not_found_error(&detail) {
          return MuseStrictTurnOutcome::SessionNotFound {
            session_id: clean_sid.to_string(),
            request_node_id: clean_nid.to_string(),
            reason: format!("指定 Muse 会话不存在或已失效: {detail}"),
          };
        }
      }
      val
    }
    Ok((st, val)) => {
      let detail = format_muse_fs_error_detail(&val);
      let msg = format!("查询 Muse 会话历史返回 HTTP {st}: {detail}");
      if is_muse_session_not_found_error(&msg) {
        return MuseStrictTurnOutcome::SessionNotFound {
          session_id: clean_sid.to_string(),
          request_node_id: clean_nid.to_string(),
          reason: msg,
        };
      }
      return MuseStrictTurnOutcome::TransportError(msg);
    }
    Err(e) => {
      return MuseStrictTurnOutcome::TransportError(format!("查询 Muse 会话历史失败: {e}"));
    }
  };

  // Strict node lookup: NEVER fall back to latest_turn when request_node_id is absent.
  let analysis = analyze_strict_muse_history_turn(&hist_val, clean_nid, clamped_limit);
  if !analysis.found {
    if analysis.history_event_count == 0 {
      match verify_muse_session_exists_in_list(&mut conn, clean_sid).await {
        Ok(Some(false)) => {
          return MuseStrictTurnOutcome::SessionNotFound {
            session_id: clean_sid.to_string(),
            request_node_id: clean_nid.to_string(),
            reason: format!(
              "指定 Muse 会话不存在、已删除或不属于当前账号 (session_id={clean_sid})"
            ),
          };
        }
        Err(e) if e == "auth_expired" => {
          return MuseStrictTurnOutcome::NeedsAuth("Muse 登录已过期".to_string());
        }
        _ => {}
      }
    }
    return MuseStrictTurnOutcome::NotFound {
      session_id: clean_sid.to_string(),
      request_node_id: clean_nid.to_string(),
      history_event_count: analysis.history_event_count,
      history_truncated: analysis.history_truncated,
    };
  }

  if analysis.is_latest_turn {
    if let Some(approval) =
      fetch_matching_pending_approval_strict(&mut conn, &HashSet::new(), Some(clean_sid)).await
    {
      return MuseStrictTurnOutcome::Found {
        status: MuseStrictTurnStatus::WaitingApproval,
        session_id: clean_sid.to_string(),
        request_node_id: clean_nid.to_string(),
        text: analysis.text,
        media: Vec::new(),
        pending_approval: Some(approval),
        history_event_count: analysis.history_event_count,
        history_truncated: analysis.history_truncated,
      };
    }
  }

  if analysis.still_in_progress {
    return MuseStrictTurnOutcome::Found {
      status: MuseStrictTurnStatus::InProgress,
      session_id: clean_sid.to_string(),
      request_node_id: clean_nid.to_string(),
      text: analysis.text,
      media: Vec::new(),
      pending_approval: None,
      history_event_count: analysis.history_event_count,
      history_truncated: analysis.history_truncated,
    };
  }

  let media = if analysis.cands.is_empty() {
    Vec::new()
  } else {
    collect_studio_media_items(
      &mut conn,
      proxy_url,
      cookie_header,
      &analysis.cands,
      allow_thumbnail_fallback,
      max_media_bytes,
    )
    .await
  };

  MuseStrictTurnOutcome::Found {
    status: MuseStrictTurnStatus::Done,
    session_id: clean_sid.to_string(),
    request_node_id: clean_nid.to_string(),
    text: analysis.text,
    media,
    pending_approval: None,
    history_event_count: analysis.history_event_count,
    history_truncated: analysis.history_truncated,
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn strict_history_turn_never_falls_back_to_latest_turn_and_detects_in_progress() {
    let hist = serde_json::json!({
      "chat_events": [
        { "seq": 1, "event": "message.user", "payload": { "node_id": "turn-1", "content": "first" } },
        { "seq": 2, "event": "message.assistant", "payload": { "message_id": "a1", "status": "completed", "display_text": "reply-1" } },
        { "seq": 3, "event": "message.user", "payload": { "node_id": "turn-2", "content": "second" } },
        { "seq": 4, "event": "message.assistant", "payload": { "message_id": "a2", "status": "streaming", "display_text": "partial-2" } }
      ]
    });

    // Missing node_id MUST return found=false and NEVER fall back to turn-2 or turn-1.
    let missing = analyze_strict_muse_history_turn(&hist, "turn-missing", 60);
    assert!(!missing.found);
    assert!(missing.text.is_empty());
    assert_eq!(missing.history_event_count, 4);
    assert!(!missing.history_truncated);

    // Earlier turn-1 is completed and not the latest turn.
    let t1 = analyze_strict_muse_history_turn(&hist, "turn-1", 60);
    assert!(t1.found);
    assert!(!t1.is_latest_turn);
    assert!(!t1.still_in_progress);
    assert_eq!(t1.text, "reply-1");

    // Latest turn-2 with status=streaming is reported still_in_progress=true.
    let t2 = analyze_strict_muse_history_turn(&hist, "turn-2", 60);
    assert!(t2.found);
    assert!(t2.is_latest_turn);
    assert!(t2.still_in_progress);
    assert_eq!(t2.text, "partial-2");

    // Latest turn where user landed with zero assistant output yet is also still_in_progress=true.
    let landed_only = serde_json::json!({
      "chat_events": [
        { "seq": 1, "event": "message.user", "payload": { "node_id": "turn-pending", "content": "go" } }
      ]
    });
    let tp = analyze_strict_muse_history_turn(&landed_only, "turn-pending", 1);
    assert!(tp.found);
    assert!(tp.is_latest_turn);
    assert!(tp.still_in_progress);
    assert!(tp.history_truncated);

    assert_eq!(infer_mime_from_ext("sample_metrics.csv"), Some("text/csv"));
    assert_eq!(infer_mime_from_ext("notes.md"), Some("text/markdown"));
    assert_eq!(infer_mime_from_ext("data.json"), Some("application/json"));

    let sess_list = serde_json::json!({
      "ok": true,
      "result": {
        "sessions": [
          { "session_id": "sid-alive", "deleted": false },
          { "session_id": "sid-deleted", "deleted": true }
        ]
      }
    });
    assert_eq!(muse_session_list_contains(&sess_list, "sid-alive"), Some(true));
    assert_eq!(muse_session_list_contains(&sess_list, "sid-deleted"), Some(false));
    assert_eq!(muse_session_list_contains(&sess_list, "sid-foreign"), Some(false));
    let paginated = serde_json::json!({
      "ok": true,
      "result": { "sessions": [{ "session_id": "sid-1" }], "has_more": true }
    });
    assert_eq!(muse_session_list_contains(&paginated, "sid-other"), None);
  }

  #[test]
  fn html_webpage_url_filter_skips_external_html_only() {
    assert!(is_html_webpage_http_url("https://docs.example.org/guide/index.html", None));
    assert!(is_html_webpage_http_url("https://news.example.org/story.HTM?utm=1#top", None));
    assert!(is_html_webpage_http_url("https://example.org/article", Some("text/html; charset=utf-8")));
    assert!(!is_html_webpage_http_url("https://cdn.example.org/report.pdf", None));
    assert!(!is_html_webpage_http_url("https://cdn.example.org/data.csv?dl=1", Some("text/csv")));
    assert!(!is_html_webpage_http_url("https://cdn.example.org/img.png", Some("image/png")));
  }

  #[test]
  fn muse_session_lock_allows_concurrent_sessions_and_serializes_same_session() {
    let lock_a1 = muse_session_lock("acc-concurrent-test", Some("sid-alpha"));
    let lock_a2 = muse_session_lock("acc-concurrent-test", Some("sid-alpha"));
    let lock_b1 = muse_session_lock("acc-concurrent-test", Some("sid-beta"));

    // Same (account, session) returns the exact same Mutex -> serializes access.
    assert!(Arc::ptr_eq(&lock_a1, &lock_a2));
    // Different session_id on the SAME account returns a distinct Mutex -> true concurrency!
    assert!(!Arc::ptr_eq(&lock_a1, &lock_b1));

    let guard_a = lock_a1.try_lock().expect("first lock on sid-alpha succeeds");
    assert!(lock_a2.try_lock().is_err(), "same session must block concurrent acquisition");
    let guard_b = lock_b1
      .try_lock()
      .expect("distinct session on same account must acquire concurrently");
    drop(guard_a);
    drop(guard_b);
  }

  #[test]
  fn sanitize_muse_workspace_rel_path_enforces_strict_workspace_jail() {
    assert_eq!(
      sanitize_muse_workspace_rel_path("workspace/out/report.json").unwrap(),
      "workspace/out/report.json"
    );
    assert_eq!(
      sanitize_muse_workspace_rel_path("sandbox://workspace/data.csv").unwrap(),
      "workspace/data.csv"
    );
    assert_eq!(
      sanitize_muse_workspace_rel_path("/home/hatch/workspace/sub/a.py").unwrap(),
      "workspace/sub/a.py"
    );
    assert_eq!(
      sanitize_muse_workspace_rel_path("/workspace/notes.md").unwrap(),
      "workspace/notes.md"
    );
    assert_eq!(
      sanitize_muse_workspace_rel_path("workspace/report..v2.json").unwrap(),
      "workspace/report..v2.json"
    );
    assert!(validate_muse_session_id_path_safe("..").is_err());
    assert!(validate_muse_session_id_path_safe("sid/bad").is_err());
    assert!(validate_muse_session_id_path_safe("sid-ok_123").is_ok());
    for bad in [
      "",
      "   ",
      "workspace",
      "workspace/",
      "/etc/passwd",
      "etc/passwd",
      "workspace/../.ssh/id_rsa",
      "workspace/sub/../../etc/passwd",
      "sandbox://../secret.txt",
      "workspace/%2e%2e/secret",
      "C:\\Windows\\win.ini",
      "~/secret",
      "workspace/bad\0name.txt",
    ] {
      assert!(
        sanitize_muse_workspace_rel_path(bad).is_err(),
        "expected jail rejection for {bad:?}"
      );
    }
  }

  #[test]
  fn auto_approve_policy_and_headless_manual_guard_behave_safely() {
    assert_eq!(
      MuseAutoApprovePolicy::from_opt_str_and_bool(None, Some(false), true).unwrap(),
      MuseAutoApprovePolicy::Off
    );
    assert_eq!(
      MuseAutoApprovePolicy::from_opt_str_and_bool(None, Some(true), false).unwrap(),
      MuseAutoApprovePolicy::SafeOnce
    );
    assert_eq!(
      MuseAutoApprovePolicy::from_opt_str_and_bool(Some("safe_always"), Some(false), false).unwrap(),
      MuseAutoApprovePolicy::SafeAlways
    );
    assert_eq!(
      MuseAutoApprovePolicy::from_opt_str_and_bool(Some("off"), Some(true), true).unwrap(),
      MuseAutoApprovePolicy::Off
    );
    assert!(MuseAutoApprovePolicy::from_opt_str_and_bool(Some("bogus"), None, false).is_err());

    let acct = format!("acc-manual-guard-{}", Uuid::new_v4().simple());
    assert!(!has_active_headless_manual_approval_for_account(&acct));
    {
      let _g1 = HeadlessManualApprovalAccountGuard::acquire(&acct, true);
      let _g2 = HeadlessManualApprovalAccountGuard::acquire(&acct, true);
      assert!(has_active_headless_manual_approval_for_account(&acct));
      drop(_g1);
      assert!(has_active_headless_manual_approval_for_account(&acct));
    }
    assert!(!has_active_headless_manual_approval_for_account(&acct));

    let sid = format!("sid-manual-{}", Uuid::new_v4().simple());
    let aid = format!("aid-manual-{}", Uuid::new_v4().simple());
    mark_headless_manual_waiting_approval(Some(&sid), Some(&aid));
    assert!(is_headless_manual_approval_protected(&aid, None));
    assert!(is_headless_manual_approval_protected("other-aid", Some(&sid)));
    clear_headless_manual_waiting_approval(Some(&sid), Some(&aid));
    assert!(!is_headless_manual_approval_protected(&aid, Some(&sid)));
  }
}
