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

struct PooledNoiseConn {
  conn: MuseNoiseConn,
  idle_since: Instant,
}

#[derive(Default)]
struct AccountWorkspaceTurnState {
  active_turns: usize,
  generation: u64,
}

static MUSE_UNARY_NOISE_POOL: OnceLock<Mutex<HashMap<String, Vec<PooledNoiseConn>>>> =
  OnceLock::new();
static MUSE_ACCOUNT_WORKSPACE_TURNS: OnceLock<Mutex<HashMap<String, AccountWorkspaceTurnState>>> =
  OnceLock::new();

const HEADLESS_MANUAL_WAITING_TTL: Duration = Duration::from_secs(1800);
const HEADLESS_MANUAL_WAITING_MAX_ENTRIES: usize = 2048;
const MUSE_UNARY_NOISE_POOL_MAX_TOTAL: usize = 128;
const MUSE_UNARY_NOISE_POOL_MAX_PER_KEY: usize = 2;
const MUSE_UNARY_NOISE_POOL_IDLE_TTL: Duration = Duration::from_secs(45);
const MUSE_UNARY_NOISE_POOL_MAX_AGE: Duration = Duration::from_secs(180);

pub(super) struct AccountWorkspaceTurnGuard {
  account_key: String,
  start_generation: u64,
  overlapped_at_enter: bool,
}

impl AccountWorkspaceTurnGuard {
  pub(super) fn enter(account_uuid: &str) -> Self {
    let key = account_uuid.trim().to_ascii_lowercase();
    let map = MUSE_ACCOUNT_WORKSPACE_TURNS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() > 512 {
      guard.retain(|_, st| st.active_turns > 0);
    }
    let st = guard.entry(key.clone()).or_default();
    st.active_turns = st.active_turns.saturating_add(1);
    st.generation = st.generation.wrapping_add(1);
    Self {
      account_key: key,
      start_generation: st.generation,
      overlapped_at_enter: st.active_turns > 1,
    }
  }

  /// True ONLY if zero other turns on this account overlapped with this turn so far.
  pub(super) fn was_exclusive(&self) -> bool {
    if self.overlapped_at_enter {
      return false;
    }
    let Some(map) = MUSE_ACCOUNT_WORKSPACE_TURNS.get() else {
      return false;
    };
    let guard = map.lock().unwrap_or_else(|e| e.into_inner());
    guard
      .get(&self.account_key)
      .is_some_and(|st| st.active_turns == 1 && st.generation == self.start_generation)
  }
}

impl Drop for AccountWorkspaceTurnGuard {
  fn drop(&mut self) {
    if let Some(map) = MUSE_ACCOUNT_WORKSPACE_TURNS.get() {
      let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
      if let Some(st) = guard.get_mut(&self.account_key) {
        st.active_turns = st.active_turns.saturating_sub(1);
        st.generation = st.generation.wrapping_add(1);
      }
    }
  }
}

fn unary_noise_pool_key(
  account_uuid: &str,
  cookie_header: &str,
  proxy_url: Option<&url::Url>,
) -> String {
  format!(
    "{}::{}",
    account_uuid.trim().to_ascii_lowercase(),
    muse_creds_cache_key(cookie_header, proxy_url)
  )
}

pub(crate) fn evict_unary_noise_pool_for_account(account_uuid: &str) {
  let Some(pool) = MUSE_UNARY_NOISE_POOL.get() else {
    return;
  };
  let Ok(mut guard) = pool.lock() else {
    return;
  };
  let clean = account_uuid.trim().to_ascii_lowercase();
  if clean.is_empty() {
    guard.clear();
  } else {
    let prefix = format!("{clean}::");
    guard.retain(|k, _| !k.starts_with(&prefix));
  }
}

pub(crate) fn evict_unary_noise_pool_for_proxy_url(local_url: &str) {
  let clean = local_url.trim();
  if clean.is_empty() {
    return;
  }
  let Some(pool) = MUSE_UNARY_NOISE_POOL.get() else {
    return;
  };
  let Ok(mut guard) = pool.lock() else {
    return;
  };
  for bucket in guard.values_mut() {
    bucket.retain(|e| e.conn.proxy_url_key != clean);
  }
  guard.retain(|_, b| !b.is_empty());
}

pub(super) fn evict_unary_noise_pool_for_creds_key(creds_key: &str) {
  let clean = creds_key.trim();
  if clean.is_empty() {
    return;
  }
  let Some(pool) = MUSE_UNARY_NOISE_POOL.get() else {
    return;
  };
  let Ok(mut guard) = pool.lock() else {
    return;
  };
  let suffix = format!("::{clean}");
  guard.retain(|k, _| !k.ends_with(&suffix));
}

fn take_pooled_unary_noise_conn(key: &str) -> Option<MuseNoiseConn> {
  let pool = MUSE_UNARY_NOISE_POOL.get()?;
  let mut guard = pool.lock().ok()?;
  let bucket = guard.get_mut(key)?;
  while let Some(entry) = bucket.pop() {
    if !entry.conn.poisoned
      && entry.idle_since.elapsed() < MUSE_UNARY_NOISE_POOL_IDLE_TTL
      && entry.conn.created_at.elapsed() < MUSE_UNARY_NOISE_POOL_MAX_AGE
    {
      if bucket.is_empty() {
        guard.remove(key);
      }
      return Some(entry.conn);
    }
  }
  guard.remove(key);
  None
}

pub(super) fn release_pooled_unary_noise_conn(key: &str, mut conn: MuseNoiseConn) {
  // Only pool pristine, unpoisoned, within-max-age unary connections.
  if conn.poisoned
    || conn.created_at.elapsed() >= MUSE_UNARY_NOISE_POOL_MAX_AGE
    || !conn.queued_sub_lines.is_empty()
    || !conn.stream_errors.is_empty()
    || !conn.assemblies.is_empty()
    || !conn.stream_line_bufs.is_empty()
  {
    return;
  }
  conn.ended_stream_ids.clear();
  let pool = MUSE_UNARY_NOISE_POOL.get_or_init(|| Mutex::new(HashMap::new()));
  let Ok(mut guard) = pool.lock() else {
    return;
  };
  for bucket in guard.values_mut() {
    bucket.retain(|e| {
      !e.conn.poisoned
        && e.idle_since.elapsed() < MUSE_UNARY_NOISE_POOL_IDLE_TTL
        && e.conn.created_at.elapsed() < MUSE_UNARY_NOISE_POOL_MAX_AGE
    });
  }
  guard.retain(|_, b| !b.is_empty());
  let mut total: usize = guard.values().map(Vec::len).sum();
  while total >= MUSE_UNARY_NOISE_POOL_MAX_TOTAL {
    let oldest_key = guard
      .iter()
      .filter_map(|(k, b)| b.first().map(|e| (k.clone(), e.idle_since)))
      .min_by_key(|(_, ts)| *ts)
      .map(|(k, _)| k);
    let Some(ok) = oldest_key else {
      break;
    };
    if let Some(b) = guard.get_mut(&ok) {
      if !b.is_empty() {
        b.remove(0);
        total = total.saturating_sub(1);
      }
      if b.is_empty() {
        guard.remove(&ok);
      }
    } else {
      break;
    }
  }
  let bucket = guard.entry(key.to_string()).or_default();
  if bucket.len() < MUSE_UNARY_NOISE_POOL_MAX_PER_KEY {
    bucket.push(PooledNoiseConn {
      conn,
      idle_since: Instant::now(),
    });
  }
}

pub(super) async fn acquire_unary_noise_conn(
  account_uuid: &str,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  client_timeout_secs: u64,
  prefer_pool: bool,
) -> ProtocolOutcome<(MuseNoiseConn, String, bool)> {
  let key = unary_noise_pool_key(account_uuid, cookie_header, proxy_url);
  if prefer_pool {
    if let Some(conn) = take_pooled_unary_noise_conn(&key) {
      return ProtocolOutcome::Ok((conn, key, true));
    }
  }
  let client = match build_protocol_http_client(proxy_url, client_timeout_secs) {
    Ok(c) => c,
    Err(e) => return ProtocolOutcome::FallbackWebView(e),
  };
  let noise_out = if account_uuid.trim().is_empty() {
    connect_muse_noise(&client, proxy_url, cookie_header).await
  } else {
    connect_muse_noise_for_account(&client, proxy_url, cookie_header, account_uuid).await
  };
  match noise_out {
    ProtocolOutcome::Ok(c) => ProtocolOutcome::Ok((c, key, false)),
    ProtocolOutcome::NeedsAuth(m) => ProtocolOutcome::NeedsAuth(m),
    ProtocolOutcome::FallbackWebView(m) => ProtocolOutcome::FallbackWebView(m),
    ProtocolOutcome::NeedsApproval {
      partial_text,
      thread_url,
      approval,
    } => ProtocolOutcome::NeedsApproval {
      partial_text,
      thread_url,
      approval,
    },
  }
}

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
  while g.len() >= HEADLESS_MANUAL_WAITING_MAX_ENTRIES && !g.contains_key(&key) {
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

fn strip_muse_workspace_prefixes(raw: &str) -> String {
  let normalized = raw.trim().replace('\\', "/");
  let mut s = normalized.as_str();
  if let Some(rest) = s.strip_prefix("sandbox://") {
    s = rest;
  }
  s = s.trim_start_matches('/');
  while let Some(rest) = s.strip_prefix("./") {
    s = rest.trim_start_matches('/');
  }
  for prefix in ["fs/raw/", "media/raw/", "home/hatch/"] {
    if let Some(rest) = s.strip_prefix(prefix) {
      s = rest.trim_start_matches('/');
    }
  }
  s.to_string()
}

fn has_forbidden_workspace_path_chars(stripped: &str) -> bool {
  let bytes = stripped.as_bytes();
  let is_win_drive = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
  if is_win_drive || stripped.contains("://") || stripped.starts_with('~') {
    return true;
  }
  let low = stripped.to_ascii_lowercase();
  low.contains("%2e") || low.contains("%2f") || low.contains("%5c") || low.contains("%00")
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
  let stripped = strip_muse_workspace_prefixes(trimmed);
  if has_forbidden_workspace_path_chars(&stripped) {
    return Err("remote_path 包含不允许的协议、盘符或编码路径穿越字符".to_string());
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

pub(crate) fn sanitize_muse_workspace_dir_path(raw: Option<&str>) -> Result<String, String> {
  let trimmed = raw.map(str::trim).unwrap_or("");
  if trimmed.is_empty() {
    return Ok("workspace".to_string());
  }
  if trimmed.len() > 512 {
    return Err("path 路径过长（上限 512 字符）".to_string());
  }
  if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
    return Err("path 包含非法控制字符".to_string());
  }
  let stripped = strip_muse_workspace_prefixes(trimmed);
  if has_forbidden_workspace_path_chars(&stripped) {
    return Err("path 包含不允许的协议、盘符或编码路径穿越字符".to_string());
  }
  let mut segs: Vec<&str> = Vec::new();
  for seg in stripped.split('/') {
    if seg.is_empty() {
      continue;
    }
    if seg == "." || seg == ".." {
      return Err("path 禁止路径穿越（. / ..）".to_string());
    }
    segs.push(seg);
  }
  if segs.is_empty() {
    return Ok("workspace".to_string());
  }
  if segs[0] != "workspace" {
    return Err("path 必须位于 workspace/ 目录内（例如 workspace 或 workspace/out）".to_string());
  }
  Ok(segs.join("/"))
}

#[derive(Debug, Clone, serde::Serialize)]
pub(crate) struct MuseWorkspaceEntry {
  pub path: String,
  pub name: String,
  pub is_dir: bool,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub size_bytes: Option<u64>,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub modified_at_ms: Option<u64>,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub modified_at_raw: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub(crate) struct MuseWorkspaceListResult {
  pub root_path: String,
  pub count: usize,
  pub truncated: bool,
  pub entries: Vec<MuseWorkspaceEntry>,
}

fn is_ignored_workspace_noise_dir(name: &str) -> bool {
  matches!(
    name,
    ".git"
      | "node_modules"
      | "__pycache__"
      | ".venv"
      | "venv"
      | ".cache"
      | ".npm"
      | ".cargo"
      | ".content-migrations"
      | ".self_improvement_cleanup"
  )
}

fn is_muse_internal_state_path(path: &str, name: &str, is_dir: bool) -> bool {
  let low_path = path.to_ascii_lowercase();
  if low_path == "workspace/user/files" || low_path.starts_with("workspace/user/files/") {
    return true;
  }
  if name.starts_with('.') {
    return true;
  }
  const INTERNAL_ROOTS: &[&str] = &[
    "workspace/agents",
    "workspace/cron.d",
    "workspace/custom-connectors",
    "workspace/custom-skills",
    "workspace/feed",
    "workspace/goals",
    "workspace/memory",
    "workspace/scheduler",
    "workspace/self_improvement",
    "workspace/skills",
    "workspace/space-versions",
    "workspace/space_data",
    "workspace/spaces",
    "workspace/system",
    "workspace/system-cron.d",
    "workspace/ts-spaces",
    "workspace/user",
  ];
  let _ = is_dir;
  INTERNAL_ROOTS
    .iter()
    .any(|root| low_path == *root || low_path.starts_with(&format!("{root}/")))
}

fn parse_fs_entry_mtime(ent: &Value) -> (Option<u64>, Option<String>) {
  for key in ["mtime_ms", "modified_at_ms", "mtimeMs", "modifiedAtMs"] {
    if let Some(ms) = ent.get(key).and_then(|v| v.as_u64()) {
      return (Some(ms), None);
    }
  }
  for key in ["mtime", "modified_at", "modifiedAt", "updated_at", "updatedAt", "mod_time"] {
    if let Some(val) = ent.get(key) {
      if let Some(n) = val.as_u64() {
        let ms = if n < 10_000_000_000 { n.saturating_mul(1000) } else { n };
        return (Some(ms), None);
      }
      if let Some(f) = val.as_f64().filter(|f| f.is_finite() && *f > 0.0) {
        let ms = if f < 10_000_000_000.0 {
          (f * 1000.0).round() as u64
        } else {
          f.round() as u64
        };
        return (Some(ms), None);
      }
      if let Some(s) = val.as_str().map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(n) = s.parse::<u64>() {
          let ms = if n < 10_000_000_000 { n.saturating_mul(1000) } else { n };
          return (Some(ms), Some(s.to_string()));
        }
        return (None, Some(s.to_string()));
      }
    }
  }
  (None, None)
}

fn parse_muse_fs_list_entries(dir_path: &str, val: &Value) -> Vec<MuseWorkspaceEntry> {
  let root = val
    .get("result")
    .or_else(|| val.get("data"))
    .unwrap_or(val);
  let Some(arr) = root
    .as_array()
    .or_else(|| root.get("entries").and_then(|v| v.as_array()))
    .or_else(|| root.get("items").and_then(|v| v.as_array()))
    .or_else(|| root.get("files").and_then(|v| v.as_array()))
    .or_else(|| {
      root
        .get("data")
        .and_then(|d| d.get("entries").or_else(|| d.get("items")).or_else(|| d.get("files")))
        .and_then(|v| v.as_array())
    })
  else {
    return Vec::new();
  };
  let mut out = Vec::with_capacity(arr.len());
  for ent in arr {
    let (raw_name, raw_path, is_dir, size_bytes, modified_at_ms, modified_at_raw) =
      if let Some(s) = ent.as_str() {
        let trimmed = s.trim();
        if trimmed.is_empty() {
          continue;
        }
        let is_d = trimmed.ends_with('/');
        let clean = trimmed.trim_end_matches('/');
        let name = clean.rsplit('/').next().unwrap_or(clean).to_string();
        let path_opt = clean.contains('/').then(|| clean.to_string());
        (name, path_opt, is_d, None, None, None)
      } else if ent.is_object() {
        let raw_p = ent
          .get("path")
          .or_else(|| ent.get("rel_path"))
          .or_else(|| ent.get("relative_path"))
          .and_then(|v| v.as_str())
          .map(str::trim)
          .filter(|s| !s.is_empty())
          .map(ToString::to_string);
        let raw_n = ent
          .get("name")
          .or_else(|| ent.get("filename"))
          .and_then(|v| v.as_str())
          .map(str::trim)
          .filter(|s| !s.is_empty())
          .map(ToString::to_string)
          .or_else(|| {
            raw_p
              .as_deref()
              .and_then(|p| p.trim_end_matches('/').rsplit('/').next())
              .filter(|s| !s.is_empty())
              .map(ToString::to_string)
          });
        let Some(name) = raw_n else {
          continue;
        };
        let type_low = ent
          .get("type")
          .or_else(|| ent.get("kind"))
          .or_else(|| ent.get("entry_type"))
          .and_then(|v| v.as_str())
          .map(|s| s.trim().to_ascii_lowercase())
          .unwrap_or_default();
        let is_d = ent
          .get("is_dir")
          .or_else(|| ent.get("isDir"))
          .or_else(|| ent.get("dir"))
          .and_then(|v| v.as_bool())
          .unwrap_or_else(|| {
            matches!(type_low.as_str(), "dir" | "directory" | "folder")
              || raw_p.as_deref().is_some_and(|p| p.ends_with('/'))
          });
        let size = ent
          .get("size")
          .or_else(|| ent.get("size_bytes"))
          .or_else(|| ent.get("sizeBytes"))
          .or_else(|| ent.get("bytes"))
          .and_then(|v| v.as_u64());
        let (mtime_ms, mtime_raw) = parse_fs_entry_mtime(ent);
        (name, raw_p, is_d, if is_d { None } else { size }, mtime_ms, mtime_raw)
      } else {
        continue;
      };

    let candidate_rel = match raw_path {
      Some(p) => {
        let stripped = strip_muse_workspace_prefixes(&p);
        if stripped.starts_with("workspace/") || stripped == "workspace" {
          stripped
        } else if let Some(dir_sub) = dir_path.strip_prefix("workspace/") {
          if !dir_sub.is_empty() && stripped.starts_with(&format!("{dir_sub}/")) {
            format!("workspace/{stripped}")
          } else {
            format!("{}/{}", dir_path.trim_end_matches('/'), stripped.trim_start_matches('/'))
          }
        } else {
          format!("{}/{}", dir_path.trim_end_matches('/'), stripped.trim_start_matches('/'))
        }
      }
      None => format!("{}/{}", dir_path.trim_end_matches('/'), raw_name.trim_start_matches('/')),
    };
    let clean_path = if is_dir {
      match sanitize_muse_workspace_dir_path(Some(&candidate_rel)) {
        Ok(p) if p != dir_path => p,
        _ => continue,
      }
    } else {
      match sanitize_muse_workspace_rel_path(&candidate_rel) {
        Ok(p) => p,
        Err(_) => continue,
      }
    };
    let clean_name = clean_path
      .rsplit('/')
      .next()
      .unwrap_or(&raw_name)
      .to_string();
    out.push(MuseWorkspaceEntry {
      path: clean_path,
      name: clean_name,
      is_dir,
      size_bytes,
      modified_at_ms,
      modified_at_raw,
    });
  }
  out
}

pub(super) async fn list_muse_workspace_entries_on_conn(
  conn: &mut MuseNoiseConn,
  root_dir: &str,
  recursive: bool,
  max_depth: usize,
  limit: usize,
  skip_user_uploads: bool,
  deadline: tokio::time::Instant,
) -> Result<MuseWorkspaceListResult, String> {
  let clamped_depth = max_depth.clamp(1, 4);
  let clamped_limit = limit.clamp(1, 500);
  let mut queue: VecDeque<(String, usize)> = VecDeque::new();
  let mut visited_dirs: HashSet<String> = HashSet::new();
  let mut seen_paths: HashSet<String> = HashSet::new();
  let mut entries: Vec<MuseWorkspaceEntry> = Vec::new();
  let mut truncated = false;
  queue.push_back((root_dir.to_string(), 1));
  visited_dirs.insert(root_dir.to_string());

  while let Some((dir, depth)) = queue.pop_front() {
    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
    if rem < Duration::from_millis(400) {
      truncated = true;
      break;
    }
    let req_timeout = rem.min(Duration::from_secs(8));
    let mut list_res: Option<Value> = None;
    let abs_dir = format!("/{dir}");
    for candidate_dir in [dir.as_str(), abs_dir.as_str()] {
      let body = serde_json::json!({ "path": candidate_dir }).to_string();
      match conn
        .unary_json(SERVICE_DAEMON, "POST", "/fs/list", body.as_bytes(), req_timeout)
        .await
      {
        Ok((st, _)) if st == 401 || st == 403 => {
          return Err("Muse 登录已过期".to_string());
        }
        Ok((st, val)) if (200..300).contains(&st) => {
          if let Err(detail) = unwrap_muse_api_result(&val) {
            if candidate_dir == dir.as_str() {
              continue;
            }
            if dir == root_dir {
              return Err(format!("列出工作区目录失败 ({root_dir}): {detail}"));
            }
            break;
          }
          list_res = Some(val);
          break;
        }
        Ok((404, _)) => {
          if candidate_dir == dir.as_str() {
            continue;
          }
          if dir == root_dir {
            return Err(format!(
              "远端工作区目录不存在 (workspace_file_not_found, HTTP 404): {root_dir}"
            ));
          }
          break;
        }
        Ok((st, val)) => {
          if candidate_dir == dir.as_str() {
            continue;
          }
          if dir == root_dir {
            let detail = format_muse_fs_error_detail(&val);
            return Err(if detail.is_empty() {
              format!("列出工作区目录失败 (HTTP {st}): {root_dir}")
            } else {
              format!("列出工作区目录失败 (HTTP {st}): {detail}")
            });
          }
          break;
        }
        Err(err) => {
          if dir == root_dir {
            return Err(format!("列出工作区目录连接失败: {err}"));
          }
          truncated = true;
          break;
        }
      }
    }
    let Some(val) = list_res else {
      continue;
    };
    let parsed = parse_muse_fs_list_entries(&dir, &val);
    for ent in parsed {
      if skip_user_uploads && is_muse_internal_state_path(&ent.path, &ent.name, ent.is_dir) {
        continue;
      }
      if ent.is_dir && is_ignored_workspace_noise_dir(&ent.name) {
        continue;
      }
      if !seen_paths.insert(ent.path.clone()) {
        continue;
      }
      if entries.len() >= clamped_limit {
        truncated = true;
        break;
      }
      let next_dir = ent.is_dir.then(|| ent.path.clone());
      entries.push(ent);
      if recursive && depth < clamped_depth {
        if let Some(sub) = next_dir {
          if visited_dirs.insert(sub.clone()) {
            queue.push_back((sub, depth + 1));
          }
        }
      }
    }
    if truncated {
      break;
    }
  }
  entries.sort_by(|a, b| a.path.cmp(&b.path));
  let count = entries.len();
  Ok(MuseWorkspaceListResult {
    root_path: root_dir.to_string(),
    count,
    truncated,
    entries,
  })
}

pub(crate) async fn list_isolated_muse_workspace_files(
  account_uuid: &str,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  raw_path: Option<&str>,
  recursive: bool,
  max_depth: usize,
  limit: usize,
  timeout_secs: Option<u64>,
) -> Result<MuseWorkspaceListResult, String> {
  if cookie_header.trim().is_empty() {
    return Err("缺少 Muse 登录 Cookie".to_string());
  }
  let root_dir = sanitize_muse_workspace_dir_path(raw_path)?;
  let budget_secs = timeout_secs.unwrap_or(20).clamp(5, 120);
  let deadline = tokio::time::Instant::now() + Duration::from_secs(budget_secs);
  for attempt in 0..2 {
    let rem_secs = deadline
      .saturating_duration_since(tokio::time::Instant::now())
      .as_secs()
      .max(5);
    let (mut conn, pool_key, reused) = match acquire_unary_noise_conn(
      account_uuid,
      proxy_url,
      cookie_header,
      rem_secs.min(25),
      attempt == 0,
    )
    .await
    {
      ProtocolOutcome::Ok(v) => v,
      ProtocolOutcome::NeedsAuth(m) | ProtocolOutcome::FallbackWebView(m) => return Err(m),
      ProtocolOutcome::NeedsApproval { .. } => {
        return Err("建立 Muse 连接前存在待审批请求".to_string());
      }
    };
    match list_muse_workspace_entries_on_conn(
      &mut conn,
      &root_dir,
      recursive,
      max_depth,
      limit,
      false,
      deadline,
    )
    .await
    {
      Ok(res) => {
        release_pooled_unary_noise_conn(&pool_key, conn);
        return Ok(res);
      }
      Err(err) => {
        if attempt == 0 && reused && err.contains("连接失败") {
          continue;
        }
        return Err(err);
      }
    }
  }
  Err(format!("列出工作区目录失败: {root_dir}"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct WorkspaceFileFingerprint {
  pub(super) size_bytes: Option<u64>,
  pub(super) modified_at_ms: Option<u64>,
  pub(super) modified_at_raw: Option<String>,
}

pub(super) async fn snapshot_muse_workspace_files_fast(
  conn: &mut MuseNoiseConn,
  budget: Duration,
) -> Option<HashMap<String, WorkspaceFileFingerprint>> {
  let deadline = tokio::time::Instant::now() + budget;
  let list = list_muse_workspace_entries_on_conn(
    conn,
    "workspace",
    true,
    3,
    300,
    true,
    deadline,
  )
  .await
  .ok()?;
  // Fail-closed: never diff against a truncated baseline or post-snapshot (avoids false-positive floods).
  if list.truncated {
    return None;
  }
  let mut out = HashMap::with_capacity(list.entries.len());
  for ent in list.entries {
    if ent.is_dir {
      continue;
    }
    out.insert(
      ent.path,
      WorkspaceFileFingerprint {
        size_bytes: ent.size_bytes,
        modified_at_ms: ent.modified_at_ms,
        modified_at_raw: ent.modified_at_raw,
      },
    );
  }
  Some(out)
}

pub(super) fn diff_muse_workspace_snapshots(
  before: &HashMap<String, WorkspaceFileFingerprint>,
  after: &HashMap<String, WorkspaceFileFingerprint>,
) -> Vec<String> {
  let mut changed = Vec::new();
  for (path, fp) in after {
    if is_muse_user_uploaded_path(path) {
      continue;
    }
    let is_new_or_changed = match before.get(path) {
      None => true,
      Some(prev) => prev != fp,
    };
    if is_new_or_changed {
      changed.push(path.clone());
    }
  }
  changed.sort();
  changed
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
  let mut last_err = String::new();
  for attempt in 0..2 {
    let (mut conn, pool_key, reused) = match acquire_unary_noise_conn(
      account_uuid,
      proxy_url,
      cookie_header,
      25,
      attempt == 0,
    )
    .await
    {
      ProtocolOutcome::Ok(v) => v,
      ProtocolOutcome::NeedsAuth(m) | ProtocolOutcome::FallbackWebView(m) => return Err(m),
      ProtocolOutcome::NeedsApproval { .. } => {
        return Err("建立 Muse 连接前存在待审批请求".to_string());
      }
    };
    let (st, list_val) = match conn
      .unary_json(SERVICE_DAEMON, "GET", "/api/session/list", &[], Duration::from_secs(12))
      .await
    {
      Ok(v) => v,
      Err(err) => {
        last_err = err;
        if attempt == 0 && reused {
          continue;
        }
        return Err(last_err);
      }
    };
    if st == 401 || st == 403 {
      return Err("Muse 登录已过期".to_string());
    }
    release_pooled_unary_noise_conn(&pool_key, conn);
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
    return Ok(serde_json::json!({
      "count": sessions.len(),
      "has_more": has_more,
      "sessions": sessions,
    }));
  }
  Err(last_err)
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
  for conn_attempt in 0..2 {
    let (mut conn, pool_key, reused) = match acquire_unary_noise_conn(
      account_uuid,
      proxy_url,
      cookie_header,
      25,
      conn_attempt == 0,
    )
    .await
    {
      ProtocolOutcome::Ok(v) => v,
      ProtocolOutcome::NeedsAuth(m) | ProtocolOutcome::FallbackWebView(m) => return Err(m),
      ProtocolOutcome::NeedsApproval { .. } => {
        return Err("建立 Muse 连接前存在待审批请求".to_string());
      }
    };
    let mut transport_err_on_reused = false;
    for (idx, (verb, path, body)) in attempts.iter().enumerate() {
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
              release_pooled_unary_noise_conn(&pool_key, conn);
              return Err(format!("指定 Muse 会话不存在或已删除 (session_not_found): {detail}"));
            }
            last_status = st;
            last_detail = detail;
            continue;
          }
          release_pooled_unary_noise_conn(&pool_key, conn);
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
            release_pooled_unary_noise_conn(&pool_key, conn);
            return Err(format!("指定 Muse 会话不存在或已删除 (session_not_found): {detail}"));
          }
          last_status = st;
          last_detail = detail;
        }
        Err(err) => {
          if conn_attempt == 0 && reused && idx == 0 && conn.last_err_pre_send {
            transport_err_on_reused = true;
            break;
          }
          return Err(format!("删除 Muse 会话连接失败: {err}"));
        }
      }
    }
    if transport_err_on_reused {
      continue;
    }
    release_pooled_unary_noise_conn(&pool_key, conn);
    break;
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
  timeout_secs: Option<u64>,
) -> Result<MuseWorkspaceFileResult, String> {
  if cookie_header.trim().is_empty() {
    return Err("缺少 Muse 登录 Cookie".to_string());
  }
  let rel = sanitize_muse_workspace_rel_path(raw_remote_path)?;
  let clamped_max = max_bytes.clamp(1024, MUSE_MAX_LOCAL_STREAM_BYTES as usize);
  let default_budget = if clamped_max > 50 * 1024 * 1024 { 120 } else { 45 };
  let total_budget = Duration::from_secs(timeout_secs.unwrap_or(default_budget).clamp(5, 300));
  let deadline = tokio::time::Instant::now() + total_budget;
  let encoded_rel = rel
    .split('/')
    .filter(|seg| !seg.is_empty())
    .map(percent_encode_path_segment)
    .collect::<Vec<_>>()
    .join("/");
  let raw_endpoint = format!("/fs/raw/{encoded_rel}");
  let mut last_err = String::new();

  for attempt in 0..2 {
    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
    if rem < Duration::from_secs(2) {
      return Err(if last_err.is_empty() {
        format!("读取远端工作区文件超时（超过 {}s 上限）: {rel}", total_budget.as_secs())
      } else {
        last_err
      });
    }
    let (mut conn, pool_key, reused) = match acquire_unary_noise_conn(
      account_uuid,
      proxy_url,
      cookie_header,
      rem.as_secs().clamp(8, 25),
      attempt == 0,
    )
    .await
    {
      ProtocolOutcome::Ok(v) => v,
      ProtocolOutcome::NeedsAuth(m) | ProtocolOutcome::FallbackWebView(m) => return Err(m),
      ProtocolOutcome::NeedsApproval { .. } => {
        return Err("建立 Muse 连接前存在待审批请求".to_string());
      }
    };
    let rem_after_conn = deadline.saturating_duration_since(tokio::time::Instant::now());
    if rem_after_conn < Duration::from_secs(2) {
      return Err(format!(
        "读取远端工作区文件超时（连接阶段耗尽 {}s 上限）: {rel}",
        total_budget.as_secs()
      ));
    }
    match conn
      .unary_raw_with_idle_timeout(
        SERVICE_DAEMON,
        "GET",
        &raw_endpoint,
        &[],
        rem_after_conn.min(Duration::from_secs(20)),
        rem_after_conn,
      )
      .await
    {
      Ok((st, _)) if st == 401 || st == 403 => return Err("Muse 登录已过期".to_string()),
      Ok((st, bytes)) if (200..300).contains(&st) => {
        release_pooled_unary_noise_conn(&pool_key, conn);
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
        break;
      }
      Ok((404, _)) => {
        release_pooled_unary_noise_conn(&pool_key, conn);
        return Err(format!(
          "远端工作区文件不存在 (workspace_file_not_found, HTTP 404): {rel}"
        ));
      }
      Ok((st, _)) => {
        last_err = format!("GET {raw_endpoint} 返回 HTTP {st}");
      }
      Err(err) => {
        last_err = format!("读取远端工作区文件失败: {err}");
        if attempt == 0 && reused {
          continue;
        }
        return Err(last_err);
      }
    }

    let abs_fs_path = format!("/{rel}");
    for candidate_path in [&abs_fs_path, &rel] {
      let rem_fb = deadline.saturating_duration_since(tokio::time::Instant::now());
      if rem_fb < Duration::from_secs(3) {
        break;
      }
      let read_body = serde_json::json!({ "path": candidate_path }).to_string();
      match conn
        .unary_raw_with_idle_timeout(
          SERVICE_DAEMON,
          "POST",
          "/fs/read",
          read_body.as_bytes(),
          rem_fb.min(Duration::from_secs(15)),
          rem_fb,
        )
        .await
      {
        Ok((st, _)) if st == 401 || st == 403 => return Err("Muse 登录已过期".to_string()),
        Ok((st, bytes)) if (200..300).contains(&st) => {
          if let Some((payload, mime)) = extract_muse_fs_read_envelope_bytes(bytes, clamped_max) {
            release_pooled_unary_noise_conn(&pool_key, conn);
            let name = rel.rsplit('/').next().unwrap_or("file").to_string();
            let mime_type = mime.or_else(|| infer_mime_from_ext(&name).map(ToString::to_string));
            return Ok(MuseWorkspaceFileResult {
              remote_path: rel.clone(),
              name,
              mime_type,
              bytes: payload,
            });
          }
          break;
        }
        Ok((404, _)) => {
          release_pooled_unary_noise_conn(&pool_key, conn);
          return Err(format!(
            "远端工作区文件不存在 (workspace_file_not_found, HTTP 404): {rel}"
          ));
        }
        Ok((st, _)) => {
          last_err = format!("POST /fs/read 返回 HTTP {st}");
        }
        Err(err) => {
          return Err(format!("读取远端工作区文件失败: {err}"));
        }
      }
    }
    release_pooled_unary_noise_conn(&pool_key, conn);
    break;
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
    is_latest_turn: bool,
    turn_completed_at_ms: Option<u64>,
    text: String,
    media: Vec<MuseStudioMediaItem>,
    widgets: Vec<Value>,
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
  if guard.len() > 512 {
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
  pub(super) turn_completed_at_ms: Option<u64>,
  pub(super) text: String,
  pub(super) cands: Vec<MuseMediaCandidate>,
  pub(super) raw_widgets: Vec<Value>,
  pub(super) history_event_count: usize,
  pub(super) history_truncated: bool,
}

fn parse_rfc3339_utc_to_ms(raw: &str) -> Option<u64> {
  // Lightweight zero-dep UTC ISO-8601/RFC3339 parser (YYYY-MM-DDTHH:MM:SS[.fff]Z or ±HH:MM).
  let s = raw.trim();
  if !s.is_ascii() {
    return None;
  }
  let b = s.as_bytes();
  if b.len() < 19
    || b[4] != b'-'
    || b[7] != b'-'
    || !matches!(b[10], b'T' | b't' | b' ')
    || b[13] != b':'
    || b[16] != b':'
  {
    return None;
  }
  let all_digits = |slice: &[u8]| !slice.is_empty() && slice.iter().all(|c| c.is_ascii_digit());
  if !all_digits(&b[0..4])
    || !all_digits(&b[5..7])
    || !all_digits(&b[8..10])
    || !all_digits(&b[11..13])
    || !all_digits(&b[14..16])
    || !all_digits(&b[17..19])
  {
    return None;
  }
  let year: i64 = s[0..4].parse().ok()?;
  let month: i64 = s[5..7].parse().ok()?;
  let day: i64 = s[8..10].parse().ok()?;
  let hour: i64 = s[11..13].parse().ok()?;
  let min: i64 = s[14..16].parse().ok()?;
  let sec: i64 = s[17..19].parse().ok()?;
  if !(1970..=2200).contains(&year)
    || !(1..=12).contains(&month)
    || !(0..=23).contains(&hour)
    || !(0..=59).contains(&min)
    || !(0..=60).contains(&sec)
  {
    return None;
  }
  let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
  let max_day = match month {
    1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
    4 | 6 | 9 | 11 => 30,
    2 => {
      if is_leap {
        29
      } else {
        28
      }
    }
    _ => return None,
  };
  if !(1..=max_day).contains(&day) {
    return None;
  }
  let mut rest = &s[19..];
  let mut millis: i64 = 0;
  if let Some(after_dot) = rest.strip_prefix('.') {
    let digits_len = after_dot.bytes().take_while(|c| c.is_ascii_digit()).count();
    if digits_len == 0 {
      return None;
    }
    let frac = &after_dot[..digits_len];
    let mut padded = [b'0'; 3];
    for (idx, ch) in frac.bytes().take(3).enumerate() {
      padded[idx] = ch;
    }
    millis = std::str::from_utf8(&padded).ok()?.parse().ok()?;
    rest = &after_dot[digits_len..];
  }
  let tz_offset_secs: i64 = if rest.is_empty() || rest.eq_ignore_ascii_case("z") {
    0
  } else if rest.len() == 6
    && (rest.starts_with('+') || rest.starts_with('-'))
    && rest.as_bytes()[3] == b':'
    && all_digits(&rest.as_bytes()[1..3])
    && all_digits(&rest.as_bytes()[4..6])
  {
    let sign = if rest.starts_with('-') { -1 } else { 1 };
    let oh: i64 = rest[1..3].parse().ok()?;
    let om: i64 = rest[4..6].parse().ok()?;
    if oh > 23 || om > 59 {
      return None;
    }
    sign * (oh * 3600 + om * 60)
  } else {
    return None;
  };
  // Howard Hinnant civil-from-days inverse (days since 1970-01-01).
  let y = year - if month <= 2 { 1 } else { 0 };
  let era = y.div_euclid(400);
  let yoe = y - era * 400;
  let mp = month + if month > 2 { -3 } else { 9 };
  let doy = (153 * mp + 2) / 5 + day - 1;
  let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  let days = era * 146097 + doe - 719468;
  let total_secs = days * 86_400 + hour * 3600 + min * 60 + sec - tz_offset_secs;
  if total_secs < 0 {
    return None;
  }
  Some((total_secs as u64).saturating_mul(1000).saturating_add(millis as u64))
}

fn normalize_epoch_to_ms(n: u64) -> Option<u64> {
  if n >= 10_000_000_000_000_000 {
    Some(n / 1_000_000)
  } else if n >= 10_000_000_000_000 {
    Some(n / 1_000)
  } else if n >= 1_000_000_000_000 {
    Some(n)
  } else if n >= 1_000_000_000 {
    Some(n.saturating_mul(1_000))
  } else {
    None
  }
}

fn extract_history_event_timestamp_ms(ev: &Value) -> Option<u64> {
  let payload = ev.get("payload").unwrap_or(ev);
  for container in [payload, ev] {
    for key in [
      "display_text_updated_at_ms",
      "occurred_at_ms",
      "updated_at_ms",
      "created_at_ms",
      "timestamp_ms",
      "ts_ms",
      "occurredAtMs",
      "updatedAtMs",
      "createdAtMs",
    ] {
      if let Some(ms) = container.get(key).and_then(Value::as_u64).and_then(normalize_epoch_to_ms) {
        return Some(ms);
      }
    }
    for key in ["updated_at", "created_at", "updatedAt", "createdAt", "timestamp", "ts"] {
      if let Some(v) = container.get(key) {
        if let Some(ms) = v.as_u64().and_then(normalize_epoch_to_ms) {
          return Some(ms);
        } else if let Some(s) = v.as_str() {
          if let Ok(n) = s.trim().parse::<u64>() {
            if let Some(ms) = normalize_epoch_to_ms(n) {
              return Some(ms);
            }
          } else if let Some(ms) = parse_rfc3339_utc_to_ms(s) {
            return Some(ms);
          }
        }
      }
    }
  }
  None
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
  let Some((user_entry, turn_entries, is_latest_turn)) =
    muse_history_turn_window_with_meta(hist_val, clean_nid)
  else {
    return StrictTurnAnalysis {
      found: false,
      is_latest_turn: false,
      still_in_progress: false,
      turn_completed_at_ms: None,
      text: String::new(),
      cands: Vec::new(),
      raw_widgets: Vec::new(),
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
  let turn_completed_at_ms = turn_entries
    .iter()
    .chain(std::iter::once(&user_entry))
    .filter_map(|ev| extract_history_event_timestamp_ms(ev))
    .max();
  let mut raw_widgets = Vec::new();
  let (raw_text, cands) = collect_studio_candidates_and_text_from_entries(turn_entries.clone());
  collect_turn_scoped_raw_widgets(hist_val, &turn_entries, &raw_text, &mut raw_widgets);
  let text = strip_muse_sandbox_markdown_placeholders(&raw_text);
  let still_in_progress = is_latest_turn
    && (last_asst_in_progress
      || (text.trim().is_empty() && cands.is_empty() && raw_widgets.is_empty()));
  StrictTurnAnalysis {
    found: true,
    is_latest_turn,
    still_in_progress,
    turn_completed_at_ms,
    text,
    cands,
    raw_widgets,
    history_event_count,
    history_truncated,
  }
}

#[allow(dead_code)]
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
  inspect_isolated_muse_session_turn_with_options(
    account_uuid,
    proxy_url,
    cookie_header,
    session_id,
    request_node_id,
    history_limit,
    allow_thumbnail_fallback,
    max_media_bytes,
    false,
  )
  .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn inspect_isolated_muse_session_turn_with_options(
  account_uuid: &str,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  session_id: &str,
  request_node_id: &str,
  history_limit: usize,
  allow_thumbnail_fallback: bool,
  max_media_bytes: usize,
  skip_media_download: bool,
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
  let hist_path = muse_history_path_with_limit(Some(clean_sid), clamped_limit);
  let (mut conn, pool_key, hist_val) = {
    let mut attempt_out: Option<(MuseNoiseConn, String, Value)> = None;
    for attempt in 0..2 {
      let (mut conn, pool_key, reused) = match acquire_unary_noise_conn(
        account_uuid,
        proxy_url,
        cookie_header,
        25,
        attempt == 0,
      )
      .await
      {
        ProtocolOutcome::Ok(v) => v,
        ProtocolOutcome::NeedsAuth(m) => return MuseStrictTurnOutcome::NeedsAuth(m),
        ProtocolOutcome::FallbackWebView(m) => return MuseStrictTurnOutcome::TransportError(m),
        ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
      };
      match conn
        .unary_json(SERVICE_DAEMON, "GET", &hist_path, &[], Duration::from_secs(12))
        .await
      {
        Ok((st, _)) if st == 401 || st == 403 => {
          return MuseStrictTurnOutcome::NeedsAuth("Muse 登录已过期".to_string());
        }
        Ok((st, val)) if st == 404 => {
          release_pooled_unary_noise_conn(&pool_key, conn);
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
              release_pooled_unary_noise_conn(&pool_key, conn);
              return MuseStrictTurnOutcome::SessionNotFound {
                session_id: clean_sid.to_string(),
                request_node_id: clean_nid.to_string(),
                reason: format!("指定 Muse 会话不存在或已失效: {detail}"),
              };
            }
          }
          attempt_out = Some((conn, pool_key, val));
          break;
        }
        Ok((st, val)) => {
          release_pooled_unary_noise_conn(&pool_key, conn);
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
          if attempt == 0 && reused {
            continue;
          }
          return MuseStrictTurnOutcome::TransportError(format!("查询 Muse 会话历史失败: {e}"));
        }
      }
    }
    match attempt_out {
      Some(v) => v,
      None => {
        return MuseStrictTurnOutcome::TransportError("查询 Muse 会话历史失败".to_string());
      }
    }
  };

  // Strict node lookup: NEVER fall back to latest_turn when request_node_id is absent.
  let analysis = analyze_strict_muse_history_turn(&hist_val, clean_nid, clamped_limit);
  if !analysis.found {
    if analysis.history_event_count == 0 {
      match verify_muse_session_exists_in_list(&mut conn, clean_sid).await {
        Ok(Some(false)) => {
          release_pooled_unary_noise_conn(&pool_key, conn);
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
    release_pooled_unary_noise_conn(&pool_key, conn);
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
      release_pooled_unary_noise_conn(&pool_key, conn);
      return MuseStrictTurnOutcome::Found {
        status: MuseStrictTurnStatus::WaitingApproval,
        session_id: clean_sid.to_string(),
        request_node_id: clean_nid.to_string(),
        is_latest_turn: true,
        turn_completed_at_ms: analysis.turn_completed_at_ms,
        text: analysis.text,
        media: Vec::new(),
        widgets: analysis.raw_widgets,
        pending_approval: Some(approval),
        history_event_count: analysis.history_event_count,
        history_truncated: analysis.history_truncated,
      };
    }
  }

  if analysis.still_in_progress {
    release_pooled_unary_noise_conn(&pool_key, conn);
    return MuseStrictTurnOutcome::Found {
      status: MuseStrictTurnStatus::InProgress,
      session_id: clean_sid.to_string(),
      request_node_id: clean_nid.to_string(),
      is_latest_turn: analysis.is_latest_turn,
      turn_completed_at_ms: analysis.turn_completed_at_ms,
      text: analysis.text,
      media: Vec::new(),
      widgets: analysis.raw_widgets,
      pending_approval: None,
      history_event_count: analysis.history_event_count,
      history_truncated: analysis.history_truncated,
    };
  }

  let media = if skip_media_download || analysis.cands.is_empty() {
    Vec::new()
  } else {
    collect_studio_media_items(
      &mut conn,
      Some(account_uuid),
      proxy_url,
      cookie_header,
      &analysis.cands,
      allow_thumbnail_fallback,
      max_media_bytes,
    )
    .await
  };
  release_pooled_unary_noise_conn(&pool_key, conn);

  MuseStrictTurnOutcome::Found {
    status: MuseStrictTurnStatus::Done,
    session_id: clean_sid.to_string(),
    request_node_id: clean_nid.to_string(),
    is_latest_turn: analysis.is_latest_turn,
    turn_completed_at_ms: analysis.turn_completed_at_ms,
    text: analysis.text,
    media,
    widgets: analysis.raw_widgets,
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

  #[test]
  fn workspace_path_sanitization_listing_and_diff_handle_native_filenames_safely() {
    // Legal Linux filenames with `:` (timestamps) and literal `%` are allowed inside workspace/.
    assert_eq!(
      sanitize_muse_workspace_rel_path("workspace/2027-01-01T12:00:00.log").unwrap(),
      "workspace/2027-01-01T12:00:00.log"
    );
    assert_eq!(
      sanitize_muse_workspace_rel_path("workspace/100%_report.csv").unwrap(),
      "workspace/100%_report.csv"
    );
    assert_eq!(
      sanitize_muse_workspace_rel_path("/fs/raw/workspace/sub/a.toml").unwrap(),
      "workspace/sub/a.toml"
    );
    assert_eq!(
      sanitize_muse_workspace_rel_path("./workspace/out.jsonl").unwrap(),
      "workspace/out.jsonl"
    );
    assert!(sanitize_muse_workspace_rel_path("http://evil.com/workspace/a.txt").is_err());
    assert!(sanitize_muse_workspace_rel_path("workspace/%2f..%2fetc/passwd").is_err());
    assert!(sanitize_muse_workspace_rel_path("workspace/%5c..%5csecret").is_err());

    assert_eq!(sanitize_muse_workspace_dir_path(None).unwrap(), "workspace");
    assert_eq!(sanitize_muse_workspace_dir_path(Some("workspace/sub/")).unwrap(), "workspace/sub");
    assert!(sanitize_muse_workspace_dir_path(Some("workspace/../etc")).is_err());

    let raw_list = serde_json::json!({
      "result": {
        "entries": [
          { "name": "config.toml", "is_dir": false, "size": 42, "mtime": 1767000000 },
          { "name": "sub", "type": "directory" },
          { "path": "../escape.txt", "is_dir": false, "size": 10 },
          "trace.jsonl"
        ]
      }
    });
    let parsed = parse_muse_fs_list_entries("workspace", &raw_list);
    assert_eq!(parsed.len(), 3);
    assert_eq!(parsed[0].path, "workspace/config.toml");
    assert_eq!(parsed[0].modified_at_ms, Some(1_767_000_000_000));
    assert!(parsed[1].is_dir);
    assert_eq!(parsed[1].path, "workspace/sub");
    assert_eq!(parsed[2].path, "workspace/trace.jsonl");

    // Listing a subdirectory where daemon returns paths relative to workspace/ must not double-prefix.
    let sub_list = serde_json::json!({
      "entries": [
        { "name": "a.toml", "path": "sub/a.toml", "is_dir": false, "size": 12 },
        { "name": "sub", "path": "sub", "is_dir": true }
      ]
    });
    let sub_parsed = parse_muse_fs_list_entries("workspace/sub", &sub_list);
    assert_eq!(sub_parsed.len(), 2);
    assert_eq!(sub_parsed[0].path, "workspace/sub/a.toml");
    assert_eq!(sub_parsed[1].path, "workspace/sub/sub");
    assert!(sub_parsed[1].is_dir);

    let mut before = HashMap::new();
    before.insert(
      "workspace/existing.json".to_string(),
      WorkspaceFileFingerprint {
        size_bytes: Some(10),
        modified_at_ms: Some(1000),
        modified_at_raw: None,
      },
    );
    let mut after = before.clone();
    after.insert(
      "workspace/existing.json".to_string(),
      WorkspaceFileFingerprint {
        size_bytes: Some(25),
        modified_at_ms: Some(2000),
        modified_at_raw: None,
      },
    );
    after.insert(
      "workspace/sub/new.customext".to_string(),
      WorkspaceFileFingerprint {
        size_bytes: Some(8),
        modified_at_ms: Some(2000),
        modified_at_raw: None,
      },
    );
    after.insert(
      "workspace/user/files/upload.png".to_string(),
      WorkspaceFileFingerprint {
        size_bytes: Some(100),
        modified_at_ms: Some(2000),
        modified_at_raw: None,
      },
    );
    let changed = diff_muse_workspace_snapshots(&before, &after);
    assert_eq!(
      changed,
      vec![
        "workspace/existing.json".to_string(),
        "workspace/sub/new.customext".to_string(),
      ]
    );

    // AccountWorkspaceTurnGuard detects any concurrent overlapping turn on the same account.
    let acct = format!("ws-turn-{}", Uuid::new_v4().simple());
    {
      let g1 = AccountWorkspaceTurnGuard::enter(&acct);
      assert!(g1.was_exclusive());
      {
        let g2 = AccountWorkspaceTurnGuard::enter(&acct);
        assert!(!g1.was_exclusive(), "overlap must disable workspace_diff for first turn");
        assert!(!g2.was_exclusive(), "overlap must disable workspace_diff for second turn");
      }
      // Even after g2 exits, g1 overlapped during its lifetime so was_exclusive must stay false.
      assert!(!g1.was_exclusive());
    }
    // Subsequent isolated turn after all prior turns finished is exclusive again.
    let g3 = AccountWorkspaceTurnGuard::enter(&acct);
    assert!(g3.was_exclusive());

    // Muse built-in VM platform directories are excluded from automatic workspace_diff snapshots,
    // while user-created directories (including workspace/your_files/) remain tracked.
    for internal in [
      ("workspace/agents", "agents", true),
      ("workspace/cron.d", "cron.d", true),
      ("workspace/custom-skills", "custom-skills", true),
      ("workspace/self_improvement", "self_improvement", true),
      ("workspace/spaces", "spaces", true),
      ("workspace/system", "system", true),
      ("workspace/user/files/ref.png", "ref.png", false),
      ("workspace/.self_improvement_cleanup", ".self_improvement_cleanup", false),
    ] {
      assert!(
        is_muse_internal_state_path(internal.0, internal.1, internal.2),
        "expected internal path skipped: {}",
        internal.0
      );
    }
    for user_path in [
      ("workspace/your_files/deliverable.png", "deliverable.png", false),
      ("workspace/project_alpha/config.toml", "config.toml", false),
      ("workspace/report.json", "report.json", false),
    ] {
      assert!(
        !is_muse_internal_state_path(user_path.0, user_path.1, user_path.2),
        "user artifact must NOT be skipped: {}",
        user_path.0
      );
    }

    // Timestamp parser hardening: never panics on non-ASCII UTF-8, validates leap years/tz, normalizes us/ns.
    assert!(parse_rfc3339_utc_to_ms("2026-01-01T00:00:00中文").is_none());
    assert!(parse_rfc3339_utc_to_ms("中文-01-01T00:00:00Z").is_none());
    assert!(parse_rfc3339_utc_to_ms("2026-02-29T00:00:00Z").is_none());
    assert!(parse_rfc3339_utc_to_ms("2024-02-29t00:00:00.5z").is_some());
    assert!(parse_rfc3339_utc_to_ms("2026-01-01T00:00:00+08:00junk").is_none());
    assert!(parse_rfc3339_utc_to_ms("2026-01-01T00:00:00+25:00").is_none());
    assert!(parse_rfc3339_utc_to_ms("2026-01-01T00:00:00.Z").is_none());
    assert_eq!(
      parse_rfc3339_utc_to_ms("1970-01-01T08:00:01.25+08:00"),
      Some(1_250)
    );
    assert_eq!(
      extract_history_event_timestamp_ms(&serde_json::json!({ "ts": 1_767_000_000_123_456u64 })),
      Some(1_767_000_000_123)
    );
    assert_eq!(
      extract_history_event_timestamp_ms(&serde_json::json!({ "ts": 1_767_000_000_123_456_789u64 })),
      Some(1_767_000_000_123)
    );
    // Real Muse /chat/history wire keys (`display_text_updated_at_ms` & `occurred_at_ms`).
    assert_eq!(
      extract_history_event_timestamp_ms(&serde_json::json!({
        "occurred_at_ms": 1_798_828_580_335u64,
        "payload": { "display_text_updated_at_ms": 1_798_828_580_752u64 }
      })),
      Some(1_798_828_580_752)
    );
    assert_eq!(
      extract_history_event_timestamp_ms(&serde_json::json!({ "occurred_at_ms": 1_798_828_580_335u64 })),
      Some(1_798_828_580_335)
    );
  }
}
