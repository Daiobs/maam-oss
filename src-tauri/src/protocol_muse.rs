use crate::protocol_client::{
  build_protocol_http_client, classify_media_kind, evict_protocol_http_client,
  fetch_media_as_data_url, format_reqwest_error, DirectUploadAttachment, ProtocolOutcome,
  ProtocolReply, SubmissionCheckpoint,
};
use crate::storage::{
  DirectApprovalOption, DirectApprovalRequest, GroupMediaAttachment, QuotaDetail,
};
use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use uuid::Uuid;

mod headless;
pub(crate) use headless::{
  clear_headless_manual_waiting_approval, delete_isolated_muse_session,
  evict_unary_noise_pool_for_account, evict_unary_noise_pool_for_proxy_url,
  has_active_headless_manual_approval_for_account, inspect_isolated_muse_session_turn_with_options,
  list_isolated_muse_sessions, list_isolated_muse_workspace_files,
  mark_headless_manual_waiting_approval, read_isolated_muse_workspace_file, MuseActivitySink,
  MuseAutoApprovePolicy, MuseStrictTurnOutcome, MuseStrictTurnStatus,
};

const MUSE_ORIGIN: &str = "https://muse.ai";
const DEFAULT_MUSE_NOISE_WS: &str = "wss://hatch.metaaivm.com/v1/noise";
const DEFAULT_MUSE_SUB_ACTION_ID: &str = "40e0249eeae158685b6a8d0c3b203f53dd4f2c7d63";
const NOISE_PATTERN: &str = "Noise_XX_25519_AESGCM_SHA256";
const MAX_NOISE_CHUNK: usize = 60_000;
const MUSE_FS_CHUNK_BYTES: usize = 262_144;
const MUSE_INLINE_SINGLE_IMAGE_MAX: usize = 2 * 1024 * 1024;
const MUSE_INLINE_TOTAL_IMAGE_MAX: usize = 3 * 1024 * 1024;
const MUSE_SINGLE_WRITE_FALLBACK_MAX: usize = 8 * 1024 * 1024;
#[cfg_attr(not(desktop), allow(dead_code))]
const MUSE_MAX_LOCAL_STREAM_BYTES: u64 = 200 * 1024 * 1024;
const CREDS_CACHE_TTL: Duration = Duration::from_secs(240);
const MUSE_SUB_ACTION_DISCOVERY_COOLDOWN: Duration = Duration::from_secs(300);
const MUSE_SUB_ACTION_DISCOVERY_ERROR_BACKOFF: Duration = Duration::from_secs(30);
const SERVICE_DAEMON: u64 = 0;
const SERVICE_SENTINEL: u64 = 1;
const MIN_ROTATED_HATCH_SESS_LEN: usize = 32;
const ROTATED_HATCH_SESS_TTL: Duration = Duration::from_secs(1800);
const ROTATED_HATCH_SESS_MAX_ENTRIES: usize = 256;
const MAX_MUSE_CREDS_CACHE_ENTRIES: usize = 256;
const MUSE_UPLOAD_DEDUP_TTL: Duration = Duration::from_secs(900);
const MAX_MUSE_UPLOAD_DEDUP_ENTRIES: usize = 2048;
#[cfg(desktop)]
const MAX_LOCAL_FILE_SHA256_CACHE_ENTRIES: usize = 512;

#[derive(Debug, Clone)]
struct MuseCredsCacheEntry {
  creds: MuseGatewayCreds,
  expires_at: Instant,
  last_used: Instant,
  account_tag: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RotatedHatchSess {
  pub value: String,
  pub domain: String,
  pub path: String,
  pub secure: bool,
  pub http_only: bool,
  pub same_site: Option<String>,
  pub max_age_secs: Option<i64>,
}

static MUSE_CREDS_CACHE: OnceLock<Mutex<HashMap<String, MuseCredsCacheEntry>>> = OnceLock::new();
static MUSE_CREDS_INFLIGHT_LOCKS: OnceLock<
  Mutex<HashMap<String, std::sync::Weak<tokio::sync::Mutex<()>>>>,
> = OnceLock::new();
static MUSE_UPLOAD_DEDUP_CACHE: OnceLock<Mutex<HashMap<(String, String, u64), (String, Instant)>>> =
  OnceLock::new();
#[cfg(desktop)]
static LOCAL_FILE_SHA256_CACHE: OnceLock<Mutex<HashMap<(String, u128, u64), (String, Instant)>>> =
  OnceLock::new();
static MUSE_ROTATED_HATCH_SESS: OnceLock<Mutex<HashMap<String, (RotatedHatchSess, Instant)>>> =
  OnceLock::new();
static MUSE_SUB_ACTION_ID: OnceLock<Mutex<Option<String>>> = OnceLock::new();
static MUSE_SUB_ACTION_DISCOVERY_LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
static MUSE_SUB_ACTION_LAST_DISCOVERY_AT: OnceLock<Mutex<Option<(Instant, bool)>>> =
  OnceLock::new();
static MUSE_SIDE_CHAT_CACHE: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();

fn hatch_sess_hash_key(value: &str) -> String {
  let digest = Sha256::digest(value.as_bytes());
  format!("{digest:x}")
}

pub(crate) fn extract_cookie_value_from_header(cookie_header: &str, target_name: &str) -> Option<String> {
  let mut found: Option<String> = None;
  for part in cookie_header.split(';') {
    let trimmed = part.trim();
    if let Some((k, v)) = trimmed.split_once('=') {
      if k.trim() == target_name {
        let val = v.trim().trim_matches('"').trim();
        if !val.is_empty() {
          found = Some(val.to_string());
        }
      }
    }
  }
  found
}

pub(crate) fn collect_cookie_values_from_header(cookie_header: &str, target_name: &str) -> Vec<String> {
  let mut vals = Vec::new();
  for part in cookie_header.split(';') {
    let trimmed = part.trim();
    if let Some((k, v)) = trimmed.split_once('=') {
      if k.trim() == target_name {
        let val = v.trim().trim_matches('"').trim();
        if !val.is_empty() {
          vals.push(val.to_string());
        }
      }
    }
  }
  vals
}

pub(crate) fn replace_cookie_in_header(cookie_header: &str, name: &str, new_value: &str) -> String {
  let mut out: Vec<String> = Vec::new();
  let mut replaced = false;
  for part in cookie_header.split(';') {
    let trimmed = part.trim();
    if trimmed.is_empty() {
      continue;
    }
    if let Some((k, _)) = trimmed.split_once('=') {
      if k.trim() == name {
        if !replaced {
          out.push(format!("{name}={new_value}"));
          replaced = true;
        }
        continue;
      }
    }
    out.push(trimmed.to_string());
  }
  if !replaced {
    out.push(format!("{name}={new_value}"));
  }
  out.join("; ")
}

fn days_from_civil_utc(year: i64, month: u32, day: u32) -> i64 {
  let y = year - if month <= 2 { 1 } else { 0 };
  let era = if y >= 0 { y } else { y - 399 } / 400;
  let yoe = (y - era * 400) as u64;
  let m = month as u64;
  let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + (day as u64) - 1;
  let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  era * 146_097 + (doe as i64) - 719_468
}

fn parse_http_cookie_expires_unix_secs(raw: &str) -> Option<i64> {
  let cleaned = raw.trim();
  let body = cleaned
    .split_once(',')
    .map(|(_, rest)| rest.trim())
    .unwrap_or(cleaned);
  let normalized = body.replace('-', " ");
  let parts: Vec<&str> = normalized.split_whitespace().collect();
  if parts.len() < 4 {
    return None;
  }
  let (day, month, year, time_str) = if parts[0].chars().all(|c| c.is_ascii_digit()) {
    // IMF-fixdate / RFC 850: "21 Oct 2015 07:28:00 GMT"
    let d: u32 = parts[0].parse().ok()?;
    let m = parse_http_month(parts[1])?;
    let mut y: i64 = parts[2].parse().ok()?;
    if y < 100 {
      y += if y >= 70 { 1900 } else { 2000 };
    }
    (d, m, y, parts[3])
  } else if let Some(m) = parse_http_month(parts[0]) {
    // asctime without weekday: "Nov 6 08:49:37 1994"
    let d: u32 = parts[1].parse().ok()?;
    let y: i64 = parts.get(3)?.parse().ok()?;
    (d, m, y, parts[2])
  } else if parts.len() >= 5 {
    // ANSI C asctime with weekday: "Sun Nov  6 08:49:37 1994"
    let m = parse_http_month(parts[1])?;
    let d: u32 = parts[2].parse().ok()?;
    let y: i64 = parts[4].parse().ok()?;
    (d, m, y, parts[3])
  } else {
    return None;
  };
  if !(1..=31).contains(&day) || !(1600..=9999).contains(&year) {
    return None;
  }
  let mut tparts = time_str.split(':');
  let hh: i64 = tparts.next()?.parse().ok()?;
  let mm: i64 = tparts.next()?.parse().ok()?;
  let ss: i64 = tparts.next()?.parse().ok()?;
  if !(0..=23).contains(&hh) || !(0..=59).contains(&mm) || !(0..=60).contains(&ss) {
    return None;
  }
  let days = days_from_civil_utc(year, month, day);
  Some(days * 86_400 + hh * 3_600 + mm * 60 + ss.min(59))
}

fn parse_http_month(raw: &str) -> Option<u32> {
  let prefix: String = raw.chars().take(3).collect::<String>().to_ascii_lowercase();
  match prefix.as_str() {
    "jan" => Some(1),
    "feb" => Some(2),
    "mar" => Some(3),
    "apr" => Some(4),
    "may" => Some(5),
    "jun" => Some(6),
    "jul" => Some(7),
    "aug" => Some(8),
    "sep" => Some(9),
    "oct" => Some(10),
    "nov" => Some(11),
    "dec" => Some(12),
    _ => None,
  }
}

pub(crate) fn extract_rotated_hatch_sess_at(
  headers: &reqwest::header::HeaderMap,
  sent_cookie_header: &str,
  now_unix_secs: i64,
) -> Option<RotatedHatchSess> {
  let old_vals = collect_cookie_values_from_header(sent_cookie_header, "hatch_sess");
  let mut candidate: Option<RotatedHatchSess> = None;

  for raw in headers.get_all(reqwest::header::SET_COOKIE) {
    let Ok(line) = raw.to_str() else {
      continue;
    };
    let mut segs = line.split(';');
    let Some(first) = segs.next() else {
      continue;
    };
    let Some((raw_name, raw_val)) = first.split_once('=') else {
      continue;
    };
    if raw_name.trim() != "hatch_sess" {
      continue;
    }
    let val = raw_val.trim().trim_matches('"').trim();
    if val.len() < MIN_ROTATED_HATCH_SESS_LEN
      || val.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b';')
    {
      continue;
    }

    let mut max_age_seen = false;
    let mut max_age_secs: Option<i64> = None;
    let mut expires_seen = false;
    let mut expires_secs: Option<i64> = None;
    let mut is_clearing = false;
    let mut domain: Option<String> = None;
    let mut path: Option<String> = None;
    let mut secure = false;
    let mut http_only = false;
    let mut same_site: Option<String> = None;

    for attr in segs {
      let a = attr.trim();
      if a.is_empty() {
        continue;
      }
      if a.eq_ignore_ascii_case("secure") {
        secure = true;
      } else if a.eq_ignore_ascii_case("httponly") {
        http_only = true;
      } else if let Some((k, v)) = a.split_once('=') {
        let k_low = k.trim().to_ascii_lowercase();
        let v_clean = v.trim();
        match k_low.as_str() {
          "max-age" => {
            if let Ok(secs) = v_clean.parse::<i64>() {
              max_age_seen = true;
              if secs <= 0 {
                is_clearing = true;
              } else {
                max_age_secs = Some(secs.clamp(60, 365 * 86_400));
              }
            }
          }
          "expires" => {
            expires_seen = true;
            if let Some(ts) = parse_http_cookie_expires_unix_secs(v_clean) {
              expires_secs = Some(ts);
            }
          }
          "domain" => {
            let d = v_clean.trim().to_ascii_lowercase();
            if !d.is_empty() {
              domain = Some(d);
            }
          }
          "path" => {
            if v_clean.starts_with('/') && !v_clean.bytes().any(|b| b <= 0x20 || b == b';') {
              path = Some(v_clean.to_string());
            }
          }
          "samesite" => {
            match v_clean.to_ascii_lowercase().as_str() {
              "lax" => same_site = Some("lax".to_string()),
              "strict" => same_site = Some("strict".to_string()),
              "none" => same_site = Some("none".to_string()),
              _ => {}
            }
          }
          _ => {}
        }
      }
    }

    if is_clearing {
      continue;
    }
    if !max_age_seen && expires_seen {
      // Fail-closed: if Expires= was present without Max-Age and failed to parse or is <= now, ignore header.
      let Some(exp) = expires_secs else {
        continue;
      };
      let delta = exp.saturating_sub(now_unix_secs);
      if delta <= 0 {
        continue;
      }
      max_age_secs = Some(delta.clamp(60, 365 * 86_400));
    }
    let normalized_domain = match domain.as_deref() {
      None => ".muse.ai".to_string(),
      Some(".muse.ai") | Some("muse.ai") => ".muse.ai".to_string(),
      Some(_) => continue,
    };

    candidate = Some(RotatedHatchSess {
      value: val.to_string(),
      domain: normalized_domain,
      path: path.unwrap_or_else(|| "/".to_string()),
      secure,
      http_only,
      same_site,
      max_age_secs,
    });
  }

  let cand = candidate?;
  if old_vals.iter().any(|old| old == &cand.value) {
    return None;
  }
  Some(cand)
}

pub(crate) fn extract_rotated_hatch_sess(
  headers: &reqwest::header::HeaderMap,
  sent_cookie_header: &str,
) -> Option<RotatedHatchSess> {
  let now_unix_secs = SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_secs() as i64)
    .unwrap_or(0);
  extract_rotated_hatch_sess_at(headers, sent_cookie_header, now_unix_secs)
}

fn store_rotated_hatch_sess_for_anchor(anchor_cookie_header: &str, rotated: RotatedHatchSess) {
  let Some(anchor_val) = extract_cookie_value_from_header(anchor_cookie_header, "hatch_sess") else {
    return;
  };
  if anchor_val == rotated.value {
    return;
  }
  let key = hatch_sess_hash_key(&anchor_val);
  let map = MUSE_ROTATED_HATCH_SESS.get_or_init(|| Mutex::new(HashMap::new()));
  if let Ok(mut guard) = map.lock() {
    let now = Instant::now();
    guard.retain(|_, (_, exp)| *exp > now);
    if guard.len() >= ROTATED_HATCH_SESS_MAX_ENTRIES {
      if let Some(oldest_k) = guard
        .iter()
        .min_by_key(|(_, (_, exp))| *exp)
        .map(|(k, _)| k.clone())
      {
        guard.remove(&oldest_k);
      }
    }
    guard.insert(key, (rotated, now + ROTATED_HATCH_SESS_TTL));
  }
}

pub(crate) fn record_rotated_hatch_sess_with_anchor(
  headers: &reqwest::header::HeaderMap,
  anchor_cookie_header: &str,
  sent_cookie_header: &str,
) -> Option<RotatedHatchSess> {
  let rotated = extract_rotated_hatch_sess(headers, sent_cookie_header)?;
  store_rotated_hatch_sess_for_anchor(anchor_cookie_header, rotated.clone());
  Some(rotated)
}

pub(crate) fn record_rotated_hatch_sess(
  headers: &reqwest::header::HeaderMap,
  sent_cookie_header: &str,
) -> Option<RotatedHatchSess> {
  record_rotated_hatch_sess_with_anchor(headers, sent_cookie_header, sent_cookie_header)
}

pub(crate) fn peek_rotated_hatch_sess(anchor_cookie_header: &str) -> Option<RotatedHatchSess> {
  let anchor_val = extract_cookie_value_from_header(anchor_cookie_header, "hatch_sess")?;
  let key = hatch_sess_hash_key(&anchor_val);
  let map = MUSE_ROTATED_HATCH_SESS.get()?;
  let mut guard = map.lock().ok()?;
  let now = Instant::now();
  if let Some((rot, exp)) = guard.get(&key) {
    if *exp > now {
      return Some(rot.clone());
    }
    guard.remove(&key);
  }
  None
}

pub(crate) fn take_rotated_hatch_sess(anchor_cookie_header: &str) -> Option<RotatedHatchSess> {
  let anchor_val = extract_cookie_value_from_header(anchor_cookie_header, "hatch_sess")?;
  let key = hatch_sess_hash_key(&anchor_val);
  let map = MUSE_ROTATED_HATCH_SESS.get()?;
  let mut guard = map.lock().ok()?;
  let now = Instant::now();
  let (rot, exp) = guard.remove(&key)?;
  (exp > now).then_some(rot)
}

#[cfg(test)]
fn should_attempt_sub_action_discovery(last_attempt: Option<Instant>, now: Instant) -> bool {
  match last_attempt {
    None => true,
    Some(prev) => now.saturating_duration_since(prev) >= MUSE_SUB_ACTION_DISCOVERY_COOLDOWN,
  }
}

fn should_attempt_sub_action_discovery_with_outcome(
  last: Option<(Instant, bool)>,
  now: Instant,
) -> bool {
  match last {
    None => true,
    Some((prev, was_transport_err)) => {
      let wait = if was_transport_err {
        MUSE_SUB_ACTION_DISCOVERY_ERROR_BACKOFF
      } else {
        MUSE_SUB_ACTION_DISCOVERY_COOLDOWN
      };
      now.saturating_duration_since(prev) >= wait
    }
  }
}

fn side_chat_cache() -> &'static Mutex<HashMap<String, String>> {
  MUSE_SIDE_CHAT_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn muse_history_path_with_limit(session_id: Option<&str>, limit: usize) -> String {
  let limit_str = limit.max(1).to_string();
  match session_id.map(str::trim).filter(|s| !s.is_empty()) {
    Some(sid) => {
      let encoded: String = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("limit", &limit_str)
        .append_pair("session_id", sid)
        .finish();
      format!("/chat/history?{encoded}")
    }
    None => format!("/chat/history?limit={limit_str}"),
  }
}

fn muse_history_path(session_id: Option<&str>) -> String {
  muse_history_path_with_limit(session_id, 15)
}

fn unwrap_muse_api_result(val: &Value) -> Result<&Value, String> {
  if val.get("ok").and_then(|v| v.as_bool()) == Some(false) {
    let err = format_muse_fs_error_detail(val);
    return Err(if err.is_empty() {
      "Muse API 返回 ok=false".to_string()
    } else {
      err
    });
  }
  Ok(val.get("result").unwrap_or(val))
}

fn extract_muse_session_id(val: &Value) -> Option<String> {
  let candidates = [
    Some(val),
    val.get("result"),
    val.get("data"),
    val.get("session"),
    val.get("result").and_then(|r| r.get("session")),
    val.get("result").and_then(|r| r.get("data")),
  ];
  for obj in candidates.into_iter().flatten() {
    if let Some(sid) = obj
      .get("session_id")
      .or_else(|| obj.get("id"))
      .and_then(|v| v.as_str())
      .map(str::trim)
      .filter(|s| !s.is_empty())
    {
      return Some(sid.to_string());
    }
  }
  None
}

async fn ensure_side_chat_session(
  conn: &mut MuseNoiseConn,
  account_uuid: &str,
  title: &str,
) -> Result<String, String> {
  let clean_uuid = account_uuid.trim().to_ascii_lowercase();
  let clean_title = title.trim();
  let cache_key = format!("{clean_uuid}::{clean_title}");
  if let Ok(map) = side_chat_cache().lock() {
    if let Some(sid) = map.get(&cache_key) {
      if !sid.is_empty() {
        return Ok(sid.clone());
      }
    }
  }

  if let Ok((st, list_val)) = conn
    .unary_json(SERVICE_DAEMON, "GET", "/api/session/list", &[], Duration::from_secs(12))
    .await
  {
    if (200..300).contains(&st) {
      if let Ok(root) = unwrap_muse_api_result(&list_val) {
        let rows = root
          .get("sessions")
          .or_else(|| root.get("data").and_then(|d| d.get("sessions")))
          .and_then(|v| v.as_array())
          .or_else(|| root.as_array());
        if let Some(items) = rows {
          if let Some(found) = items.iter().find(|row| {
            let is_archived = row.get("archived").and_then(|v| v.as_bool()) == Some(true);
            let is_deleted = row.get("deleted").and_then(|v| v.as_bool()) == Some(true);
            !is_archived
              && !is_deleted
              && row
                .get("title")
                .and_then(|v| v.as_str())
                .is_some_and(|t| t.trim() == clean_title)
          }) {
            if let Some(sid) = extract_muse_session_id(found) {
              if let Ok(mut map) = side_chat_cache().lock() {
                map.insert(cache_key, sid.clone());
              }
              return Ok(sid);
            }
          }
        }
      }
    }
  }

  let start_body = serde_json::json!({
    "method": "/api/session/start",
    "params": {
      "origin": "fresh",
      "lifecycle": "persistent"
    }
  })
  .to_string();
  let (st, start_val) = conn
    .unary_json(
      SERVICE_DAEMON,
      "POST",
      "/session/start",
      start_body.as_bytes(),
      Duration::from_secs(15),
    )
    .await?;
  if !(200..300).contains(&st) {
    let detail = format_muse_fs_error_detail(&start_val);
    return Err(if detail.is_empty() {
      format!("创建 Muse 旁聊会话失败 (HTTP {st})")
    } else {
      format!("创建 Muse 旁聊会话失败 (HTTP {st}): {detail}")
    });
  }
  let _ = unwrap_muse_api_result(&start_val)
    .map_err(|detail| format!("创建 Muse 旁聊会话失败: {detail}"))?;
  let sid = extract_muse_session_id(&start_val).ok_or_else(|| {
    let snippet: String = start_val.to_string().chars().take(200).collect();
    format!("Muse /session/start 未返回 session_id: {snippet}")
  })?;

  if !clean_title.is_empty() {
    let rename_body = serde_json::json!({
      "session_id": sid,
      "title": clean_title,
    })
    .to_string();
    let _ = conn
      .unary_json(
        SERVICE_DAEMON,
        "POST",
        "/session/rename",
        rename_body.as_bytes(),
        Duration::from_secs(8),
      )
      .await;
  }

  if let Ok(mut map) = side_chat_cache().lock() {
    map.insert(cache_key, sid.clone());
  }
  Ok(sid)
}

#[derive(Debug, Clone)]
pub struct MuseAccountStatus {
  pub quota_text: Option<String>,
  pub quota_percent: Option<u8>,
  pub quota_detail: Option<QuotaDetail>,
}

#[derive(Debug, Clone)]
pub struct MuseGatewayCreds {
  pub vm_id: String,
  pub gateway_url: String,
  pub auth_token: String,
  pub notary_token: Option<String>,
}

fn muse_creds_cache_key(cookie_header: &str, proxy_url: Option<&url::Url>) -> String {
  let mut hasher = Sha256::new();
  hasher.update(cookie_header.as_bytes());
  hasher.update(b"|");
  hasher.update(proxy_url.map(|u| u.as_str()).unwrap_or("").as_bytes());
  let digest = hasher.finalize();
  digest.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn resolve_noise_ws_url(gateway_url: &str) -> url::Url {
  let trimmed = gateway_url.trim();
  if !trimmed.is_empty() {
    let normalized = if trimmed.starts_with("wss://") || trimmed.starts_with("ws://") {
      trimmed.to_string()
    } else if let Some(rest) = trimmed.strip_prefix("https://") {
      format!("wss://{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
      format!("ws://{rest}")
    } else if trimmed.contains('.') {
      format!("wss://{trimmed}")
    } else {
      String::new()
    };
    if let Ok(mut parsed) = url::Url::parse(&normalized) {
      if let Some(host) = parsed.host_str() {
        let low = host.to_ascii_lowercase();
        let is_public_gateway = low == "hatch.metaaivm.com"
          || low.ends_with(".metaaivm.com")
          || low.ends_with(".muse.ai")
          || low.ends_with(".meta.ai");
        if is_public_gateway {
          let cur_path = parsed.path().trim_end_matches('/');
          if cur_path.is_empty() || !cur_path.ends_with("/v1/noise") {
            parsed.set_path("/v1/noise");
          }
          parsed.set_query(None);
          return parsed;
        }
      }
    }
  }
  url::Url::parse(DEFAULT_MUSE_NOISE_WS).unwrap()
}

fn muse_headers(cookie_header: &str) -> reqwest::header::HeaderMap {
  let mut h = reqwest::header::HeaderMap::new();
  if let Ok(v) = reqwest::header::HeaderValue::from_str(cookie_header) {
    h.insert(reqwest::header::COOKIE, v);
  }
  h.insert(
    reqwest::header::ORIGIN,
    reqwest::header::HeaderValue::from_static(MUSE_ORIGIN),
  );
  h.insert(
    reqwest::header::REFERER,
    reqwest::header::HeaderValue::from_static("https://muse.ai/"),
  );
  h.insert(
    reqwest::header::ACCEPT,
    reqwest::header::HeaderValue::from_static("application/json"),
  );
  h.insert(
    reqwest::header::HeaderName::from_static("sec-ch-ua"),
    reqwest::header::HeaderValue::from_static("\"Chromium\";v=\"136\", \"Google Chrome\";v=\"136\", \"Not.A/Brand\";v=\"99\""),
  );
  h.insert(
    reqwest::header::HeaderName::from_static("sec-ch-ua-mobile"),
    reqwest::header::HeaderValue::from_static("?0"),
  );
  h.insert(
    reqwest::header::HeaderName::from_static("sec-ch-ua-platform"),
    reqwest::header::HeaderValue::from_static("\"macOS\""),
  );
  h.insert(
    reqwest::header::HeaderName::from_static("sec-fetch-site"),
    reqwest::header::HeaderValue::from_static("same-origin"),
  );
  h.insert(
    reqwest::header::HeaderName::from_static("sec-fetch-mode"),
    reqwest::header::HeaderValue::from_static("cors"),
  );
  h.insert(
    reqwest::header::HeaderName::from_static("sec-fetch-dest"),
    reqwest::header::HeaderValue::from_static("empty"),
  );
  h
}

fn evaluate_auth_check_response(
  status: u16,
  resp_headers: &reqwest::header::HeaderMap,
  body_text: &str,
  cookie_header: &str,
) -> ProtocolOutcome<bool> {
  if status == 401 {
    return ProtocolOutcome::NeedsAuth("Muse 登录已过期".to_string());
  }
  if status == 403 {
    let trimmed = body_text.trim_start();
    let low = trimmed.to_ascii_lowercase();
    let looks_like_waf_html = trimmed.starts_with('<')
      || low.contains("<!doctype html")
      || low.contains("<html")
      || low.contains("just a moment")
      || low.contains("cloudflare")
      || low.contains("attention required");
    if looks_like_waf_html {
      return ProtocolOutcome::FallbackWebView("Muse 鉴权被风控拦截(403)，请检查代理节点".to_string());
    }
    return ProtocolOutcome::NeedsAuth("Muse 登录已过期".to_string());
  }
  if status >= 500 || status == 429 {
    return ProtocolOutcome::FallbackWebView(format!("Muse 鉴权服务暂不可用 (HTTP {status})"));
  }
  if let Ok(v) = serde_json::from_str::<Value>(body_text) {
    if (200..300).contains(&status) && v.get("ok").and_then(|b| b.as_bool()) == Some(true) {
      let _ = record_rotated_hatch_sess(resp_headers, cookie_header);
      return ProtocolOutcome::Ok(true);
    }
    return ProtocolOutcome::NeedsAuth("Muse 会话未登录".to_string());
  }
  ProtocolOutcome::FallbackWebView("Muse 鉴权响应解析失败".to_string())
}

pub async fn auth_check(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
) -> ProtocolOutcome<bool> {
  if cookie_header.trim().is_empty() {
    return ProtocolOutcome::NeedsAuth("缺少 Muse 登录 Cookie".to_string());
  }
  let Ok(client) = build_protocol_http_client(proxy_url, 12) else {
    return ProtocolOutcome::FallbackWebView("初始化 Muse 协议客户端失败".to_string());
  };
  let url = format!("{MUSE_ORIGIN}/api/auth/check");
  let resp = match post_muse_json_with_retry(
    &client,
    proxy_url,
    &url,
    cookie_header,
    &serde_json::json!({}),
    12,
  )
  .await
  {
    Ok(r) => r,
    Err(e) => return ProtocolOutcome::FallbackWebView(format!("Muse 鉴权请求失败: {e}")),
  };
  let status = resp.status().as_u16();
  let resp_headers = resp.headers().clone();
  let body_text = resp.text().await.unwrap_or_default();
  evaluate_auth_check_response(status, &resp_headers, &body_text, cookie_header)
}

fn format_muse_reset_epoch(raw_ts: f64) -> Option<String> {
  if raw_ts <= 1_000_000_000.0 {
    return None;
  }
  let secs = if raw_ts > 100_000_000_000.0 {
    (raw_ts / 1000.0).round() as i64
  } else {
    raw_ts.round() as i64
  };
  let now_secs = SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_secs() as i64)
    .unwrap_or(0);
  let diff = secs - now_secs;
  if diff <= 60 {
    return Some("即将重置".to_string());
  }
  let mins = (diff + 59) / 60;
  if mins < 60 {
    return Some(format!("约 {mins} 分钟后重置"));
  }
  let hours = mins / 60;
  if hours < 24 {
    return Some(format!("约 {hours} 小时后重置"));
  }
  let days = (hours + 11) / 24;
  Some(format!("约 {days} 天后重置"))
}

fn map_muse_subscription_value(node: &Value) -> Option<(Option<String>, Option<u8>, QuotaDetail)> {
  let s = if node.get("subscription").and_then(|sub| sub.get("usage")).is_some() {
    node.get("subscription")?
  } else {
    node
  };
  let u = s.get("usage")?.as_object()?;
  let has_usage_keys = ["state", "percentUsed", "percent_used", "quotaStatus", "quota_status"]
    .iter()
    .any(|k| u.contains_key(*k));
  if !has_usage_keys {
    return None;
  }
  let sub_type = s
    .get("subscriptionType")
    .or_else(|| s.get("subscription_type"))
    .and_then(|v| v.as_str())
    .unwrap_or("");
  let tier_name = s
    .get("tier")
    .and_then(|t| t.get("name"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|t| !t.is_empty());
  let plan_label = s
    .get("usageRowLabel")
    .or_else(|| s.get("usage_row_label"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|t| !t.is_empty())
    .or(tier_name)
    .unwrap_or(match sub_type {
      "PAID" => "订阅版",
      "COMPLIMENTARY" => "赠送版",
      "FREE" => "免费版",
      _ => "基础额度",
    })
    .to_string();

  let state_str = u.get("state").and_then(|v| v.as_str()).unwrap_or("");
  let q_status = u
    .get("quotaStatus")
    .or_else(|| u.get("quota_status"))
    .and_then(|v| v.as_str())
    .unwrap_or("");
  let raw_pct = u
    .get("percentUsed")
    .or_else(|| u.get("percent_used"))
    .and_then(|v| v.as_f64());
  let plan_used_percent = if state_str != "UNLIMITED" {
    if let Some(p) = raw_pct.filter(|p| p.is_finite()) {
      Some(p.round().clamp(0.0, 100.0) as u8)
    } else if q_status == "DEPLETED" {
      Some(100)
    } else {
      None
    }
  } else {
    None
  };

  let raw_val = s
    .get("usageRowValueLabel")
    .or_else(|| s.get("usage_row_value_label"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|t| !t.is_empty())
    .map(ToString::to_string);
  let plan_value = raw_val.unwrap_or_else(|| {
    if state_str == "UNLIMITED" {
      "无限额度".to_string()
    } else if let Some(up) = plan_used_percent {
      format!("已使用 {up}%")
    } else if q_status == "DEPLETED" {
      "已用尽".to_string()
    } else if q_status == "LOW" {
      "额度偏低".to_string()
    } else {
      "额度充足".to_string()
    }
  });

  let mut plan_subtext = s
    .get("statusSubtitle")
    .or_else(|| s.get("status_subtitle"))
    .or_else(|| s.get("usageRowFooter"))
    .or_else(|| s.get("usage_row_footer"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|t| !t.is_empty())
    .map(ToString::to_string);
  if plan_subtext.is_none() {
    if let Some(ts) = u
      .get("resetsAt")
      .or_else(|| u.get("resets_at"))
      .and_then(|v| v.as_f64())
    {
      plan_subtext = format_muse_reset_epoch(ts);
    }
  }

  let topup_val = s
    .get("topupRowValueLabel")
    .or_else(|| s.get("topup_row_value_label"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|t| !t.is_empty())
    .map(ToString::to_string);
  let topup_bal = s
    .get("topupBalance")
    .or_else(|| s.get("topup_balance"))
    .and_then(|v| v.as_f64());
  let topup_tot = s
    .get("topupTotal")
    .or_else(|| s.get("topup_total"))
    .and_then(|v| v.as_f64());

  let (extra_label, extra_value, extra_subtext, extra_used_percent) =
    if topup_val.is_some() || topup_tot.is_some_and(|t| t > 0.0) {
      let label = s
        .get("topupRowLabel")
        .or_else(|| s.get("topup_row_label"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .unwrap_or("额外的使用额度")
        .to_string();
      let used_pct = topup_tot
        .filter(|t| *t > 0.0)
        .zip(topup_bal)
        .map(|(t, b)| (((t - b) / t) * 100.0).round().clamp(0.0, 100.0) as u8);
      let val = topup_val.or_else(|| used_pct.map(|p| format!("已使用 {p}%")));
      (Some(label), val, Some("从不过期".to_string()), used_pct)
    } else {
      (None, None, None, None)
    };

  let rem_pct = plan_used_percent.map(|p| 100u8.saturating_sub(p));
  let detail = QuotaDetail {
    plan_label,
    plan_value: plan_value.clone(),
    plan_subtext,
    plan_used_percent,
    extra_label,
    extra_value,
    extra_subtext,
    extra_used_percent,
  };
  Some((Some(plan_value), rem_pct, detail))
}

fn find_muse_sub_in_value(val: &Value, depth: u8) -> Option<(Option<String>, Option<u8>, QuotaDetail)> {
  if depth > 4 {
    return None;
  }
  if let Some(found) = map_muse_subscription_value(val) {
    return Some(found);
  }
  match val {
    Value::Object(map) => {
      for child in map.values() {
        if let Some(found) = find_muse_sub_in_value(child, depth + 1) {
          return Some(found);
        }
      }
    }
    Value::Array(arr) => {
      for child in arr {
        if let Some(found) = find_muse_sub_in_value(child, depth + 1) {
          return Some(found);
        }
      }
    }
    _ => {}
  }
  None
}

fn parse_muse_subscription_response(body: &str) -> Option<(Option<String>, Option<u8>, QuotaDetail)> {
  for line in body.lines() {
    let trimmed = line.trim();
    let Some(start) = trimmed.find(['{', '[']) else {
      continue;
    };
    if let Ok(val) = serde_json::from_str::<Value>(&trimmed[start..]) {
      if let Some(found) = find_muse_sub_in_value(&val, 0) {
        return Some(found);
      }
    }
  }
  None
}

fn extract_muse_sub_action_id_from_script(js: &str) -> Option<String> {
  let needle = "fetchSubscriptionAction";
  let pos = js.find(needle)?;
  let window_start = pos.saturating_sub(220);
  let slice = &js[window_start..pos];
  let ref_idx = slice.rfind("createServerReference").unwrap_or(0);
  for part in slice[ref_idx..].split('"').rev() {
    if (32..=64).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_hexdigit()) {
      return Some(part.to_string());
    }
  }
  None
}

fn collect_next_static_script_paths(html: &str, out: &mut Vec<String>, cap: usize) {
  let mut rest = html;
  while let Some(idx) = rest.find("/_next/static/") {
    let sub = &rest[idx..];
    if let Some(end) = sub.find(['"', '\'', ' ', '>', '\\']) {
      let path = &sub[..end];
      if path.ends_with(".js") && !out.iter().any(|p| p == path) {
        out.push(path.to_string());
        if out.len() >= cap {
          break;
        }
      }
      rest = &sub[end..];
    } else {
      break;
    }
  }
}

fn next_chunk_priority(path: &str) -> u8 {
  let low = path.to_ascii_lowercase();
  if low.contains("subscription") || low.contains("billing") || low.contains("settings") || low.contains("plan") {
    0
  } else if low.contains("account") || low.contains("layout") || low.contains("page") || low.contains("app") {
    1
  } else if low.contains("main") || low.contains("webpack") {
    3
  } else {
    2
  }
}

enum SubActionDiscoveryOutcome {
  Found(String),
  CleanMiss,
  TransportFailed,
}

async fn discover_muse_sub_action_id(
  client: &reqwest::Client,
  cookie_header: &str,
) -> SubActionDiscoveryOutcome {
  const MAX_CHUNKS: usize = 48;
  let deadline = tokio::time::Instant::now() + Duration::from_secs(25);
  let mut script_paths: Vec<String> = Vec::new();
  let mut consecutive_net_errs = 0u32;
  let mut any_http_ok = false;
  for page_path in ["/", "/settings"] {
    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
    if rem < Duration::from_secs(2) {
      break;
    }
    let Ok(resp) = client
      .get(format!("{MUSE_ORIGIN}{page_path}"))
      .headers(muse_headers(cookie_header))
      .timeout(rem.min(Duration::from_secs(8)))
      .send()
      .await
    else {
      consecutive_net_errs += 1;
      continue;
    };
    consecutive_net_errs = 0;
    if !resp.status().is_success() {
      continue;
    }
    any_http_ok = true;
    let Ok(html) = resp.text().await else {
      continue;
    };
    if let Some(inline_id) = extract_muse_sub_action_id_from_script(&html) {
      eprintln!("[muse-quota] discovered fetchSubscriptionAction inline from {page_path}");
      return SubActionDiscoveryOutcome::Found(inline_id);
    }
    collect_next_static_script_paths(&html, &mut script_paths, MAX_CHUNKS);
    if script_paths.len() >= MAX_CHUNKS {
      break;
    }
  }
  script_paths.sort_by_key(|p| next_chunk_priority(p));
  let total_chunks = script_paths.len();
  for path in script_paths {
    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
    if rem < Duration::from_secs(1) || consecutive_net_errs >= 3 {
      break;
    }
    match client
      .get(format!("{MUSE_ORIGIN}{path}"))
      .headers(muse_headers(cookie_header))
      .timeout(rem.min(Duration::from_secs(5)))
      .send()
      .await
    {
      Ok(resp) => {
        consecutive_net_errs = 0;
        if let Ok(js) = resp.text().await {
          if let Some(id) = extract_muse_sub_action_id_from_script(&js) {
            eprintln!("[muse-quota] discovered fetchSubscriptionAction in chunk ({total_chunks} scanned)");
            return SubActionDiscoveryOutcome::Found(id);
          }
        }
      }
      Err(_) => {
        consecutive_net_errs += 1;
      }
    }
  }
  eprintln!("[muse-quota] failed to discover fetchSubscriptionAction across {total_chunks} chunks");
  if !any_http_ok || consecutive_net_errs >= 3 {
    SubActionDiscoveryOutcome::TransportFailed
  } else {
    SubActionDiscoveryOutcome::CleanMiss
  }
}

async fn post_muse_sub_action(
  client: &reqwest::Client,
  anchor_cookie_header: &str,
  cookie_header: &str,
  action_id: &str,
) -> Option<(Option<String>, Option<u8>, QuotaDetail)> {
  let mut h = muse_headers(cookie_header);
  h.insert(
    reqwest::header::ACCEPT,
    reqwest::header::HeaderValue::from_static("text/x-component"),
  );
  h.insert(
    reqwest::header::CONTENT_TYPE,
    reqwest::header::HeaderValue::from_static("text/plain;charset=UTF-8"),
  );
  if let Ok(v) = reqwest::header::HeaderValue::from_str(action_id) {
    h.insert(reqwest::header::HeaderName::from_static("next-action"), v);
  }
  let resp = client
    .post(format!("{MUSE_ORIGIN}/"))
    .headers(h)
    .body("[{\"includeAgreement\":true}]")
    .send()
    .await
    .ok()?;
  if !resp.status().is_success() {
    return None;
  }
  let resp_headers = resp.headers().clone();
  let body = resp.text().await.ok()?;
  let parsed = parse_muse_subscription_response(&body)?;
  let _ = record_rotated_hatch_sess_with_anchor(&resp_headers, anchor_cookie_header, cookie_header);
  Some(parsed)
}

pub async fn fetch_account_status(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
) -> ProtocolOutcome<MuseAccountStatus> {
  match auth_check(proxy_url, cookie_header).await {
    ProtocolOutcome::NeedsAuth(msg) => return ProtocolOutcome::NeedsAuth(msg),
    ProtocolOutcome::FallbackWebView(msg) => return ProtocolOutcome::FallbackWebView(msg),
    ProtocolOutcome::Ok(_) | ProtocolOutcome::NeedsApproval { .. } => {}
  }
  let effective_cookie = match peek_rotated_hatch_sess(cookie_header) {
    Some(rot) => replace_cookie_in_header(cookie_header, "hatch_sess", &rot.value),
    None => cookie_header.to_string(),
  };
  let Ok(client) = build_protocol_http_client(proxy_url, 15) else {
    return ProtocolOutcome::Ok(MuseAccountStatus {
      quota_text: None,
      quota_percent: None,
      quota_detail: None,
    });
  };
  let action_id = MUSE_SUB_ACTION_ID
    .get_or_init(|| Mutex::new(None))
    .lock()
    .ok()
    .and_then(|g| g.clone())
    .unwrap_or_else(|| DEFAULT_MUSE_SUB_ACTION_ID.to_string());

  let mut parsed =
    post_muse_sub_action(&client, cookie_header, &effective_cookie, &action_id).await;
  if parsed.is_none() {
    let retry_action_id: Option<String> = {
      let _discovery_guard = MUSE_SUB_ACTION_DISCOVERY_LOCK
        .get_or_init(|| tokio::sync::Mutex::new(()))
        .lock()
        .await;
      let latest_cached = MUSE_SUB_ACTION_ID
        .get_or_init(|| Mutex::new(None))
        .lock()
        .ok()
        .and_then(|g| g.clone());
      if latest_cached.as_deref().is_some_and(|id| id != action_id) {
        latest_cached
      } else {
        let now = Instant::now();
        let allow_discovery = MUSE_SUB_ACTION_LAST_DISCOVERY_AT
          .get_or_init(|| Mutex::new(None))
          .lock()
          .ok()
          .map(|g| should_attempt_sub_action_discovery_with_outcome(*g, now))
          .unwrap_or(false);
        if allow_discovery {
          match discover_muse_sub_action_id(&client, &effective_cookie).await {
            SubActionDiscoveryOutcome::Found(fresh_id) => {
              if let Ok(mut g) = MUSE_SUB_ACTION_LAST_DISCOVERY_AT
                .get_or_init(|| Mutex::new(None))
                .lock()
              {
                *g = Some((Instant::now(), false));
              }
              if fresh_id != action_id {
                if let Ok(mut g) = MUSE_SUB_ACTION_ID.get_or_init(|| Mutex::new(None)).lock() {
                  *g = Some(fresh_id.clone());
                }
                Some(fresh_id)
              } else {
                None
              }
            }
            SubActionDiscoveryOutcome::CleanMiss => {
              if let Ok(mut g) = MUSE_SUB_ACTION_LAST_DISCOVERY_AT
                .get_or_init(|| Mutex::new(None))
                .lock()
              {
                *g = Some((Instant::now(), false));
              }
              None
            }
            SubActionDiscoveryOutcome::TransportFailed => {
              if let Ok(mut g) = MUSE_SUB_ACTION_LAST_DISCOVERY_AT
                .get_or_init(|| Mutex::new(None))
                .lock()
              {
                *g = Some((Instant::now(), true));
              }
              None
            }
          }
        } else {
          None
        }
      }
    };
    if let Some(ref next_id) = retry_action_id {
      parsed = post_muse_sub_action(&client, cookie_header, &effective_cookie, next_id).await;
    }
  }

  let (quota_text, quota_percent, quota_detail) = match parsed {
    Some((qt, qp, qd)) => (qt, qp, Some(qd)),
    None => (None, None, None),
  };
  ProtocolOutcome::Ok(MuseAccountStatus {
    quota_text,
    quota_percent,
    quota_detail,
  })
}

async fn post_muse_json_with_retry(
  client: &reqwest::Client,
  proxy_url: Option<&url::Url>,
  url: &str,
  cookie_header: &str,
  body: &Value,
  timeout_secs: u64,
) -> Result<reqwest::Response, String> {
  post_muse_json_with_retry_ext(client, proxy_url, url, cookie_header, body, timeout_secs, true)
    .await
}

async fn post_muse_json_with_retry_ext(
  client: &reqwest::Client,
  proxy_url: Option<&url::Url>,
  url: &str,
  cookie_header: &str,
  body: &Value,
  timeout_secs: u64,
  retry_429: bool,
) -> Result<reqwest::Response, String> {
  const BACKOFF_MS: [u64; 2] = [350, 950];
  let mut last_err: Option<String> = None;
  for attempt in 0..=BACKOFF_MS.len() {
    let req_client = if attempt == 0 {
      client.clone()
    } else {
      evict_protocol_http_client(proxy_url);
      tokio::time::sleep(Duration::from_millis(BACKOFF_MS[attempt - 1])).await;
      match crate::protocol_client::build_fresh_http1_protocol_client(proxy_url, timeout_secs) {
        Ok(c) => c,
        Err(_) => return Err(last_err.unwrap_or_else(|| "初始化重试 HTTP 客户端失败".to_string())),
      }
    };
    match req_client
      .post(url)
      .headers(muse_headers(cookie_header))
      .timeout(Duration::from_secs(timeout_secs))
      .json(body)
      .send()
      .await
    {
      Ok(resp) => {
        let code = resp.status().as_u16();
        let retryable_http =
          matches!(code, 502 | 503 | 504) || (retry_429 && code == 429);
        if retryable_http && attempt < BACKOFF_MS.len() {
          last_err = Some(format!("HTTP {code}"));
          continue;
        }
        return Ok(resp);
      }
      Err(err) => {
        let formatted = format_reqwest_error(&err);
        if attempt < BACKOFF_MS.len()
          && crate::protocol_client::is_retryable_transport_or_tls_error(&err)
        {
          last_err = Some(formatted);
          continue;
        }
        return Err(formatted);
      }
    }
  }
  Err(last_err.unwrap_or_else(|| "Muse 请求失败".to_string()))
}

fn looks_like_muse_waf_or_geo_block_body(body_text: &str) -> bool {
  let trimmed = body_text.trim();
  if trimmed.is_empty() {
    return false;
  }
  if trimmed.starts_with('<') {
    return true;
  }
  let low = trimmed.to_ascii_lowercase();
  // JSON 403 bodies mentioning auth/session/account expiry MUST fail-closed to NeedsAuth, never proxy_error.
  if trimmed.starts_with('{') {
    if [
      "unauthorized",
      "unauthenticated",
      "session expired",
      "invalid session",
      "token expired",
      "not logged in",
      "login required",
      "cookie",
      "account suspended",
      "account banned",
      "account disabled",
    ]
    .iter()
    .any(|kw| low.contains(kw))
    {
      return false;
    }
    return [
      "cloudflare",
      "captcha",
      "not available in your",
      "unsupported region",
      "geo_block",
      "geo-block",
      "region_blocked",
      "country_blocked",
    ]
    .iter()
    .any(|kw| low.contains(kw));
  }
  [
    "cloudflare",
    "captcha",
    "access denied",
    "not available in your",
    "unsupported region",
    "geo_block",
    "geo-block",
    "region_blocked",
  ]
  .iter()
  .any(|kw| low.contains(kw))
}

pub async fn fetch_gateway_creds(
  client: &reqwest::Client,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
) -> ProtocolOutcome<MuseGatewayCreds> {
  let mut active_cookie = match peek_rotated_hatch_sess(cookie_header) {
    Some(rot) => replace_cookie_in_header(cookie_header, "hatch_sess", &rot.value),
    None => cookie_header.to_string(),
  };
  let mut pending_rotation: Option<RotatedHatchSess> = None;
  let mut leased: Option<(String, String, String)> = None;
  let mut fatal_status: Option<String> = None;
  let mut last_lease_err: Option<String> = None;
  let deadline = tokio::time::Instant::now() + Duration::from_secs(50);
  let mut consecutive_net_errs = 0usize;

  'wake_loop: for round in 0..14usize {
    let rem_secs = deadline
      .saturating_duration_since(tokio::time::Instant::now())
      .as_secs();
    if rem_secs < 2 {
      break 'wake_loop;
    }
    // Try lease-vm first on round 0 (warm VMs skip an unnecessary /vm/wake RTT);
    // wake cold VMs on rounds 1, 4, 7, 10, 13.
    if round > 0 && round % 3 == 1 {
      let wake_url = format!("{MUSE_ORIGIN}/api/hatch/vm/wake");
      let wake_body = serde_json::json!({ "retry_count": round });
      if let Ok(wake_resp) = post_muse_json_with_retry_ext(
        client,
        proxy_url,
        &wake_url,
        &active_cookie,
        &wake_body,
        rem_secs.min(4),
        false,
      )
      .await
      {
        if wake_resp.status().is_success() {
          let wake_headers = wake_resp.headers().clone();
          if let Ok(wv) = wake_resp.json::<Value>().await {
            let wake_err = wv.get("ok").and_then(|b| b.as_bool()) == Some(false)
              || wv.get("error").is_some_and(|e| !e.is_null());
            if !wake_err {
              if let Some(rot) = extract_rotated_hatch_sess(&wake_headers, &active_cookie) {
                active_cookie = replace_cookie_in_header(&active_cookie, "hatch_sess", &rot.value);
                pending_rotation = Some(rot);
              }
            }
          }
        }
      }
    }

    for vm_type in ["standard", "hatch_vm"] {
      let step_rem_secs = deadline
        .saturating_duration_since(tokio::time::Instant::now())
        .as_secs();
      if step_rem_secs < 2 {
        break 'wake_loop;
      }
      let lease_url = format!("{MUSE_ORIGIN}/api/hatch/lease-vm");
      let lease_body = serde_json::json!({ "vmType": vm_type });
      let resp = match post_muse_json_with_retry_ext(
        client,
        proxy_url,
        &lease_url,
        &active_cookie,
        &lease_body,
        step_rem_secs.min(15),
        false,
      )
      .await
      {
        Ok(r) => {
          consecutive_net_errs = 0;
          r
        }
        Err(e) => {
          consecutive_net_errs += 1;
          last_lease_err = Some(e);
          if consecutive_net_errs >= 3 {
            break 'wake_loop;
          }
          continue;
        }
      };
      let lease_code = resp.status().as_u16();
      if lease_code == 401 {
        return ProtocolOutcome::NeedsAuth("Muse 登录已过期".to_string());
      }
      if lease_code == 403 {
        let body_text = resp.text().await.unwrap_or_default();
        if looks_like_muse_waf_or_geo_block_body(&body_text) {
          return ProtocolOutcome::FallbackWebView(
            "Muse lease-vm 触发站点风控或地区限制 (HTTP 403)".to_string(),
          );
        }
        return ProtocolOutcome::NeedsAuth("Muse 登录已过期".to_string());
      }
      if lease_code == 429 {
        return ProtocolOutcome::FallbackWebView(
          "Muse lease-vm 触发频率限制 (HTTP 429 Too Many Requests)".to_string(),
        );
      }
      if lease_code == 451 {
        return ProtocolOutcome::FallbackWebView(
          "Muse lease-vm 地区不可用 (HTTP 451)".to_string(),
        );
      }
      if !resp.status().is_success() {
        last_lease_err = Some(format!("HTTP {lease_code}"));
        continue;
      }
      let lease_headers = resp.headers().clone();
      if let Ok(v) = resp.json::<Value>().await {
        let status = v.get("status").and_then(|s| s.as_str()).unwrap_or("");
        let gw = v.get("gatewayUrl").and_then(|s| s.as_str()).unwrap_or("");
        let vm_name = v.get("vmName").and_then(|s| s.as_str()).unwrap_or("");
        let vm_id = v
          .get("vmId")
          .and_then(|s| s.as_str())
          .filter(|s| !s.is_empty())
          .unwrap_or(vm_name);
        let status_l = status.trim().to_ascii_lowercase();
        let is_fatal_status = matches!(
          status_l.as_str(),
          "error" | "failed" | "disconnected" | "suspended" | "banned" | "denied" | "disabled"
        );
        let lease_auth_rejected = v.get("ok").and_then(|b| b.as_bool()) == Some(false)
          || v.get("error").is_some_and(|e| !e.is_null())
          || matches!(
            status_l.as_str(),
            "unauthorized" | "unauthenticated" | "expired" | "forbidden"
          );
        if !is_fatal_status && !lease_auth_rejected && !status_l.is_empty() {
          if let Some(rot) = extract_rotated_hatch_sess(&lease_headers, &active_cookie) {
            active_cookie = replace_cookie_in_header(&active_cookie, "hatch_sess", &rot.value);
            pending_rotation = Some(rot);
          }
        }
        if status == "assigned" && !gw.is_empty() && !vm_id.is_empty() {
          leased = Some((
            vm_id.to_string(),
            if vm_name.is_empty() { vm_id.to_string() } else { vm_name.to_string() },
            gw.to_string(),
          ));
          break 'wake_loop;
        }
        if is_fatal_status {
          fatal_status = Some(status.trim().to_string());
          break 'wake_loop;
        }
      }
    }

    if round < 13 {
      let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
      if rem <= Duration::from_millis(200) {
        break 'wake_loop;
      }
      tokio::time::sleep(rem.min(Duration::from_millis(1800))).await;
    }
  }

  let Some((vm_id, vm_name, gateway_url)) = leased else {
    let msg = fatal_status
      .map(|s| format!("Muse VM 状态异常 ({s})，回退 WebView"))
      .or_else(|| last_lease_err.map(|e| format!("Muse lease-vm 失败: {e}")))
      .unwrap_or_else(|| "Muse VM 暂未分配 (vm_unallocated)，回退 WebView".to_string());
    return ProtocolOutcome::FallbackWebView(msg);
  };

  let token_url = format!("{MUSE_ORIGIN}/api/hatch/token");
  let token_body = serde_json::json!({ "vmAddress": gateway_url, "vmName": vm_name });
  let tok_resp = match post_muse_json_with_retry_ext(
    client,
    proxy_url,
    &token_url,
    &active_cookie,
    &token_body,
    30,
    false,
  )
  .await
  {
    Ok(r) => r,
    Err(e) => return ProtocolOutcome::FallbackWebView(format!("Muse 获取 token 失败: {e}")),
  };
  let tok_status = tok_resp.status().as_u16();
  if tok_status == 401 {
    return ProtocolOutcome::NeedsAuth("Muse 登录已过期".to_string());
  }
  if tok_status == 403 {
    let body_text = tok_resp.text().await.unwrap_or_default();
    if looks_like_muse_waf_or_geo_block_body(&body_text) {
      return ProtocolOutcome::FallbackWebView("Muse 获取 token 触发站点风控或地区限制 (HTTP 403)".to_string());
    }
    return ProtocolOutcome::NeedsAuth("Muse 登录已过期".to_string());
  }
  if tok_status == 429 {
    return ProtocolOutcome::FallbackWebView("Muse 获取 token 触发频率限制 (HTTP 429 Too Many Requests)".to_string());
  }
  if tok_status == 451 {
    return ProtocolOutcome::FallbackWebView("Muse 获取 token 地区不可用 (HTTP 451)".to_string());
  }
  if !(200..300).contains(&tok_status) {
    return ProtocolOutcome::FallbackWebView(format!("Muse 获取 token 失败: HTTP {tok_status}"));
  }
  let tok_headers = tok_resp.headers().clone();
  let Ok(tok_json) = tok_resp.json::<Value>().await else {
    return ProtocolOutcome::FallbackWebView("Muse token JSON 无效".to_string());
  };
  let Some(auth_token) = tok_json.get("token").and_then(|s| s.as_str()).filter(|s| !s.is_empty()) else {
    return ProtocolOutcome::FallbackWebView("Muse 缺少 gateway auth_token".to_string());
  };
  if let Some(rot) = extract_rotated_hatch_sess(&tok_headers, &active_cookie) {
    active_cookie = replace_cookie_in_header(&active_cookie, "hatch_sess", &rot.value);
    pending_rotation = Some(rot);
  }

  let mut notary_token = tok_json
    .get("notary_token")
    .and_then(|s| s.as_str())
    .map(ToString::to_string);
  if notary_token.is_none() {
    let notary_url = format!("{MUSE_ORIGIN}/api/hatch/noise-notary-token");
    let notary_body = serde_json::json!({ "vmName": vm_name });
    if let Ok(nr) = post_muse_json_with_retry(
      client,
      proxy_url,
      &notary_url,
      &active_cookie,
      &notary_body,
      15,
    )
    .await
    {
      let nr_ok = nr.status().is_success();
      let nr_headers = nr.headers().clone();
      if let Ok(nv) = nr.json::<Value>().await {
        notary_token = nv
          .get("notaryToken")
          .or_else(|| nv.get("notary_token"))
          .and_then(|s| s.as_str())
          .map(ToString::to_string);
        if nr_ok && notary_token.is_some() {
          if let Some(rot) = extract_rotated_hatch_sess(&nr_headers, &active_cookie) {
            pending_rotation = Some(rot);
          }
        }
      }
    }
  }
  if notary_token
    .as_deref()
    .is_some_and(|t| t.starts_with("delegation."))
  {
    return ProtocolOutcome::FallbackWebView("机密 VM (CVM) 需网页端证明，自动回退 WebView".to_string());
  }

  if let Some(rot) = pending_rotation {
    store_rotated_hatch_sess_for_anchor(cookie_header, rot);
  }

  ProtocolOutcome::Ok(MuseGatewayCreds {
    vm_id,
    gateway_url,
    auth_token: auth_token.to_string(),
    notary_token,
  })
}

pub struct PbWriter(Vec<u8>);

impl PbWriter {
  pub fn new() -> Self {
    Self(Vec::new())
  }
  fn varint(&mut self, mut v: u64) {
    while v > 0x7f {
      self.0.push(((v & 0x7f) as u8) | 0x80);
      v >>= 7;
    }
    self.0.push(v as u8);
  }
  fn tag(&mut self, field: u32, wire: u32) {
    self.varint(((field << 3) | wire) as u64);
  }
  pub fn uint(mut self, field: u32, v: u64) -> Self {
    self.tag(field, 0);
    self.varint(v);
    self
  }
  pub fn bool(self, field: u32, v: bool) -> Self {
    self.uint(field, if v { 1 } else { 0 })
  }
  pub fn bytes(mut self, field: u32, v: &[u8]) -> Self {
    self.tag(field, 2);
    self.varint(v.len() as u64);
    self.0.extend_from_slice(v);
    self
  }
  pub fn string(self, field: u32, v: &str) -> Self {
    self.bytes(field, v.as_bytes())
  }
  pub fn finish(self) -> Vec<u8> {
    self.0
  }
}

pub struct PbField<'a> {
  pub field: u32,
  pub int: Option<u64>,
  pub bytes: Option<&'a [u8]>,
}

pub fn pb_decode(buf: &[u8]) -> Result<Vec<PbField<'_>>, String> {
  let mut out = Vec::new();
  let mut pos = 0usize;
  let read_varint = |p: &mut usize| -> Result<u64, String> {
    let mut res = 0u64;
    let mut shift = 0u32;
    loop {
      if *p >= buf.len() {
        return Err("pb: truncated varint".to_string());
      }
      let b = buf[*p];
      *p += 1;
      res |= ((b & 0x7f) as u64) << shift;
      if (b & 0x80) == 0 {
        return Ok(res);
      }
      shift += 7;
      if shift > 63 {
        return Err("pb: varint overflow".to_string());
      }
    }
  };
  while pos < buf.len() {
    let key = read_varint(&mut pos)? as u32;
    let field = key >> 3;
    let wire = key & 7;
    if field == 0 {
      return Err("pb: field 0".to_string());
    }
    match wire {
      0 => {
        let v = read_varint(&mut pos)?;
        out.push(PbField { field, int: Some(v), bytes: None });
      }
      2 => {
        let len = read_varint(&mut pos)? as usize;
        if pos + len > buf.len() {
          return Err("pb: truncated bytes".to_string());
        }
        out.push(PbField {
          field,
          int: None,
          bytes: Some(&buf[pos..pos + len]),
        });
        pos += len;
      }
      1 => pos = (pos + 8).min(buf.len()),
      5 => pos = (pos + 4).min(buf.len()),
      _ => return Err(format!("pb: unsupported wire {wire}")),
    }
  }
  Ok(out)
}

fn pb_get<'a>(fields: &'a [PbField<'a>], n: u32) -> Option<&'a PbField<'a>> {
  fields.iter().find(|f| f.field == n)
}

fn encrypt_noise_request(
  transport: &mut snow::StatelessTransportState,
  send_nonce: &mut u64,
  stream_id: u64,
  service: u64,
  verb: &str,
  path: &str,
  body: &[u8],
) -> Result<Vec<Vec<u8>>, String> {
  let mut app = PbWriter::new()
    .string(1, verb)
    .string(2, path)
    .bytes(
      3,
      &PbWriter::new()
        .string(1, "Accept-Encoding")
        .string(2, "identity")
        .finish(),
    );
  if verb != "GET" || !body.is_empty() {
    app = app.bytes(
      3,
      &PbWriter::new()
        .string(1, "content-type")
        .string(2, "application/json")
        .finish(),
    );
  }
  if !body.is_empty() {
    app = app.bytes(4, body);
  }
  let app_bytes = app.bool(5, true).finish();
  let service_frame = PbWriter::new().uint(1, stream_id).bytes(2, &app_bytes).finish();
  let mut sr_writer = PbWriter::new();
  if service != 0 {
    sr_writer = sr_writer.uint(1, service);
  }
  let service_req = sr_writer.bytes(2, &service_frame).finish();

  let total = ((service_req.len() + MAX_NOISE_CHUNK - 1) / MAX_NOISE_CHUNK).max(1);
  let chunk_id: u64 = rand::random();
  let mut frames = Vec::with_capacity(total);
  for i in 0..total {
    let start = i * MAX_NOISE_CHUNK;
    let end = ((i + 1) * MAX_NOISE_CHUNK).min(service_req.len());
    let plain = PbWriter::new()
      .uint(1, chunk_id)
      .uint(2, i as u64)
      .uint(3, total as u64)
      .bytes(4, &service_req[start..end])
      .finish();
    let mut out = vec![0u8; plain.len() + 16];
    let n = transport
      .write_message(*send_nonce, &plain, &mut out)
      .map_err(|e| format!("Noise 加密帧失败: {e}"))?;
    *send_nonce += 1;
    out.truncate(n);
    frames.push(out);
  }
  Ok(frames)
}

pub fn invalidate_account_caches(account_uuid: &str) {
  let clean_uuid = account_uuid.trim().to_ascii_lowercase();
  if let Some(cache) = MUSE_CREDS_CACHE.get() {
    if let Ok(mut guard) = cache.lock() {
      if clean_uuid.is_empty() {
        guard.clear();
      } else {
        // Fail-closed: evict both entries tagged with this account AND legacy untagged entries,
        // while preserving entries explicitly tagged for OTHER accounts.
        guard.retain(|_, entry| {
          entry
            .account_tag
            .as_deref()
            .is_some_and(|tag| tag != clean_uuid.as_str())
        });
      }
    }
  }
  headless::evict_unary_noise_pool_for_account(account_uuid);
  if !clean_uuid.is_empty() {
    let prefix = format!("{clean_uuid}::");
    if let Some(cache) = MUSE_SIDE_CHAT_CACHE.get() {
      if let Ok(mut guard) = cache.lock() {
        guard.retain(|k, _| !k.starts_with(&prefix));
      }
    }
  }
}

pub(crate) fn evict_muse_creds_cache_for_cookie(
  cookie_header: &str,
  proxy_url: Option<&url::Url>,
) {
  evict_muse_creds_cache(cookie_header, proxy_url);
}

fn evict_muse_creds_cache(cookie_header: &str, proxy_url: Option<&url::Url>) {
  let key = muse_creds_cache_key(cookie_header, proxy_url);
  if let Some(cache) = MUSE_CREDS_CACHE.get() {
    if let Ok(mut guard) = cache.lock() {
      guard.remove(&key);
    }
  }
  headless::evict_unary_noise_pool_for_creds_key(&key);
}

fn muse_creds_inflight_lock(key: &str) -> Arc<tokio::sync::Mutex<()>> {
  let map = MUSE_CREDS_INFLIGHT_LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
  let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
  if guard.len() > MAX_MUSE_CREDS_CACHE_ENTRIES {
    guard.retain(|_, w| w.strong_count() > 0);
  }
  if let Some(existing) = guard.get(key).and_then(|w| w.upgrade()) {
    return existing;
  }
  let created = Arc::new(tokio::sync::Mutex::new(()));
  guard.insert(key.to_string(), Arc::downgrade(&created));
  created
}

fn insert_muse_creds_cache_entry(
  guard: &mut HashMap<String, MuseCredsCacheEntry>,
  key: String,
  creds: MuseGatewayCreds,
  account_tag: Option<String>,
  now: Instant,
) {
  guard.retain(|_, entry| now < entry.expires_at);
  while guard.len() >= MAX_MUSE_CREDS_CACHE_ENTRIES && !guard.contains_key(&key) {
    if let Some(oldest_key) = guard
      .iter()
      .min_by_key(|(_, entry)| entry.last_used)
      .map(|(k, _)| k.clone())
    {
      guard.remove(&oldest_key);
    } else {
      break;
    }
  }
  // Jitter creds TTL (±20s around 240s) so 100-account fleets don't expire simultaneously.
  let base_secs = CREDS_CACHE_TTL.as_secs();
  let jitter_secs = base_secs.saturating_sub(20) + (rand::random::<u64>() % 41);
  guard.insert(
    key,
    MuseCredsCacheEntry {
      creds,
      expires_at: now + Duration::from_secs(jitter_secs),
      last_used: now,
      account_tag,
    },
  );
}

#[allow(dead_code)]
async fn get_cached_or_fetch_creds(
  client: &reqwest::Client,
  cookie_header: &str,
  proxy_url: Option<&url::Url>,
  force_refresh: bool,
) -> ProtocolOutcome<MuseGatewayCreds> {
  get_cached_or_fetch_creds_tagged(client, cookie_header, proxy_url, force_refresh, None).await
}

async fn get_cached_or_fetch_creds_tagged(
  client: &reqwest::Client,
  cookie_header: &str,
  proxy_url: Option<&url::Url>,
  force_refresh: bool,
  account_uuid: Option<&str>,
) -> ProtocolOutcome<MuseGatewayCreds> {
  let key = muse_creds_cache_key(cookie_header, proxy_url);
  let account_tag = account_uuid
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(str::to_ascii_lowercase);
  let cache = MUSE_CREDS_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
  let lookup = |refresh: bool| -> Option<MuseGatewayCreds> {
    let mut guard = cache.lock().ok()?;
    if refresh {
      guard.remove(&key);
      return None;
    }
    let now = Instant::now();
    if let Some(entry) = guard.get_mut(&key) {
      if now < entry.expires_at {
        entry.last_used = now;
        if entry.account_tag.is_none() && account_tag.is_some() {
          entry.account_tag = account_tag.clone();
        }
        return Some(entry.creds.clone());
      }
      guard.remove(&key);
    }
    None
  };
  if let Some(creds) = lookup(force_refresh) {
    return ProtocolOutcome::Ok(creds);
  }

  // Per-key singleflight: concurrent tasks sharing the same (cookie, proxy) await one lease-vm flow.
  let inflight_lock = muse_creds_inflight_lock(&key);
  let _inflight_guard = inflight_lock.lock().await;
  if !force_refresh {
    if let Some(creds) = lookup(false) {
      return ProtocolOutcome::Ok(creds);
    }
  }

  match fetch_gateway_creds(client, proxy_url, cookie_header).await {
    ProtocolOutcome::Ok(creds) => {
      if let Ok(mut guard) = cache.lock() {
        insert_muse_creds_cache_entry(&mut guard, key, creds.clone(), account_tag, Instant::now());
      }
      ProtocolOutcome::Ok(creds)
    }
    other => other,
  }
}

enum MuseReadErr {
  Timeout,
  Fatal(String),
}

enum MuseStreamEvent {
  Response {
    stream_id: u64,
    status: u64,
    body: Vec<u8>,
    end_body: bool,
  },
  BodyChunk {
    stream_id: u64,
    data: Vec<u8>,
    end_body: bool,
  },
  Reset {
    stream_id: u64,
    code: u64,
    reason: String,
  },
}

struct MuseNoiseConn {
  vm_id: String,
  ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
  transport: snow::StatelessTransportState,
  send_nonce: u64,
  recv_nonce: u64,
  assemblies: HashMap<u64, HashMap<usize, Vec<u8>>>,
  next_stream_id: u64,
  stream_line_bufs: HashMap<u64, Vec<u8>>,
  queued_sub_lines: VecDeque<String>,
  ended_stream_ids: HashSet<u64>,
  stream_errors: HashMap<u64, String>,
  created_at: Instant,
  poisoned: bool,
  last_err_pre_send: bool,
  proxy_url_key: String,
}

/// Raw binary response handler for `GET /fs/raw/{rel}` and `GET /fs/thumbnail/{rel}`.
/// NEVER attempts to JSON-unwrap user payloads (fixes `.json` artifact silent data corruption).
fn extract_muse_raw_file_bytes(
  bytes: Vec<u8>,
  max_bytes: usize,
) -> Option<(Vec<u8>, Option<String>)> {
  if bytes.is_empty() || bytes.len() > max_bytes {
    return None;
  }
  let detected = detect_mime_from_magic(&bytes).map(ToString::to_string);
  Some((bytes, detected))
}

/// JSON envelope unwrapper strictly for `POST /fs/read` responses.
fn extract_muse_fs_read_envelope_bytes(
  bytes: Vec<u8>,
  max_bytes: usize,
) -> Option<(Vec<u8>, Option<String>)> {
  if bytes.is_empty() {
    return None;
  }
  if bytes.first().copied() == Some(b'{') {
    if let Ok(val) = serde_json::from_slice::<Value>(&bytes) {
      let inner = val.get("result").unwrap_or(&val);
      let mime_opt = inner
        .get("mime_type")
        .or_else(|| inner.get("content_type"))
        .or_else(|| val.get("mime_type"))
        .or_else(|| val.get("content_type"))
        .and_then(|v| v.as_str())
        .map(ToString::to_string);
      let encoding = inner
        .get("encoding")
        .or_else(|| val.get("encoding"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase());
      if let Some(b64) = inner
        .get("data_base64")
        .or_else(|| inner.get("content_base64"))
        .or_else(|| val.get("data_base64"))
        .or_else(|| val.get("content_base64"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
      {
        let pure_b64 = b64
          .strip_prefix("data:")
          .and_then(|rest| rest.split_once(',').map(|(_, p)| p))
          .unwrap_or(b64);
        if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(pure_b64) {
          if !decoded.is_empty() && decoded.len() <= max_bytes {
            let detected = detect_mime_from_magic(&decoded)
              .map(ToString::to_string)
              .or(mime_opt);
            return Some((decoded, detected));
          }
        }
      }
      if let Some(raw_text) = inner
        .get("content")
        .or_else(|| inner.get("data"))
        .or_else(|| val.get("content"))
        .or_else(|| val.get("data"))
        .and_then(|v| v.as_str())
      {
        if !raw_text.is_empty() {
          let is_explicit_b64 = encoding.as_deref() == Some("base64");
          let is_explicit_text = matches!(
            encoding.as_deref(),
            Some("utf8") | Some("utf-8") | Some("text")
          );
          let looks_plain_text = raw_text.contains('<')
            || raw_text.contains('\n')
            || raw_text.contains('\r')
            || raw_text.contains('{')
            || raw_text.contains(' ');
          if is_explicit_text || (!is_explicit_b64 && looks_plain_text) {
            let raw_bytes = raw_text.as_bytes();
            if raw_bytes.len() <= max_bytes {
              return Some((raw_bytes.to_vec(), mime_opt));
            }
            return None;
          }
          let trimmed = raw_text.trim();
          let pure_b64 = trimmed
            .strip_prefix("data:")
            .and_then(|rest| rest.split_once(',').map(|(_, p)| p))
            .unwrap_or(trimmed);
          if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(pure_b64) {
            if !decoded.is_empty() && decoded.len() <= max_bytes {
              let detected = detect_mime_from_magic(&decoded)
                .map(ToString::to_string)
                .or(mime_opt);
              return Some((decoded, detected));
            }
          }
          if !is_explicit_b64 && raw_text.len() <= max_bytes {
            return Some((raw_text.as_bytes().to_vec(), mime_opt));
          }
        }
      }
    }
  }
  if bytes.len() <= max_bytes {
    let detected = detect_mime_from_magic(&bytes).map(ToString::to_string);
    return Some((bytes, detected));
  }
  None
}

impl MuseNoiseConn {
  fn alloc_stream_id(&mut self) -> u64 {
    let id = self.next_stream_id;
    self.next_stream_id = self.next_stream_id.saturating_add(1);
    id
  }

  async fn send_request_with_id_checked(
    &mut self,
    stream_id: u64,
    service: u64,
    verb: &str,
    path: &str,
    body: &[u8],
  ) -> Result<(), (bool, String)> {
    self.last_err_pre_send = false;
    let frames = match encrypt_noise_request(
      &mut self.transport,
      &mut self.send_nonce,
      stream_id,
      service,
      verb,
      path,
      body,
    ) {
      Ok(f) => f,
      Err(e) => {
        self.poisoned = true;
        self.last_err_pre_send = true;
        return Err((false, e));
      }
    };
    for (idx, f) in frames.into_iter().enumerate() {
      if let Err(e) = self.ws.send(Message::Binary(f.into())).await {
        self.poisoned = true;
        self.last_err_pre_send = idx == 0;
        return Err((idx > 0, format!("Muse Noise 发送帧失败: {e}")));
      }
    }
    Ok(())
  }

  async fn send_request_with_id(
    &mut self,
    stream_id: u64,
    service: u64,
    verb: &str,
    path: &str,
    body: &[u8],
  ) -> Result<(), String> {
    self
      .send_request_with_id_checked(stream_id, service, verb, path, body)
      .await
      .map_err(|(_, e)| e)
  }

  async fn read_next_event(&mut self, timeout: Duration) -> Result<MuseStreamEvent, MuseReadErr> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
      let now = tokio::time::Instant::now();
      if now >= deadline {
        return Err(MuseReadErr::Timeout);
      }
      let next_msg = tokio::time::timeout(deadline - now, self.ws.next()).await;
      let raw_ws = match next_msg {
        Ok(Some(Ok(Message::Binary(b)))) => b,
        Ok(Some(Ok(Message::Ping(payload)))) => {
          let _ = self.ws.send(Message::Pong(payload)).await;
          continue;
        }
        Ok(Some(Ok(Message::Close(_)))) => {
          self.poisoned = true;
          return Err(MuseReadErr::Fatal("Muse Noise 连接已关闭".to_string()));
        }
        Ok(Some(Ok(_))) => continue,
        Ok(_) => {
          self.poisoned = true;
          return Err(MuseReadErr::Fatal("Muse Noise 连接已关闭".to_string()));
        }
        Err(_) => return Err(MuseReadErr::Timeout),
      };
      let mut plain = vec![0u8; raw_ws.len() + 32];
      let pn = match self.transport.read_message(self.recv_nonce, &raw_ws, &mut plain) {
        Ok(n) => n,
        Err(e) => {
          self.poisoned = true;
          return Err(MuseReadErr::Fatal(format!("Muse Noise 解密失败: {e}")));
        }
      };
      self.recv_nonce += 1;
      let Ok(nf) = pb_decode(&plain[..pn]) else {
        continue;
      };
      let chunk_id = pb_get(&nf, 1).and_then(|f| f.int).unwrap_or(0);
      let idx = pb_get(&nf, 2).and_then(|f| f.int).unwrap_or(0) as usize;
      let total = pb_get(&nf, 3).and_then(|f| f.int).unwrap_or(1) as usize;
      let part = pb_get(&nf, 4).and_then(|f| f.bytes).unwrap_or(&[]);

      let whole = if total <= 1 {
        part.to_vec()
      } else {
        let entry = self.assemblies.entry(chunk_id).or_default();
        entry.insert(idx, part.to_vec());
        if entry.len() < total {
          continue;
        }
        let mut joined = Vec::new();
        for i in 0..total {
          if let Some(p) = entry.get(&i) {
            joined.extend_from_slice(p);
          }
        }
        self.assemblies.remove(&chunk_id);
        joined
      };

      let Ok(sr) = pb_decode(&whole) else {
        continue;
      };
      let Some(sf_bytes) = pb_get(&sr, 1).and_then(|f| f.bytes) else {
        continue;
      };
      let Ok(sf) = pb_decode(sf_bytes) else {
        continue;
      };
      let stream_id = pb_get(&sf, 1).and_then(|f| f.int).unwrap_or(0);

      if let Some(r_bytes) = pb_get(&sf, 3).and_then(|f| f.bytes) {
        if let Ok(rf) = pb_decode(r_bytes) {
          let status = pb_get(&rf, 1).and_then(|f| f.int).unwrap_or(200);
          let body = pb_get(&rf, 3)
            .and_then(|b| b.bytes)
            .map(|b| b.to_vec())
            .unwrap_or_default();
          let end_body = pb_get(&rf, 4).and_then(|b| b.int).unwrap_or(0) != 0;
          return Ok(MuseStreamEvent::Response {
            stream_id,
            status,
            body,
            end_body,
          });
        }
      } else if let Some(bc_bytes) = pb_get(&sf, 4).and_then(|f| f.bytes) {
        if let Ok(bf) = pb_decode(bc_bytes) {
          let data = pb_get(&bf, 1)
            .and_then(|b| b.bytes)
            .map(|b| b.to_vec())
            .unwrap_or_default();
          let end_body = pb_get(&bf, 2).and_then(|b| b.int).unwrap_or(0) != 0;
          return Ok(MuseStreamEvent::BodyChunk {
            stream_id,
            data,
            end_body,
          });
        }
      } else if let Some(rst_bytes) = pb_get(&sf, 5).and_then(|f| f.bytes) {
        if let Ok(rst) = pb_decode(rst_bytes) {
          let code = pb_get(&rst, 1).and_then(|f| f.int).unwrap_or(0);
          let reason = pb_get(&rst, 2)
            .and_then(|b| b.bytes)
            .map(|b| String::from_utf8_lossy(b).to_string())
            .unwrap_or_default();
          return Ok(MuseStreamEvent::Reset {
            stream_id,
            code,
            reason,
          });
        }
      }
    }
  }

  fn push_stream_bytes(&mut self, stream_id: u64, bytes: &[u8], end_body: bool) {
    if !bytes.is_empty() {
      let buf = self.stream_line_bufs.entry(stream_id).or_default();
      buf.extend_from_slice(bytes);
      while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
        let line_bytes: Vec<u8> = buf.drain(..=pos).collect();
        let line = String::from_utf8_lossy(&line_bytes);
        let trimmed = line.trim();
        let cleaned = trimmed.strip_prefix("data:").map(str::trim).unwrap_or(trimmed);
        if !cleaned.is_empty() {
          self.queued_sub_lines.push_back(cleaned.to_string());
        }
      }
      if let Ok(s) = std::str::from_utf8(buf) {
        let trimmed = s.trim();
        let cleaned = trimmed.strip_prefix("data:").map(str::trim).unwrap_or(trimmed);
        if !cleaned.is_empty()
          && cleaned.ends_with('}')
          && serde_json::from_str::<Value>(cleaned).is_ok()
        {
          self.queued_sub_lines.push_back(cleaned.to_string());
          buf.clear();
        }
      }
    }
    if end_body {
      if let Some(rem) = self.stream_line_bufs.remove(&stream_id) {
        let text = String::from_utf8_lossy(&rem);
        let trimmed = text.trim();
        let cleaned = trimmed.strip_prefix("data:").map(str::trim).unwrap_or(trimmed);
        if !cleaned.is_empty() && serde_json::from_str::<Value>(cleaned).is_ok() {
          self.queued_sub_lines.push_back(cleaned.to_string());
        }
      }
    }
  }

  async fn await_subscribe_ack(&mut self, timeout: Duration) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
      let now = tokio::time::Instant::now();
      if now >= deadline {
        return Ok(());
      }
      match self.read_next_event(deadline - now).await {
        Ok(MuseStreamEvent::Response {
          stream_id: 1,
          status,
          body,
          end_body,
        }) => {
          if !(200..300).contains(&status) {
            let detail = serde_json::from_slice::<Value>(&body)
              .ok()
              .map(|v| format_muse_fs_error_detail(&v))
              .unwrap_or_default();
            return Err(if detail.is_empty() {
              format!("Muse /chat/subscribe 返回 HTTP {status}")
            } else {
              format!("Muse /chat/subscribe 返回 HTTP {status}: {detail}")
            });
          }
          self.push_stream_bytes(1, &body, end_body);
          return Ok(());
        }
        Ok(MuseStreamEvent::Response {
          stream_id,
          status,
          body,
          end_body,
        }) => {
          if end_body {
            self.ended_stream_ids.insert(stream_id);
          }
          if !(200..300).contains(&status) {
            let detail = serde_json::from_slice::<Value>(&body)
              .ok()
              .map(|v| format_muse_fs_error_detail(&v))
              .unwrap_or_default();
            let err_msg = if detail.is_empty() {
              format!("HTTP {status}")
            } else {
              format!("HTTP {status}: {detail}")
            };
            self.stream_errors.insert(stream_id, err_msg);
          } else {
            self.push_stream_bytes(stream_id, &body, end_body);
          }
        }
        Ok(MuseStreamEvent::BodyChunk {
          stream_id,
          data,
          end_body,
        }) => {
          if end_body {
            self.ended_stream_ids.insert(stream_id);
          }
          self.push_stream_bytes(stream_id, &data, end_body);
        }
        Ok(MuseStreamEvent::Reset {
          stream_id: 1,
          code,
          reason,
        }) => {
          return Err(format!("Muse Noise /chat/subscribe 重置({code}): {reason}"));
        }
        Err(MuseReadErr::Timeout) => return Ok(()),
        Err(MuseReadErr::Fatal(e)) => return Err(e),
        Ok(MuseStreamEvent::Reset {
          stream_id,
          code,
          reason,
        }) => {
          self.ended_stream_ids.insert(stream_id);
          self
            .stream_errors
            .insert(stream_id, format!("重置({code}): {reason}"));
        }
      }
    }
  }

  async fn unary_raw(
    &mut self,
    service: u64,
    verb: &str,
    path: &str,
    body: &[u8],
    timeout: Duration,
  ) -> Result<(u64, Vec<u8>), String> {
    self
      .unary_raw_with_idle_timeout(service, verb, path, body, timeout, timeout)
      .await
  }

  async fn unary_raw_with_idle_timeout(
    &mut self,
    service: u64,
    verb: &str,
    path: &str,
    body: &[u8],
    idle_timeout: Duration,
    total_timeout: Duration,
  ) -> Result<(u64, Vec<u8>), String> {
    let target_sid = self.alloc_stream_id();
    self
      .send_request_with_id(target_sid, service, verb, path, body)
      .await?;

    let mut resp_status = 200u64;
    let mut resp_bytes = Vec::new();
    let start = tokio::time::Instant::now();
    let total_deadline = start + total_timeout;
    let mut idle_deadline = start + idle_timeout;

    loop {
      let now = tokio::time::Instant::now();
      let deadline = total_deadline.min(idle_deadline);
      if now >= deadline {
        self.poisoned = true;
        self.last_err_pre_send = false;
        return Err(format!("Muse Noise 请求 {path} 超时"));
      }
      let ev = match self.read_next_event(deadline - now).await {
        Ok(ev) => ev,
        Err(MuseReadErr::Timeout) => {
          self.poisoned = true;
          self.last_err_pre_send = false;
          return Err(format!("Muse Noise 请求 {path} 超时"));
        }
        Err(MuseReadErr::Fatal(msg)) => {
          self.poisoned = true;
          self.last_err_pre_send = false;
          return Err(msg);
        }
      };
      match ev {
        MuseStreamEvent::Response {
          stream_id,
          status,
          body,
          end_body,
        } => {
          if stream_id == target_sid {
            resp_status = status;
            resp_bytes.extend_from_slice(&body);
            idle_deadline = tokio::time::Instant::now() + idle_timeout;
            if end_body {
              break;
            }
          } else {
            if end_body {
              self.ended_stream_ids.insert(stream_id);
            }
            if !(200..300).contains(&status) {
              let detail = serde_json::from_slice::<Value>(&body)
                .ok()
                .map(|v| format_muse_fs_error_detail(&v))
                .unwrap_or_default();
              let err_msg = if detail.is_empty() {
                format!("HTTP {status}")
              } else {
                format!("HTTP {status}: {detail}")
              };
              self.stream_errors.insert(stream_id, err_msg);
            } else {
              self.push_stream_bytes(stream_id, &body, end_body);
            }
          }
        }
        MuseStreamEvent::BodyChunk {
          stream_id,
          data,
          end_body,
        } => {
          if stream_id == target_sid {
            resp_bytes.extend_from_slice(&data);
            idle_deadline = tokio::time::Instant::now() + idle_timeout;
            if end_body {
              break;
            }
          } else {
            if end_body {
              self.ended_stream_ids.insert(stream_id);
            }
            self.push_stream_bytes(stream_id, &data, end_body);
          }
        }
        MuseStreamEvent::Reset {
          stream_id,
          code,
          reason,
        } => {
          if stream_id == target_sid {
            self.poisoned = true;
            self.last_err_pre_send = false;
            return Err(format!("Muse Noise {path} 重置({code}): {reason}"));
          }
          self.ended_stream_ids.insert(stream_id);
          self
            .stream_errors
            .insert(stream_id, format!("重置({code}): {reason}"));
        }
      }
    }

    Ok((resp_status, resp_bytes))
  }

  async fn unary_json(
    &mut self,
    service: u64,
    verb: &str,
    path: &str,
    body: &[u8],
    timeout: Duration,
  ) -> Result<(u64, Value), String> {
    let (resp_status, resp_bytes) = self.unary_raw(service, verb, path, body, timeout).await?;
    let json_val = if resp_bytes.is_empty() {
      Value::Null
    } else {
      serde_json::from_slice::<Value>(&resp_bytes).unwrap_or_else(|_| {
        Value::String(String::from_utf8_lossy(&resp_bytes).to_string())
      })
    };
    Ok((resp_status, json_val))
  }

  async fn fetch_daemon_file_bytes(
    &mut self,
    raw_path: &str,
    max_bytes: usize,
    allow_thumbnail: bool,
  ) -> Option<(Vec<u8>, Option<String>)> {
    self
      .fetch_daemon_file_bytes_with_source(raw_path, max_bytes, allow_thumbnail)
      .await
      .map(|(bytes, mime, _)| (bytes, mime))
  }

  async fn fetch_daemon_file_bytes_with_source(
    &mut self,
    raw_path: &str,
    max_bytes: usize,
    allow_thumbnail: bool,
  ) -> Option<(Vec<u8>, Option<String>, bool)> {
    let Some(rel) = normalize_muse_daemon_rel_path(raw_path) else {
      return None;
    };
    // Strictly jail all daemon file fetches inside workspace/ (never strip workspace/ to query /<arbitrary>).
    let ws_rel = if rel.starts_with("workspace/") {
      rel
    } else {
      format!("workspace/{rel}")
    };
    let cand_paths = vec![ws_rel];

    let total_timeout = if max_bytes > 50 * 1024 * 1024 {
      Duration::from_secs(300)
    } else {
      Duration::from_secs(180)
    };
    let mut encoded_paths: Vec<(String, String)> = Vec::with_capacity(cand_paths.len());
    for cand_rel in &cand_paths {
      let encoded_rel = cand_rel
        .split('/')
        .filter(|seg| !seg.is_empty())
        .map(percent_encode_path_segment)
        .collect::<Vec<_>>()
        .join("/");
      if !encoded_rel.is_empty() {
        encoded_paths.push((cand_rel.clone(), encoded_rel));
      }
    }

    // Pass 1: exhaustively try original file endpoints across ALL candidate paths BEFORE any thumbnail fallback.
    let mut transport_broken = false;
    for (cand_rel, encoded_rel) in &encoded_paths {
      let raw_endpoint = format!("/fs/raw/{encoded_rel}");
      let abs_fs_path = format!("/{cand_rel}");

      match self
        .unary_raw_with_idle_timeout(
          SERVICE_DAEMON,
          "GET",
          &raw_endpoint,
          &[],
          Duration::from_secs(35),
          total_timeout,
        )
        .await
      {
        Ok((st, bytes)) if (200..300).contains(&st) => {
          let len = bytes.len();
          if let Some((payload, mime)) = extract_muse_raw_file_bytes(bytes, max_bytes) {
            eprintln!("[muse-media] fetched GET {} ({} bytes)", raw_endpoint, payload.len());
            return Some((payload, mime, false));
          }
          eprintln!("[muse-media] GET {} returned {} empty/oversize ({} bytes)", raw_endpoint, st, len);
        }
        Ok((st, _)) => eprintln!("[muse-media] GET {} HTTP {}", raw_endpoint, st),
        Err(err) => {
          eprintln!("[muse-media] GET {} err: {}", raw_endpoint, err);
          transport_broken = true;
        }
      }
      if transport_broken {
        break;
      }

      for candidate_path in [&abs_fs_path, cand_rel] {
        let read_body = serde_json::json!({ "path": candidate_path }).to_string();
        match self
          .unary_raw_with_idle_timeout(
            SERVICE_DAEMON,
            "POST",
            "/fs/read",
            read_body.as_bytes(),
            Duration::from_secs(35),
            total_timeout,
          )
          .await
        {
          Ok((st, bytes)) if (200..300).contains(&st) => {
            if let Some((payload, mime)) = extract_muse_fs_read_envelope_bytes(bytes, max_bytes) {
              eprintln!("[muse-media] fetched POST /fs/read {} ({} bytes)", candidate_path, payload.len());
              return Some((payload, mime, false));
            }
          }
          Ok((st, _)) => eprintln!("[muse-media] POST /fs/read {} HTTP {}", candidate_path, st),
          Err(err) => {
            eprintln!("[muse-media] POST /fs/read {} err: {}", candidate_path, err);
            transport_broken = true;
            break;
          }
        }
      }
      if transport_broken {
        break;
      }
    }

    // Pass 2: only try /fs/thumbnail if ALL original candidate paths failed and caller allows thumbnails.
    if allow_thumbnail && !transport_broken {
      for (_, encoded_rel) in &encoded_paths {
        let thumb_endpoint = format!("/fs/thumbnail/{encoded_rel}");
        match self
          .unary_raw_with_idle_timeout(
            SERVICE_DAEMON,
            "GET",
            &thumb_endpoint,
            &[],
            Duration::from_secs(20),
            Duration::from_secs(45),
          )
          .await
        {
          Ok((st, bytes)) if (200..300).contains(&st) => {
            if let Some((payload, mime)) = extract_muse_raw_file_bytes(bytes, max_bytes) {
              eprintln!("[muse-media] fetched GET {} ({} bytes)", thumb_endpoint, payload.len());
              return Some((payload, mime, true));
            }
          }
          Err(_) => break,
          _ => {}
        }
      }
    }

    None
  }

  async fn fetch_daemon_raw_only(
    &mut self,
    raw_path: &str,
    max_bytes: usize,
  ) -> Option<Vec<u8>> {
    let rel = normalize_muse_daemon_rel_path(raw_path)?;
    let encoded_rel = rel
      .split('/')
      .filter(|seg| !seg.is_empty())
      .map(percent_encode_path_segment)
      .collect::<Vec<_>>()
      .join("/");
    if encoded_rel.is_empty() {
      return None;
    }
    let raw_endpoint = format!("/fs/raw/{encoded_rel}");
    match self
      .unary_raw_with_idle_timeout(
        SERVICE_DAEMON,
        "GET",
        &raw_endpoint,
        &[],
        Duration::from_secs(20),
        Duration::from_secs(45),
      )
      .await
    {
      Ok((st, bytes)) if (200..300).contains(&st) => {
        extract_muse_raw_file_bytes(bytes, max_bytes).map(|(b, _)| b)
      }
      Ok((404, _)) => None,
      Ok(_) => {
        let abs_fs_path = format!("/{rel}");
        for candidate_path in [&abs_fs_path, &rel] {
          let read_body = serde_json::json!({ "path": candidate_path }).to_string();
          if let Ok((st, bytes)) = self
            .unary_raw_with_idle_timeout(
              SERVICE_DAEMON,
              "POST",
              "/fs/read",
              read_body.as_bytes(),
              Duration::from_secs(20),
              Duration::from_secs(45),
            )
            .await
          {
            if (200..300).contains(&st) {
              if let Some((b, _)) = extract_muse_fs_read_envelope_bytes(bytes, max_bytes) {
                return Some(b);
              }
            }
          }
        }
        None
      }
      Err(_) => None,
    }
  }

  async fn fetch_all_pending_approvals_with_sessions_result(
    &mut self,
  ) -> Result<Vec<MuseParsedApproval>, String> {
    Box::pin(async move {
      let val = match self
        .unary_json(SERVICE_SENTINEL, "GET", "/approvals", &[], Duration::from_secs(8))
        .await
      {
        Ok((status, val)) if (200..300).contains(&status) => val,
        Ok((status, val)) => {
          let detail = sanitize_muse_error_text(&val.to_string(), 240);
          eprintln!("[muse-approval] GET /approvals HTTP {}: {}", status, detail);
          return Err(format!("GET /approvals HTTP {status}: {detail}"));
        }
        Err(err) => {
          eprintln!("[muse-approval] GET /approvals err: {}", err);
          return Err(format!("GET /approvals err: {err}"));
        }
      };
      Ok(parse_muse_pending_approvals_with_sessions(&val))
    })
    .await
  }

  async fn fetch_all_pending_approvals_with_sessions(&mut self) -> Vec<MuseParsedApproval> {
    self
      .fetch_all_pending_approvals_with_sessions_result()
      .await
      .unwrap_or_default()
  }

  async fn fetch_all_pending_approvals(&mut self) -> Vec<DirectApprovalRequest> {
    self
      .fetch_all_pending_approvals_with_sessions()
      .await
      .into_iter()
      .map(|p| p.request)
      .collect()
  }

  async fn decide_approval_wire(
    &mut self,
    approval_id: &str,
    wire_decision: &str,
    expected_message_revision: Option<i64>,
    allow_always_scope: Option<&str>,
    timeout: Duration,
  ) -> Result<(u64, Value), String> {
    let clean_aid = approval_id.trim();
    if clean_aid.is_empty()
      || clean_aid.contains('/')
      || clean_aid.contains('?')
      || clean_aid.contains('#')
      || clean_aid.contains('\\')
      || clean_aid.contains("..")
    {
      return Err("Muse 审批 ID 格式无效".to_string());
    }
    let clean_decision = wire_decision.trim().to_ascii_lowercase();
    let mut decide_body = serde_json::json!({
      "approval_id": clean_aid,
      "decision": clean_decision,
      "notification_channel": "ui",
    });
    if clean_decision == "allow_always" || clean_decision == "deny_always" {
      let scope = allow_always_scope
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("destination_domain");
      decide_body["always_scope"] = Value::from(scope);
      if clean_decision == "allow_always" {
        decide_body["allow_always_scope"] = Value::from(scope);
      }
    }
    if let Some(rev) = expected_message_revision {
      decide_body["expected_message_revision"] = Value::from(rev);
    }
    let decide_path = format!("/approvals/{clean_aid}/decide");
    self
      .unary_json(
        SERVICE_SENTINEL,
        "POST",
        &decide_path,
        decide_body.to_string().as_bytes(),
        timeout,
      )
      .await
  }

  async fn decide_approval(
    &mut self,
    approval_id: &str,
    raw_decision: &str,
    expected_message_revision: Option<i64>,
    allow_always_scope: Option<&str>,
    timeout: Duration,
  ) -> Result<(u64, Value), String> {
    let clean_decision = normalize_muse_wire_decision(raw_decision);
    self
      .decide_approval_wire(
        approval_id,
        &clean_decision,
        expected_message_revision,
        allow_always_scope,
        timeout,
      )
      .await
  }
}

fn normalize_muse_wire_decision(raw_decision: &str) -> String {
  match raw_decision.trim().to_ascii_lowercase().as_str() {
    "allow" | "approve" | "approve_once" | "allow_this_time" => "allow_once".to_string(),
    "allow_always_scoped" => "allow_always".to_string(),
    "deny_always_scoped" | "always_deny" => "deny_always".to_string(),
    other => other.to_string(),
  }
}

enum MuseDecideOutcome {
  Resolved(u64),
  AlreadyResolved(u64),
  NotFound(u64, Value),
  NeedsAuth,
  HttpError(u64, Value),
  TransportError(String),
}

fn is_muse_negative_decision(raw: &str) -> bool {
  crate::session_manager::is_negative_approval_decision(raw)
}

fn is_muse_explicit_allow_decision(raw: &str) -> bool {
  let low = raw.trim().to_ascii_lowercase();
  if low.is_empty() || is_muse_negative_decision(&low) {
    return false;
  }
  matches!(
    low.as_str(),
    "allow_always"
      | "allow_always_scoped"
      | "always_allow"
      | "approve_always"
      | "always_approve"
      | "allow_forever"
      | "allow_permanent"
      | "permit_always"
      | "allow_session"
      | "approve_session"
      | "allow_conversation"
      | "allow_once"
      | "approve_once"
      | "allow_this_time"
      | "allow"
      | "approve"
      | "grant"
      | "accept"
      | "confirm"
  )
}

fn is_muse_explicit_deny_always_decision(raw: &str) -> bool {
  matches!(
    raw.trim().to_ascii_lowercase().as_str(),
    "deny_always"
      | "deny_always_scoped"
      | "always_deny"
      | "reject_always"
      | "always_reject"
      | "deny_forever"
      | "deny_permanent"
  )
}

fn muse_approval_400_422_fallbacks(raw_decision: &str) -> &'static [&'static str] {
  if is_muse_explicit_allow_decision(raw_decision) {
    if normalize_muse_wire_decision(raw_decision) == "allow_once" {
      &["allow"]
    } else {
      &["allow_once", "allow"]
    }
  } else if is_muse_explicit_deny_always_decision(raw_decision) {
    &["deny"]
  } else {
    &[]
  }
}

async fn decide_muse_approval_reliable(
  conn: &mut MuseNoiseConn,
  approval_id: &str,
  raw_decision: &str,
  expected_message_revision: Option<i64>,
  allow_always_scope: Option<&str>,
  timeout: Duration,
) -> MuseDecideOutcome {
  let clean_aid = approval_id.trim();
  let mut res = conn
    .decide_approval(
      clean_aid,
      raw_decision,
      expected_message_revision,
      allow_always_scope,
      timeout,
    )
    .await;

  if let Ok((st, _)) = &res {
    if *st == 409 {
      let pending = match conn.fetch_all_pending_approvals_with_sessions_result().await {
        Ok(list) => list.into_iter().map(|p| p.request).collect::<Vec<_>>(),
        Err(err) => {
          return MuseDecideOutcome::TransportError(format!(
            "审批冲突 (HTTP 409) 后核对待审批列表失败: {err}"
          ));
        }
      };
      let Some(fresh) = pending.into_iter().find(|p| p.approval_id == clean_aid) else {
        return MuseDecideOutcome::AlreadyResolved(409);
      };
      res = conn
        .decide_approval(
          clean_aid,
          raw_decision,
          fresh.message_revision,
          fresh.allow_always_scope.as_deref().or(allow_always_scope),
          timeout,
        )
        .await;
      if let Ok((st2, _)) = &res {
        if matches!(*st2, 400 | 409 | 422) {
          res = conn
            .decide_approval(clean_aid, raw_decision, None, allow_always_scope, timeout)
            .await;
        }
      }
    }
  }

  if let Ok((st, _)) = &res {
    if matches!(*st, 400 | 422) {
      if normalize_muse_wire_decision(raw_decision) == "allow_once"
        && expected_message_revision.is_some()
      {
        res = conn
          .decide_approval_wire(clean_aid, "allow_once", None, None, timeout)
          .await;
      }
      for &fallback_wire in muse_approval_400_422_fallbacks(raw_decision) {
        let should_try = matches!(&res, Ok((code, _)) if matches!(*code, 400 | 422));
        if !should_try {
          break;
        }
        res = conn
          .decide_approval_wire(clean_aid, fallback_wire, expected_message_revision, None, timeout)
          .await;
        if let Ok((st2, _)) = &res {
          if matches!(*st2, 400 | 409 | 422) && expected_message_revision.is_some() {
            res = conn
              .decide_approval_wire(clean_aid, fallback_wire, None, None, timeout)
              .await;
          }
        }
      }
    }
  }

  match res {
    Ok((st, _)) if (200..300).contains(&st) => MuseDecideOutcome::Resolved(st),
    Ok((st, _)) if st == 401 || st == 403 => MuseDecideOutcome::NeedsAuth,
    Ok((st, val)) if matches!(st, 404 | 410) => {
      let detail_low = format_muse_fs_error_detail(&val).to_ascii_lowercase();
      let explicitly_already_resolved = detail_low.contains("already resolved")
        || detail_low.contains("already decided")
        || detail_low.contains("already approved")
        || detail_low.contains("already denied");
      if explicitly_already_resolved {
        MuseDecideOutcome::AlreadyResolved(st)
      } else {
        MuseDecideOutcome::NotFound(st, val)
      }
    }
    Ok((st, val)) => MuseDecideOutcome::HttpError(st, val),
    Err(err) => MuseDecideOutcome::TransportError(err),
  }
}

fn is_muse_terminal_approval_status(status: &str) -> bool {
  matches!(
    status.trim().to_ascii_lowercase().as_str(),
    "approved"
      | "auto_allowed"
      | "auto_allow"
      | "denied"
      | "rejected"
      | "resolved"
      | "timed_out"
      | "timeout"
      | "cancelled"
      | "canceled"
      | "completed"
      | "expired"
      | "dismissed"
      | "closed"
      | "skipped"
      | "ignored"
      | "superseded"
      | "stale"
  )
}

#[derive(Debug, Clone)]
struct MuseParsedApproval {
  request: DirectApprovalRequest,
  session_ids: Vec<String>,
}

fn contains_review_keyword(low: &str) -> bool {
  let mut start = 0;
  while let Some(rel) = low[start..].find("review") {
    let idx = start + rel;
    let is_preview = idx > 0 && low.as_bytes()[idx - 1] == b'p';
    if !is_preview {
      return true;
    }
    start = idx + 6;
  }
  false
}

fn extract_muse_approvals_items(container: &Value) -> Vec<&Value> {
  if let Some(arr) = container.as_array() {
    return arr.iter().collect();
  }
  let mut items = Vec::new();
  for key in [
    "pending_approvals",
    "pending",
    "approvals",
    "pending_reviews",
    "reviews",
    "task_approvals",
    "tasks",
    "items",
  ] {
    if let Some(arr) = container.get(key).and_then(|v| v.as_array()) {
      items.extend(arr.iter());
    }
  }
  items
}

fn parse_muse_pending_approvals_with_sessions(val: &Value) -> Vec<MuseParsedApproval> {
  let mut raw_items = extract_muse_approvals_items(val);
  if let Some(data) = val.get("data") {
    raw_items.extend(extract_muse_approvals_items(data));
  }
  if let Some(result) = val.get("result") {
    raw_items.extend(extract_muse_approvals_items(result));
    if let Some(data) = result.get("data") {
      raw_items.extend(extract_muse_approvals_items(data));
    }
  }
  let mut out = Vec::new();
  let mut seen_ids = HashSet::new();
  for raw_item in raw_items {
    let item = raw_item.get("approval").filter(|v| v.is_object()).unwrap_or(raw_item);
    let st = item
      .get("status")
      .or_else(|| raw_item.get("status"))
      .and_then(|v| v.as_str())
      .unwrap_or("pending")
      .trim()
      .to_ascii_lowercase();
    if !st.is_empty() && is_muse_terminal_approval_status(&st) {
      continue;
    }
    let aid = item
      .get("approval_id")
      .or_else(|| item.get("approvalId"))
      .or_else(|| item.get("id"))
      .or_else(|| item.get("request_id"))
      .or_else(|| raw_item.get("approval_id"))
      .or_else(|| raw_item.get("approvalId"))
      .or_else(|| raw_item.get("id"))
      .and_then(|v| v.as_str())
      .map(str::trim)
      .unwrap_or("")
      .to_string();
    if aid.is_empty() || !seen_ids.insert(aid.clone()) {
      continue;
    }
    out.push(build_muse_approval_request_with_sessions(item, aid));
  }
  out
}

fn extract_embedded_muse_approval(
  ev: &Value,
  payload: &Value,
  ignored_ids: &HashSet<String>,
) -> Option<DirectApprovalRequest> {
  let mut candidates: Vec<&Value> = Vec::new();
  if payload.is_object() {
    candidates.push(payload);
    for key in ["approval", "pending_approval", "permission", "request", "review", "pending_review", "task_approval"] {
      if let Some(obj) = payload.get(key).filter(|v| v.is_object()) {
        candidates.push(obj);
      }
    }
    for key in ["approvals", "pending_approvals", "pending_reviews", "reviews", "task_approvals", "actions"] {
      if let Some(arr) = payload.get(key).and_then(|v| v.as_array()) {
        for item in arr {
          if item.is_object() {
            candidates.push(item);
          }
        }
      }
    }
  }
  if ev.is_object() {
    candidates.push(ev);
    if let Some(obj) = ev.get("approval").filter(|v| v.is_object()) {
      candidates.push(obj);
    }
  }
  for cand in candidates {
    let st = cand
      .get("status")
      .and_then(|v| v.as_str())
      .unwrap_or("")
      .trim();
    if !st.is_empty() && is_muse_terminal_approval_status(st) {
      continue;
    }
    let aid = cand
      .get("approval_id")
      .or_else(|| cand.get("approvalId"))
      .and_then(|v| v.as_str())
      .map(str::trim)
      .filter(|s| !s.is_empty());
    if let Some(aid) = aid {
      if !ignored_ids.contains(aid) {
        return Some(build_muse_approval_request(cand, aid.to_string()));
      }
    }
  }
  if let Some(transcript) = parse_muse_transcript(payload.get("transcript")) {
    if let Some(msgs) = transcript.get("messages").and_then(|m| m.as_array()) {
      for m in msgs.iter().rev() {
        if m.get("role").and_then(|r| r.as_str()) != Some("assistant") {
          continue;
        }
        if let Some(parts) = m.get("content").and_then(|c| c.as_array()) {
          for p in parts.iter().rev() {
            let ptype = p
              .get("type")
              .and_then(|v| v.as_str())
              .unwrap_or("")
              .trim()
              .to_ascii_lowercase();
            let st = p
              .get("status")
              .and_then(|v| v.as_str())
              .unwrap_or("")
              .trim();
            if !st.is_empty() && is_muse_terminal_approval_status(st) {
              continue;
            }
            let aid = p
              .get("approval_id")
              .or_else(|| p.get("approvalId"))
              .or_else(|| {
                let is_approval_type = matches!(
                  ptype.as_str(),
                  "approval"
                    | "permission"
                    | "egress_approval"
                    | "approval_request"
                    | "permission_request"
                    | "task_review"
                    | "review_request"
                );
                let has_options = [
                  "decision_options",
                  "allowed_decisions",
                  "available_decisions",
                  "actions",
                ]
                .iter()
                .any(|k| p.get(*k).and_then(|v| v.as_array()).is_some_and(|a| !a.is_empty()));
                let explicit_pending = matches!(
                  st.to_ascii_lowercase().as_str(),
                  "pending" | "waiting_approval" | "requested" | "open"
                );
                (is_approval_type && (has_options || explicit_pending))
                  .then(|| p.get("id"))
                  .flatten()
              })
              .and_then(|v| v.as_str())
              .map(str::trim)
              .filter(|s| !s.is_empty());
            if let Some(aid) = aid {
              if !ignored_ids.contains(aid) {
                return Some(build_muse_approval_request(p, aid.to_string()));
              }
            }
          }
        }
        break;
      }
    }
  }
  None
}

fn map_muse_decision_option(raw: &str) -> DirectApprovalOption {
  let clean = raw.trim().to_ascii_lowercase();
  let (label, wire_decision, destructive) = match clean.as_str() {
    "allow" => ("允许", "allow".to_string(), false),
    "allow_once" => ("允许一次", "allow_once".to_string(), false),
    "allow_session" => ("本次任务允许", "allow_session".to_string(), false),
    "allow_always" | "allow_always_scoped" => ("始终允许", "allow_always".to_string(), false),
    "deny" => ("拒绝", "deny".to_string(), true),
    "deny_always" => ("始终拒绝", "deny_always".to_string(), true),
    _ => (raw.trim(), clean.clone(), is_muse_negative_decision(&clean)),
  };
  DirectApprovalOption {
    label: label.to_string(),
    decision: wire_decision,
    destructive,
  }
}

fn extract_muse_approval_session_ids(item: &Value) -> Vec<String> {
  let keys = [
    "session_id",
    "sessionId",
    "conversation_id",
    "conversationId",
    "root_session_id",
    "rootSessionId",
    "parent_session_id",
    "parentSessionId",
    "thread_id",
    "threadId",
  ];
  let mut out = Vec::new();
  let mut push_from = |obj: &Value| {
    for k in keys {
      if let Some(val) = obj
        .get(k)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
      {
        if !out.iter().any(|existing| existing == val) {
          out.push(val.to_string());
        }
      }
    }
  };
  push_from(item);
  for nested in ["metadata", "context", "source", "payload"] {
    if let Some(obj) = item.get(nested) {
      push_from(obj);
    }
  }
  out
}

fn sanitize_raw_approval_value(val: &Value, depth: u8) -> Value {
  let mut budget = 16_384usize;
  sanitize_raw_approval_value_budgeted(val, depth, &mut budget)
}

fn sanitize_raw_approval_value_budgeted(val: &Value, depth: u8, budget: &mut usize) -> Value {
  if depth > 6 || *budget == 0 {
    return Value::Null;
  }
  match val {
    Value::Object(map) => {
      let mut out = serde_json::Map::with_capacity(map.len().min(64));
      for (k, v) in map.iter().take(64) {
        if *budget == 0 {
          break;
        }
        let norm: String = k
          .chars()
          .filter(|c| *c != '-' && *c != '_')
          .flat_map(|c| c.to_lowercase())
          .collect();
        if norm.contains("cookie")
          || norm.contains("authorization")
          || norm.contains("token")
          || norm.contains("secret")
          || norm.contains("password")
          || norm.contains("passwd")
          || norm.contains("passphrase")
          || norm.contains("apikey")
          || norm.contains("hatchsess")
          || norm.contains("jwt")
          || norm.contains("credential")
          || norm.contains("privatekey")
          || norm.contains("accesskey")
          || norm.contains("signingkey")
          || norm.contains("bearer")
          || norm.contains("proxyurl")
          || norm.contains("proxyrelayurl")
          || norm.starts_with("xauth")
        {
          continue;
        }
        *budget = budget.saturating_sub(k.len().saturating_add(4));
        out.insert(k.clone(), sanitize_raw_approval_value_budgeted(v, depth + 1, budget));
      }
      Value::Object(out)
    }
    Value::Array(arr) => {
      let mut items = Vec::with_capacity(arr.len().min(64));
      for v in arr.iter().take(64) {
        if *budget == 0 {
          break;
        }
        *budget = budget.saturating_sub(2);
        items.push(sanitize_raw_approval_value_budgeted(v, depth + 1, budget));
      }
      Value::Array(items)
    }
    Value::String(s) => {
      let cap = (*budget).min(2000);
      let cleaned = sanitize_muse_error_text(s, cap);
      *budget = budget.saturating_sub(cleaned.len().saturating_add(2));
      Value::String(cleaned)
    }
    other => {
      *budget = budget.saturating_sub(8);
      other.clone()
    }
  }
}
fn build_muse_approval_request(item: &Value, approval_id: String) -> DirectApprovalRequest {
  build_muse_approval_request_with_sessions(item, approval_id).request
}

fn build_muse_approval_request_with_sessions(
  item: &Value,
  approval_id: String,
) -> MuseParsedApproval {
  let display = item.get("display");
  let title = display
    .and_then(|d| d.get("title").or_else(|| d.get("heading")).or_else(|| d.get("label")))
    .or_else(|| item.get("title"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty());
  let desc = display
    .and_then(|d| {
      d.get("summary")
        .or_else(|| d.get("description"))
        .or_else(|| d.get("short_explanation"))
        .or_else(|| d.get("subtitle"))
        .or_else(|| d.get("body"))
        .or_else(|| d.get("observed_command"))
        .or_else(|| d.get("host"))
        .or_else(|| d.get("policy_subject"))
    })
    .or_else(|| item.get("summary"))
    .or_else(|| item.get("description"))
    .or_else(|| item.get("short_explanation"))
    .or_else(|| item.get("reason"))
    .or_else(|| item.get("message"))
    .or_else(|| item.get("prompt"))
    .or_else(|| item.get("observed_command"))
    .or_else(|| item.get("command"))
    .or_else(|| item.get("destination"))
    .or_else(|| item.get("host"))
    .or_else(|| item.get("policy_subject"))
    .or_else(|| item.get("url"))
    .or_else(|| item.get("domain"))
    .or_else(|| item.get("connector_slug"))
    .or_else(|| item.get("tool_name"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty());

  let host_hint = item
    .get("host")
    .or_else(|| display.and_then(|d| d.get("host")))
    .or_else(|| item.get("policy_subject"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty());
  let cmd_hint = item
    .get("observed_command")
    .or_else(|| display.and_then(|d| d.get("observed_command")))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty());

  let mut summary = match (title, desc) {
    (Some(t), Some(d)) if t != d => format!("{t}：{d}"),
    (Some(t), _) => t.to_string(),
    (_, Some(d)) => d.to_string(),
    _ => "Muse 请求授权确认".to_string(),
  };
  if let Some(h) = host_hint {
    if !summary.to_ascii_lowercase().contains(&h.to_ascii_lowercase()) {
      summary.push_str(&format!(" ({h})"));
    }
  }
  if let Some(cmd) = cmd_hint {
    let short_cmd: String = cmd.chars().take(120).collect();
    if !summary.contains(&short_cmd) {
      summary.push_str(&format!(" · {short_cmd}"));
    }
  }

  let mut options = Vec::new();
  let mut resolved_scope: Option<String> = None;
  let raw_opts = item
    .get("decision_options")
    .and_then(|v| v.as_array())
    .or_else(|| {
      item
        .get("server_presentation")
        .and_then(|sp| sp.get("decision_options"))
        .and_then(|v| v.as_array())
    })
    .or_else(|| item.get("allowed_decisions").and_then(|v| v.as_array()))
    .or_else(|| item.get("available_decisions").and_then(|v| v.as_array()))
    .or_else(|| item.get("actions").and_then(|v| v.as_array()));
  if let Some(arr) = raw_opts {
    for opt in arr {
      if let Some(kind) = opt
        .as_str()
        .or_else(|| {
          opt
            .get("kind")
            .or_else(|| opt.get("decision"))
            .or_else(|| opt.get("value"))
            .or_else(|| opt.get("id"))
            .and_then(|k| k.as_str())
        })
        .map(str::trim)
        .filter(|s| !s.is_empty())
      {
        let kind_low = kind.to_ascii_lowercase();
        let is_allow_always = kind_low.contains("allow") && kind_low.contains("always");
        if is_allow_always && resolved_scope.is_none() {
          resolved_scope = opt
            .get("label")
            .and_then(|l| l.get("scope"))
            .and_then(|s| s.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        }
        options.push(map_muse_decision_option(kind));
      }
    }
  }
  if options.is_empty() {
    options.push(map_muse_decision_option("allow_once"));
    options.push(map_muse_decision_option("deny"));
  }

  let allow_always_scope = resolved_scope
    .or_else(|| {
      item
        .get("always_scope")
        .or_else(|| item.get("allow_always_scope"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
    })
    .or_else(|| {
      let space_grant = item
        .get("space_reader_grant_eligible")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
      let has_connector = item
        .get("connector_slug")
        .and_then(|v| v.as_str())
        .is_some_and(|s| !s.trim().is_empty());
      if space_grant || has_connector {
        Some("entity".to_string())
      } else {
        Some("destination_domain".to_string())
      }
    });

  let message_revision = item
    .get("message_revision")
    .or_else(|| item.get("expected_message_revision"))
    .and_then(|v| v.as_i64());

  let mut hint_parts: Vec<String> = ["approval_type", "tool_name", "action_type"]
    .into_iter()
    .filter_map(|k| {
      item
        .get(k)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
    })
    .collect();
  if item
    .get("credential_selection_required")
    .or_else(|| item.get("credentialSelectionRequired"))
    .and_then(|v| v.as_bool())
    == Some(true)
  {
    hint_parts.push("credential_selection_required".to_string());
  }
  if item
    .get("requires_vault_preapproval")
    .or_else(|| item.get("vault_preapproval"))
    .and_then(|v| v.as_bool())
    == Some(true)
    || item.get("vault_preapproval").is_some_and(|v| v.is_object())
  {
    hint_parts.push("vault_preapproval".to_string());
  }
  if let Some(conn_slug) = item
    .get("connector_slug")
    .or_else(|| item.get("connector"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
  {
    hint_parts.push(conn_slug.to_string());
  }
  let display_hint = if hint_parts.is_empty() {
    None
  } else {
    Some(hint_parts.join(" | "))
  };

  let approval_type = item
    .get("approval_type")
    .or_else(|| item.get("action_type"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(ToString::to_string);
  let tool_name = item
    .get("tool_name")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(ToString::to_string);
  let target_host = host_hint.map(ToString::to_string);
  let observed_command = cmd_hint.map(ToString::to_string);
  let connector_slug = item
    .get("connector_slug")
    .or_else(|| item.get("connector"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(ToString::to_string);

  let session_ids = extract_muse_approval_session_ids(item);
  let clean_session_id = session_ids.first().cloned();
  MuseParsedApproval {
    request: DirectApprovalRequest {
      provider: "muse".to_string(),
      approval_id,
      conversation_id: clean_session_id,
      dispatch_id: None,
      display_hint,
      approval_type,
      tool_name,
      target_host,
      observed_command,
      connector_slug,
      raw_approval: Some(sanitize_raw_approval_value(item, 0)),
      message_revision,
      allow_always_scope,
      input_mode: None,
      input_placeholder: None,
      summary,
      options,
    },
    session_ids,
  }
}

fn build_muse_upload_rel_path(filename: &str, idx: usize) -> String {
  let clean = filename.trim();
  let (stem, ext) = match clean.rfind('.') {
    Some(pos) if pos > 0 => (&clean[..pos], &clean[pos..]),
    _ => (clean, ""),
  };
  let safe_stem: String = stem
    .chars()
    .map(|c| {
      if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
        c
      } else {
        '_'
      }
    })
    .take(48)
    .collect();
  let safe_stem = if safe_stem.is_empty() { "file" } else { &safe_stem };
  let safe_ext: String = ext
    .chars()
    .filter(|c| c.is_ascii_alphanumeric() || *c == '.')
    .take(16)
    .collect();
  let tag = &Uuid::new_v4().simple().to_string()[..6];
  format!("workspace/user/files/{safe_stem}_{idx}_{tag}{safe_ext}")
}

fn format_muse_fs_error_detail(resp: &Value) -> String {
  if resp.is_null() {
    return String::new();
  }
  let raw = resp
    .get("error")
    .or_else(|| resp.get("message"))
    .or_else(|| resp.get("detail"))
    .or_else(|| resp.get("msg"))
    .and_then(|v| v.as_str())
    .filter(|s| !s.trim().is_empty())
    .map(ToString::to_string)
    .or_else(|| resp.as_str().filter(|s| !s.trim().is_empty()).map(ToString::to_string))
    .unwrap_or_else(|| resp.to_string());
  raw
    .split_whitespace()
    .collect::<Vec<_>>()
    .join(" ")
    .chars()
    .take(180)
    .collect()
}

async fn send_muse_fs_write(
  conn: &mut MuseNoiseConn,
  path: &str,
  data_b64: &str,
  overwrite: bool,
  append: bool,
  create_parent: bool,
  timeout: Duration,
) -> Result<(u64, Value), String> {
  let write_body = serde_json::json!({
    "path": path,
    "data_base64": data_b64,
    "overwrite": overwrite,
    "append": append,
    "create_parent": create_parent,
  })
  .to_string();
  conn
    .unary_json(
      SERVICE_DAEMON,
      "POST",
      "/fs/write",
      write_body.as_bytes(),
      timeout,
    )
    .await
}

async fn upload_muse_chunked_bytes(
  conn: &mut MuseNoiseConn,
  rel_path: &str,
  filename: &str,
  raw_bytes: &[u8],
) -> Result<(), String> {
  let mut write_path = format!("/{rel_path}");
  if raw_bytes.is_empty() {
    let (mut st, mut resp) = send_muse_fs_write(
      conn,
      &write_path,
      "",
      true,
      false,
      true,
      Duration::from_secs(20),
    )
    .await?;
    if st == 400 {
      let (retry_st, retry_resp) = send_muse_fs_write(
        conn,
        rel_path,
        "",
        true,
        false,
        true,
        Duration::from_secs(20),
      )
      .await?;
      st = retry_st;
      resp = retry_resp;
    }
    if !(200..300).contains(&st) {
      let detail = format_muse_fs_error_detail(&resp);
      return Err(if detail.is_empty() {
        format!("Muse 写入空文件「{filename}」返回 HTTP {st}")
      } else {
        format!("Muse 写入空文件「{filename}」返回 HTTP {st}: {detail}")
      });
    }
    return Ok(());
  }

  let mut need_single_write_fallback = false;
  let mut last_append_err: Option<(u64, Value)> = None;
  for (c_idx, chunk) in raw_bytes.chunks(MUSE_FS_CHUNK_BYTES).enumerate() {
    let chunk_b64 = base64::engine::general_purpose::STANDARD.encode(chunk);
    let (mut st, mut resp) = send_muse_fs_write(
      conn,
      &write_path,
      &chunk_b64,
      c_idx == 0,
      c_idx > 0,
      c_idx == 0,
      Duration::from_secs(30),
    )
    .await?;
    if st == 400 && c_idx == 0 && write_path != rel_path {
      let (retry_st, retry_resp) = send_muse_fs_write(
        conn,
        rel_path,
        &chunk_b64,
        true,
        false,
        true,
        Duration::from_secs(30),
      )
      .await?;
      if (200..300).contains(&retry_st) {
        write_path = rel_path.to_string();
      }
      st = retry_st;
      resp = retry_resp;
    }
    if st == 400 && c_idx > 0 {
      last_append_err = Some((st, resp));
      need_single_write_fallback = true;
      break;
    }
    if !(200..300).contains(&st) {
      let detail = format_muse_fs_error_detail(&resp);
      return Err(if detail.is_empty() {
        format!("Muse 分片上传「{filename}」返回 HTTP {st}")
      } else {
        format!("Muse 分片上传「{filename}」返回 HTTP {st}: {detail}")
      });
    }
  }
  if need_single_write_fallback {
    if raw_bytes.len() > MUSE_SINGLE_WRITE_FALLBACK_MAX {
      let (st, resp) = last_append_err.unwrap_or((400, Value::Null));
      let detail = format_muse_fs_error_detail(&resp);
      return Err(if detail.is_empty() {
        format!("Muse 分片追加上传「{filename}」返回 HTTP {st}")
      } else {
        format!("Muse 分片追加上传「{filename}」返回 HTTP {st}: {detail}")
      });
    }
    let full_b64 = base64::engine::general_purpose::STANDARD.encode(raw_bytes);
    let (mut st, mut resp) = send_muse_fs_write(
      conn,
      &write_path,
      &full_b64,
      true,
      false,
      true,
      Duration::from_secs(45),
    )
    .await?;
    if st == 400 && write_path != rel_path {
      let (retry_st, retry_resp) = send_muse_fs_write(
        conn,
        rel_path,
        &full_b64,
        true,
        false,
        true,
        Duration::from_secs(45),
      )
      .await?;
      st = retry_st;
      resp = retry_resp;
    }
    if !(200..300).contains(&st) {
      let detail = format_muse_fs_error_detail(&resp);
      return Err(if detail.is_empty() {
        format!("Muse 上传「{filename}」返回 HTTP {st}")
      } else {
        format!("Muse 上传「{filename}」返回 HTTP {st}: {detail}")
      });
    }
  }
  Ok(())
}

#[cfg(desktop)]
async fn upload_muse_local_file(
  conn: &mut MuseNoiseConn,
  rel_path: &str,
  filename: &str,
  local_path: &str,
) -> Result<(), String> {
  let path_owned = local_path.to_string();
  let fname_open = filename.to_string();
  let (file_len, opened_file) =
    tokio::task::spawn_blocking(move || -> Result<(u64, std::fs::File), String> {
      let meta = std::fs::metadata(&path_owned)
        .map_err(|e| format!("无法读取本地附件「{fname_open}」: {e}"))?;
      if !meta.is_file() {
        return Err(format!("本地附件「{fname_open}」不是普通文件"));
      }
      if meta.len() > MUSE_MAX_LOCAL_STREAM_BYTES {
        return Err(format!("本地附件「{fname_open}」超过 200MB 上传上限"));
      }
      let file = std::fs::File::open(&path_owned)
        .map_err(|e| format!("打开本地附件「{fname_open}」失败: {e}"))?;
      Ok((meta.len(), file))
    })
    .await
    .map_err(|e| format!("打开本地附件「{filename}」任务异常: {e}"))??;
  if file_len == 0 {
    return upload_muse_chunked_bytes(conn, rel_path, filename, &[]).await;
  }
  let mut file_slot = Some(opened_file);
  let mut buf_slot = Some(vec![0u8; MUSE_FS_CHUNK_BYTES]);
  let mut write_path = format!("/{rel_path}");
  let mut c_idx = 0usize;
  let mut need_single_write_fallback = false;
  let mut last_append_err: Option<(u64, Value)> = None;
  loop {
    let mut f = file_slot
      .take()
      .ok_or_else(|| format!("本地附件「{filename}」句柄丢失"))?;
    let mut b = buf_slot
      .take()
      .ok_or_else(|| format!("本地附件「{filename}」缓冲区丢失"))?;
    let fname_chunk = filename.to_string();
    let (f_back, b_back, n, chunk_b64) = tokio::task::spawn_blocking(
      move || -> Result<(std::fs::File, Vec<u8>, usize, String), String> {
        use std::io::Read as _;
        let n = f
          .read(&mut b)
          .map_err(|e| format!("读取本地附件「{fname_chunk}」失败: {e}"))?;
        let encoded = if n > 0 {
          base64::engine::general_purpose::STANDARD.encode(&b[..n])
        } else {
          String::new()
        };
        Ok((f, b, n, encoded))
      },
    )
    .await
    .map_err(|e| format!("分片读取本地附件「{filename}」任务异常: {e}"))??;
    file_slot = Some(f_back);
    buf_slot = Some(b_back);
    if n == 0 {
      break;
    }
    let (mut st, mut resp) = send_muse_fs_write(
      conn,
      &write_path,
      &chunk_b64,
      c_idx == 0,
      c_idx > 0,
      c_idx == 0,
      Duration::from_secs(30),
    )
    .await?;
    if st == 400 && c_idx == 0 && write_path != rel_path {
      let (retry_st, retry_resp) = send_muse_fs_write(
        conn,
        rel_path,
        &chunk_b64,
        true,
        false,
        true,
        Duration::from_secs(30),
      )
      .await?;
      if (200..300).contains(&retry_st) {
        write_path = rel_path.to_string();
      }
      st = retry_st;
      resp = retry_resp;
    }
    if st == 400 && c_idx > 0 {
      last_append_err = Some((st, resp));
      need_single_write_fallback = true;
      break;
    }
    if !(200..300).contains(&st) {
      let detail = format_muse_fs_error_detail(&resp);
      return Err(if detail.is_empty() {
        format!("Muse 分片上传本地大文件「{filename}」返回 HTTP {st}")
      } else {
        format!("Muse 分片上传本地大文件「{filename}」返回 HTTP {st}: {detail}")
      });
    }
    c_idx += 1;
  }
  drop(file_slot);
  if need_single_write_fallback {
    if file_len > MUSE_SINGLE_WRITE_FALLBACK_MAX as u64 {
      let (st, resp) = last_append_err.unwrap_or((400, Value::Null));
      let detail = format_muse_fs_error_detail(&resp);
      return Err(if detail.is_empty() {
        format!("Muse 分片追加上传本地大文件「{filename}」返回 HTTP {st}")
      } else {
        format!("Muse 分片追加上传本地大文件「{filename}」返回 HTTP {st}: {detail}")
      });
    }
    let path_fallback = local_path.to_string();
    let fname_fallback = filename.to_string();
    let full_b64 = tokio::task::spawn_blocking(move || -> Result<String, String> {
      let full_bytes = std::fs::read(&path_fallback)
        .map_err(|e| format!("读取本地附件「{fname_fallback}」失败: {e}"))?;
      Ok(base64::engine::general_purpose::STANDARD.encode(&full_bytes))
    })
    .await
    .map_err(|e| format!("回退读取本地附件「{filename}」任务异常: {e}"))??;
    let (mut st, mut resp) = send_muse_fs_write(
      conn,
      &write_path,
      &full_b64,
      true,
      false,
      true,
      Duration::from_secs(45),
    )
    .await?;
    if st == 400 && write_path != rel_path {
      let (retry_st, retry_resp) = send_muse_fs_write(
        conn,
        rel_path,
        &full_b64,
        true,
        false,
        true,
        Duration::from_secs(45),
      )
      .await?;
      st = retry_st;
      resp = retry_resp;
    }
    if !(200..300).contains(&st) {
      let detail = format_muse_fs_error_detail(&resp);
      return Err(if detail.is_empty() {
        format!("Muse 上传本地文件「{filename}」返回 HTTP {st}")
      } else {
        format!("Muse 上传本地文件「{filename}」返回 HTTP {st}: {detail}")
      });
    }
  }
  Ok(())
}

fn format_muse_upload_size(bytes: u64) -> String {
  if bytes >= 1024 * 1024 {
    format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
  } else if bytes >= 1024 {
    format!("{:.0} KB", bytes as f64 / 1024.0)
  } else {
    format!("{bytes} B")
  }
}

fn append_muse_uploaded_file_manifest(prompt: &str, items: &[Value]) -> String {
  let mut lines = Vec::new();
  for item in items {
    if item.get("type").and_then(|v| v.as_str()) != Some("file_ref") {
      continue;
    }
    let Some(rel_path) = item
      .get("path")
      .and_then(|v| v.as_str())
      .map(str::trim)
      .filter(|s| !s.is_empty())
    else {
      continue;
    };
    let clean_rel = rel_path.trim_start_matches('/');
    if prompt.contains(clean_rel) {
      continue;
    }
    let filename = item
      .get("filename")
      .and_then(|v| v.as_str())
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .unwrap_or(clean_rel);
    let mime = item
      .get("mime_type")
      .and_then(|v| v.as_str())
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .unwrap_or("application/octet-stream");
    lines.push(format!(
      "- {filename} ({mime})：/{clean_rel}（工作区相对路径：{clean_rel}）"
    ));
  }
  if lines.is_empty() {
    return prompt.to_string();
  }
  let block = format!("[已上传至工作区的参考附件]\n{}", lines.join("\n"));
  if prompt.trim().is_empty() {
    block
  } else {
    format!("{}\n\n{block}", prompt.trim_end())
  }
}

async fn upload_muse_attachments(
  conn: &mut MuseNoiseConn,
  attachments: &[DirectUploadAttachment],
) -> Result<Vec<Value>, String> {
  upload_muse_attachments_with_progress(conn, attachments, None).await
}

fn lookup_muse_upload_dedup(vm_id: &str, sha256_hex: &str, size: u64) -> Option<String> {
  if vm_id.trim().is_empty() || sha256_hex.is_empty() || size == 0 {
    return None;
  }
  let cache = MUSE_UPLOAD_DEDUP_CACHE.get()?;
  let mut guard = cache.lock().ok()?;
  let key = (vm_id.to_string(), sha256_hex.to_string(), size);
  if let Some((path, ts)) = guard.get_mut(&key) {
    if ts.elapsed() < MUSE_UPLOAD_DEDUP_TTL {
      *ts = Instant::now();
      return Some(path.clone());
    }
    guard.remove(&key);
  }
  None
}

fn store_muse_upload_dedup(vm_id: &str, sha256_hex: String, size: u64, rel_path: String) {
  if vm_id.trim().is_empty() || sha256_hex.is_empty() || size == 0 || rel_path.trim().is_empty() {
    return;
  }
  let cache = MUSE_UPLOAD_DEDUP_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
  if let Ok(mut guard) = cache.lock() {
    guard.retain(|_, (_, ts)| ts.elapsed() < MUSE_UPLOAD_DEDUP_TTL);
    if guard.len() >= MAX_MUSE_UPLOAD_DEDUP_ENTRIES {
      if let Some(oldest_k) = guard
        .iter()
        .min_by_key(|(_, (_, ts))| *ts)
        .map(|(k, _)| k.clone())
      {
        guard.remove(&oldest_k);
      }
    }
    guard.insert(
      (vm_id.to_string(), sha256_hex, size),
      (rel_path, Instant::now()),
    );
  }
}

#[cfg(desktop)]
async fn hash_local_file_sha256_and_size(local_path: &str) -> Option<(String, u64)> {
  let path_owned = local_path.to_string();
  tokio::task::spawn_blocking(move || {
    use std::io::Read as _;
    let meta = std::fs::metadata(&path_owned).ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MUSE_MAX_LOCAL_STREAM_BYTES {
      return None;
    }
    let size = meta.len();
    let mtime_nanos = meta
      .modified()
      .ok()
      .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
      .map(|d| d.as_nanos())
      .unwrap_or(0);
    let cache_key = (path_owned.clone(), mtime_nanos, size);
    if mtime_nanos > 0 {
      if let Some(cache) = LOCAL_FILE_SHA256_CACHE.get() {
        if let Ok(mut guard) = cache.lock() {
          if let Some((cached_hex, ts)) = guard.get_mut(&cache_key) {
            *ts = Instant::now();
            return Some((cached_hex.clone(), size));
          }
        }
      }
    }
    let mut f = std::fs::File::open(&path_owned).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 262_144];
    loop {
      let n = f.read(&mut buf).ok()?;
      if n == 0 {
        break;
      }
      hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    if mtime_nanos > 0 {
      let cache = LOCAL_FILE_SHA256_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
      if let Ok(mut guard) = cache.lock() {
        if guard.len() >= MAX_LOCAL_FILE_SHA256_CACHE_ENTRIES {
          if let Some(oldest_k) = guard
            .iter()
            .min_by_key(|(_, (_, ts))| *ts)
            .map(|(k, _)| k.clone())
          {
            guard.remove(&oldest_k);
          }
        }
        guard.insert(cache_key, (hex.clone(), Instant::now()));
      }
    }
    Some((hex, size))
  })
  .await
  .ok()
  .flatten()
}

async fn list_muse_uploaded_filenames(conn: &mut MuseNoiseConn) -> Option<HashSet<String>> {
  let body = serde_json::json!({ "path": "workspace/user/files" }).to_string();
  let (st, val) = conn
    .unary_json(
      SERVICE_DAEMON,
      "POST",
      "/fs/list",
      body.as_bytes(),
      Duration::from_secs(8),
    )
    .await
    .ok()?;
  if !(200..300).contains(&st) {
    return None;
  }
  let root = val.get("result").unwrap_or(&val);
  let entries = root
    .as_array()
    .or_else(|| root.get("entries").and_then(|v| v.as_array()))
    .or_else(|| root.get("items").and_then(|v| v.as_array()))
    .or_else(|| root.get("files").and_then(|v| v.as_array()))?;
  let mut names = HashSet::new();
  for ent in entries {
    let raw = ent
      .get("name")
      .or_else(|| ent.get("path"))
      .and_then(|v| v.as_str())
      .or_else(|| ent.as_str())
      .unwrap_or("")
      .trim();
    if let Some(fname) = raw.rsplit('/').next().filter(|s| !s.is_empty()) {
      names.insert(fname.to_string());
    }
  }
  Some(names)
}

async fn upload_muse_attachments_with_progress(
  conn: &mut MuseNoiseConn,
  attachments: &[DirectUploadAttachment],
  progress_tx: Option<&tokio::sync::mpsc::UnboundedSender<String>>,
) -> Result<Vec<Value>, String> {
  let mut items = Vec::with_capacity(attachments.len());
  let mut inline_image_bytes: usize = 0;
  let total = attachments.len();
  let mut remote_uploaded_names_checked = false;
  let mut remote_uploaded_names: Option<HashSet<String>> = None;
  for (idx, att) in attachments.iter().enumerate() {
    let mime = if att.mime_type.trim().is_empty() {
      "application/octet-stream"
    } else {
      att.mime_type.trim()
    };
    let rel_path = build_muse_upload_rel_path(&att.name, idx);
    let local_p_opt = att
      .local_path
      .as_deref()
      .map(str::trim)
      .filter(|s| !s.is_empty());

    if let Some(tx) = progress_tx {
      let approx_bytes = if att.size > 0 {
        att.size as u64
      } else if let Some(p) = local_p_opt {
        let p_owned = p.to_string();
        tokio::task::spawn_blocking(move || std::fs::metadata(&p_owned).ok().map(|m| m.len()).unwrap_or(0))
          .await
          .unwrap_or(0)
      } else {
        0
      };
      let size_hint = if approx_bytes > 0 {
        format!(" ({})", format_muse_upload_size(approx_bytes))
      } else {
        String::new()
      };
      let _ = tx.send(format!(
        "正在上传参考素材 ({}/{total})：{}{size_hint}…",
        idx + 1,
        att.name
      ));
    }

    if let Some(local_p) = local_p_opt {
      // Native multimodal vision passthrough: small local images (<= 2 MiB, <= 3 MiB total)
      // are sent inline as {"type":"image","data_base64":...} so Muse sees them natively
      // without executing shell scripts to read file_ref paths.
      #[cfg(desktop)]
      if att.data_base64.trim().is_empty() && mime.starts_with("image/") {
        let p_owned = local_p.to_string();
        let remaining_inline = MUSE_INLINE_TOTAL_IMAGE_MAX.saturating_sub(inline_image_bytes);
        let inline_cap = MUSE_INLINE_SINGLE_IMAGE_MAX.min(remaining_inline);
        if inline_cap > 0 {
          let small_b64: Option<(usize, &'static str, String)> =
            tokio::task::spawn_blocking(move || {
              let meta = std::fs::metadata(&p_owned).ok()?;
              let len = meta.len() as usize;
              if !meta.is_file() || len == 0 || len > inline_cap {
                return None;
              }
              let bytes = std::fs::read(&p_owned).ok()?;
              if bytes.is_empty() || bytes.len() > inline_cap {
                return None;
              }
              // Only inline vision formats verified by magic bytes; SVG/HEIC/BMP/mismatches stay on file_ref.
              let magic_mime = detect_mime_from_magic(&bytes)?;
              if !matches!(
                magic_mime,
                "image/png" | "image/jpeg" | "image/webp" | "image/gif"
              ) {
                return None;
              }
              Some((
                bytes.len(),
                magic_mime,
                base64::engine::general_purpose::STANDARD.encode(&bytes),
              ))
            })
            .await
            .ok()
            .flatten();
          if let Some((byte_len, verified_mime, b64)) = small_b64 {
            inline_image_bytes = inline_image_bytes.saturating_add(byte_len);
            items.push(serde_json::json!({
              "type": "image",
              "mime_type": verified_mime,
              "data_base64": b64,
              "filename": att.name,
            }));
            continue;
          }
        }
      }
      let prefer_local_stream = att.data_base64.trim().is_empty()
        || !mime.starts_with("image/")
        || att.size > MUSE_INLINE_SINGLE_IMAGE_MAX;
      if prefer_local_stream {
        #[cfg(desktop)]
        {
          let hash_meta = hash_local_file_sha256_and_size(local_p).await;
          if let Some((ref sha_hex, file_size)) = hash_meta {
            if let Some(cached_rel) = lookup_muse_upload_dedup(&conn.vm_id, sha_hex, file_size) {
              if !remote_uploaded_names_checked {
                remote_uploaded_names_checked = true;
                remote_uploaded_names = list_muse_uploaded_filenames(conn).await;
              }
              let cached_fname = cached_rel.rsplit('/').next().unwrap_or("");
              let exists_on_vm = remote_uploaded_names
                .as_ref()
                .is_some_and(|set| set.contains(cached_fname));
              if exists_on_vm {
                items.push(serde_json::json!({
                  "type": "file_ref",
                  "mime_type": mime,
                  "path": cached_rel,
                  "filename": att.name,
                }));
                continue;
              }
            }
          }
          upload_muse_local_file(conn, &rel_path, &att.name, local_p).await?;
          if let Some((sha_hex, file_size)) = hash_meta {
            store_muse_upload_dedup(&conn.vm_id, sha_hex, file_size, rel_path.clone());
          }
          items.push(serde_json::json!({
            "type": "file_ref",
            "mime_type": mime,
            "path": rel_path,
            "filename": att.name,
          }));
          continue;
        }
        #[cfg(not(desktop))]
        if att.data_base64.trim().is_empty() {
          let _ = local_p;
          return Err(format!("移动端无法直接读取本地路径附件「{}」", att.name));
        }
      }
    }

    let raw_bytes = base64::engine::general_purpose::STANDARD
      .decode(att.data_base64.trim())
      .map_err(|e| format!("解码附件「{}」失败: {e}", att.name))?;
    if mime.starts_with("image/")
      && !raw_bytes.is_empty()
      && raw_bytes.len() <= MUSE_INLINE_SINGLE_IMAGE_MAX
      && inline_image_bytes.saturating_add(raw_bytes.len()) <= MUSE_INLINE_TOTAL_IMAGE_MAX
    {
      inline_image_bytes = inline_image_bytes.saturating_add(raw_bytes.len());
      items.push(serde_json::json!({
        "type": "image",
        "mime_type": mime,
        "data_base64": att.data_base64.trim(),
        "filename": att.name,
      }));
      continue;
    }

    let raw_sha = if !raw_bytes.is_empty() {
      let digest = Sha256::digest(&raw_bytes);
      Some(digest.iter().map(|b| format!("{b:02x}")).collect::<String>())
    } else {
      None
    };
    if let Some(ref sha_hex) = raw_sha {
      if let Some(cached_rel) =
        lookup_muse_upload_dedup(&conn.vm_id, sha_hex, raw_bytes.len() as u64)
      {
        if !remote_uploaded_names_checked {
          remote_uploaded_names_checked = true;
          remote_uploaded_names = list_muse_uploaded_filenames(conn).await;
        }
        let cached_fname = cached_rel.rsplit('/').next().unwrap_or("");
        if remote_uploaded_names
          .as_ref()
          .is_some_and(|set| set.contains(cached_fname))
        {
          items.push(serde_json::json!({
            "type": "file_ref",
            "mime_type": mime,
            "path": cached_rel,
            "filename": att.name,
          }));
          continue;
        }
      }
    }

    upload_muse_chunked_bytes(conn, &rel_path, &att.name, &raw_bytes).await?;
    if let Some(sha_hex) = raw_sha {
      store_muse_upload_dedup(&conn.vm_id, sha_hex, raw_bytes.len() as u64, rel_path.clone());
    }

    items.push(serde_json::json!({
      "type": "file_ref",
      "mime_type": mime,
      "path": rel_path,
      "filename": att.name,
    }));
  }
  Ok(items)
}

async fn connect_muse_noise(
  client: &reqwest::Client,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
) -> ProtocolOutcome<MuseNoiseConn> {
  connect_muse_noise_with_refresh_tagged(client, proxy_url, cookie_header, false, None).await
}

async fn connect_muse_noise_for_account(
  client: &reqwest::Client,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  account_uuid: &str,
) -> ProtocolOutcome<MuseNoiseConn> {
  connect_muse_noise_with_refresh_tagged(
    client,
    proxy_url,
    cookie_header,
    false,
    Some(account_uuid),
  )
  .await
}

async fn connect_muse_noise_with_refresh(
  client: &reqwest::Client,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  force_refresh_first: bool,
) -> ProtocolOutcome<MuseNoiseConn> {
  connect_muse_noise_with_refresh_tagged(
    client,
    proxy_url,
    cookie_header,
    force_refresh_first,
    None,
  )
  .await
}

async fn connect_muse_noise_with_refresh_tagged(
  client: &reqwest::Client,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  force_refresh_first: bool,
  account_uuid: Option<&str>,
) -> ProtocolOutcome<MuseNoiseConn> {
  let mut last_ws_err = None;
  for attempt in 0..3 {
    if attempt > 0 {
      tokio::time::sleep(Duration::from_millis(800)).await;
    }
    let creds = match get_cached_or_fetch_creds_tagged(
      client,
      cookie_header,
      proxy_url,
      force_refresh_first || attempt > 0,
      account_uuid,
    )
    .await
    {
      ProtocolOutcome::Ok(c) => c,
      ProtocolOutcome::NeedsAuth(m) => return ProtocolOutcome::NeedsAuth(m),
      ProtocolOutcome::FallbackWebView(m) => {
        if attempt < 2 && crate::protocol_client::is_transient_pre_send_error_message(&m) {
          evict_protocol_http_client(proxy_url);
          last_ws_err = Some(m);
          continue;
        }
        return ProtocolOutcome::FallbackWebView(m);
      }
      ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
    };

    let request_id = Uuid::new_v4().hyphenated().to_string();
    let mut ws_url = if attempt == 0 {
      resolve_noise_ws_url(&creds.gateway_url)
    } else {
      url::Url::parse(DEFAULT_MUSE_NOISE_WS).unwrap()
    };
    let Some(ws_host) = ws_url.host_str().map(ToString::to_string) else {
      last_ws_err = Some("Muse 网关地址缺少主机名".to_string());
      continue;
    };
    let ws_port = ws_url.port_or_known_default().unwrap_or(443);
    {
      let mut q = ws_url.query_pairs_mut();
      q.append_pair("vm_id", &creds.vm_id);
      q.append_pair("auth_token", &creds.auth_token);
      if let Some(ref nt) = creds.notary_token {
        q.append_pair("notary_token", nt);
      }
      q.append_pair("app_id", "hatch-web");
      q.append_pair("request_id", &request_id);
    }

    let tcp_stream = match crate::proxy_bridge::connect_proxied_tcp(proxy_url, &ws_host, ws_port).await {
      Ok(s) => s,
      Err(e) => {
        let safe_err = sanitize_muse_error_text(&e.to_string(), 400);
        last_ws_err = Some(format!("Muse Noise 代理隧道建立失败: {safe_err}"));
        continue;
      }
    };

    let mut ws = match tokio::time::timeout(
      Duration::from_secs(12),
      tokio_tungstenite::client_async_tls(ws_url.as_str(), tcp_stream),
    )
    .await
    {
      Ok(Ok((ws, _))) => ws,
      Ok(Err(e)) => {
        let safe_err = sanitize_muse_error_text(&e.to_string(), 400);
        last_ws_err = Some(format!("Muse Noise WS 连接失败: {safe_err}"));
        continue;
      }
      Err(_) => {
        last_ws_err = Some("Muse Noise WS 连接超时".to_string());
        continue;
      }
    };

    let builder = snow::Builder::new(NOISE_PATTERN.parse().unwrap());
    let keypair = match builder.generate_keypair() {
      Ok(kp) => kp,
      Err(e) => return ProtocolOutcome::FallbackWebView(format!("Noise 密钥生成失败: {e}")),
    };
    let mut hs = match builder.local_private_key(&keypair.private).build_initiator() {
      Ok(h) => h,
      Err(e) => return ProtocolOutcome::FallbackWebView(format!("Noise 初始化失败: {e}")),
    };

    let mut buf = vec![0u8; 65535];
    let len1 = match hs.write_message(&[], &mut buf) {
      Ok(n) => n,
      Err(e) => return ProtocolOutcome::FallbackWebView(format!("Noise Msg1 失败: {e}")),
    };
    if ws.send(Message::Binary(buf[..len1].to_vec().into())).await.is_err() {
      last_ws_err = Some("Muse Noise Msg1 发送失败".to_string());
      continue;
    }

    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let msg2 = loop {
      let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
      if remaining.is_zero() {
        last_ws_err = Some("Muse Noise Msg2 读取超时".to_string());
        break None;
      }
      match tokio::time::timeout(remaining, ws.next()).await {
        Ok(Some(Ok(Message::Binary(b)))) => break Some(b),
        Ok(Some(Ok(Message::Ping(p)))) => {
          if ws.send(Message::Pong(p)).await.is_err() {
            last_ws_err = Some("Muse Noise Msg2 Ping 回复失败".to_string());
            break None;
          }
        }
        Ok(Some(Ok(Message::Pong(_)))) => continue,
        Ok(Some(Ok(Message::Close(_)))) => {
          last_ws_err = Some("Muse Noise Msg2 读取失败（连接已关闭）".to_string());
          break None;
        }
        Ok(Some(Ok(_))) => continue,
        Ok(Some(Err(e))) => {
          last_ws_err = Some(format!("Muse Noise Msg2 读取失败: {e}"));
          break None;
        }
        Ok(None) => {
          last_ws_err = Some("Muse Noise Msg2 读取失败（流结束）".to_string());
          break None;
        }
        Err(_) => {
          last_ws_err = Some("Muse Noise Msg2 读取超时".to_string());
          break None;
        }
      }
    };
    let Some(msg2) = msg2 else {
      let _ = ws.close(None).await;
      continue;
    };

    let len2 = match hs.read_message(&msg2, &mut buf) {
      Ok(n) => n,
      Err(e) => {
        last_ws_err = Some(format!("Noise Msg2 解密失败: {e}"));
        let _ = ws.close(None).await;
        continue;
      }
    };
    let payload2 = &buf[..len2];
    if payload2.windows(12).any(|w| w == b"confidential") {
      return ProtocolOutcome::FallbackWebView("Muse CVM 机密实例需走网页端".to_string());
    }

    let len3 = match hs.write_message(&[], &mut buf) {
      Ok(n) => n,
      Err(e) => {
        last_ws_err = Some(format!("Noise Msg3 失败: {e}"));
        let _ = ws.close(None).await;
        continue;
      }
    };
    if ws.send(Message::Binary(buf[..len3].to_vec().into())).await.is_err() {
      last_ws_err = Some("Muse Noise Msg3 发送失败".to_string());
      continue;
    }

    let transport = match hs.into_stateless_transport_mode() {
      Ok(t) => t,
      Err(e) => {
        last_ws_err = Some(format!("Noise 切换传输态失败: {e}"));
        continue;
      }
    };

    return ProtocolOutcome::Ok(MuseNoiseConn {
      vm_id: creds.vm_id,
      ws,
      transport,
      send_nonce: 0,
      recv_nonce: 0,
      assemblies: HashMap::new(),
      next_stream_id: 2,
      stream_line_bufs: HashMap::new(),
      queued_sub_lines: VecDeque::new(),
      ended_stream_ids: HashSet::new(),
      stream_errors: HashMap::new(),
      created_at: Instant::now(),
      poisoned: false,
      last_err_pre_send: false,
      proxy_url_key: proxy_url
        .and_then(|u| crate::proxy_bridge::resolve_local_http_proxy(u).ok())
        .map(|u| u.to_string())
        .or_else(|| proxy_url.map(|u| u.as_str().to_string()))
        .unwrap_or_default(),
    });
  }

  ProtocolOutcome::FallbackWebView(
    last_ws_err.unwrap_or_else(|| "Muse Noise WS 连接失败".to_string()),
  )
}

fn is_muse_idle_activity(code: &str) -> bool {
  matches!(
    code,
    ""
      | "idle"
      | "ready"
      | "done"
      | "completed"
      | "finished"
      | "stopped"
      | "error"
      | "failed"
      | "available"
      | "standby"
      | "online"
      | "sleeping"
      | "waiting_for_user"
      | "waiting_input"
  )
}

fn is_muse_waiting_activity(code: &str) -> bool {
  matches!(
    code,
    "waiting_for_subagents"
      | "waiting_subagent"
      | "running_tool"
      | "executing"
      | "tool_use"
      | "tool_call"
      | "subagent_running"
      | "thinking"
      | "working"
      | "processing"
      | "planning"
      | "rendering"
      | "generating"
      | "queued"
      | "busy"
      | "searching"
      | "reading"
      | "writing"
      | "browsing"
      | "running"
  )
}

fn is_muse_active_activity(code: &str) -> bool {
  !code.is_empty() && !is_muse_idle_activity(code)
}

fn is_muse_non_blocking_activity(code: &str) -> bool {
  is_muse_idle_activity(code)
    || matches!(
      code,
      "responding" | "streaming" | "answering" | "writing_response" | "replying"
    )
}

/// Open-set blocking activity check: any non-idle, non-streaming activity code (including
/// future Muse native tools/modes) prevents premature 2.5s settlement.
fn is_muse_blocking_activity(code: &str) -> bool {
  !is_muse_non_blocking_activity(code)
}

fn is_muse_terminal_tool_event(ev_low: &str) -> bool {
  ["result", "done", "complete", "finish", "end", "error", "fail", "cancel"]
    .iter()
    .any(|kw| ev_low.contains(kw))
}

fn is_muse_subagent_event(ev: &Value, payload: &Value) -> bool {
  for container in [ev, payload] {
    for key in ["stream_lane", "transcript_surface"] {
      if container
        .get(key)
        .and_then(|v| v.as_str())
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("subagent"))
      {
        return true;
      }
    }
  }
  false
}

fn is_muse_approval_activity(code: &str) -> bool {
  let low = code.to_ascii_lowercase();
  low.contains("approv")
    || low.contains("permission")
    || low.contains("consent")
    || low.contains("confirm")
    || low.contains("egress")
    || low.contains("requires_action")
    || low.contains("action_required")
    || contains_review_keyword(&low)
}

fn percent_decode_url_path(input: &str) -> Option<String> {
  let bytes = input.as_bytes();
  let mut out = Vec::with_capacity(bytes.len());
  let mut i = 0usize;
  while i < bytes.len() {
    if bytes[i] == b'%' && i + 2 < bytes.len() {
      let hi = (bytes[i + 1] as char).to_digit(16);
      let lo = (bytes[i + 2] as char).to_digit(16);
      if let (Some(h), Some(l)) = (hi, lo) {
        let decoded = ((h << 4) | l) as u8;
        if decoded == 0 || decoded == b'\\' {
          return None;
        }
        out.push(decoded);
        i += 3;
        continue;
      }
    }
    out.push(bytes[i]);
    i += 1;
  }
  String::from_utf8(out).ok()
}

fn normalize_muse_daemon_rel_path(raw: &str) -> Option<String> {
  let trimmed = raw.trim();
  if trimmed.is_empty() || trimmed.len() > 4096 || trimmed.contains('\\') || trimmed.contains('\0') {
    return None;
  }
  let low_trimmed = trimmed.to_ascii_lowercase();
  let mut path_str = if low_trimmed.starts_with("https://") || low_trimmed.starts_with("http://") {
    // Inspect raw URL path BEFORE url::Url::parse collapses dot-segments (e.g. /%2e%2e/ -> /../).
    let after_scheme = trimmed.split_once("://").map(|(_, rest)| rest)?;
    let raw_path_before_query = after_scheme
      .find('/')
      .map(|idx| &after_scheme[idx..])
      .unwrap_or("");
    let raw_path_only = raw_path_before_query
      .split(['?', '#'])
      .next()
      .unwrap_or(raw_path_before_query);
    let low_raw = raw_path_only.to_ascii_lowercase();
    if low_raw.contains("%2e")
      || low_raw.contains("%2f")
      || low_raw.contains("%5c")
      || low_raw.contains("%00")
      || raw_path_only.split('/').any(|seg| seg == "..")
    {
      return None;
    }
    let raw_url_path = url::Url::parse(trimmed)
      .ok()
      .map(|u| u.path().to_string())?;
    percent_decode_url_path(&raw_url_path)?
  } else if low_trimmed.starts_with("sandbox://") {
    let rest = &trimmed[10..];
    rest.split(['?', '#']).next().unwrap_or(rest).to_string()
  } else {
    trimmed.split(['?', '#']).next().unwrap_or(trimmed).to_string()
  };
  // Re-check AFTER decoding to block double-encoded payloads like %252e%252e -> %2e%2e.
  let low_decoded = path_str.to_ascii_lowercase();
  if low_decoded.contains("%2e")
    || low_decoded.contains("%2f")
    || low_decoded.contains("%5c")
    || low_decoded.contains("%00")
    || path_str.contains('\\')
    || path_str.contains('\0')
  {
    return None;
  }
  for marker in ["/fs/raw/", "fs/raw/", "/media/raw/", "media/raw/"] {
    if let Some(pos) = path_str.find(marker) {
      path_str = path_str[pos + marker.len()..].to_string();
      break;
    }
  }
  if let Some(rest) = path_str.strip_prefix("/home/hatch/workspace/") {
    path_str = format!("workspace/{rest}");
  } else if path_str.starts_with("/home/hatch/") {
    // Reject non-workspace home paths (e.g. /home/hatch/.bashrc, /home/hatch/.ssh/...).
    return None;
  }
  let had_leading_slash = path_str.starts_with('/');
  let rel = path_str.trim_start_matches('/').to_string();
  if rel.is_empty()
    || rel.starts_with('~')
    || rel.contains('\\')
    || rel.contains('\0')
    || rel.split('/').any(|seg| seg.is_empty() || seg == "." || seg == "..")
  {
    return None;
  }
  // Enforce workspace/ containment:
  // - Multi-segment paths or absolute leading-'/' paths MUST reside under workspace/.
  // - Single bare filenames (e.g. hex16 image "0123456789abcdef01.jpg" without leading '/' or '.')
  //   are allowed and anchored inside workspace/ by fetch_daemon_file_bytes_with_source.
  let first_seg = rel.split('/').next().unwrap_or("");
  if first_seg.contains(':') {
    return None;
  }
  if rel.starts_with("workspace/") && rel.len() > "workspace/".len() {
    Some(rel)
  } else if !had_leading_slash && !rel.contains('/') && !rel.starts_with('.') {
    Some(rel)
  } else {
    None
  }
}

fn parse_muse_transcript(raw: Option<&Value>) -> Option<Value> {
  let val = raw?;
  if val.is_object() {
    Some(val.clone())
  } else if let Some(s) = val.as_str() {
    serde_json::from_str::<Value>(s).ok().filter(|v| v.is_object())
  } else {
    None
  }
}

fn muse_message_done_has_pending_work(payload: &Value) -> bool {
  let stop_reason = payload
    .get("stop_reason")
    .or_else(|| payload.get("finish_reason"))
    .and_then(|v| v.as_str())
    .map(|s| s.trim().to_ascii_lowercase())
    .unwrap_or_default();
  if matches!(
    stop_reason.as_str(),
    "tool_use"
      | "tool_calls"
      | "requires_action"
      | "approval"
      | "needs_review"
      | "waiting_review"
      | "pending_review"
      | "review_required"
  ) {
    return true;
  }
  let status = payload
    .get("status")
    .and_then(|v| v.as_str())
    .map(|s| s.trim().to_ascii_lowercase())
    .unwrap_or_default();
  if matches!(
    status.as_str(),
    "waiting_approval"
      | "pending_approval"
      | "needs_review"
      | "waiting_review"
      | "pending_review"
      | "review_required"
      | "in_progress"
      | "running"
  ) {
    return true;
  }
  if payload
    .get("actions")
    .and_then(|v| v.as_array())
    .is_some_and(|a| !a.is_empty())
  {
    return true;
  }
  if payload
    .get("background_job_id")
    .and_then(|v| v.as_str())
    .is_some_and(|s| !s.trim().is_empty())
    || payload
      .get("is_background")
      .and_then(|v| v.as_bool())
      .unwrap_or(false)
  {
    return true;
  }
  if payload
    .get("placeholders")
    .and_then(|v| v.as_array())
    .is_some_and(|arr| {
      arr.iter().any(|p| {
        let pstatus = p
          .get("status")
          .and_then(|v| v.as_str())
          .unwrap_or("")
          .trim()
          .to_ascii_lowercase();
        p.get("resolved").and_then(|v| v.as_bool()) == Some(false)
          || matches!(
            pstatus.as_str(),
            "pending" | "running" | "in_progress" | "generating" | "loading"
          )
      })
    })
  {
    return true;
  }
  if let Some(transcript) = parse_muse_transcript(payload.get("transcript")) {
    if let Some(msgs) = transcript.get("messages").and_then(|m| m.as_array()) {
      for m in msgs.iter().rev() {
        if m.get("role").and_then(|r| r.as_str()) == Some("assistant") {
          if let Some(parts) = m.get("content").and_then(|c| c.as_array()) {
            if parts.iter().any(|p| {
              let ptype = p
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
              let pstatus = p
                .get("status")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
              if matches!(
                ptype.as_str(),
                "approval" | "permission" | "egress_approval"
              ) {
                return true;
              }
              if matches!(ptype.as_str(), "tool_use" | "tool_call" | "sub_agent") {
                let has_result = p.get("result").is_some_and(|v| !v.is_null());
                let is_terminal_status = matches!(
                  pstatus.as_str(),
                  "completed" | "done" | "succeeded" | "success" | "failed" | "error" | "cancelled"
                );
                let explicit_pending =
                  matches!(pstatus.as_str(), "running" | "pending" | "in_progress");
                return explicit_pending || (!has_result && !is_terminal_status);
              }
              false
            }) {
              return true;
            }
          }
          break;
        }
      }
    }
  }
  false
}

fn percent_encode_path_segment(input: &str) -> String {
  let mut out = String::with_capacity(input.len());
  for b in input.as_bytes() {
    match b {
      b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(*b as char),
      _ => {
        out.push('%');
        out.push_str(&format!("{b:02X}"));
      }
    }
  }
  out
}

fn detect_mime_from_magic(bytes: &[u8]) -> Option<&'static str> {
  if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
    Some("image/png")
  } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
    Some("image/jpeg")
  } else if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
    Some("image/webp")
  } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
    Some("image/gif")
  } else if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
    let brand = &bytes[8..12];
    if brand == b"heic"
      || brand == b"heix"
      || brand == b"hevc"
      || brand == b"hevx"
      || brand == b"mif1"
      || brand == b"msf1"
    {
      Some("image/heic")
    } else if brand == b"avif" || brand == b"avis" {
      Some("image/avif")
    } else if brand == b"M4A " || brand == b"M4B " {
      Some("audio/mp4")
    } else if brand == b"qt  " {
      Some("video/quicktime")
    } else {
      Some("video/mp4")
    }
  } else if bytes.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
    Some("video/webm")
  } else if bytes.starts_with(b"ID3") || (bytes.len() >= 2 && bytes[0] == 0xFF && (bytes[1] & 0xE0) == 0xE0) {
    Some("audio/mpeg")
  } else if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WAVE" {
    Some("audio/wav")
  } else if bytes.starts_with(b"OggS") {
    Some("audio/ogg")
  } else if bytes.starts_with(b"%PDF-") {
    Some("application/pdf")
  } else {
    None
  }
}

#[derive(Debug, Clone)]
enum MuseMediaSource {
  DataUrl(String),
  DaemonPath(String),
  HttpUrl(String),
}

pub(crate) fn contains_http_status_code(low: &str, code: &str) -> bool {
  let prefixes = [
    format!("http {code}"),
    format!("http/1.1 {code}"),
    format!("http/2 {code}"),
    format!("http error: {code}"),
    format!("http error {code}"),
    format!("http status: {code}"),
    format!("http status {code}"),
    format!("status {code}"),
    format!("status: {code}"),
    format!("status={code}"),
    format!("status_code={code}"),
    format!("status_code: {code}"),
    format!("({code})"),
    format!("({code} "),
  ];
  let bytes = low.as_bytes();
  for pat in &prefixes {
    let mut start = 0usize;
    while let Some(pos) = low[start..].find(pat.as_str()) {
      let abs_end = start + pos + pat.len();
      let boundary_ok = pat.ends_with(')')
        || pat.ends_with(' ')
        || abs_end >= bytes.len()
        || !bytes[abs_end].is_ascii_digit();
      if boundary_ok {
        return true;
      }
      start = start + pos + 1;
    }
  }
  false
}

pub(crate) fn sanitize_muse_error_text(raw: &str, max_chars: usize) -> String {
  const SENSITIVE_KEYS: &[&str] = &[
    "auth_token=",
    "notary_token=",
    "media_grant=",
    "access_token=",
    "x-amz-signature=",
    "x-amz-credential=",
    "x-amz-security-token=",
    "hatch_sess=",
    "api_key=",
    "apikey=",
    "x-api-key=",
    "password=",
    "passwd=",
    "secret=",
    "token=",
    "sig=",
    "cookie=",
  ];
  const HEADER_PREFIXES: &[&str] = &[
    "authorization:",
    "proxy-authorization:",
    "set-cookie:",
    "cookie:",
    "x-api-key:",
  ];
  const URL_SCHEMES: &[&str] = &["https://", "http://", "socks5h://", "socks5://", "wss://", "ws://"];
  let mut out = String::with_capacity(raw.len().min(max_chars.saturating_add(32)));
  let bytes = raw.as_bytes();
  let lower = raw.to_ascii_lowercase();
  let mut i = 0usize;
  while i < raw.len() {
    let prev_boundary = i == 0
      || matches!(
        bytes[i - 1],
        b'?'
          | b'&'
          | b';'
          | b' '
          | b'\t'
          | b'\n'
          | b'\r'
          | b'"'
          | b'\''
          | b'('
          | b'['
          | b'{'
          | b','
          | b':'
      );
    // 1. Redact URL embedded credentials (scheme://user:pass@host -> scheme://<redacted>@host).
    if let Some(scheme) = URL_SCHEMES.iter().find(|s| lower[i..].starts_with(*s)) {
      let after_scheme = i + scheme.len();
      let rest = &raw[after_scheme..];
      let auth_end = rest
        .find(|c: char| matches!(c, '/' | '?' | '#' | ' ' | '\t' | '\n' | '\r' | '"' | '\'' | ')' | ']'))
        .unwrap_or(rest.len());
      let authority = &rest[..auth_end];
      if let Some(at_pos) = authority.rfind('@') {
        out.push_str(&raw[i..after_scheme]);
        out.push_str("<redacted>@");
        i = after_scheme + at_pos + 1;
        continue;
      }
    }
    // 2. Redact `Bearer <token>` values.
    if prev_boundary && lower[i..].starts_with("bearer ") {
      out.push_str(&raw[i..i + 7]);
      out.push_str("<redacted>");
      i += 7;
      while i < raw.len() && matches!(bytes[i], b' ' | b'\t') {
        i += 1;
      }
      while let Some(ch) = raw[i..].chars().next() {
        if matches!(
          ch,
          ' ' | '\t' | '\n' | '\r' | '"' | '\'' | ')' | ']' | '}' | '>' | ',' | ';'
        ) {
          break;
        }
        i += ch.len_utf8();
      }
      continue;
    }
    // 3. Redact colon-delimited sensitive HTTP headers (Cookie:, Set-Cookie:, Authorization:, X-Api-Key:).
    if prev_boundary {
      if let Some(hdr) = HEADER_PREFIXES.iter().find(|h| lower[i..].starts_with(*h)) {
        out.push_str(&raw[i..i + hdr.len()]);
        out.push_str(" <redacted>");
        i += hdr.len();
        while i < raw.len() && matches!(bytes[i], b' ' | b'\t') {
          i += 1;
        }
        while let Some(ch) = raw[i..].chars().next() {
          if matches!(ch, '\n' | '\r' | '"' | '\'' | '}') {
            break;
          }
          i += ch.len_utf8();
        }
        continue;
      }
    }
    // 4. Redact key=value secret pairs.
    let mut matched_key_len: Option<usize> = None;
    if prev_boundary {
      for key in SENSITIVE_KEYS {
        if lower[i..].starts_with(key) {
          matched_key_len = Some(key.len());
          break;
        }
      }
    }
    if let Some(klen) = matched_key_len {
      out.push_str(&raw[i..i + klen]);
      out.push_str("<redacted>");
      i += klen;
      while let Some(ch) = raw[i..].chars().next() {
        if matches!(
          ch,
          '&' | ' ' | '\t' | '\n' | '\r' | '"' | '\'' | ')' | ']' | '}' | '>' | ',' | ';'
        ) {
          break;
        }
        i += ch.len_utf8();
      }
      continue;
    }
    if let Some(ch) = raw[i..].chars().next() {
      out.push(ch);
      i += ch.len_utf8();
    } else {
      break;
    }
  }
  if max_chars > 0 && out.chars().count() > max_chars {
    let truncated: String = out.chars().take(max_chars).collect();
    format!("{truncated}…")
  } else {
    out
  }
}

#[derive(Debug, Clone)]
struct MuseMediaCandidate {
  dedup_key: String,
  kind: String,
  mime_type: Option<String>,
  name: Option<String>,
  source: MuseMediaSource,
  fallback_http_url: Option<String>,
  fallback_thumbnail_url: Option<String>,
  is_thumbnail_source: bool,
  discovery_source: Option<String>,
}

fn non_empty_json_str(v: Option<&Value>) -> Option<String> {
  v.and_then(|val| val.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(ToString::to_string)
}

fn infer_mime_from_ext(name_or_path: &str) -> Option<&'static str> {
  let clean = name_or_path.split(['?', '#']).next().unwrap_or(name_or_path);
  let ext = clean.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase())?;
  match ext.as_str() {
    "png" => Some("image/png"),
    "jpg" | "jpeg" => Some("image/jpeg"),
    "webp" => Some("image/webp"),
    "gif" => Some("image/gif"),
    "svg" => Some("image/svg+xml"),
    "mp4" | "m4v" => Some("video/mp4"),
    "webm" => Some("video/webm"),
    "mov" => Some("video/quicktime"),
    "mp3" => Some("audio/mpeg"),
    "wav" => Some("audio/wav"),
    "ogg" => Some("audio/ogg"),
    "m4a" => Some("audio/mp4"),
    "pdf" => Some("application/pdf"),
    "csv" => Some("text/csv"),
    "tsv" => Some("text/tab-separated-values"),
    "txt" => Some("text/plain"),
    "md" | "markdown" => Some("text/markdown"),
    "json" => Some("application/json"),
    "xml" => Some("application/xml"),
    "yaml" | "yml" => Some("text/yaml"),
    "html" | "htm" => Some("text/html"),
    "py" => Some("text/x-python"),
    "js" => Some("text/javascript"),
    "ts" => Some("text/typescript"),
    "sql" => Some("application/sql"),
    "docx" => Some("application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
    "xlsx" => Some("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
    "pptx" => Some("application/vnd.openxmlformats-officedocument.presentationml.presentation"),
    "zip" => Some("application/zip"),
    "tar" => Some("application/x-tar"),
    "gz" => Some("application/gzip"),
    _ => None,
  }
}

fn is_muse_daemon_ref_str(raw: &str) -> bool {
  raw.starts_with("sandbox://")
    || raw.contains("/fs/raw/")
    || raw.contains("/media/raw/")
    || raw.starts_with("/home/hatch/")
    || raw.starts_with("workspace/")
    || (raw.starts_with('/') && !raw.starts_with("//"))
}

fn is_muse_user_uploaded_path(path: &str) -> bool {
  let check = |s: &str| {
    s.trim()
      .trim_start_matches('/')
      .to_ascii_lowercase()
      .starts_with("workspace/user/files/")
  };
  if check(path) {
    return true;
  }
  normalize_muse_daemon_rel_path(path)
    .as_deref()
    .is_some_and(check)
}

fn filter_out_muse_uploaded_candidates(
  cands: Vec<MuseMediaCandidate>,
  uploaded_paths: &HashSet<String>,
) -> Vec<MuseMediaCandidate> {
  cands
    .into_iter()
    .filter(|cand| match &cand.source {
      MuseMediaSource::DaemonPath(p) => {
        if is_muse_user_uploaded_path(p) {
          return false;
        }
        let norm = p.trim().trim_start_matches('/');
        !uploaded_paths
          .iter()
          .any(|u| u.trim().trim_start_matches('/').eq_ignore_ascii_case(norm))
      }
      _ => true,
    })
    .collect()
}

fn push_or_update_muse_candidate(
  out: &mut Vec<MuseMediaCandidate>,
  seen: &mut HashMap<String, usize>,
  cand: MuseMediaCandidate,
) {
  if let Some(&idx) = seen.get(&cand.dedup_key) {
    let existing = &mut out[idx];
    if existing.fallback_http_url.is_none() {
      existing.fallback_http_url = cand.fallback_http_url;
    }
    if existing.fallback_thumbnail_url.is_none() {
      existing.fallback_thumbnail_url = cand.fallback_thumbnail_url;
    }
    if existing.is_thumbnail_source && !cand.is_thumbnail_source {
      existing.is_thumbnail_source = false;
    }
    if existing.mime_type.is_none() {
      existing.mime_type = cand.mime_type;
    }
    if existing.name.is_none() {
      existing.name = cand.name;
    }
    if existing.kind == "file" && cand.kind != "file" {
      existing.kind = cand.kind;
    }
    if existing.discovery_source.is_none() {
      existing.discovery_source = cand.discovery_source;
    }
    return;
  }
  seen.insert(cand.dedup_key.clone(), out.len());
  out.push(cand);
}

fn push_daemon_candidate_from_path_with_fallback(
  out: &mut Vec<MuseMediaCandidate>,
  seen: &mut HashMap<String, usize>,
  raw_path: &str,
  hinted_type: Option<&str>,
  hinted_mime: Option<&str>,
  hinted_name: Option<&str>,
  fallback_http_url: Option<String>,
  fallback_thumbnail_url: Option<String>,
) {
  let Some(rel) = normalize_muse_daemon_rel_path(raw_path) else {
    return;
  };
  let mime = hinted_mime
    .map(ToString::to_string)
    .or_else(|| infer_mime_from_ext(&rel).map(ToString::to_string));
  let inferred = classify_media_kind(&rel, mime.as_deref(), hinted_name);
  let kind = if inferred == "file" {
    match hinted_type.map(|s| s.to_ascii_lowercase()).as_deref() {
      Some("image") | Some("media") => "image",
      Some("video") => "video",
      Some("audio") => "audio",
      _ => inferred,
    }
  } else {
    inferred
  }
  .to_string();
  let dedup_key = format!("daemon:{rel}");
  push_or_update_muse_candidate(
    out,
    seen,
    MuseMediaCandidate {
      dedup_key,
      kind,
      mime_type: mime,
      name: hinted_name
        .map(ToString::to_string)
        .or_else(|| rel.rsplit('/').next().filter(|s| !s.is_empty()).map(ToString::to_string)),
      source: MuseMediaSource::DaemonPath(rel),
      fallback_http_url,
      fallback_thumbnail_url,
      is_thumbnail_source: false,
      discovery_source: None,
    },
  );
}

fn push_daemon_candidate_from_path(
  out: &mut Vec<MuseMediaCandidate>,
  seen: &mut HashMap<String, usize>,
  raw_path: &str,
  hinted_type: Option<&str>,
  hinted_mime: Option<&str>,
  hinted_name: Option<&str>,
) {
  push_daemon_candidate_from_path_with_fallback(
    out,
    seen,
    raw_path,
    hinted_type,
    hinted_mime,
    hinted_name,
    None,
    None,
  );
}

fn parse_maybe_json_value(v: &Value) -> Option<Value> {
  match v {
    Value::Object(_) | Value::Array(_) => Some(v.clone()),
    Value::String(s) => {
      let t = s.trim();
      if t.starts_with('{') || t.starts_with('[') {
        serde_json::from_str::<Value>(t).ok()
      } else {
        None
      }
    }
    _ => None,
  }
}

#[derive(Debug, Default)]
struct ExtractedMuseVariants {
  original_url: Option<String>,
  thumbnail_url: Option<String>,
  mime: Option<String>,
  path_hint: Option<String>,
}

fn extract_variants_from_media_obj(v: &Value) -> ExtractedMuseVariants {
  let Some(parsed) = parse_maybe_json_value(v) else {
    return ExtractedMuseVariants::default();
  };
  let Some(obj) = parsed.as_object() else {
    return ExtractedMuseVariants::default();
  };
  if let Some(inner_media) = obj.get("media") {
    let inner = extract_variants_from_media_obj(inner_media);
    if inner.original_url.is_some() || inner.thumbnail_url.is_some() {
      return inner;
    }
  }
  let mime = non_empty_json_str(
    obj
      .get("mime_type")
      .or_else(|| obj.get("media_type"))
      .or_else(|| obj.get("content_type"))
      .or_else(|| obj.get("mimeType")),
  );
  let path_hint = non_empty_json_str(obj.get("path"));
  let (original_url, thumbnail_url) = obj
    .get("variants")
    .map(|var| {
      let orig = non_empty_json_str(var.get("original"))
        .filter(|u| u.starts_with("https://") || u.starts_with("http://"));
      let thumb = non_empty_json_str(var.get("thumbnail"))
        .filter(|u| u.starts_with("https://") || u.starts_with("http://"));
      (orig, thumb)
    })
    .unwrap_or((None, None));
  ExtractedMuseVariants {
    original_url,
    thumbnail_url,
    mime,
    path_hint,
  }
}

fn extract_variants_for_node(map: &serde_json::Map<String, Value>) -> ExtractedMuseVariants {
  if let Some(var) = map.get("variants") {
    let orig = non_empty_json_str(var.get("original"))
      .filter(|u| u.starts_with("https://") || u.starts_with("http://"));
    let thumb = non_empty_json_str(var.get("thumbnail"))
      .filter(|u| u.starts_with("https://") || u.starts_with("http://"));
    if orig.is_some() || thumb.is_some() {
      return ExtractedMuseVariants {
        original_url: orig,
        thumbnail_url: thumb,
        mime: None,
        path_hint: None,
      };
    }
  }
  for k in ["media", "metadata"] {
    if let Some(child) = map.get(k) {
      let res = extract_variants_from_media_obj(child);
      if res.original_url.is_some() || res.thumbnail_url.is_some() {
        return res;
      }
    }
  }
  ExtractedMuseVariants::default()
}

fn extract_media_paths_from_metadata_output(
  val: &Value,
  out: &mut Vec<MuseMediaCandidate>,
  seen: &mut HashMap<String, usize>,
  depth: u8,
) {
  if depth > 3 {
    return;
  }
  let parsed_owned;
  let obj = if val.is_object() {
    val
  } else if let Some(s) = val.as_str() {
    let Ok(v) = serde_json::from_str::<Value>(s) else {
      return;
    };
    parsed_owned = v;
    if !parsed_owned.is_object() {
      return;
    }
    &parsed_owned
  } else {
    return;
  };

  let mtype = obj
    .get("media_type")
    .and_then(|v| v.as_str())
    .unwrap_or("image");
  if let Some(arr) = obj.get("media_paths").and_then(|v| v.as_array()) {
    for item in arr {
      if let Some(p) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
        push_daemon_candidate_from_path(out, seen, p, Some(mtype), None, None);
      }
    }
  }
  for k in ["output", "stdout"] {
    if let Some(child) = obj.get(k) {
      extract_media_paths_from_metadata_output(child, out, seen, depth + 1);
    }
  }
}

fn is_hex16_image_filename(segment: &str) -> Option<(String, String)> {
  let clean = segment.trim();
  if clean.is_empty() || clean.contains(char::is_whitespace) || clean.contains(']') || clean.contains('[') {
    return None;
  }
  let base = clean.rsplit('/').next().unwrap_or(clean);
  let (stem, ext) = base.rsplit_once('.')?;
  let ext_low = ext.to_ascii_lowercase();
  if !matches!(
    ext_low.as_str(),
    "png" | "jpg" | "jpeg" | "gif" | "webp" | "heic" | "heif" | "avif" | "svg" | "mp4" | "mov" | "webm" | "m4v"
  ) {
    return None;
  }
  if stem.len() >= 16 && stem.bytes().all(|b| b.is_ascii_hexdigit()) {
    let short = format!("{}.{}", &stem[..8], ext_low);
    return Some((clean.to_string(), short));
  }
  None
}

fn parse_muse_bracket_tag(inner: &str) -> Option<MuseMediaCandidate> {
  let trimmed = inner.trim();
  if trimmed.len() < 4 {
    return None;
  }
  let low = trimmed.to_ascii_lowercase();
  if low.starts_with("image:") || low.starts_with("video:") || low.starts_with("audio:") {
    let (prefix_len, fallback_kind) = if low.starts_with("image:") {
      (6, "image")
    } else if low.starts_with("video:") {
      (6, "video")
    } else {
      (6, "audio")
    };
    let rest = trimmed[prefix_len..].trim();
    let mut parts = rest.split_whitespace();
    let mime = parts.next()?.trim();
    let path_str = parts.next()?.trim();
    let expected_prefix = format!("{fallback_kind}/");
    if !mime.to_ascii_lowercase().starts_with(&expected_prefix) || path_str.is_empty() {
      return None;
    }
    if path_str.starts_with("https://") || path_str.starts_with("http://") {
      return Some(MuseMediaCandidate {
        dedup_key: format!("url:{path_str}"),
        kind: fallback_kind.to_string(),
        mime_type: Some(mime.to_string()),
        name: path_str.rsplit('/').next().map(ToString::to_string),
        source: MuseMediaSource::HttpUrl(path_str.to_string()),
        fallback_http_url: None,
        fallback_thumbnail_url: None,
        is_thumbnail_source: false,
        discovery_source: None,
      });
    }
    let rel = normalize_muse_daemon_rel_path(path_str)?;
    let name = is_hex16_image_filename(&rel)
      .map(|(_, short)| short)
      .or_else(|| rel.rsplit('/').next().filter(|s| !s.is_empty()).map(ToString::to_string));
    return Some(MuseMediaCandidate {
      dedup_key: format!("daemon:{rel}"),
      kind: fallback_kind.to_string(),
      mime_type: Some(mime.to_string()),
      name,
      source: MuseMediaSource::DaemonPath(rel),
      fallback_http_url: None,
      fallback_thumbnail_url: None,
      is_thumbnail_source: false,
      discovery_source: None,
    });
  }
  if low.starts_with("file:") {
    let rest = trimmed[5..].trim();
    let mut parts = rest.split_whitespace();
    let mime = parts.next()?.trim();
    let path_str = parts.next()?.trim();
    if path_str.is_empty() {
      return None;
    }
    let kind = classify_media_kind(path_str, Some(mime), None).to_string();
    if path_str.starts_with("https://") || path_str.starts_with("http://") {
      return Some(MuseMediaCandidate {
        dedup_key: format!("url:{path_str}"),
        kind,
        mime_type: Some(mime.to_string()),
        name: path_str.rsplit('/').next().map(ToString::to_string),
        source: MuseMediaSource::HttpUrl(path_str.to_string()),
        fallback_http_url: None,
        fallback_thumbnail_url: None,
        is_thumbnail_source: false,
        discovery_source: None,
      });
    }
    let rel = normalize_muse_daemon_rel_path(path_str)?;
    return Some(MuseMediaCandidate {
      dedup_key: format!("daemon:{rel}"),
      kind,
      mime_type: Some(mime.to_string()),
      name: rel.rsplit('/').next().filter(|s| !s.is_empty()).map(ToString::to_string),
      source: MuseMediaSource::DaemonPath(rel),
      fallback_http_url: None,
      fallback_thumbnail_url: None,
      is_thumbnail_source: false,
      discovery_source: None,
    });
  }
  if let Some((path_str, short_name)) = is_hex16_image_filename(trimmed) {
    let rel = normalize_muse_daemon_rel_path(&path_str)?;
    let mime = infer_mime_from_ext(&rel).unwrap_or("image/png").to_string();
    let kind = classify_media_kind(&rel, Some(&mime), Some(&short_name)).to_string();
    return Some(MuseMediaCandidate {
      dedup_key: format!("daemon:{rel}"),
      kind,
      mime_type: Some(mime),
      name: Some(short_name),
      source: MuseMediaSource::DaemonPath(rel),
      fallback_http_url: None,
      fallback_thumbnail_url: None,
      is_thumbnail_source: false,
      discovery_source: None,
    });
  }
  None
}

fn collect_muse_bracket_media_tags(text: &str) -> Vec<MuseMediaCandidate> {
  let mut out = Vec::new();
  let mut seen: HashMap<String, usize> = HashMap::new();
  let bytes = text.as_bytes();
  let mut i = 0usize;
  while i < bytes.len() {
    if bytes[i] == b'[' && (i == 0 || bytes[i - 1] != b'!') {
      if let Some(rel_end) = text[i + 1..].find(']') {
        let end = i + 1 + rel_end;
        let inner = &text[i + 1..end];
        let followed_by_paren = bytes.get(end + 1).copied() == Some(b'(');
        if !followed_by_paren && !inner.contains('\n') && !inner.contains('[') {
          if let Some(cand) = parse_muse_bracket_tag(inner) {
            push_or_update_muse_candidate(&mut out, &mut seen, cand);
            i = end + 1;
            continue;
          }
        }
      }
    }
    if let Some(ch) = text[i..].chars().next() {
      i += ch.len_utf8();
    } else {
      break;
    }
  }
  out
}

fn collect_muse_media_recursive(
  node: &Value,
  depth: usize,
  out: &mut Vec<MuseMediaCandidate>,
  seen: &mut HashMap<String, usize>,
) {
  if depth > 16 || out.len() >= 32 {
    return;
  }
  match node {
    Value::Array(arr) => {
      for item in arr {
        collect_muse_media_recursive(item, depth + 1, out, seen);
      }
    }
    Value::Object(map) => {
      if non_empty_json_str(map.get("role"))
        .or_else(|| non_empty_json_str(map.get("sender")))
        .is_some_and(|r| r.eq_ignore_ascii_case("user"))
      {
        return;
      }
      let ptype = non_empty_json_str(map.get("type"))
        .or_else(|| non_empty_json_str(map.get("kind")))
        .unwrap_or_default()
        .to_ascii_lowercase();
      let ExtractedMuseVariants {
        original_url: variant_url,
        thumbnail_url: variant_thumb_url,
        mime: variant_mime,
        path_hint: variant_path,
      } = extract_variants_for_node(map);
      let mime = non_empty_json_str(
        map
          .get("mime_type")
          .or_else(|| map.get("media_type"))
          .or_else(|| map.get("content_type"))
          .or_else(|| map.get("mimeType")),
      )
      .or(variant_mime);
      let name = non_empty_json_str(
        map
          .get("filename")
          .or_else(|| map.get("file_name"))
          .or_else(|| map.get("name"))
          .or_else(|| map.get("title"))
          .or_else(|| map.get("alt"))
          .or_else(|| map.get("label")),
      );

      if ptype == "tool_call" {
        if let Some(res_val) = map.get("result") {
          if let Some(meta_raw) = res_val.get("metadata") {
            let meta_owned = parse_maybe_json_value(meta_raw);
            let meta_ref = meta_owned.as_ref().unwrap_or(meta_raw);
            let ftype = non_empty_json_str(meta_ref.get("file_type"));
            if let Some(paths) = meta_ref.get("file_paths").and_then(|v| v.as_array()) {
              for p_val in paths {
                if let Some(p) = p_val.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                  push_daemon_candidate_from_path(
                    out,
                    seen,
                    p,
                    ftype.as_deref(),
                    None,
                    None,
                  );
                }
              }
            }
            if let Some(output_val) = meta_ref.get("output") {
              extract_media_paths_from_metadata_output(output_val, out, seen, 0);
            }
          }
        }
      }
      if ptype == "text" {
        if let Some(txt) = map.get("text").and_then(|v| v.as_str()) {
          for cand in collect_markdown_relative_daemon_images(txt) {
            push_or_update_muse_candidate(out, seen, cand);
          }
          for cand in collect_muse_bracket_media_tags(txt) {
            push_or_update_muse_candidate(out, seen, cand);
          }
          for cand in collect_plain_daemon_media_paths(txt) {
            push_or_update_muse_candidate(out, seen, cand);
          }
        }
      }

      let raw_b64 = non_empty_json_str(
        map
          .get("data_base64")
          .or_else(|| map.get("b64_json"))
          .or_else(|| map.get("base64")),
      )
      .or_else(|| {
        let is_b64_typed = matches!(ptype.as_str(), "image" | "base64" | "video" | "audio")
          || mime
            .as_deref()
            .is_some_and(|m| m.starts_with("image/") || m.starts_with("video/") || m.starts_with("audio/"));
        if is_b64_typed {
          non_empty_json_str(map.get("data"))
        } else {
          None
        }
      })
      .or_else(|| {
        let src = map.get("source")?;
        let src_type = non_empty_json_str(src.get("type")).unwrap_or_default();
        if src_type.eq_ignore_ascii_case("base64") {
          non_empty_json_str(src.get("data"))
        } else {
          None
        }
      });
      let source_mime = map
        .get("source")
        .and_then(|s| non_empty_json_str(s.get("media_type").or_else(|| s.get("mime_type"))));
      let effective_mime = mime.or(source_mime);

      let url_field = non_empty_json_str(map.get("url"))
        .or_else(|| {
          map.get("image_url").and_then(|iu| match iu {
            Value::String(_) => non_empty_json_str(Some(iu)),
            Value::Object(_) => non_empty_json_str(iu.get("url")),
            _ => None,
          })
        })
        .or_else(|| non_empty_json_str(map.get("data_url")))
        .or_else(|| non_empty_json_str(map.get("href")))
        .or_else(|| non_empty_json_str(map.get("src")))
        .or_else(|| non_empty_json_str(map.get("uri")))
        .or_else(|| non_empty_json_str(map.get("file_url")))
        .or_else(|| non_empty_json_str(map.get("download_url")))
        .or_else(|| non_empty_json_str(map.get("media_url")))
        .or_else(|| non_empty_json_str(map.get("video_url")));

      let path_field = non_empty_json_str(
        map
          .get("path")
          .or_else(|| map.get("file_path"))
          .or_else(|| map.get("fs_path"))
          .or_else(|| map.get("local_path"))
          .or_else(|| map.get("relative_path"))
          .or_else(|| map.get("image_path"))
          .or_else(|| map.get("media_path"))
          .or_else(|| map.get("video_path"))
          .or_else(|| map.get("output_path")),
      )
      .or(variant_path);

      let mut handled_source = false;
      if let Some(b64) = raw_b64 {
        let data_url = if b64.starts_with("data:") {
          b64
        } else {
          let m = effective_mime
            .as_deref()
            .or_else(|| name.as_deref().and_then(infer_mime_from_ext))
            .unwrap_or("image/png");
          format!("data:{m};base64,{b64}")
        };
        let kind = classify_media_kind(&data_url, effective_mime.as_deref(), name.as_deref()).to_string();
        let dedup_key = format!("b64:{}:{}", data_url.len(), &data_url.chars().take(64).collect::<String>());
        push_or_update_muse_candidate(
          out,
          seen,
          MuseMediaCandidate {
            dedup_key,
            kind,
            mime_type: effective_mime.clone(),
            name: name.clone(),
            source: MuseMediaSource::DataUrl(data_url),
            fallback_http_url: variant_url.clone(),
            fallback_thumbnail_url: variant_thumb_url.clone(),
            is_thumbnail_source: false,
            discovery_source: None,
          },
        );
        handled_source = true;
      }

      if !handled_source {
        if let Some(u) = url_field {
          if u.starts_with("data:") {
            let kind = classify_media_kind(&u, effective_mime.as_deref(), name.as_deref()).to_string();
            let dedup_key = format!("data:{}:{}", u.len(), &u.chars().take(64).collect::<String>());
            push_or_update_muse_candidate(
              out,
              seen,
              MuseMediaCandidate {
                dedup_key,
                kind,
                mime_type: effective_mime.clone(),
                name: name.clone(),
                source: MuseMediaSource::DataUrl(u),
                fallback_http_url: variant_url.clone(),
                fallback_thumbnail_url: variant_thumb_url.clone(),
                is_thumbnail_source: false,
                discovery_source: None,
              },
            );
            handled_source = true;
          } else if is_muse_daemon_ref_str(&u) {
            push_daemon_candidate_from_path_with_fallback(
              out,
              seen,
              &u,
              Some(&ptype),
              effective_mime.as_deref(),
              name.as_deref(),
              variant_url.clone(),
              variant_thumb_url.clone(),
            );
            handled_source = true;
          } else if u.starts_with("https://") || u.starts_with("http://") {
            let inferred = classify_media_kind(&u, effective_mime.as_deref(), name.as_deref());
            let has_media_type = matches!(
              ptype.as_str(),
              "image" | "image_url" | "video" | "audio" | "file" | "file_ref" | "attachment" | "artifact" | "media"
            ) || map.get("image_url").is_some();
            let looks_download = u.to_ascii_lowercase().contains("/download")
              || u.to_ascii_lowercase().contains("download=1")
              || u.contains("media_grant=");
            if has_media_type || inferred != "file" || looks_download {
              let kind = if inferred == "file" && (ptype.starts_with("image") || map.get("image_url").is_some()) {
                "image"
              } else if inferred == "file" && ptype == "video" {
                "video"
              } else if inferred == "file" && ptype == "audio" {
                "audio"
              } else {
                inferred
              }
              .to_string();
              let dedup_key = format!("url:{u}");
              push_or_update_muse_candidate(
                out,
                seen,
                MuseMediaCandidate {
                  dedup_key,
                  kind,
                  mime_type: effective_mime.clone(),
                  name: name.clone(),
                  source: MuseMediaSource::HttpUrl(u),
                  fallback_http_url: variant_url.clone(),
                  fallback_thumbnail_url: variant_thumb_url.clone(),
                  is_thumbnail_source: false,
                  discovery_source: None,
                },
              );
              handled_source = true;
            }
          }
        }
      }

      if !handled_source {
        if let Some(p) = path_field {
          let inferred = classify_media_kind(&p, effective_mime.as_deref(), name.as_deref());
          let is_media_ref = matches!(
            ptype.as_str(),
            "image" | "video" | "audio" | "file" | "file_ref" | "attachment" | "artifact" | "media"
          ) || inferred != "file"
            || map.get("image_path").is_some()
            || map.get("media_path").is_some()
            || map.get("video_path").is_some()
            || variant_url.is_some()
            || variant_thumb_url.is_some();
          if is_media_ref {
            push_daemon_candidate_from_path_with_fallback(
              out,
              seen,
              &p,
              Some(&ptype),
              effective_mime.as_deref(),
              name.as_deref(),
              variant_url.clone(),
              variant_thumb_url.clone(),
            );
            handled_source = true;
          }
        }
      }

      if !handled_source {
        if let Some((vurl, is_thumb)) = variant_url
          .map(|u| (u, false))
          .or_else(|| variant_thumb_url.map(|u| (u, true)))
        {
          // If this thumbnail URL was already captured as fallback_thumbnail_url on a parent
          // candidate (e.g. a video DaemonPath resource), do NOT emit a second standalone image candidate.
          let already_captured_as_fallback = is_thumb
            && out
              .iter()
              .any(|c| c.fallback_thumbnail_url.as_deref() == Some(vurl.as_str()));
          if !already_captured_as_fallback {
            let inferred = classify_media_kind(&vurl, effective_mime.as_deref(), name.as_deref());
            // Explicit node kind ("video" / "audio") takes precedence over URL extension
            // (so a video node whose only variant is a .jpg cover stays kind="video").
            let kind = if ptype == "video" {
              "video"
            } else if ptype == "audio" {
              "audio"
            } else if inferred == "file" {
              "image"
            } else {
              inferred
            }
            .to_string();
            push_or_update_muse_candidate(
              out,
              seen,
              MuseMediaCandidate {
                dedup_key: format!("url:{vurl}"),
                kind,
                mime_type: effective_mime.clone(),
                name: name.clone(),
                source: MuseMediaSource::HttpUrl(vurl),
                fallback_http_url: None,
                fallback_thumbnail_url: None,
                is_thumbnail_source: is_thumb,
                discovery_source: None,
              },
            );
          }
        }
      }

      for key in [
        "payload",
        "content",
        "messages",
        "chat_events",
        "events",
        "resources",
        "attachments",
        "files",
        "media",
        "variants",
        "widgets",
        "placeholders",
        "transcript",
        "items",
        "images",
        "videos",
        "video",
        "audios",
        "audio",
        "artifacts",
        "tool_result",
        "tool_call",
        "tool_calls",
        "result",
        "output",
        "part",
        "parts",
        "block",
        "blocks",
        "elements",
        "entries",
        "attachment",
        "file",
        "image",
        "data",
        "message",
        "delta",
        "metadata",
      ] {
        if let Some(child) = map.get(key) {
          if let Some(parsed_str) = child.as_str().and_then(|s| {
            let t = s.trim();
            if t.starts_with('{') || t.starts_with('[') {
              serde_json::from_str::<Value>(t).ok()
            } else {
              None
            }
          }) {
            collect_muse_media_recursive(&parsed_str, depth + 1, out, seen);
          } else {
            collect_muse_media_recursive(child, depth + 1, out, seen);
          }
        }
      }
    }
    _ => {}
  }
}

fn collect_muse_media_candidates(root: &Value) -> Vec<MuseMediaCandidate> {
  let mut out = Vec::new();
  let mut seen = HashMap::new();
  collect_muse_media_recursive(root, 0, &mut out, &mut seen);
  out
}

fn collect_markdown_relative_daemon_images(text: &str) -> Vec<MuseMediaCandidate> {
  let mut out = Vec::new();
  let mut seen: HashMap<String, usize> = HashMap::new();
  let bytes = text.as_bytes();
  let mut i = 0usize;
  while i + 3 < bytes.len() {
    let is_image = bytes[i] == b'!' && bytes[i + 1] == b'[';
    let is_link = bytes[i] == b'[' && (i == 0 || bytes[i - 1] != b'!');
    if is_image || is_link {
      let label_start = if is_image { i + 2 } else { i + 1 };
      if let Some(close_bracket) = text[label_start..].find("](") {
        let label = text[label_start..label_start + close_bracket].trim();
        if !label.contains('\n') {
          let url_start = label_start + close_bracket + 2;
          if let Some(close_paren) = text[url_start..].find(')') {
            let target = text[url_start..url_start + close_paren]
              .trim()
              .split_whitespace()
              .next()
              .unwrap_or("")
              .trim_matches(['<', '>']);
            if is_muse_daemon_ref_str(target) {
              let inferred = classify_media_kind(target, None, if label.is_empty() { None } else { Some(label) });
              if is_image || target.contains("/fs/raw/") || target.contains("/media/raw/") || target.starts_with("sandbox://") || inferred != "file" {
                let hinted = if is_image && inferred == "file" { Some("image") } else { None };
                push_daemon_candidate_from_path(
                  &mut out,
                  &mut seen,
                  target,
                  hinted,
                  None,
                  if label.is_empty() { None } else { Some(label) },
                );
              }
            }
            i = url_start + close_paren + 1;
            continue;
          }
        }
      }
    }
    i += 1;
  }
  out
}

fn collect_plain_daemon_media_paths(text: &str) -> Vec<MuseMediaCandidate> {
  let mut out = Vec::new();
  let mut seen: HashMap<String, usize> = HashMap::new();
  for raw_tok in text.split(|c: char| {
    c.is_whitespace() || matches!(c, '`' | '"' | '\'' | '(' | ')' | '<' | '>' | '[' | ']' | ',' | ';')
  }) {
    let tok = raw_tok
      .trim()
      .trim_end_matches(|c: char| {
        matches!(c, '.' | '。' | '、' | '，' | '；' | ':' | '：' | '!' | '！' | '?' | '？')
      });
    if tok.len() < 8 {
      continue;
    }
    let starts_daemon = tok.starts_with("workspace/")
      || tok.starts_with("/workspace/")
      || tok.starts_with("/home/hatch/")
      || tok.starts_with("sandbox://")
      || tok.starts_with("/fs/raw/")
      || tok.starts_with("/media/raw/");
    if !starts_daemon {
      continue;
    }
    let ext = tok
      .split(['?', '#'])
      .next()
      .unwrap_or(tok)
      .rsplit_once('.')
      .map(|(_, e)| e.to_ascii_lowercase());
    if !matches!(
      ext.as_deref(),
      Some(
        "mp4"
          | "mov"
          | "webm"
          | "m4v"
          | "png"
          | "jpg"
          | "jpeg"
          | "webp"
          | "gif"
          | "svg"
          | "pdf"
          | "csv"
          | "tsv"
          | "txt"
          | "md"
          | "json"
          | "html"
          | "htm"
          | "yaml"
          | "yml"
          | "xml"
          | "py"
          | "js"
          | "ts"
          | "sql"
          | "xlsx"
          | "docx"
          | "pptx"
          | "zip"
          | "tar"
          | "gz"
          | "mp3"
          | "wav"
          | "ogg"
          | "m4a"
      )
    ) {
      continue;
    }
    if is_muse_user_uploaded_path(tok) {
      continue;
    }
    push_daemon_candidate_from_path(&mut out, &mut seen, tok, None, None, None);
  }
  out
}

fn should_strip_bracket_media_tag(inner: &str) -> bool {
  if inner.contains('\n') || inner.contains('[') {
    return false;
  }
  let low = inner.trim().to_ascii_lowercase();
  if low.starts_with("image:")
    || low.starts_with("video:")
    || low.starts_with("audio:")
    || low.starts_with("file:")
  {
    return true;
  }
  is_hex16_image_filename(inner).is_some()
}

fn strip_muse_sandbox_markdown_placeholders(text: &str) -> String {
  let mut out = String::with_capacity(text.len());
  let bytes = text.as_bytes();
  let mut i = 0usize;
  let mut at_line_start = true;
  let mut active_fence: Option<(u8, usize)> = None;
  while i < bytes.len() {
    if at_line_start {
      let mut j = i;
      while j < bytes.len() && (bytes[j] == b' ' || bytes[j] == b'\t') {
        j += 1;
      }
      if j + 2 < bytes.len() && (bytes[j] == b'`' || bytes[j] == b'~') {
        let ch = bytes[j];
        let mut count = 0usize;
        while j + count < bytes.len() && bytes[j + count] == ch {
          count += 1;
        }
        if count >= 3 {
          let line_end = text[i..].find('\n').map(|o| i + o + 1).unwrap_or(bytes.len());
          let after_fence = &text[j + count..line_end];
          let only_trailing_ws = after_fence
            .bytes()
            .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'));
          if let Some((fch, fcount)) = active_fence {
            if fch == ch && count >= fcount && only_trailing_ws {
              active_fence = None;
            }
          } else {
            active_fence = Some((ch, count));
          }
          out.push_str(&text[i..line_end]);
          i = line_end;
          at_line_start = true;
          continue;
        }
      }
    }
    if active_fence.is_none() {
      if i + 2 < bytes.len() && bytes[i] == b'!' && bytes[i + 1] == b'[' {
        if let Some(close_bracket) = text[i + 2..].find("](") {
          let label = &text[i + 2..i + 2 + close_bracket];
          if !label.contains('\n') {
            let url_start = i + 2 + close_bracket + 2;
            if let Some(close_paren) = text[url_start..].find(')') {
              let target = text[url_start..url_start + close_paren].trim();
              if target.starts_with("sandbox://")
                || target.starts_with("/fs/raw/")
                || target.starts_with("/media/raw/")
                || target.starts_with("workspace/")
              {
                i = url_start + close_paren + 1;
                at_line_start = false;
                continue;
              }
            }
          }
        }
      }
      if bytes[i] == b'[' && (i == 0 || bytes[i - 1] != b'!') {
        if let Some(rel_end) = text[i + 1..].find(']') {
          let end = i + 1 + rel_end;
          let inner = &text[i + 1..end];
          let followed_by_paren = bytes.get(end + 1).copied() == Some(b'(');
          if !followed_by_paren && should_strip_bracket_media_tag(inner) {
            i = end + 1;
            at_line_start = false;
            continue;
          }
        }
      }
    }
    if let Some(ch) = text[i..].chars().next() {
      out.push(ch);
      at_line_start = ch == '\n';
      i += ch.len_utf8();
    } else {
      break;
    }
  }
  let mut collapsed = out;
  while collapsed.contains("\n\n\n") {
    collapsed = collapsed.replace("\n\n\n", "\n\n");
  }
  collapsed.trim().to_string()
}

async fn fetch_muse_http_media_data_url(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  url: &str,
  fallback_mime: &str,
) -> Option<String> {
  let provider_id = crate::providers::ProviderId::muse();
  if url.contains("media_grant=") {
    if let Some(data_url) =
      fetch_media_as_data_url(proxy_url, &provider_id, "", url, fallback_mime, 12 * 1024 * 1024).await
    {
      return Some(data_url);
    }
    if cookie_header.trim().is_empty()
      || !crate::protocol_client::is_provider_first_party_media_url(&provider_id, url)
    {
      return None;
    }
  }
  fetch_media_as_data_url(
    proxy_url, &provider_id, cookie_header, url, fallback_mime, 12 * 1024 * 1024,
  )
  .await
}

async fn resolve_muse_media_candidates(
  conn: &mut MuseNoiseConn,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  candidates: Vec<MuseMediaCandidate>,
  state: &mut MuseStreamState,
) {
  for cand in candidates {
    if !state.seen_media_keys.insert(cand.dedup_key.clone()) {
      continue;
    }
    if state.captured_candidates.len() < 24 {
      state.captured_candidates.push(cand.clone());
    }
    if state.studio_no_thumb || state.media.len() >= 12 {
      continue;
    }
    match cand.source {
      MuseMediaSource::DataUrl(data_url) => {
        if !state.media.iter().any(|existing| existing.url == data_url) {
          state.media.push(GroupMediaAttachment {
            kind: cand.kind,
            url: data_url,
            mime_type: cand.mime_type,
            name: cand.name,
            local_path: None,
            text_preview: None,
            size_bytes: None,
            sync_blob_sha256: None,
          });
        }
      }
      MuseMediaSource::DaemonPath(path) => {
        let max_bytes = if cand.kind == "image" {
          15 * 1024 * 1024
        } else if cand.kind == "video" {
          200 * 1024 * 1024
        } else {
          50 * 1024 * 1024
        };
        if let Some((bytes, detected_mime)) = conn
          .fetch_daemon_file_bytes(&path, max_bytes, cand.kind == "image")
          .await
        {
          let mime = cand
            .mime_type
            .clone()
            .or(detected_mime)
            .or_else(|| infer_mime_from_ext(&path).map(ToString::to_string))
            .unwrap_or_else(|| "application/octet-stream".to_string());
          let refined_kind = classify_media_kind(&path, Some(&mime), cand.name.as_deref()).to_string();
          let final_kind = if cand.kind != "file" && refined_kind == "file" {
            cand.kind
          } else {
            refined_kind
          };
          let byte_len = bytes.len() as u64;
          let media_url = if bytes.len() > 15 * 1024 * 1024 {
            let raw_ext = cand
              .name
              .as_deref()
              .and_then(|n| n.rsplit_once('.').map(|(_, e)| e))
              .or_else(|| path.split(['?', '#']).next().and_then(|p| p.rsplit_once('.').map(|(_, e)| e)))
              .or_else(|| match mime.to_ascii_lowercase().as_str() {
                "video/mp4" => Some("mp4"),
                "video/webm" => Some("webm"),
                "video/quicktime" => Some("mov"),
                "image/png" => Some("png"),
                "image/jpeg" => Some("jpg"),
                "image/webp" => Some("webp"),
                "audio/mpeg" => Some("mp3"),
                "audio/wav" => Some("wav"),
                _ => None,
              })
              .map(|e| {
                let clean: String = e
                  .chars()
                  .filter(|c| c.is_ascii_alphanumeric())
                  .take(8)
                  .collect();
                if clean.is_empty() { "bin".to_string() } else { clean.to_ascii_lowercase() }
              })
              .unwrap_or_else(|| "bin".to_string());
            let tmp_name = format!(
              "diehao-muse-media-{}.{raw_ext}",
              uuid::Uuid::new_v4().simple()
            );
            let tmp_path = std::env::temp_dir().join(&tmp_name);
            if std::fs::write(&tmp_path, &bytes).is_ok() {
              format!("muse-temp://{tmp_name}")
            } else {
              let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
              format!("data:{mime};base64,{b64}")
            }
          } else {
            let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
            format!("data:{mime};base64,{b64}")
          };
          if !state.media.iter().any(|existing| existing.url == media_url) {
            state.media.push(GroupMediaAttachment {
              kind: final_kind,
              url: media_url,
              mime_type: Some(mime),
              name: cand.name.or_else(|| {
                path
                  .split(['?', '#'])
                  .next()
                  .and_then(|s| s.rsplit('/').next())
                  .filter(|s| !s.is_empty())
                  .map(ToString::to_string)
              }),
              local_path: None,
              text_preview: None,
              size_bytes: Some(byte_len),
              sync_blob_sha256: None,
            });
          }
        } else if let Some(ref fallback_url) = cand.fallback_http_url {
          let fallback_mime = cand
            .mime_type
            .as_deref()
            .or_else(|| infer_mime_from_ext(&path))
            .unwrap_or("image/png");
          let final_url = if cand.kind == "image" {
            fetch_muse_http_media_data_url(proxy_url, cookie_header, fallback_url, fallback_mime)
              .await
              .unwrap_or_else(|| fallback_url.clone())
          } else {
            fallback_url.clone()
          };
          eprintln!("[muse-media] daemon path {} fell back to HTTP url (data={})", path, final_url.starts_with("data:"));
          if !state.media.iter().any(|existing| existing.url == final_url) {
            state.media.push(GroupMediaAttachment {
              kind: cand.kind,
              url: final_url,
              mime_type: cand.mime_type,
              name: cand.name,
              local_path: None,
              text_preview: None,
              size_bytes: None,
              sync_blob_sha256: None,
            });
          }
        }
      }
      MuseMediaSource::HttpUrl(url) => {
        let final_url = if cand.kind == "image" {
          let fallback_mime = cand.mime_type.as_deref().unwrap_or("image/png");
          fetch_muse_http_media_data_url(proxy_url, cookie_header, &url, fallback_mime)
            .await
            .unwrap_or(url)
        } else {
          url
        };
        if !state.media.iter().any(|existing| existing.url == final_url) {
          state.media.push(GroupMediaAttachment {
            kind: cand.kind,
            url: final_url,
            mime_type: cand.mime_type,
            name: cand.name,
            local_path: None,
            text_preview: None,
            size_bytes: None,
            sync_blob_sha256: None,
          });
        }
      }
    }
  }
}

fn muse_field<'a>(entry: &'a Value, key: &str) -> Option<&'a str> {
  [entry, entry.get("payload").unwrap_or(&Value::Null)]
    .into_iter()
    .filter_map(|v| v.get(key)?.as_str().map(str::trim))
    .find(|s| !s.is_empty())
}

fn muse_event_name(entry: &Value) -> &str {
  muse_field(entry, "event").or_else(|| muse_field(entry, "event_name")).unwrap_or("")
}

fn history_entry_role(entry: &Value) -> String {
  let event = muse_event_name(entry);
  let role = muse_field(entry, "role")
    .or_else(|| (!event.is_empty()).then_some(event))
    .or_else(|| muse_field(entry, "type"))
    .unwrap_or("")
    .to_ascii_lowercase();
  if event.eq_ignore_ascii_case("message.user") || role.ends_with(".user") {
    "user".to_string()
  } else if role.ends_with(".assistant") {
    "assistant".to_string()
  } else {
    role
  }
}

fn muse_origin(entry: &Value) -> Option<&str> {
  let payload = entry.get("payload").unwrap_or(entry);
  payload.pointer("/chat_context/device_id")
    .or_else(|| payload.pointer("/metadata/client_device_id"))
    .and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
}

fn muse_execution_id(entry: &Value) -> Option<&str> {
  entry.get("payload").unwrap_or(entry).pointer("/metadata/root_message_execution_id")
    .and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
}

fn muse_meta_str<'a>(entry: &'a Value, path: &str) -> Option<&'a str> {
  entry
    .get("payload")
    .and_then(|p| p.pointer(path))
    .or_else(|| entry.pointer(path))
    .and_then(Value::as_str)
    .map(str::trim)
    .filter(|s| !s.is_empty())
}

fn muse_user_matches(entry: &Value, node: &str) -> bool {
  !node.is_empty()
    && [
      muse_field(entry, "node_id"),
      muse_field(entry, "client_node_id"),
      muse_field(entry, "request_id"),
      muse_origin(entry),
      muse_field(entry, "message_id"),
      muse_field(entry, "id"),
      muse_meta_str(entry, "/metadata/node_id"),
      muse_meta_str(entry, "/metadata/client_node_id"),
    ]
    .into_iter()
    .any(|cand| cand == Some(node))
}

fn muse_history_entries_sorted<'a>(hist_val: &'a Value) -> Vec<&'a Value> {
  let root = hist_val
    .get("data")
    .or_else(|| hist_val.get("result"))
    .unwrap_or(hist_val);
  let Some(arr) = root
    .get("chat_events")
    .or_else(|| root.get("messages"))
    .or_else(|| root.get("items"))
    .unwrap_or(root)
    .as_array()
  else {
    return Vec::new();
  };
  let mut entries: Vec<&'a Value> = arr.iter().collect();
  let seqs: Vec<i64> = entries
    .iter()
    .filter_map(|e| e.get("seq").and_then(Value::as_i64))
    .collect();
  if seqs.len() >= 2 && seqs.first() > seqs.last() {
    entries.sort_by_key(|e| e.get("seq").and_then(Value::as_i64).unwrap_or(i64::MAX));
  }
  entries
}

fn muse_history_turn_window_with_meta<'a>(
  hist_val: &'a Value,
  node: &str,
) -> Option<(&'a Value, Vec<&'a Value>, bool)> {
  let entries = muse_history_entries_sorted(hist_val);
  if entries.is_empty() {
    return None;
  }
  let (idx, user) = entries
    .iter()
    .copied()
    .enumerate()
    .filter(|(_, entry)| history_entry_role(entry) == "user" && muse_user_matches(entry, node))
    .last()?;
  let end_rel = entries[idx + 1..]
    .iter()
    .position(|e| history_entry_role(e) == "user")
    .unwrap_or(entries.len() - (idx + 1));
  let is_latest_turn = idx + 1 + end_rel == entries.len();
  Some((user, entries[idx + 1..idx + 1 + end_rel].to_vec(), is_latest_turn))
}

fn muse_history_turn_window<'a>(
  hist_val: &'a Value,
  node: &str,
) -> Option<(&'a Value, Vec<&'a Value>)> {
  muse_history_turn_window_with_meta(hist_val, node).map(|(user, window, _)| (user, window))
}

fn muse_history_turn<'a>(
  hist_val: &'a Value,
  sent_node_id: &str,
  seen_message_ids: Option<&HashSet<String>>,
) -> Vec<&'a Value> {
  let node = sent_node_id.trim();
  if let Some((user, window)) = muse_history_turn_window(hist_val, node) {
    let execution = muse_execution_id(user);
    let user_origin = muse_origin(user);
    return window
      .into_iter()
      .filter(|e| {
        if user_origin.zip(muse_origin(e)).is_some_and(|(a, b)| a != b)
          || execution.zip(muse_execution_id(e)).is_some_and(|(a, b)| a != b)
        {
          return false;
        }
        muse_field(e, "reply_to_message_id").is_none_or(|parent| {
          parent == node
            || muse_field(user, "message_id") == Some(parent)
            || muse_field(user, "id") == Some(parent)
        })
      })
      .collect();
  }
  let Some(ids) = seen_message_ids.filter(|ids| node.is_empty() && !ids.is_empty()) else {
    return Vec::new();
  };
  muse_history_entries_sorted(hist_val)
    .into_iter()
    .filter(|e| {
      let ev_name = muse_event_name(e);
      if ev_name == "delta.presentation" {
        return muse_field(e, "host_message_id")
          .or_else(|| muse_field(e, "message_id"))
          .is_some_and(|id| ids.contains(id));
      }
      history_entry_role(e) == "assistant"
        && muse_field(e, "message_id")
          .or_else(|| muse_field(e, "id"))
          .is_some_and(|id| ids.contains(id))
    })
    .collect()
}

fn muse_studio_history_turn<'a>(hist_val: &'a Value, sent_node_id: &str) -> Vec<&'a Value> {
  let node = sent_node_id.trim();
  muse_history_turn_window(hist_val, node)
    .map(|(_, window)| window)
    .unwrap_or_default()
}

fn muse_studio_latest_history_turn<'a>(hist_val: &'a Value) -> Vec<&'a Value> {
  let entries = muse_history_entries_sorted(hist_val);
  let Some(idx) = entries
    .iter()
    .rposition(|entry| history_entry_role(entry) == "user")
  else {
    return Vec::new();
  };
  entries[idx + 1..].to_vec()
}

fn extract_muse_media_from_entries(entries: &[&Value]) -> Vec<MuseMediaCandidate> {
  let mut out = Vec::new();
  let mut seen: HashMap<String, usize> = HashMap::new();
  for entry in entries {
    for cand in collect_muse_media_candidates(entry) {
      push_or_update_muse_candidate(&mut out, &mut seen, cand);
    }
    let payload = entry.get("payload").unwrap_or(entry);
    for container in [*entry, payload] {
      for dt_key in ["display_text", "content"] {
        if let Some(dt) = container.get(dt_key).and_then(|v| v.as_str()) {
          for cand in collect_markdown_relative_daemon_images(dt) {
            push_or_update_muse_candidate(&mut out, &mut seen, cand);
          }
          for cand in collect_muse_bracket_media_tags(dt) {
            push_or_update_muse_candidate(&mut out, &mut seen, cand);
          }
          for cand in collect_plain_daemon_media_paths(dt) {
            push_or_update_muse_candidate(&mut out, &mut seen, cand);
          }
        }
      }
    }
  }
  filter_out_muse_uploaded_candidates(out, &HashSet::new())
}

#[cfg_attr(not(test), allow(dead_code))]
fn extract_current_turn_history_media_candidates(
  hist_val: &Value,
  sent_node_id: &str,
  seen_message_ids: &HashSet<String>,
) -> Vec<MuseMediaCandidate> {
  let entries = muse_history_turn(hist_val, sent_node_id, Some(seen_message_ids));
  extract_muse_media_from_entries(&entries)
}

fn extract_muse_value_text(val: &Value) -> Option<String> {
  if let Some(s) = val.as_str() {
    let trimmed = s.trim();
    if !trimmed.is_empty() {
      return Some(trimmed.to_string());
    }
    return None;
  }
  if let Some(arr) = val.as_array() {
    let mut parts = Vec::new();
    for item in arr {
      if let Some(obj) = item.as_object() {
        let block_type = obj
          .get("type")
          .and_then(|v| v.as_str())
          .unwrap_or("")
          .trim()
          .to_ascii_lowercase();
        if matches!(block_type.as_str(), "thinking" | "reasoning" | "tool_call" | "tool_use") {
          continue;
        }
        if let Some(t) = obj.get("text").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) {
          parts.push(t.to_string());
        }
      } else if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
        parts.push(s.to_string());
      }
    }
    if !parts.is_empty() {
      return Some(parts.join("\n"));
    }
  }
  None
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum MuseWidgetReplacement {
  Options(Vec<String>),
  Text(String),
  Empty,
}

fn muse_widget_is_interactive(rep: &MuseWidgetReplacement) -> bool {
  matches!(rep, MuseWidgetReplacement::Options(_))
}

fn muse_clean_single_line(s: &str) -> String {
  s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn muse_parse_json_or_clone(v: &Value) -> Option<Value> {
  if v.is_object() || v.is_array() {
    return Some(v.clone());
  }
  v.as_str()
    .map(str::trim)
    .filter(|s| s.starts_with('{') || s.starts_with('['))
    .and_then(|s| serde_json::from_str::<Value>(s).ok())
}

fn parse_muse_widget_entry(entry: &Value) -> Option<(String, MuseWidgetReplacement)> {
  let payload = entry.get("payload").filter(|v| v.is_object()).unwrap_or(entry);
  let widget_id = [
    payload.get("widget_id"),
    entry.get("widget_id"),
    payload.get("presentation_id"),
    entry.get("presentation_id"),
    payload.get("id"),
    entry.get("id"),
    payload.get("message_id"),
    entry.get("message_id"),
  ]
  .into_iter()
  .flatten()
  .find_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))?
  .to_string();

  let data_val = payload
    .get("data")
    .and_then(muse_parse_json_or_clone)
    .or_else(|| entry.get("data").and_then(muse_parse_json_or_clone))
    .unwrap_or(Value::Null);
  let kind = payload
    .get("kind")
    .or_else(|| entry.get("kind"))
    .or_else(|| data_val.get("kind"))
    .and_then(Value::as_str)
    .map(|s| s.trim().to_ascii_lowercase())
    .unwrap_or_default();

  if matches!(kind.as_str(), "option" | "options" | "choice" | "choices" | "quick_reply" | "quick_replies") {
    let opt_arr = data_val
      .get("options")
      .or_else(|| data_val.get("choices"))
      .or_else(|| data_val.get("buttons"))
      .or_else(|| data_val.get("items"))
      .and_then(Value::as_array);
    if let Some(arr) = opt_arr {
      let mut opts = Vec::new();
      let mut seen = HashSet::new();
      for item in arr {
        let label = item
          .as_str()
          .or_else(|| item.get("label").and_then(Value::as_str))
          .or_else(|| item.get("text").and_then(Value::as_str))
          .or_else(|| item.get("title").and_then(Value::as_str))
          .or_else(|| item.get("value").and_then(Value::as_str));
        if let Some(raw) = label {
          let clean = muse_clean_single_line(raw);
          if !clean.is_empty() && seen.insert(clean.clone()) {
            opts.push(clean);
          }
        }
      }
      if !opts.is_empty() {
        return Some((widget_id, MuseWidgetReplacement::Options(opts)));
      }
    }
  }

  if kind == "image_options" {
    if let Some(arr) = data_val.get("images").and_then(Value::as_array) {
      let mut opts = Vec::new();
      let mut seen = HashSet::new();
      for item in arr {
        if let Some(raw) = item
          .get("label")
          .or_else(|| item.get("title"))
          .or_else(|| item.get("caption"))
          .or_else(|| item.get("name"))
          .and_then(Value::as_str)
        {
          let clean = muse_clean_single_line(raw);
          if !clean.is_empty() && seen.insert(clean.clone()) {
            opts.push(clean);
          }
        }
      }
      if !opts.is_empty() {
        return Some((widget_id, MuseWidgetReplacement::Options(opts)));
      }
    }
  }

  if matches!(kind.as_str(), "idea" | "idea_group" | "generic_list") {
    let mut lines = Vec::new();
    if let Some(title) = data_val.get("title").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
      lines.push(format!("**{title}**"));
    }
    if let Some(summary) = data_val.get("summary").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
      lines.push(summary.to_string());
    }
    for key in ["items", "ideas"] {
      if let Some(arr) = data_val.get(key).and_then(Value::as_array) {
        for item in arr {
          let t = item.get("title").or_else(|| item.get("name")).and_then(Value::as_str).map(str::trim).unwrap_or("");
          let s = item.get("summary").or_else(|| item.get("description")).and_then(Value::as_str).map(str::trim).unwrap_or("");
          if !t.is_empty() && !s.is_empty() {
            lines.push(format!("- **{t}**：{s}"));
          } else if !t.is_empty() {
            lines.push(format!("- {t}"));
          } else if !s.is_empty() {
            lines.push(format!("- {s}"));
          }
        }
      }
    }
    if !lines.is_empty() {
      return Some((widget_id, MuseWidgetReplacement::Text(lines.join("\n"))));
    }
  }

  if matches!(kind.as_str(), "text_with_button" | "complimentary_subscription") {
    let box_obj = data_val
      .get("textWithButton")
      .or_else(|| data_val.get("text_with_button"))
      .unwrap_or(&data_val);
    let body = box_obj
      .get("text")
      .or_else(|| box_obj.get("body"))
      .or_else(|| box_obj.get("title"))
      .and_then(Value::as_str)
      .map(str::trim)
      .unwrap_or("");
    let btn_obj = box_obj.get("button").unwrap_or(box_obj);
    let btn_label = btn_obj
      .get("label")
      .or_else(|| btn_obj.get("buttonLabel"))
      .and_then(Value::as_str)
      .map(str::trim)
      .unwrap_or("");
    let btn_url = btn_obj
      .get("url")
      .or_else(|| btn_obj.get("buttonUrl"))
      .and_then(Value::as_str)
      .map(str::trim)
      .unwrap_or("");
    let mut parts = Vec::new();
    if !body.is_empty() {
      parts.push(body.to_string());
    }
    if !btn_label.is_empty() {
      if !btn_url.is_empty() {
        parts.push(format!("[{btn_label}]({btn_url})"));
      } else {
        parts.push(btn_label.to_string());
      }
    }
    if !parts.is_empty() {
      return Some((widget_id, MuseWidgetReplacement::Text(parts.join("\n"))));
    }
  }

  let fallback = [
    data_val.get("markdown"),
    data_val.get("fallback_text"),
    data_val.get("fallbackText"),
    payload.get("display_text"),
    entry.get("display_text"),
    payload.get("reply_to_text"),
    entry.get("reply_to_text"),
    data_val.get("display_text"),
    data_val.get("reply_to_text"),
    data_val.get("title"),
    data_val.get("name"),
  ]
  .into_iter()
  .flatten()
  .find_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()));

  if let Some(txt) = fallback {
    if !txt.contains("[[hatch_widget:") {
      return Some((widget_id, MuseWidgetReplacement::Text(txt.to_string())));
    }
  }

  if !kind.is_empty() || payload.get("widget_id").is_some() || entry.get("widget_id").is_some() {
    return Some((widget_id, MuseWidgetReplacement::Empty));
  }
  None
}

fn is_empty_widget_placeholder(v: &Value) -> bool {
  match v {
    Value::Null => true,
    Value::String(s) => s.trim().is_empty(),
    Value::Array(a) => a.is_empty(),
    Value::Object(m) => m.is_empty(),
    _ => false,
  }
}

fn merge_widget_object_non_destructive(
  dst: &mut serde_json::Map<String, Value>,
  src: &serde_json::Map<String, Value>,
  overwrite_existing: bool,
) {
  for (k, v) in src {
    if v.is_null() {
      continue;
    }
    match dst.get_mut(k) {
      None => {
        dst.insert(k.clone(), v.clone());
      }
      Some(existing_v) => {
        if k == "data" {
          if let (Some(ex_data), Some(new_data)) = (existing_v.as_object_mut(), v.as_object()) {
            for (dk, dv) in new_data {
              if dv.is_null() {
                continue;
              }
              match ex_data.get_mut(dk) {
                None => {
                  ex_data.insert(dk.clone(), dv.clone());
                }
                Some(old_dv) => {
                  if overwrite_existing {
                    if !(is_empty_widget_placeholder(dv) && !is_empty_widget_placeholder(old_dv)) {
                      *old_dv = dv.clone();
                    }
                  } else if is_empty_widget_placeholder(old_dv) && !is_empty_widget_placeholder(dv) {
                    *old_dv = dv.clone();
                  }
                }
              }
            }
            continue;
          }
        }
        if overwrite_existing {
          if !(is_empty_widget_placeholder(v) && !is_empty_widget_placeholder(existing_v)) {
            *existing_v = v.clone();
          }
        } else if is_empty_widget_placeholder(existing_v) && !is_empty_widget_placeholder(v) {
          *existing_v = v.clone();
        }
      }
    }
  }
}

fn build_sanitized_raw_widget(candidate: &Value) -> Option<Value> {
  let payload = candidate.get("payload").filter(|v| v.is_object()).unwrap_or(candidate);
  let widget_id = [
    payload.get("widget_id"),
    candidate.get("widget_id"),
    payload.get("presentation_id"),
    candidate.get("presentation_id"),
    payload.get("id"),
    candidate.get("id"),
  ]
  .into_iter()
  .flatten()
  .find_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()));
  let data_val = payload
    .get("data")
    .and_then(muse_parse_json_or_clone)
    .or_else(|| candidate.get("data").and_then(muse_parse_json_or_clone))
    .unwrap_or(Value::Null);
  let kind = payload
    .get("kind")
    .or_else(|| candidate.get("kind"))
    .or_else(|| data_val.get("kind"))
    .and_then(Value::as_str)
    .map(str::trim)
    .filter(|s| !s.is_empty());
  if widget_id.is_none() && kind.is_none() {
    return None;
  }
  let mut budget = 16_384usize;
  let mut clean_map = serde_json::Map::new();
  if let Some(wid) = widget_id {
    let clean_wid = sanitize_muse_error_text(wid, 256);
    if !clean_wid.is_empty() {
      budget = budget.saturating_sub(clean_wid.len().saturating_add(16));
      clean_map.insert("widget_id".to_string(), Value::String(clean_wid));
    }
  }
  if let Some(k) = kind {
    let clean_kind = sanitize_muse_error_text(k, 128);
    if !clean_kind.is_empty() {
      budget = budget.saturating_sub(clean_kind.len().saturating_add(12));
      clean_map.insert("kind".to_string(), Value::String(clean_kind));
    }
  }
  if !clean_map.contains_key("widget_id") && !clean_map.contains_key("kind") {
    return None;
  }
  // Preserve outer host_message_id / message_id even when payload is a nested object.
  for link_key in ["host_message_id", "message_id"] {
    if let Some(mid) = payload
      .get(link_key)
      .or_else(|| candidate.get(link_key))
      .and_then(Value::as_str)
      .map(str::trim)
      .filter(|s| !s.is_empty())
    {
      let clean_mid = sanitize_muse_error_text(mid, 256);
      if !clean_mid.is_empty() {
        budget = budget.saturating_sub(clean_mid.len().saturating_add(link_key.len()).saturating_add(6));
        clean_map.insert(link_key.to_string(), Value::String(clean_mid));
      }
    }
  }
  // Preserve extra non-envelope widget payload fields and `data` under ONE shared 16 KiB budget,
  // AFTER core identifiers (`widget_id`, `kind`, `host_message_id`, `message_id`) are secured so
  // BTreeMap alphabetical ordering (`data` / `f0` before `widget_id`) can never evict identifiers.
  let mut extra_obj = serde_json::Map::new();
  if let Some(pmap) = payload.as_object() {
    for (k, v) in pmap {
      if extra_obj.len() >= 60 {
        break;
      }
      if v.is_null()
        || clean_map.contains_key(k)
        || matches!(
          k.as_str(),
          "widget_id"
            | "presentation_id"
            | "id"
            | "kind"
            | "data"
            | "event"
            | "type"
            | "seq"
            | "timestamp"
            | "created_at"
            | "updated_at"
            | "session_id"
            | "node_id"
            | "conversation_id"
            | "thread_id"
            | "execution_id"
            | "origin"
            | "payload"
        )
      {
        continue;
      }
      extra_obj.insert(k.clone(), v.clone());
    }
  }
  if !extra_obj.is_empty() && budget > 0 {
    let sanitized_extra =
      sanitize_raw_approval_value_budgeted(&Value::Object(extra_obj), 0, &mut budget);
    if let Some(m) = sanitized_extra.as_object() {
      for (k, v) in m {
        if !v.is_null() && !clean_map.contains_key(k) {
          clean_map.insert(k.clone(), v.clone());
        }
      }
    }
  }
  if !data_val.is_null() && budget > 0 {
    let sanitized_data = sanitize_raw_approval_value_budgeted(&data_val, 0, &mut budget);
    if !sanitized_data.is_null() {
      clean_map.insert("data".to_string(), sanitized_data);
    }
  }
  Some(Value::Object(clean_map))
}

fn upsert_raw_widget_entry_with_mode(
  raw_widgets: &mut Vec<Value>,
  candidate: &Value,
  overwrite_existing: bool,
  max_entries: Option<usize>,
) {
  let Some(built) = build_sanitized_raw_widget(candidate) else {
    return;
  };
  let wid = built.get("widget_id").and_then(Value::as_str);
  if let Some(wid) = wid {
    if let Some(existing) = raw_widgets
      .iter_mut()
      .find(|w| w.get("widget_id").and_then(Value::as_str) == Some(wid))
    {
      if let (Some(ex_map), Some(new_map)) = (existing.as_object_mut(), built.as_object()) {
        merge_widget_object_non_destructive(ex_map, new_map, overwrite_existing);
        if serde_json::to_vec(existing).map(|b| b.len()).unwrap_or(usize::MAX) > 16_384 {
          if let Some(re_built) = build_sanitized_raw_widget(existing) {
            *existing = re_built;
          }
        }
      } else if overwrite_existing {
        *existing = built;
      }
      return;
    }
  } else if raw_widgets.iter().any(|w| w == &built) {
    return;
  }
  if max_entries.is_none_or(|cap| raw_widgets.len() < cap) {
    raw_widgets.push(built);
  }
}

fn upsert_raw_widget_entry(raw_widgets: &mut Vec<Value>, candidate: &Value) {
  upsert_raw_widget_entry_with_mode(raw_widgets, candidate, true, Some(32));
}

pub(crate) fn merge_raw_widgets(primary: &[Value], secondary: &[Value]) -> Vec<Value> {
  let mut out = Vec::with_capacity(primary.len().saturating_add(secondary.len()).min(32));
  // Insert primary FIRST so primary's widgets and ordering ALWAYS take priority within the 32 cap.
  for w in primary {
    upsert_raw_widget_entry_with_mode(&mut out, w, true, Some(32));
  }
  // Backfill missing fields (including missing keys inside `data`) and remaining slots from secondary.
  for w in secondary {
    upsert_raw_widget_entry_with_mode(&mut out, w, false, Some(32));
  }
  out
}

fn extract_muse_widget_ids_from_text(text: &str) -> HashSet<String> {
  let mut ids = HashSet::new();
  let mut rest = text;
  while let Some(start) = rest.find("[[hatch_widget:") {
    let after = &rest[start + "[[hatch_widget:".len()..];
    if let Some(end) = after.find("]]") {
      let wid = after[..end].trim();
      if !wid.is_empty() {
        ids.insert(wid.to_string());
      }
      rest = &after[end + 2..];
    } else {
      break;
    }
  }
  ids
}

fn collect_widget_refs_from_value_texts(val: &Value, referenced_wids: &mut HashSet<String>) {
  let payload = val.get("payload").unwrap_or(val);
  for key in ["display_text", "content", "text"] {
    if let Some(t) = payload
      .get(key)
      .or_else(|| val.get(key))
      .and_then(extract_muse_value_text)
    {
      referenced_wids.extend(extract_muse_widget_ids_from_text(&t));
    }
  }
}

/// Strictly scopes raw widget extraction to a single turn's entries (preventing cross-turn
/// widget leakage from session-wide `/chat/history` top-level `widgets`/`presentations`).
pub(super) fn collect_turn_scoped_raw_widgets(
  hist_val: &Value,
  turn_entries: &[&Value],
  turn_text: &str,
  raw_widgets: &mut Vec<Value>,
) {
  let mut turn_msg_ids: HashSet<String> = HashSet::new();
  let mut referenced_wids = extract_muse_widget_ids_from_text(turn_text);
  for entry in turn_entries {
    let payload = entry.get("payload").unwrap_or(entry);
    if is_muse_subagent_event(entry, payload) {
      continue;
    }
    collect_muse_raw_widgets_from_value(entry, raw_widgets);
    let is_assistant = history_entry_role(entry) == "assistant";
    for key in ["message_id", "host_message_id"] {
      if let Some(mid) = payload
        .get(key)
        .or_else(|| entry.get(key))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
      {
        turn_msg_ids.insert(mid.to_string());
      }
    }
    if is_assistant {
      if let Some(mid) = payload
        .get("id")
        .or_else(|| entry.get("id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
      {
        turn_msg_ids.insert(mid.to_string());
      }
    }
    collect_widget_refs_from_value_texts(entry, &mut referenced_wids);
    if let Some(transcript) =
      parse_muse_transcript(payload.get("transcript").or_else(|| entry.get("transcript")))
    {
      collect_muse_raw_widgets_from_value(&transcript, raw_widgets);
      collect_widget_refs_from_value_texts(&transcript, &mut referenced_wids);
      for arr_key in ["messages", "items", "events"] {
        if let Some(arr) = transcript.get(arr_key).and_then(Value::as_array) {
          for item in arr {
            let item_payload = item.get("payload").unwrap_or(item);
            if is_muse_subagent_event(item, item_payload) {
              continue;
            }
            collect_muse_raw_widgets_from_value(item, raw_widgets);
            collect_widget_refs_from_value_texts(item, &mut referenced_wids);
          }
        }
      }
    }
  }
  // Only include top-level hist_val widgets/presentations explicitly linked to THIS turn
  // via `[[hatch_widget:<id>]]` reference or `host_message_id`/`message_id` membership.
  if referenced_wids.is_empty() && turn_msg_ids.is_empty() {
    return;
  }
  // Collect uncapped candidates across standard history envelopes BEFORE turn-scoping filter,
  // so later turns in long sessions (>32 total session widgets) are never truncated away.
  let mut top_candidates: Vec<Value> = Vec::new();
  collect_muse_raw_widgets_from_value_with_cap(hist_val, &mut top_candidates, None);
  for env_key in ["data", "result", "payload"] {
    if let Some(sub) = hist_val.get(env_key).filter(|v| v.is_object()) {
      collect_muse_raw_widgets_from_value_with_cap(sub, &mut top_candidates, None);
      if let Some(inner) = sub.get("data").filter(|v| v.is_object()) {
        collect_muse_raw_widgets_from_value_with_cap(inner, &mut top_candidates, None);
      }
    }
  }
  for cand in top_candidates {
    let wid_match = cand
      .get("widget_id")
      .and_then(Value::as_str)
      .is_some_and(|w| referenced_wids.contains(w));
    let msg_match = ["host_message_id", "message_id"].iter().any(|k| {
      cand
        .get(*k)
        .and_then(Value::as_str)
        .is_some_and(|m| turn_msg_ids.contains(m))
    });
    if wid_match || msg_match {
      upsert_raw_widget_entry(raw_widgets, &cand);
    }
  }
}

fn collect_muse_raw_widgets_from_value(val: &Value, raw_widgets: &mut Vec<Value>) {
  collect_muse_raw_widgets_from_value_with_cap(val, raw_widgets, Some(32));
}

fn collect_muse_raw_widgets_from_value_with_cap(
  val: &Value,
  raw_widgets: &mut Vec<Value>,
  max_entries: Option<usize>,
) {
  let payload = val.get("payload").filter(|v| v.is_object()).unwrap_or(val);
  let ev_name = muse_event_name(val);
  if ev_name == "delta.presentation"
    || val.get("widget_id").is_some()
    || payload.get("widget_id").is_some()
    || val.get("presentation_id").is_some()
    || payload.get("presentation_id").is_some()
  {
    upsert_raw_widget_entry_with_mode(raw_widgets, val, true, max_entries);
  }
  for container in [val, payload] {
    for key in ["widgets", "presentations"] {
      if let Some(arr) = container.get(key).and_then(Value::as_array) {
        for item in arr {
          upsert_raw_widget_entry_with_mode(raw_widgets, item, true, max_entries);
        }
      } else if let Some(obj) = container.get(key).and_then(Value::as_object) {
        for (k, v) in obj {
          if let Some(mut v_obj) = v.as_object().cloned() {
            v_obj
              .entry("widget_id".to_string())
              .or_insert_with(|| Value::String(k.clone()));
            upsert_raw_widget_entry_with_mode(
              raw_widgets,
              &Value::Object(v_obj),
              true,
              max_entries,
            );
          }
        }
      }
    }
  }
}

fn collect_muse_widgets_from_value(
  val: &Value,
  out: &mut HashMap<String, MuseWidgetReplacement>,
) -> bool {
  let mut changed = false;
  let mut insert_one = |candidate: &Value| {
    if let Some((wid, rep)) = parse_muse_widget_entry(candidate) {
      let replace = match out.get(&wid) {
        None => true,
        Some(MuseWidgetReplacement::Empty) => !matches!(rep, MuseWidgetReplacement::Empty),
        Some(MuseWidgetReplacement::Text(old)) => match &rep {
          MuseWidgetReplacement::Options(_) => true,
          MuseWidgetReplacement::Text(new_t) => new_t.len() > old.len(),
          MuseWidgetReplacement::Empty => false,
        },
        Some(MuseWidgetReplacement::Options(old_opts)) => match &rep {
          MuseWidgetReplacement::Options(new_opts) => new_opts.len() > old_opts.len(),
          _ => false,
        },
      };
      if replace {
        out.insert(wid, rep);
        changed = true;
      }
    }
  };
  let payload = val.get("payload").filter(|v| v.is_object()).unwrap_or(val);
  let ev_name = muse_event_name(val);
  if ev_name == "delta.presentation"
    || val.get("widget_id").is_some()
    || payload.get("widget_id").is_some()
  {
    insert_one(val);
  }
  for container in [val, payload] {
    for key in ["widgets", "presentations"] {
      if let Some(arr) = container.get(key).and_then(Value::as_array) {
        for item in arr {
          insert_one(item);
        }
      } else if let Some(obj) = container.get(key).and_then(Value::as_object) {
        for (k, v) in obj {
          if let Some(mut v_obj) = v.as_object().cloned() {
            v_obj.entry("widget_id".to_string()).or_insert_with(|| Value::String(k.clone()));
            insert_one(&Value::Object(v_obj));
          }
        }
      }
    }
  }
  changed
}

fn format_muse_widget_replacement(rep: &MuseWidgetReplacement) -> String {
  match rep {
    MuseWidgetReplacement::Options(opts) if !opts.is_empty() => {
      let body = opts
        .iter()
        .map(|o| format!("- {o}"))
        .collect::<Vec<_>>()
        .join("\n");
      format!("\n[[muse_options]]\n{body}\n[[/muse_options]]\n")
    }
    MuseWidgetReplacement::Text(txt) => txt.clone(),
    _ => String::new(),
  }
}

fn apply_muse_widget_replacements(
  text: &str,
  widgets: &HashMap<String, MuseWidgetReplacement>,
  strip_unresolved: bool,
) -> String {
  if !text.contains("[[hatch_widget:") {
    return text.to_string();
  }
  let mut out = String::with_capacity(text.len());
  let mut rest = text;
  while let Some(start) = rest.find("[[hatch_widget:") {
    out.push_str(&rest[..start]);
    let after_prefix = &rest[start + "[[hatch_widget:".len()..];
    if let Some(end) = after_prefix.find("]]") {
      let wid = after_prefix[..end].trim();
      if let Some(rep) = widgets.get(wid) {
        out.push_str(&format_muse_widget_replacement(rep));
      } else if !strip_unresolved {
        out.push_str(&rest[start..start + "[[hatch_widget:".len() + end + 2]);
      }
      rest = &after_prefix[end + 2..];
    } else {
      if !strip_unresolved {
        out.push_str(&rest[start..]);
      }
      rest = "";
      break;
    }
  }
  out.push_str(rest);
  let mut normalized = out;
  while normalized.contains("\n\n\n") {
    normalized = normalized.replace("\n\n\n", "\n\n");
  }
  normalized.trim().to_string()
}

fn extract_muse_reply_text_from_entries_with_options(
  entries: &[&Value],
  strip_unresolved_widgets: bool,
) -> String {
  let mut widgets: HashMap<String, MuseWidgetReplacement> = HashMap::new();
  for entry in entries {
    collect_muse_widgets_from_value(entry, &mut widgets);
  }
  let mut chunks: Vec<String> = Vec::new();
  for entry in entries {
    let payload = entry.get("payload").unwrap_or(entry);
    if history_entry_role(entry) != "assistant" || is_muse_subagent_event(entry, payload) {
      continue;
    }
    let candidate = entry
      .get("display_text")
      .and_then(extract_muse_value_text)
      .or_else(|| payload.get("display_text").and_then(extract_muse_value_text))
      .or_else(|| entry.get("content").and_then(extract_muse_value_text))
      .or_else(|| payload.get("content").and_then(extract_muse_value_text))
      .or_else(|| entry.get("text").and_then(extract_muse_value_text))
      .or_else(|| payload.get("text").and_then(extract_muse_value_text));
    if let Some(txt) = candidate {
      if !chunks.iter().any(|existing| existing == &txt) {
        chunks.push(txt);
      }
    }
  }
  let joined = chunks.join("\n\n");
  apply_muse_widget_replacements(&joined, &widgets, strip_unresolved_widgets)
}

fn extract_muse_reply_text_from_entries(entries: &[&Value]) -> String {
  extract_muse_reply_text_from_entries_with_options(entries, true)
}

#[cfg_attr(not(test), allow(dead_code))]
fn extract_current_turn_history_reply_text(hist_val: &Value, sent_node_id: &str) -> String {
  let entries = muse_history_turn(hist_val, sent_node_id, None);
  extract_muse_reply_text_from_entries(&entries)
}

async fn reconnect_and_resubscribe_muse(
  conn: &mut MuseNoiseConn,
  account_uuid: Option<&str>,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  session_id: Option<&str>,
) -> bool {
  Box::pin(async move {
    let Ok(client) = build_protocol_http_client(proxy_url, 20) else {
      return false;
    };
    let ProtocolOutcome::Ok(mut fresh_conn) = connect_muse_noise_with_refresh_tagged(
      &client,
      proxy_url,
      cookie_header,
      true,
      account_uuid,
    )
    .await
    else {
      return false;
    };
    let sub_body = if let Some(sid) = session_id.map(str::trim).filter(|s| !s.is_empty()) {
      serde_json::json!({ "delta_stream": true, "session_id": sid }).to_string()
    } else {
      serde_json::json!({ "delta_stream": true }).to_string()
    };
    if fresh_conn
      .send_request_with_id(1, SERVICE_DAEMON, "POST", "/chat/subscribe", sub_body.as_bytes())
      .await
      .is_ok()
    {
      if fresh_conn.await_subscribe_ack(Duration::from_secs(2)).await.is_err() {
        return false;
      }
    } else {
      return false;
    }
    *conn = fresh_conn;
    true
  })
  .await
}

async fn merge_studio_history_into_stream_state(
  conn: &mut MuseNoiseConn,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  hist_val: &Value,
  state: &mut MuseStreamState,
  progress_tx: &Option<tokio::sync::mpsc::UnboundedSender<String>>,
) -> bool {
  let mut entries = if !state.sent_node_id.trim().is_empty() {
    muse_studio_history_turn(hist_val, &state.sent_node_id)
  } else if let Some(base_seq) = state.baseline_history_seq {
    muse_history_entries_after_seq(hist_val, base_seq)
  } else {
    Vec::new()
  };
  if entries.is_empty()
    && state.sent_node_id.trim().is_empty()
    && state.baseline_history_seq.is_none()
    && state.session_id.is_some()
    && muse_awaiting_expected_media(state)
  {
    entries = muse_studio_latest_history_turn(hist_val);
  }
  for entry in &entries {
    collect_muse_widgets_from_value(entry, &mut state.widgets);
    collect_muse_raw_widgets_from_value(entry, &mut state.raw_widgets);
    if let Some(mid) = muse_field(entry, "message_id").or_else(|| muse_field(entry, "id")) {
      state.seen_message_ids.insert(mid.to_string());
    }
  }
  let (hist_text, hist_cands) = collect_studio_candidates_and_text_from_entries(entries);
  let mut updated = false;
  if !hist_text.trim().is_empty() {
    for para in hist_text
      .split("\n\n")
      .map(str::trim)
      .filter(|s| !s.is_empty())
    {
      if append_muse_bubble_text(state, None, para, progress_tx) {
        state.saw_message_done = true;
        updated = true;
      }
    }
  }
  let new_cands: Vec<MuseMediaCandidate> =
    filter_out_muse_uploaded_candidates(hist_cands, &HashSet::new())
      .into_iter()
      .filter(|c| !state.seen_media_keys.contains(&c.dedup_key))
      .collect();
  if !new_cands.is_empty() {
    resolve_muse_media_candidates(conn, proxy_url, cookie_header, new_cands, state).await;
    updated = true;
  }
  if updated {
    state.last_meaningful_event_at = Instant::now();
  }
  !muse_awaiting_expected_media(state)
}

async fn poll_studio_history_into_stream_state(
  conn: &mut MuseNoiseConn,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  state: &mut MuseStreamState,
  progress_tx: &Option<tokio::sync::mpsc::UnboundedSender<String>>,
) -> bool {
  if state.sent_node_id.trim().is_empty() && state.baseline_history_seq.is_none() {
    return false;
  }
  let hist_path = muse_history_path_with_limit(state.session_id.as_deref(), 60);
  let mut hist_res = conn
    .unary_json(SERVICE_DAEMON, "GET", &hist_path, &[], Duration::from_secs(10))
    .await;
  if hist_res.is_err()
    && reconnect_and_resubscribe_muse(
      conn,
      state.account_uuid.as_deref(),
      proxy_url,
      cookie_header,
      state.session_id.as_deref(),
    )
    .await
  {
    hist_res = conn
      .unary_json(SERVICE_DAEMON, "GET", &hist_path, &[], Duration::from_secs(10))
      .await;
  }
  match hist_res {
    Ok((st, hist_val)) if (200..300).contains(&st) => {
      merge_studio_history_into_stream_state(
        conn,
        proxy_url,
        cookie_header,
        &hist_val,
        state,
        progress_tx,
      )
      .await
    }
    _ => false,
  }
}

fn muse_history_entries_after_seq<'a>(hist_val: &'a Value, min_seq: i64) -> Vec<&'a Value> {
  muse_history_entries_sorted(hist_val)
    .into_iter()
    .filter(|e| {
      (history_entry_role(e) == "assistant" || muse_event_name(e) == "delta.presentation")
        && e.get("seq").and_then(Value::as_i64).is_some_and(|seq| seq > min_seq)
    })
    .collect()
}

/// Scopes post-`min_seq` recovery strictly inside `sent_node_id`'s turn window (never crosses a
/// subsequent `message.user` event, preventing cross-turn reply theft).
fn muse_history_entries_after_seq_scoped<'a>(
  hist_val: &'a Value,
  min_seq: i64,
  sent_node_id: &str,
) -> Vec<&'a Value> {
  let clean_node = sent_node_id.trim();
  if !clean_node.is_empty() {
    if let Some((_, window)) = muse_history_turn_window(hist_val, clean_node) {
      return window
        .into_iter()
        .filter(|e| {
          (history_entry_role(e) == "assistant" || muse_event_name(e) == "delta.presentation")
            && e.get("seq").and_then(Value::as_i64).is_some_and(|seq| seq > min_seq)
        })
        .collect();
    }
    return Vec::new();
  }
  muse_history_entries_after_seq(hist_val, min_seq)
}

fn muse_history_latest_meta(hist_val: &Value) -> (Option<i64>, Option<String>) {
  let entries = muse_history_entries_sorted(hist_val);
  let max_seq = entries
    .iter()
    .filter_map(|e| e.get("seq").and_then(Value::as_i64))
    .max();
  let last_user_node = entries.iter().rev().find_map(|e| {
    if history_entry_role(e) != "user" {
      return None;
    }
    muse_field(e, "node_id")
      .or_else(|| muse_field(e, "client_node_id"))
      .or_else(|| muse_field(e, "message_id"))
      .or_else(|| muse_field(e, "id"))
      .or_else(|| muse_meta_str(e, "/metadata/node_id"))
      .map(ToString::to_string)
  });
  (max_seq, last_user_node)
}

async fn try_recover_muse_reply_from_history(
  conn: &mut MuseNoiseConn,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  state: &mut MuseStreamState,
) -> bool {
  let has_node = !state.sent_node_id.trim().is_empty();
  let has_seq = state.baseline_history_seq.is_some();
  let has_seen = !state.seen_message_ids.is_empty();
  if !has_node && !has_seq && !has_seen {
    return false;
  }
  let hist_path = muse_history_path_with_limit(state.session_id.as_deref(), 30);
  let mut hist_res = conn
    .unary_json(SERVICE_DAEMON, "GET", &hist_path, &[], Duration::from_secs(8))
    .await;
  if hist_res.is_err() {
    if reconnect_and_resubscribe_muse(
      conn,
      state.account_uuid.as_deref(),
      proxy_url,
      cookie_header,
      state.session_id.as_deref(),
    )
    .await
    {
      hist_res = conn
        .unary_json(SERVICE_DAEMON, "GET", &hist_path, &[], Duration::from_secs(8))
        .await;
    }
  }
  let mut recovered_any = false;
  if let Ok((st, hist_val)) = hist_res {
    if (200..300).contains(&st) {
      let mut entries = if let Some(base_seq) = state.baseline_history_seq {
        muse_history_entries_after_seq_scoped(&hist_val, base_seq, &state.sent_node_id)
      } else if has_node {
        muse_history_turn(&hist_val, &state.sent_node_id, Some(&state.seen_message_ids))
      } else {
        Vec::new()
      };
      if entries.is_empty() && state.baseline_history_seq.is_none() && has_seen {
        entries = muse_history_turn(&hist_val, "", Some(&state.seen_message_ids));
      }
      collect_muse_widgets_from_value(&hist_val, &mut state.widgets);
      for entry in &entries {
        collect_muse_widgets_from_value(entry, &mut state.widgets);
      }
      collect_turn_scoped_raw_widgets(&hist_val, &entries, &state.reply_text, &mut state.raw_widgets);
      let recovered = extract_muse_reply_text_from_entries(&entries);
      let rec_trim = recovered.trim();
      let cur_trim = state.reply_text.trim();
      let has_completed_assistant = entries.iter().any(|ev| {
        if history_entry_role(ev) != "assistant" {
          return false;
        }
        let payload = ev.get("payload").unwrap_or(ev);
        let status_low = payload
          .get("status")
          .or_else(|| ev.get("status"))
          .and_then(|v| v.as_str())
          .map(|s| s.trim().to_ascii_lowercase())
          .unwrap_or_default();
        !status_low.is_empty()
          && !matches!(
            status_low.as_str(),
            "streaming" | "pending" | "in_progress" | "running" | "generating"
          )
      });
      if !rec_trim.is_empty()
        && (cur_trim.is_empty()
          || (rec_trim.chars().count() > cur_trim.chars().count()
            && (rec_trim.contains(cur_trim) || !state.saw_message_done)))
      {
        state.reply_text = recovered;
        state.saw_message_done = true;
        state.last_meaningful_event_at = Instant::now();
        recovered_any = true;
        eprintln!(
          "[muse-stream] recovered reply from /chat/history len={}",
          state.reply_text.len()
        );
      } else if !state.saw_message_done
        && !cur_trim.is_empty()
        && rec_trim == cur_trim
        && has_completed_assistant
      {
        state.saw_message_done = true;
        state.last_meaningful_event_at = Instant::now();
        recovered_any = true;
        eprintln!(
          "[muse-stream] confirmed completion from /chat/history len={}",
          state.reply_text.len()
        );
      }
      let before_widget_len = state.reply_text.len();
      refresh_muse_reply_widgets(state, &None);
      if state.reply_text.len() > before_widget_len {
        state.saw_message_done = true;
        state.last_meaningful_event_at = Instant::now();
        recovered_any = true;
      }
      let hist_cands = extract_muse_media_from_entries(&entries);
      if !hist_cands.is_empty() {
        resolve_muse_media_candidates(conn, proxy_url, cookie_header, hist_cands, state).await;
        recovered_any = true;
      }
    }
  }
  recovered_any
}

async fn finalize_muse_reply_media(
  conn: &mut MuseNoiseConn,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  state: &mut MuseStreamState,
) {
  let mut text_cands = collect_markdown_relative_daemon_images(&state.reply_text);
  text_cands.extend(collect_muse_bracket_media_tags(&state.reply_text));
  if !text_cands.is_empty() {
    resolve_muse_media_candidates(conn, proxy_url, cookie_header, text_cands, state).await;
  }
  for item in crate::protocol_client::extract_markdown_media(&state.reply_text) {
    let cand_key = format!("md:{}", item.url);
    if state.seen_media_keys.insert(cand_key.clone()) && state.captured_candidates.len() < 24 {
      let source = if is_muse_daemon_ref_str(&item.url) {
        let rel = normalize_muse_daemon_rel_path(&item.url).unwrap_or_else(|| item.url.clone());
        MuseMediaSource::DaemonPath(rel)
      } else {
        MuseMediaSource::HttpUrl(item.url.clone())
      };
      state.captured_candidates.push(MuseMediaCandidate {
        dedup_key: cand_key,
        kind: item.kind.clone(),
        mime_type: item.mime_type.clone(),
        name: item.name.clone(),
        source,
        fallback_http_url: None,
        fallback_thumbnail_url: None,
        is_thumbnail_source: false,
        discovery_source: None,
      });
    }
    if !state.studio_no_thumb
      && state.media.len() < 12
      && !state.media.iter().any(|m| m.url == item.url)
    {
      state.media.push(item);
    }
  }
  let use_full_turn_window = !state.sent_node_id.trim().is_empty()
    && (muse_effective_expected_media_kind(state).is_some()
      || muse_text_promises_async_media(&state.reply_text));
  let hist_path = if use_full_turn_window {
    muse_history_path_with_limit(state.session_id.as_deref(), 60)
  } else {
    muse_history_path(state.session_id.as_deref())
  };
  match conn
    .unary_json(SERVICE_DAEMON, "GET", &hist_path, &[], Duration::from_secs(10))
    .await
  {
    Ok((st, val)) if (200..300).contains(&st) => {
      let hist_entries = if use_full_turn_window {
        muse_studio_history_turn(&val, &state.sent_node_id)
      } else if !state.sent_node_id.trim().is_empty() || !state.seen_message_ids.is_empty() {
        muse_history_turn(&val, &state.sent_node_id, Some(&state.seen_message_ids))
      } else if let Some(base_seq) = state.baseline_history_seq {
        muse_history_entries_after_seq(&val, base_seq)
      } else {
        muse_studio_latest_history_turn(&val)
      };
      for entry in &hist_entries {
        collect_muse_widgets_from_value(entry, &mut state.widgets);
      }
      collect_turn_scoped_raw_widgets(&val, &hist_entries, &state.reply_text, &mut state.raw_widgets);
      if state.reply_text.contains("[[hatch_widget:") {
        collect_muse_widgets_from_value(&val, &mut state.widgets);
        for entry in muse_history_entries_sorted(&val) {
          collect_muse_widgets_from_value(entry, &mut state.widgets);
        }
      }
      let hist_cands = if use_full_turn_window {
        collect_studio_history_candidates_and_text(&val, &state.sent_node_id).1
      } else {
        extract_muse_media_from_entries(&hist_entries)
      };
      let cand_count = hist_cands.len();
      if !hist_cands.is_empty() {
        resolve_muse_media_candidates(conn, proxy_url, cookie_header, hist_cands, state).await;
      }
      eprintln!(
        "[muse-media] /chat/history fallback candidates={} resolved_media={}",
        cand_count,
        state.media.len()
      );
    }
    Ok((st, _)) => {
      eprintln!("[muse-media] /chat/history fallback HTTP {}", st);
    }
    Err(err) => {
      eprintln!("[muse-media] /chat/history fallback err: {}", err);
    }
  }
  state.reply_text = strip_muse_sandbox_markdown_placeholders(&state.reply_text);
  state.reply_text = apply_muse_widget_replacements(&state.reply_text, &state.widgets, true);
}

fn cleanup_muse_temp_media(media: &[GroupMediaAttachment]) {
  let temp_dir = std::env::temp_dir();
  for item in media {
    if let Some(raw_name) = item.url.trim().strip_prefix("muse-temp://") {
      if raw_name.starts_with("diehao-muse-media-")
        && !raw_name.contains('/')
        && !raw_name.contains('\\')
        && !raw_name.contains(':')
        && !raw_name.contains("..")
      {
        let _ = std::fs::remove_file(temp_dir.join(raw_name));
      }
    }
  }
}

struct MuseTempMediaVec(Vec<GroupMediaAttachment>);

impl MuseTempMediaVec {
  fn new() -> Self {
    Self(Vec::new())
  }

  fn take(&mut self) -> Vec<GroupMediaAttachment> {
    std::mem::take(&mut self.0)
  }
}

impl std::ops::Deref for MuseTempMediaVec {
  type Target = Vec<GroupMediaAttachment>;
  fn deref(&self) -> &Self::Target {
    &self.0
  }
}

impl std::ops::DerefMut for MuseTempMediaVec {
  fn deref_mut(&mut self) -> &mut Self::Target {
    &mut self.0
  }
}

impl Drop for MuseTempMediaVec {
  fn drop(&mut self) {
    if !self.0.is_empty() {
      cleanup_muse_temp_media(&self.0);
    }
  }
}

struct MuseStreamState {
  reply_text: String,
  media: MuseTempMediaVec,
  seen_media_keys: HashSet<String>,
  captured_candidates: Vec<MuseMediaCandidate>,
  widgets: HashMap<String, MuseWidgetReplacement>,
  raw_widgets: Vec<Value>,
  account_uuid: Option<String>,
  prompt_hint: String,
  studio_no_thumb: bool,
  expected_media_kind: Option<String>,
  sent_node_id: String,
  session_id: Option<String>,
  origin_id: Option<String>,
  execution_id: Option<String>,
  ignored_execution_ids: HashSet<String>,
  seen_message_ids: HashSet<String>,
  root_agent_id: Option<String>,
  active_subagent_count: u64,
  appended_msg_ids: HashSet<String>,
  last_emit_at: Instant,
  last_emit_len: usize,
  last_text_at: Instant,
  cur_msg_has_text: bool,
  need_paragraph_sep: bool,
  saw_message_done: bool,
  last_activity_code: String,
  chat_stream_ended: bool,
  last_meaningful_event_at: Instant,
  settle_deadline: Option<tokio::time::Instant>,
  root_completed_bubbles: u32,
  last_status_sig: Option<(Option<String>, String, u64)>,
  had_progress_event: bool,
  baseline_other_approval_ids: HashSet<String>,
  baseline_history_seq: Option<i64>,
  saw_unmatched_approval_signal: bool,
  post_deny_resume: bool,
  completed_msg_ids: HashSet<String>,
  completed_bubble_texts: HashSet<String>,
  cur_bubble_start_offset: usize,
  cur_bubble_text: String,
  last_foreign_activity_at: Option<Instant>,
  saw_any_event: bool,
  strict_session_scope: bool,
  activity_sink: Option<Arc<MuseActivitySink>>,
  resume_reconcile_stagnant_count: u8,
  last_resume_reconcile_sig: Option<(usize, usize, usize)>,
}

fn is_explicit_muse_approval_event(ev_low: &str) -> bool {
  if ev_low.ends_with(".status") || ev_low.ends_with(".list") {
    return false;
  }
  ev_low.starts_with("approval.")
    || ev_low.starts_with("permission.")
    || ev_low.starts_with("review.")
    || ev_low.contains("approval_request")
    || ev_low.contains("approval.request")
    || ev_low.contains("permission_request")
    || ev_low.contains("permission.request")
    || ev_low.contains("egress.request")
    || ev_low.contains("egress_approval")
    || ev_low.contains("requires_action")
    || ev_low.contains("needs_review")
    || ev_low.contains("task_review")
    || ev_low.contains("review_request")
    || ev_low.contains("review.request")
}

fn muse_state_has_output(state: &MuseStreamState) -> bool {
  !state.reply_text.trim().is_empty()
    || !state.media.is_empty()
    || !state.captured_candidates.is_empty()
}

fn is_muse_candidate_uploaded(cand: &MuseMediaCandidate) -> bool {
  matches!(&cand.source, MuseMediaSource::DaemonPath(p) if is_muse_user_uploaded_path(p))
}

fn muse_candidate_matches_expected_kind(cand: &MuseMediaCandidate, expected: &str) -> bool {
  if is_muse_candidate_uploaded(cand) {
    return false;
  }
  if expected.eq_ignore_ascii_case("any") {
    return true;
  }
  if cand.kind.trim().eq_ignore_ascii_case(expected) {
    return true;
  }
  let path_or_name = match &cand.source {
    MuseMediaSource::DaemonPath(p) | MuseMediaSource::HttpUrl(p) => Some(p.as_str()),
    MuseMediaSource::DataUrl(_) => None,
  };
  let mime = cand.mime_type.as_deref();
  let classified = path_or_name
    .map(|p| classify_media_kind(p, mime, cand.name.as_deref()))
    .or_else(|| cand.name.as_deref().map(|n| classify_media_kind(n, mime, Some(n))))
    .unwrap_or("");
  classified.eq_ignore_ascii_case(expected)
}

fn muse_state_has_media_kind(state: &MuseStreamState, expected: &str) -> bool {
  if expected.eq_ignore_ascii_case("any") {
    return !state.media.is_empty()
      || state
        .captured_candidates
        .iter()
        .any(|c| !is_muse_candidate_uploaded(c));
  }
  state
    .media
    .iter()
    .any(|m| m.kind.eq_ignore_ascii_case(expected))
    || state
      .captured_candidates
      .iter()
      .any(|c| muse_candidate_matches_expected_kind(c, expected))
}

fn muse_state_has_expected_media(state: &MuseStreamState) -> bool {
  let Some(expected) = state
    .expected_media_kind
    .as_deref()
    .map(str::trim)
    .filter(|s| !s.is_empty())
  else {
    return true;
  };
  muse_state_has_media_kind(state, expected)
}

pub(crate) fn muse_text_asks_user_choice(text: &str) -> bool {
  let trimmed = text.trim();
  if trimmed.is_empty() {
    return false;
  }
  let lower = trimmed.to_ascii_lowercase();
  if !lower.contains('？') && !lower.contains('?') {
    return false;
  }
  const CHOICE_HINTS: &[&str] = &[
    "哪种",
    "哪一种",
    "哪一个",
    "哪个",
    "点一个",
    "选一个",
    "选哪个",
    "要不要",
    "需要我",
    "可以吗",
    "确认一下",
    "请告诉我",
    "请提供",
    "你想要",
    "你想做",
    "which ",
    "would you like",
    "do you want",
    "pick one",
    "choose ",
  ];
  CHOICE_HINTS.iter().any(|kw| lower.contains(kw))
}

pub(crate) fn muse_text_mentions_media_kind(text: &str) -> Option<&'static str> {
  let lower = text.trim().to_ascii_lowercase();
  if lower.is_empty() {
    return None;
  }
  const VIDEO_HINTS: &[&str] = &[
    "视频", "短片", "动画", "出片", "横屏", "竖屏", "1080p", "720p", "video", "clip", "movie",
  ];
  if VIDEO_HINTS.iter().any(|kw| lower.contains(kw)) {
    return Some("video");
  }
  const IMAGE_HINTS: &[&str] = &[
    "图片", "海报", "插画", "配图", "图像", "画一张", "照片", "封面图", "image", "picture",
    "poster", "illustration",
  ];
  if IMAGE_HINTS.iter().any(|kw| lower.contains(kw)) {
    return Some("image");
  }
  const AUDIO_HINTS: &[&str] = &["音频", "配音", "语音", "歌曲", "音乐", "audio", "song", "music"];
  if AUDIO_HINTS.iter().any(|kw| lower.contains(kw)) {
    return Some("audio");
  }
  None
}

fn muse_text_looks_like_group_dispatch(text: &str) -> bool {
  let bytes = text.as_bytes();
  for (i, ch) in text.char_indices() {
    if ch != '@' {
      continue;
    }
    if i > 0 {
      let prev = text[..i].chars().next_back();
      if prev.is_some_and(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-') {
        continue;
      }
    }
    let rest = &text[i + 1..];
    if rest.is_empty() {
      continue;
    }
    let first = rest.chars().next();
    if first.is_none_or(|c| c.is_whitespace() || matches!(c, ':' | '：' | ',' | '，' | '。' | ';' | '；')) {
      continue;
    }
    let mut name_end = 0usize;
    let mut found_sep = false;
    for (offset, c) in rest.char_indices() {
      if c == ':' || c == '：' {
        found_sep = offset > 0;
        name_end = offset;
        break;
      }
      if c.is_whitespace() || matches!(c, '\n' | '\r' | '。' | '！' | '？' | '!' | '?') || offset >= 48 {
        break;
      }
    }
    if found_sep && name_end > 0 && name_end <= bytes.len() {
      return true;
    }
  }
  false
}

fn muse_inferred_async_media_kind(state: &MuseStreamState) -> Option<&'static str> {
  if state.expected_media_kind.is_some() {
    return None;
  }
  let text = state.reply_text.trim();
  if text.is_empty() {
    return None;
  }
  if state.widgets.values().any(muse_widget_is_interactive)
    || text.contains("[[muse_options]]")
    || text.contains("[[hatch_widget:")
  {
    return None;
  }
  if muse_text_looks_like_refusal_or_error(text)
    || muse_text_asks_user_choice(text)
    || muse_text_looks_like_group_dispatch(text)
  {
    return None;
  }
  if !muse_text_promises_async_media(text) {
    return None;
  }
  muse_text_mentions_media_kind(text).or_else(|| {
    if text.chars().count() <= 160 {
      muse_text_mentions_media_kind(&state.prompt_hint)
    } else {
      None
    }
  })
}

fn muse_effective_expected_media_kind(state: &MuseStreamState) -> Option<&str> {
  state
    .expected_media_kind
    .as_deref()
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .or_else(|| muse_inferred_async_media_kind(state))
}

fn muse_awaiting_expected_media(state: &MuseStreamState) -> bool {
  let text = state.reply_text.trim();
  if !text.is_empty()
    && (state.widgets.values().any(muse_widget_is_interactive)
      || text.contains("[[muse_options]]")
      || text.contains("[[hatch_widget:")
      || muse_text_asks_user_choice(text)
      || muse_text_looks_like_refusal_or_error(text))
  {
    return false;
  }
  // Upstream v0.10.x cherry-pick: when media expectation is only text-inferred (not caller-explicit)
  // and the agent has finished its turn and remained idle for >= 12s, exit cleanly without hanging.
  if state.expected_media_kind.is_none()
    && state.saw_message_done
    && is_muse_idle_activity(&state.last_activity_code)
    && state.active_subagent_count == 0
    && state.last_meaningful_event_at.elapsed() >= Duration::from_secs(12)
  {
    return false;
  }
  if state.expected_media_kind.is_some() {
    return !muse_state_has_expected_media(state);
  }
  if let Some(inferred) = muse_inferred_async_media_kind(state) {
    return !muse_state_has_media_kind(state, inferred);
  }
  false
}

fn muse_can_arm_settle(state: &MuseStreamState) -> bool {
  muse_state_has_output(state) && !muse_awaiting_expected_media(state)
}

fn looks_like_longform_document(trimmed: &str) -> bool {
  let mut heading_or_table_lines = 0usize;
  let mut line_count = 0usize;
  for line in trimmed.lines() {
    line_count += 1;
    let l = line.trim_start();
    if l.starts_with("# ")
      || l.starts_with("## ")
      || l.starts_with("### ")
      || (l.starts_with('|') && l.matches('|').count() >= 3)
    {
      heading_or_table_lines += 1;
      if heading_or_table_lines >= 2 {
        return true;
      }
    }
  }
  line_count >= 12
}

pub fn detect_muse_video_quota_exhausted(text: &str) -> bool {
  let trimmed = text.trim();
  if trimmed.is_empty() {
    return false;
  }
  let char_len = trimmed.chars().count();
  let is_longform = looks_like_longform_document(trimmed);
  let low = trimmed.to_ascii_lowercase();

  // Tier 1: Explicit backend error codes & verbatim platform refusal notices.
  // Longform Markdown reports/reviews (e.g. 4k-7k char research docs quoting quota terms) are excluded.
  if !is_longform && char_len <= 1200 {
    if low.contains("video_weekly_budget_exhausted")
      || low.contains("video_daily_budget_exhausted")
      || low.contains("media_weekly_budget_exhausted")
      || low.contains("media_daily_budget_exhausted")
    {
      return true;
    }
  }
  if !is_longform && char_len <= 600 {
    if trimmed.contains("你已达到每周视频生成数量上限")
      || trimmed.contains("您已达到每周视频生成数量上限")
      || trimmed.contains("你已达到视频生成数量上限")
      || trimmed.contains("您已达到视频生成数量上限")
      || trimmed.contains("立即升级即可创建更多视频")
      || low.contains("you've reached your weekly video generation limit")
      || low.contains("you have reached your weekly video generation limit")
      || low.contains("you've reached your daily video generation limit")
      || low.contains("you have reached your daily video generation limit")
      || low.contains("your video limit for the last 7 days has been reached")
      || low.contains("your video limit for the past 7 days has been reached")
      || low.contains("your video limit for the rolling 7 days has been reached")
      || low.contains("your video limit for the last 24 hours has been reached")
      || low.contains("your video limit for the past 24 hours has been reached")
      || low.contains("upgrade now to create more videos")
      || low.contains("upgrade to create more videos")
    {
      return true;
    }
  }

  // Tier 2: Short refusal notice fallback ONLY (<= 320 chars, non-longform, explicitly video-scoped).
  // Never triggers on cross-paragraph prose like "24小时 + 生成 + 不足/上限" or "video + limit + reached".
  if is_longform || char_len > 320 {
    return false;
  }

  if trimmed.contains("视频生成数量上限")
    || trimmed.contains("视频生成上限")
    || trimmed.contains("视频额度已用尽")
    || trimmed.contains("视频额度已用完")
    || trimmed.contains("视频额度不足")
    || trimmed.contains("视频额度已达上限")
    || trimmed.contains("视频额度达到上限")
    || trimmed.contains("视频生成额度已达上限")
    || trimmed.contains("视频生成额度达到上限")
    || trimmed.contains("视频生成额度已用尽")
    || trimmed.contains("视频生成额度已用完")
    || trimmed.contains("视频生成额度已耗尽")
    || trimmed.contains("视频生成额度不足")
    || trimmed.contains("视频生成次数已用完")
    || trimmed.contains("视频生成次数已达上限")
    || trimmed.contains("视频次数已用完")
    || trimmed.contains("视频数量上限")
    || (trimmed.contains("视频")
      && (trimmed.contains("每周")
        || trimmed.contains("本周")
        || trimmed.contains("本月")
        || trimmed.contains("过去7天")
        || trimmed.contains("最近7天")
        || trimmed.contains("近7天")
        || trimmed.contains("滚动7天")
        || trimmed.contains("过去 7 天")
        || trimmed.contains("最近 7 天")
        || trimmed.contains("近 7 天")
        || trimmed.contains("滚动 7 天")
        || trimmed.contains("24小时")
        || trimmed.contains("24 小时"))
      && (trimmed.contains("上限")
        || trimmed.contains("耗尽")
        || trimmed.contains("用完")
        || trimmed.contains("用尽")
        || trimmed.contains("已满")
        || trimmed.contains("不足")))
  {
    return true;
  }

  let has_exhaust_word = low.contains("reached")
    || low.contains("exceeded")
    || low.contains("exhausted")
    || low.contains("depleted")
    || low.contains("used up");
  low.contains("weekly video generation limit")
    || low.contains("daily video generation limit")
    || low.contains("weekly video limit")
    || low.contains("daily video limit")
    || low.contains("reached your weekly video")
    || low.contains("reached your daily video")
    || (has_exhaust_word
      && (low.contains("video generation limit")
        || low.contains("video generation quota")
        || low.contains("video generation budget")
        || low.contains("video quota")
        || low.contains("video budget")
        || low.contains("7-day video")
        || low.contains("7 day video")
        || low.contains("24-hour video")
        || low.contains("24 hour video")
        || (low.contains("video")
          && (low.contains("limit for the past 7 days")
            || low.contains("limit for the last 7 days")
            || low.contains("limit for the rolling 7 days")
            || low.contains("limit for the past 24 hours")
            || low.contains("limit for the last 24 hours")
            || low.contains("limit for the rolling 24 hours")))))
}

pub(crate) fn muse_text_promises_async_media(text: &str) -> bool {
  let lower = text.trim().to_ascii_lowercase();
  if lower.is_empty() {
    return false;
  }
  const NEGATION_HINTS: &[&str] = &[
    "不要生成",
    "不要再生成",
    "别生成",
    "别再生成",
    "不再生成",
    "停止生成",
    "取消生成",
    "暂停生成",
    "先停",
    "喊停",
    "先别生成",
    "先别做",
    "先别出",
    "stop generating",
    "don't generate",
    "do not generate",
    "cancel generation",
  ];
  if NEGATION_HINTS.iter().any(|kw| lower.contains(kw)) {
    return false;
  }
  const KEYWORDS: &[&str] = &[
    "已开始",
    "成片",
    "做好后我直接发",
    "做好后直接发",
    "生成好直接发",
    "生成完发",
    "出片后直接发",
    "正在为你生成",
    "稍后直接发",
    "视频好了",
    "发你 mp4",
    "发你mp4",
    "发给你 mp4",
    "发给你mp4",
    "生成好我直接",
    "生成好后",
    "生成完成后",
    "做好了发给你",
    "做好发给你",
    "做好后发",
    "做完发",
    "好了发给你",
    "出片后",
    "渲染完",
    "发到这里",
    "发到会话",
    "直接生成",
    "这就生成",
    "这就去生成",
    "马上去生成",
    "我去生成",
    "先去生成",
    "给你生成",
    "为你生成",
    "重新生成",
    "正在生成",
    "正在渲染",
    "正在制作",
    "开始生成",
    "开始渲染",
    "生成中",
    "渲染中",
    "排队中",
    "稍后发",
    "generating",
    "rendering",
    "will send",
    "i'll send",
    "once ready",
    "when it's ready",
    "queued",
  ];
  KEYWORDS.iter().any(|kw| lower.contains(kw))
}

pub(crate) fn muse_text_looks_like_refusal_or_error(text: &str) -> bool {
  let lower = text.trim().to_ascii_lowercase();
  if lower.is_empty() {
    return false;
  }
  const KEYWORDS: &[&str] = &[
    "无法",
    "不能",
    "不支持",
    "没有权限",
    "拒绝",
    "违规",
    "报错",
    "失败",
    "出错",
    "错误",
    "抱歉",
    "sorry",
    "cannot",
    "can't",
    "unable",
    "refuse",
    "failed",
    "error",
  ];
  KEYWORDS.iter().any(|kw| lower.contains(kw))
}

fn muse_event_message_id<'a>(ev: &'a Value, payload: &'a Value) -> Option<&'a str> {
  ev.get("message_id")
    .or_else(|| payload.get("message_id"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
}

fn record_muse_event_message_id(ev: &Value, payload: &Value, seen_ids: &mut HashSet<String>) {
  if let Some(mid) = muse_event_message_id(ev, payload) {
    seen_ids.insert(mid.to_string());
  }
}

fn append_muse_bubble_text(
  state: &mut MuseStreamState,
  msg_id: Option<&str>,
  raw_text: &str,
  progress_tx: &Option<tokio::sync::mpsc::UnboundedSender<String>>,
) -> bool {
  let clean = raw_text.trim();
  if clean.is_empty() {
    return false;
  }
  if let Some(mid) = msg_id {
    if state.appended_msg_ids.contains(mid) {
      return false;
    }
  }
  if state.reply_text.trim() == clean || state.reply_text.contains(clean) {
    if let Some(mid) = msg_id {
      state.appended_msg_ids.insert(mid.to_string());
    }
    return false;
  }
  if !state.reply_text.trim().is_empty() {
    state.reply_text.push_str("\n\n");
  }
  state.reply_text.push_str(clean);
  if let Some(mid) = msg_id {
    state.appended_msg_ids.insert(mid.to_string());
    state.completed_msg_ids.insert(mid.to_string());
  }
  state.completed_bubble_texts.insert(clean.to_string());
  state.saw_unmatched_approval_signal = false;
  state.last_text_at = Instant::now();
  if let Some(ref tx) = progress_tx {
    let _ = tx.send(state.reply_text.clone());
    state.last_emit_at = Instant::now();
    state.last_emit_len = state.reply_text.len();
  }
  true
}

fn apply_root_agent_status_update(state: &mut MuseStreamState, payload: &Value) -> String {
  state.active_subagent_count = payload
    .get("count")
    .or_else(|| payload.get("subagent_count"))
    .and_then(|v| v.as_u64())
    .unwrap_or(0);
  let code = payload
    .get("activity_code")
    .or_else(|| payload.get("status"))
    .or_else(|| payload.get("state"))
    .or_else(|| payload.get("phase"))
    .or_else(|| payload.get("activity"))
    .and_then(|v| v.as_str())
    .map(|s| s.trim().to_ascii_lowercase())
    .unwrap_or_default();
  state.last_activity_code = code.clone();
  code
}

fn muse_turn_still_working(payload: &Value, state: &MuseStreamState) -> bool {
  muse_message_done_has_pending_work(payload)
    || state.active_subagent_count > 0
    || is_muse_blocking_activity(&state.last_activity_code)
}

pub struct MuseInlineAutoApprove<'a> {
  pub enabled: &'a std::sync::atomic::AtomicBool,
  pub max_rounds: usize,
  pub pick_decision: &'a (dyn Fn(&DirectApprovalRequest) -> Option<String> + Send + Sync),
}

async fn try_handle_muse_approval(
  conn: &mut MuseNoiseConn,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  state: &mut MuseStreamState,
  ignored_approval_ids: &mut HashSet<String>,
  auto_approve: Option<&MuseInlineAutoApprove<'_>>,
  auto_rounds: &mut usize,
  idle_deadline: &mut tokio::time::Instant,
  hard_deadline: tokio::time::Instant,
  mut approval: DirectApprovalRequest,
) -> Option<ProtocolOutcome<ProtocolReply>> {
  Box::pin(async move {
    if let Some(ref sid) = state.session_id {
      if !sid.trim().is_empty() {
        approval.conversation_id = Some(sid.clone());
      }
    }
    state.saw_unmatched_approval_signal = false;
    if let Some(aa) = auto_approve {
      if aa.enabled.load(std::sync::atomic::Ordering::SeqCst) && *auto_rounds < aa.max_rounds {
        if let Some(decision) = (aa.pick_decision)(&approval) {
          let aid = approval.approval_id.trim().to_string();
          if !aid.is_empty() {
            let mut outcome = Box::pin(decide_muse_approval_reliable(
              conn,
              &aid,
              &decision,
              approval.message_revision,
              approval.allow_always_scope.as_deref(),
              Duration::from_secs(12),
            ))
            .await;
            if matches!(outcome, MuseDecideOutcome::TransportError(_))
              && Box::pin(reconnect_and_resubscribe_muse(
                conn,
                state.account_uuid.as_deref(),
                proxy_url,
                cookie_header,
                state.session_id.as_deref(),
              ))
              .await
            {
              outcome = Box::pin(decide_muse_approval_reliable(
                conn,
                &aid,
                &decision,
                approval.message_revision,
                approval.allow_always_scope.as_deref(),
                Duration::from_secs(12),
              ))
              .await;
            }
            match outcome {
              MuseDecideOutcome::Resolved(status) | MuseDecideOutcome::AlreadyResolved(status) => {
                ignored_approval_ids.insert(aid.clone());
                *auto_rounds += 1;
                state.settle_deadline = None;
                state.saw_message_done = false;
                state.cur_msg_has_text = false;
                state.need_paragraph_sep = !state.reply_text.trim().is_empty();
                state.last_activity_code = "running_tool".to_string();
                state.last_meaningful_event_at = Instant::now();
                *idle_deadline =
                  (tokio::time::Instant::now() + Duration::from_secs(90)).min(hard_deadline);
                eprintln!(
                  "[muse-auto-approve] inline resolved round={} aid={} decision={} status={}",
                  *auto_rounds, aid, decision, status
                );
                return None;
              }
              MuseDecideOutcome::NeedsAuth => {
                return Some(ProtocolOutcome::NeedsAuth("Muse 登录已过期".to_string()));
              }
              MuseDecideOutcome::NotFound(status, resp_val) => {
                eprintln!(
                  "[muse-auto-approve] inline decide not_found HTTP {} aid={}: {}",
                  status,
                  aid,
                  sanitize_muse_error_text(&resp_val.to_string(), 240)
                );
                // If Sentinel already cleared this approval, ignore it and keep streaming instead
                // of trapping the turn in an unresolvable WaitingApproval state.
                if let Ok(pending_list) = conn.fetch_all_pending_approvals_with_sessions_result().await {
                  let still_pending = pending_list
                    .iter()
                    .any(|p| p.request.approval_id == aid);
                  if !still_pending {
                    ignored_approval_ids.insert(aid.clone());
                    state.last_meaningful_event_at = Instant::now();
                    return None;
                  }
                }
              }
              MuseDecideOutcome::HttpError(status, resp_val) => {
                eprintln!(
                  "[muse-auto-approve] inline decide HTTP {} aid={}: {}",
                  status,
                  aid,
                  sanitize_muse_error_text(&resp_val.to_string(), 240)
                );
              }
              MuseDecideOutcome::TransportError(err) => {
                eprintln!("[muse-auto-approve] inline decide err aid={}: {}", aid, err);
              }
            }
          }
        }
      }
    }
    let thread_url = state
      .session_id
      .as_deref()
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .map(format_muse_session_thread_url);
    Some(ProtocolOutcome::NeedsApproval {
      partial_text: state.reply_text.clone(),
      thread_url,
      approval,
    })
  })
  .await
}

fn refresh_muse_reply_widgets(
  state: &mut MuseStreamState,
  progress_tx: &Option<tokio::sync::mpsc::UnboundedSender<String>>,
) {
  if state.widgets.is_empty() || !state.reply_text.contains("[[hatch_widget:") {
    return;
  }
  let replaced = apply_muse_widget_replacements(&state.reply_text, &state.widgets, false);
  if replaced != state.reply_text {
    state.reply_text = replaced;
    state.last_text_at = Instant::now();
    if let Some(ref tx) = progress_tx {
      let _ = tx.send(state.reply_text.clone());
      state.last_emit_at = Instant::now();
      state.last_emit_len = state.reply_text.len();
    }
  }
}

async fn process_muse_event_line(
  conn: &mut MuseNoiseConn,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  line: &str,
  state: &mut MuseStreamState,
  progress_tx: &Option<tokio::sync::mpsc::UnboundedSender<String>>,
  ignored_approval_ids: &mut HashSet<String>,
  auto_approve: Option<&MuseInlineAutoApprove<'_>>,
  auto_rounds: &mut usize,
  idle_deadline: &mut tokio::time::Instant,
  hard_deadline: tokio::time::Instant,
) -> Option<ProtocolOutcome<ProtocolReply>> {
  let Ok(ev) = serde_json::from_str::<Value>(line) else {
    return None;
  };
  state.saw_any_event = true;
  let ev_name = muse_event_name(&ev);
  let ev_low = ev_name.to_ascii_lowercase();
  let payload = ev.get("payload").unwrap_or(&Value::Null);
  let is_subagent = is_muse_subagent_event(&ev, payload);
  if !state.sent_node_id.is_empty() {
    if !is_subagent && ev_name == "message.user" {
      if muse_user_matches(&ev, &state.sent_node_id) {
        if let Some(id) = muse_execution_id(&ev) {
          state.execution_id = Some(id.to_owned());
        }
        if let Some(orig) = muse_origin(&ev) {
          state.origin_id = Some(orig.to_owned());
        }
      } else if let Some(foreign_exec) = muse_execution_id(&ev) {
        if state.execution_id.as_deref() != Some(foreign_exec) {
          state.ignored_execution_ids.insert(foreign_exec.to_owned());
          state.last_foreign_activity_at = Some(Instant::now());
        }
      }
    }
    if muse_execution_id(&ev).is_some_and(|id| state.ignored_execution_ids.contains(id)) {
      state.last_foreign_activity_at = Some(Instant::now());
      return None;
    }
    let ev_session_matches = match (state.session_id.as_deref(), muse_field(&ev, "session_id")) {
      (Some(expected), Some(actual)) => expected == actual,
      _ => true,
    };
    let allow_async_followup = ev_session_matches
      && muse_awaiting_expected_media(state)
      && (ev_low.starts_with("delta.") || ev_low == "message.assistant");
    if !allow_async_followup
      && (state.origin_id.as_deref().zip(muse_origin(&ev)).is_some_and(|(a, b)| a != b)
        || state.execution_id.as_deref().zip(muse_execution_id(&ev)).is_some_and(|(a, b)| a != b))
    {
      state.last_foreign_activity_at = Some(Instant::now());
      return None;
    }
  }
  let ev_agent_id_opt = payload
    .get("agent_id")
    .or_else(|| ev.get("agent_id"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty());
  let mut status_sig_changed = false;
  let mut status_heartbeat_active = false;
  if ev_low == "agent.status" {
    let status_code = payload
      .get("activity_code")
      .or_else(|| payload.get("status"))
      .or_else(|| payload.get("state"))
      .or_else(|| payload.get("phase"))
      .or_else(|| payload.get("activity"))
      .and_then(|v| v.as_str())
      .map(|s| s.trim().to_ascii_lowercase())
      .unwrap_or_default();
    let count = payload
      .get("count")
      .or_else(|| payload.get("subagent_count"))
      .and_then(|v| v.as_u64())
      .unwrap_or(0);
    let sig = (ev_agent_id_opt.map(ToString::to_string), status_code.clone(), count);
    if state.last_status_sig.as_ref() != Some(&sig) {
      state.last_status_sig = Some(sig);
      status_sig_changed = true;
    } else if is_muse_active_activity(&status_code)
      && state.last_meaningful_event_at.elapsed() >= Duration::from_secs(5)
    {
      status_heartbeat_active = true;
    }
  }
  let is_progress_ev = ev_low.starts_with("delta.")
    || matches!(ev_low.as_str(), "message.assistant" | "message.tool" | "message.part")
    || ev_low.starts_with("subagent.")
    || (ev_low.starts_with("tool.") && !is_muse_terminal_tool_event(&ev_low))
    || status_sig_changed
    || status_heartbeat_active;
  if is_progress_ev {
    state.last_meaningful_event_at = Instant::now();
    state.had_progress_event = true;
  }
  if !is_subagent {
    record_muse_event_message_id(&ev, payload, &mut state.seen_message_ids);
    if state.root_agent_id.is_none()
      && matches!(
        ev_name,
        "delta.message_start" | "delta.message_done" | "agent.status" | "message.assistant"
      )
    {
      if let Some(aid) = ev_agent_id_opt {
        state.root_agent_id = Some(aid.to_string());
      }
    }
  }
  match ev_name {
    "message.user" => None,
    "delta.message_start" => {
      if !is_subagent {
        state.cur_msg_has_text = false;
        state.cur_bubble_start_offset = state.reply_text.len();
        state.cur_bubble_text.clear();
        if state.saw_message_done && is_muse_blocking_activity(&state.last_activity_code) {
          state.last_activity_code = "responding".to_string();
        }
      }
      state.settle_deadline = None;
      None
    }
    "delta.text_append" => {
      if is_subagent {
        state.settle_deadline = None;
        return None;
      }
      if let Some(mid) = muse_event_message_id(&ev, payload) {
        if state.completed_msg_ids.contains(mid) {
          return None;
        }
      }
      if let Some(t) = payload.get("text").and_then(|v| v.as_str()) {
        if t.is_empty() {
          return None;
        }
        if !state.cur_msg_has_text {
          state.cur_bubble_start_offset = state.reply_text.len();
          state.cur_bubble_text.clear();
          if !t.trim().is_empty() && state.completed_bubble_texts.contains(t.trim()) {
            if let Some(mid) = muse_event_message_id(&ev, payload) {
              state.completed_msg_ids.insert(mid.to_string());
            }
            return None;
          }
        }
        let chunk: &str = if state.cur_bubble_text.chars().count() >= 4 {
          if t == state.cur_bubble_text {
            return None;
          }
          if let Some(suffix) = t.strip_prefix(&state.cur_bubble_text) {
            if suffix.is_empty() {
              return None;
            }
            suffix
          } else {
            t
          }
        } else {
          t
        };
        if state.saw_message_done && is_muse_blocking_activity(&state.last_activity_code) {
          state.last_activity_code = "responding".to_string();
        }
        if state.need_paragraph_sep && !state.reply_text.trim().is_empty() {
          if !state.reply_text.ends_with('\n') && !chunk.starts_with('\n') {
            state.reply_text.push_str("\n\n");
          } else if !state.reply_text.ends_with("\n\n") && !chunk.starts_with('\n') {
            state.reply_text.push('\n');
          }
          state.need_paragraph_sep = false;
        }
        state.reply_text.push_str(chunk);
        state.cur_bubble_text.push_str(chunk);
        state.cur_msg_has_text = true;
        state.saw_unmatched_approval_signal = false;
        if let Some(mid) = muse_event_message_id(&ev, payload) {
          state.appended_msg_ids.insert(mid.to_string());
        }
        state.settle_deadline = None;
        state.last_text_at = Instant::now();
        if let Some(ref sink) = state.activity_sink {
          sink.update_stream_activity("streaming", Some("responding"), Some(state.active_subagent_count), Some(None));
        }
        if let Some(ref tx) = progress_tx {
          if !state.reply_text.trim().is_empty()
            && (state.reply_text.len().saturating_sub(state.last_emit_len) >= 8
              || state.last_emit_at.elapsed() >= Duration::from_millis(40))
          {
            let _ = tx.send(state.reply_text.clone());
            state.last_emit_at = Instant::now();
            state.last_emit_len = state.reply_text.len();
          }
        }
      }
      None
    }
    "agent.status" => {
      let ev_agent_id = payload
        .get("agent_id")
        .or_else(|| ev.get("agent_id"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
      if is_subagent
        || (state.root_agent_id.is_some()
          && ev_agent_id.is_some()
          && state.root_agent_id.as_deref() != ev_agent_id)
      {
        let sub_code = payload
          .get("activity_code")
          .or_else(|| payload.get("status"))
          .or_else(|| payload.get("state"))
          .or_else(|| payload.get("phase"))
          .or_else(|| payload.get("activity"))
          .and_then(|v| v.as_str())
          .map(|s| s.trim().to_ascii_lowercase())
          .unwrap_or_default();
        if is_muse_approval_activity(&sub_code)
          || matches!(sub_code.as_str(), "waiting_for_user" | "waiting_input")
        {
          state.settle_deadline = None;
          let found = match extract_embedded_muse_approval(&ev, payload, ignored_approval_ids) {
            Some(ap) => Some(ap),
            None => {
              fetch_matching_pending_approval_with_retry(
                conn,
                ignored_approval_ids,
                &state.baseline_other_approval_ids,
                state.session_id.as_deref(),
                !state.strict_session_scope,
              )
              .await
            }
          };
          if let Some(approval) = found {
            if let Some(res) = try_handle_muse_approval(
              conn,
              proxy_url,
              cookie_header,
              state,
              ignored_approval_ids,
              auto_approve,
              auto_rounds,
              idle_deadline,
              hard_deadline,
              approval,
            )
            .await
            {
              return Some(res);
            }
          } else if is_muse_approval_activity(&sub_code) {
            state.saw_unmatched_approval_signal = true;
          }
        } else if is_muse_active_activity(&sub_code) {
          state.settle_deadline = None;
        }
        return None;
      }
      let code = apply_root_agent_status_update(state, payload);
      if let Some(ref sink) = state.activity_sink {
        let phase = if is_muse_approval_activity(&code)
          || matches!(code.as_str(), "waiting_for_user" | "waiting_input")
        {
          "waiting_approval"
        } else if state.active_subagent_count > 0 || is_muse_waiting_activity(&code) {
          "waiting_subagents"
        } else if is_muse_active_activity(&code) {
          "streaming"
        } else {
          "streaming"
        };
        sink.update_stream_activity(phase, Some(&code), Some(state.active_subagent_count), None);
      }
      if status_sig_changed {
        eprintln!(
          "[muse-stream] agent.status root act={} sub={} saw_done={}",
          code, state.active_subagent_count, state.saw_message_done
        );
      }
      if is_muse_approval_activity(&code)
        || matches!(code.as_str(), "waiting_for_user" | "waiting_input")
      {
        let found = match extract_embedded_muse_approval(&ev, payload, ignored_approval_ids) {
          Some(ap) => Some(ap),
          None => {
            fetch_matching_pending_approval_with_retry(
              conn,
              ignored_approval_ids,
              &state.baseline_other_approval_ids,
              state.session_id.as_deref(),
              !state.strict_session_scope,
            )
            .await
          }
        };
        if let Some(approval) = found {
          if let Some(res) = try_handle_muse_approval(
            conn,
            proxy_url,
            cookie_header,
            state,
            ignored_approval_ids,
            auto_approve,
            auto_rounds,
            idle_deadline,
            hard_deadline,
            approval,
          )
          .await
          {
            return Some(res);
          }
          return None;
        } else if is_muse_approval_activity(&code) {
          state.saw_unmatched_approval_signal = true;
        }
      }
      if is_muse_active_activity(&code) || state.active_subagent_count > 0 {
        if is_muse_active_activity(&code) {
          state.saw_unmatched_approval_signal = false;
        }
        state.settle_deadline = None;
        return None;
      }
      if is_muse_idle_activity(&code)
        && state.active_subagent_count == 0
        && (state.saw_message_done || state.had_progress_event)
      {
        if let Some(approval) = fetch_matching_pending_approval_ext(
          conn,
          ignored_approval_ids,
          &state.baseline_other_approval_ids,
          state.session_id.as_deref(),
          !state.strict_session_scope
            && (state.saw_unmatched_approval_signal || !muse_state_has_output(state)),
        )
        .await
        {
          if let Some(res) = try_handle_muse_approval(
            conn,
            proxy_url,
            cookie_header,
            state,
            ignored_approval_ids,
            auto_approve,
            auto_rounds,
            idle_deadline,
            hard_deadline,
            approval,
          )
          .await
          {
            return Some(res);
          }
          return None;
        }
        if state.saw_message_done
          && (!state.reply_text.trim().is_empty() || !state.media.is_empty())
        {
          if muse_can_arm_settle(state) {
            state.settle_deadline = Some(tokio::time::Instant::now() + Duration::from_millis(2500));
          } else {
            state.settle_deadline = None;
          }
        }
      }
      None
    }
    "delta.presentation" => {
      if !is_subagent {
        collect_muse_widgets_from_value(&ev, &mut state.widgets);
        collect_muse_widgets_from_value(payload, &mut state.widgets);
        collect_muse_raw_widgets_from_value(&ev, &mut state.raw_widgets);
        collect_muse_raw_widgets_from_value(payload, &mut state.raw_widgets);
        refresh_muse_reply_widgets(state, progress_tx);
      }
      let extra_cands = collect_muse_media_candidates(&ev);
      if !extra_cands.is_empty() {
        eprintln!("[muse-media] event={} candidates={}", ev_name, extra_cands.len());
        resolve_muse_media_candidates(conn, proxy_url, cookie_header, extra_cands, state).await;
      }
      None
    }
    "delta.message_done" => {
      if !is_subagent {
        collect_muse_widgets_from_value(&ev, &mut state.widgets);
        collect_muse_widgets_from_value(payload, &mut state.widgets);
        collect_muse_raw_widgets_from_value(&ev, &mut state.raw_widgets);
        collect_muse_raw_widgets_from_value(payload, &mut state.raw_widgets);
      }
      let mut msg_text = String::new();
      let mut media_candidates: Vec<MuseMediaCandidate> = Vec::new();
      for key in ["resources", "images", "files", "attachments", "media", "widgets"] {
        if let Some(v) = ev.get(key) {
          media_candidates.extend(collect_muse_media_candidates(v));
        }
        if let Some(v) = payload.get(key) {
          media_candidates.extend(collect_muse_media_candidates(v));
        }
      }
      media_candidates.extend(collect_muse_media_candidates(payload));
      for dt_val in [ev.get("display_text"), payload.get("display_text")] {
        if let Some(dt) = dt_val.and_then(|v| v.as_str()) {
          media_candidates.extend(collect_markdown_relative_daemon_images(dt));
          media_candidates.extend(collect_muse_bracket_media_tags(dt));
          media_candidates.extend(collect_plain_daemon_media_paths(dt));
        }
      }

      let transcript_opt = parse_muse_transcript(payload.get("transcript"));
      if let Some(ref transcript_val) = transcript_opt {
        if let Some(dt) = transcript_val.get("displayText").and_then(|v| v.as_str()) {
          media_candidates.extend(collect_markdown_relative_daemon_images(dt));
          media_candidates.extend(collect_muse_bracket_media_tags(dt));
          media_candidates.extend(collect_plain_daemon_media_paths(dt));
        }
      }
      let msgs_slice_owned = transcript_opt
        .as_ref()
        .and_then(|t| t.get("messages"))
        .and_then(|m| m.as_array())
        .cloned();
      if let Some(ref msgs) = msgs_slice_owned {
        let start_idx = msgs
          .iter()
          .rposition(|m| m.get("role").and_then(|r| r.as_str()) == Some("user"))
          .map(|idx| idx + 1)
          .unwrap_or(0);
        for m in &msgs[start_idx..] {
          if m.get("role").and_then(|r| r.as_str()) != Some("user") {
            media_candidates.extend(collect_muse_media_candidates(m));
          }
        }
        for m in msgs[start_idx..].iter().rev() {
          if m.get("role").and_then(|r| r.as_str()) == Some("assistant") {
            if !state.cur_msg_has_text {
              if let Some(content_val) = m.get("content") {
                if let Some(extracted) = extract_muse_value_text(content_val) {
                  msg_text.push_str(&extracted);
                }
              }
            }
            break;
          }
        }
      }
      for key in ["message", "items"] {
        if let Some(v) = payload.get(key) {
          media_candidates.extend(collect_muse_media_candidates(v));
        }
      }
      if !media_candidates.is_empty() {
        eprintln!("[muse-media] delta.message_done candidates={}", media_candidates.len());
        resolve_muse_media_candidates(conn, proxy_url, cookie_header, media_candidates, state).await;
      }
      if is_subagent {
        state.settle_deadline = None;
        return None;
      }

      let mut extra_links: Vec<String> = Vec::new();
      if let Some(ref msgs) = msgs_slice_owned {
        for m in msgs.iter().rev() {
          if m.get("role").and_then(|r| r.as_str()) == Some("assistant") {
            if let Some(parts) = m.get("content").and_then(|c| c.as_array()) {
              for p in parts {
                if let Some(url) = p
                  .get("url")
                  .or_else(|| p.get("href"))
                  .and_then(|v| v.as_str())
                  .map(str::trim)
                  .filter(|s| !s.is_empty())
                {
                  let ptype = p
                    .get("type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                  let is_non_link_media = ptype == "image"
                    || ptype == "video"
                    || p.get("image_url").is_some()
                    || is_muse_daemon_ref_str(url);
                  if !is_non_link_media
                    && (url.starts_with("http://") || url.starts_with("https://"))
                    && !state.reply_text.contains(url)
                    && !msg_text.contains(url)
                  {
                    let label = p
                      .get("title")
                      .or_else(|| p.get("label"))
                      .or_else(|| p.get("name"))
                      .or_else(|| p.get("text"))
                      .and_then(|v| v.as_str())
                      .map(|s| s.replace(['[', ']'], "").trim().to_string())
                      .filter(|s| !s.is_empty() && s != url);
                    let md = match label {
                      Some(l) => format!("[{l}]({url})"),
                      None => url.to_string(),
                    };
                    if !extra_links.contains(&md) {
                      extra_links.push(md);
                    }
                  }
                }
              }
            }
            break;
          }
        }
      }
      let msg_id_owned = muse_event_message_id(&ev, payload).map(ToString::to_string);
      let mut appended = false;
      let mut rolled_back_dup = false;
      if state.cur_msg_has_text {
        let bubble_trimmed = state.cur_bubble_text.trim().to_string();
        if !bubble_trimmed.is_empty() && state.completed_bubble_texts.contains(&bubble_trimmed) {
          state.reply_text.truncate(state.cur_bubble_start_offset);
          rolled_back_dup = true;
        } else if !bubble_trimmed.is_empty() {
          state.completed_bubble_texts.insert(bubble_trimmed);
          state.saw_unmatched_approval_signal = false;
        }
        if let Some(ref mid) = msg_id_owned {
          state.appended_msg_ids.insert(mid.clone());
          state.completed_msg_ids.insert(mid.clone());
        }
      } else {
        let trimmed_msg = msg_text.trim();
        if !trimmed_msg.is_empty()
          && trimmed_msg != state.reply_text.trim()
          && !state.completed_bubble_texts.contains(trimmed_msg)
        {
          if !state.reply_text.trim().is_empty() {
            state.reply_text.push_str("\n\n");
          }
          state.reply_text.push_str(&msg_text);
          state.completed_bubble_texts.insert(trimmed_msg.to_string());
          state.saw_unmatched_approval_signal = false;
          appended = true;
        }
        if let Some(ref mid) = msg_id_owned {
          state.appended_msg_ids.insert(mid.clone());
          state.completed_msg_ids.insert(mid.clone());
        }
      }
      state.cur_bubble_text.clear();
      state.cur_bubble_start_offset = state.reply_text.len();
      if !extra_links.is_empty() {
        if !state.reply_text.trim().is_empty() {
          state.reply_text.push_str("\n\n");
        }
        state.reply_text.push_str(&extra_links.join("\n"));
        appended = true;
      }
      if appended || rolled_back_dup {
        state.last_text_at = Instant::now();
        if let Some(ref tx) = progress_tx {
          let _ = tx.send(state.reply_text.clone());
          state.last_emit_at = Instant::now();
          state.last_emit_len = state.reply_text.len();
        }
      }
      refresh_muse_reply_widgets(state, progress_tx);
      state.saw_message_done = true;
      state.root_completed_bubbles = state.root_completed_bubbles.saturating_add(1);
      state.cur_msg_has_text = false;
      state.need_paragraph_sep = !state.reply_text.trim().is_empty();

      let payload_has_pending_work = muse_message_done_has_pending_work(payload);
      let embedded_ap = extract_embedded_muse_approval(&ev, payload, ignored_approval_ids);
      let matched_ap = if let Some(ap) = embedded_ap {
        Some(ap)
      } else if payload_has_pending_work || !muse_state_has_output(state) {
        fetch_matching_pending_approval_with_retry(
          conn,
          ignored_approval_ids,
          &state.baseline_other_approval_ids,
          state.session_id.as_deref(),
          !state.strict_session_scope,
        )
        .await
      } else {
        fetch_matching_pending_approval(
          conn,
          ignored_approval_ids,
          &state.baseline_other_approval_ids,
          state.session_id.as_deref(),
        )
        .await
      };
      if let Some(approval) = matched_ap {
        if let Some(res) = try_handle_muse_approval(
          conn,
          proxy_url,
          cookie_header,
          state,
          ignored_approval_ids,
          auto_approve,
          auto_rounds,
          idle_deadline,
          hard_deadline,
          approval,
        )
        .await
        {
          return Some(res);
        }
      } else if payload_has_pending_work {
        let stop_low = payload
          .get("stop_reason")
          .or_else(|| payload.get("status"))
          .and_then(|v| v.as_str())
          .unwrap_or("")
          .to_ascii_lowercase();
        if stop_low.contains("approv")
          || stop_low.contains("requires_action")
          || contains_review_keyword(&stop_low)
        {
          state.saw_unmatched_approval_signal = true;
        }
      }

      if muse_can_arm_settle(state) {
        if muse_turn_still_working(payload, state) {
          state.settle_deadline = None;
        } else {
          let wait_ms = if is_muse_idle_activity(&state.last_activity_code) || state.chat_stream_ended {
            2500
          } else {
            4500
          };
          state.settle_deadline = Some(tokio::time::Instant::now() + Duration::from_millis(wait_ms));
        }
      } else {
        state.settle_deadline = None;
      }
      eprintln!(
        "[muse-stream] delta.message_done bubbles={} active_sub={} act={} chat_ended={} settle={}",
        state.root_completed_bubbles,
        state.active_subagent_count,
        state.last_activity_code,
        state.chat_stream_ended,
        state.settle_deadline.is_some()
      );
      None
    }
    "message.assistant" => {
      if !is_subagent {
        collect_muse_widgets_from_value(&ev, &mut state.widgets);
        collect_muse_widgets_from_value(payload, &mut state.widgets);
        collect_muse_raw_widgets_from_value(&ev, &mut state.raw_widgets);
        collect_muse_raw_widgets_from_value(payload, &mut state.raw_widgets);
      }
      let mut media_cands = Vec::new();
      for key in ["resources", "images", "files", "attachments", "media", "widgets"] {
        if let Some(v) = ev.get(key) {
          media_cands.extend(collect_muse_media_candidates(v));
        }
        if let Some(v) = payload.get(key) {
          media_cands.extend(collect_muse_media_candidates(v));
        }
      }
      media_cands.extend(collect_muse_media_candidates(payload));
      for dt_val in [ev.get("display_text"), payload.get("display_text"), payload.get("content")] {
        if let Some(dt) = dt_val.and_then(|v| v.as_str()) {
          media_cands.extend(collect_markdown_relative_daemon_images(dt));
          media_cands.extend(collect_muse_bracket_media_tags(dt));
          media_cands.extend(collect_plain_daemon_media_paths(dt));
        }
      }
      if !media_cands.is_empty() {
        eprintln!("[muse-media] message.assistant candidates={}", media_cands.len());
        resolve_muse_media_candidates(conn, proxy_url, cookie_header, media_cands, state).await;
      }
      if is_subagent {
        state.settle_deadline = None;
        return None;
      }
      let msg_id_owned = muse_event_message_id(&ev, payload).map(ToString::to_string);
      if let Some(txt) = ev
        .get("display_text")
        .and_then(extract_muse_value_text)
        .or_else(|| payload.get("display_text").and_then(extract_muse_value_text))
        .or_else(|| payload.get("content").and_then(extract_muse_value_text))
      {
        append_muse_bubble_text(state, msg_id_owned.as_deref(), &txt, progress_tx);
      }
      refresh_muse_reply_widgets(state, progress_tx);
      state.saw_message_done = true;
      state.root_completed_bubbles = state.root_completed_bubbles.saturating_add(1);
      state.need_paragraph_sep = !state.reply_text.trim().is_empty();
      let assistant_ap = match extract_embedded_muse_approval(&ev, payload, ignored_approval_ids) {
        Some(ap) => Some(ap),
        None => {
          fetch_matching_pending_approval(
            conn,
            ignored_approval_ids,
            &state.baseline_other_approval_ids,
            state.session_id.as_deref(),
          )
          .await
        }
      };
      if let Some(approval) = assistant_ap {
        if let Some(res) = try_handle_muse_approval(
          conn,
          proxy_url,
          cookie_header,
          state,
          ignored_approval_ids,
          auto_approve,
          auto_rounds,
          idle_deadline,
          hard_deadline,
          approval,
        )
        .await
        {
          return Some(res);
        }
      }
      if muse_can_arm_settle(state) {
        if muse_turn_still_working(payload, state) {
          state.settle_deadline = None;
        } else {
          let wait_ms = if is_muse_idle_activity(&state.last_activity_code) || state.chat_stream_ended {
            2500
          } else {
            4500
          };
          state.settle_deadline = Some(tokio::time::Instant::now() + Duration::from_millis(wait_ms));
        }
      } else {
        state.settle_deadline = None;
      }
      eprintln!(
        "[muse-stream] message.assistant bubbles={} active_sub={} act={} chat_ended={} settle={}",
        state.root_completed_bubbles,
        state.active_subagent_count,
        state.last_activity_code,
        state.chat_stream_ended,
        state.settle_deadline.is_some()
      );
      None
    }
    _ => {
      if !is_subagent
        && matches!(
          ev_low.as_str(),
          "error"
            | "chat.error"
            | "stream.error"
            | "session.error"
            | "turn.error"
            | "quota.exceeded"
            | "quota.error"
        )
      {
        let err_detail = format_muse_fs_error_detail(payload);
        let err_detail = if err_detail.is_empty() {
          format_muse_fs_error_detail(&ev)
        } else {
          err_detail
        };
        let err_low = err_detail.to_ascii_lowercase();
        if contains_http_status_code(&err_low, "401")
          || err_low.contains("unauthorized")
          || err_low.contains("session expired")
          || err_low.contains("unauthenticated")
        {
          return Some(ProtocolOutcome::NeedsAuth("Muse 登录已过期".to_string()));
        }
        if !err_detail.is_empty() {
          if detect_muse_video_quota_exhausted(&err_detail) || ev_low.starts_with("quota.") {
            append_muse_bubble_text(state, None, &err_detail, progress_tx);
            state.saw_message_done = true;
            state.last_activity_code = "error".to_string();
            state.settle_deadline = Some(tokio::time::Instant::now() + Duration::from_millis(800));
            return None;
          }
          if !muse_state_has_output(state) {
            return Some(ProtocolOutcome::FallbackWebView(format!(
              "Muse {ev_name}: {}",
              sanitize_muse_error_text(&err_detail, 400)
            )));
          }
        }
      }
      if (ev_low.starts_with("tool.")
        || ev_low.contains("tool_call")
        || ev_low.contains("tool_use"))
        && !is_muse_terminal_tool_event(&ev_low)
      {
        state.settle_deadline = None;
        if let Some(ref sink) = state.activity_sink {
          let tname = payload
            .get("tool_name")
            .or_else(|| payload.get("name"))
            .or_else(|| ev.get("tool_name"))
            .and_then(|v| v.as_str())
            .or(Some(ev_name));
          sink.update_stream_activity(
            "running_tool",
            None,
            Some(state.active_subagent_count),
            Some(tname),
          );
        }
      } else if is_muse_terminal_tool_event(&ev_low) {
        if let Some(ref sink) = state.activity_sink {
          sink.update_stream_activity("streaming", None, Some(state.active_subagent_count), Some(None));
        }
      }
      let is_user_ev = ev_low.starts_with("message.user") || history_entry_role(&ev) == "user";
      if !is_user_ev
        && (ev_low.contains("image")
        || ev_low.contains("video")
        || ev_low.contains("media")
        || ev_low.contains("file")
        || ev_low.contains("attach")
        || ev_low.contains("artifact")
        || ev_low.contains("content")
        || ev_low.contains("part")
        || ev_low.contains("item")
        || ev_low.contains("message")
        || ev_low.contains("tool")
        || ev_low.contains("presentation")
        || ev_low.contains("placeholder")
        || ev_low.contains("widget")
        || ev_low.contains("resource"))
      {
        let mut extra_cands = collect_muse_media_candidates(&ev);
        for dt_val in [
          ev.get("display_text"),
          payload.get("display_text"),
          payload.get("content"),
        ] {
          if let Some(dt) = dt_val.and_then(|v| v.as_str()) {
            extra_cands.extend(collect_markdown_relative_daemon_images(dt));
            extra_cands.extend(collect_muse_bracket_media_tags(dt));
            extra_cands.extend(collect_plain_daemon_media_paths(dt));
          }
        }
        if !extra_cands.is_empty() {
          eprintln!("[muse-media] event={} candidates={}", ev_name, extra_cands.len());
          resolve_muse_media_candidates(conn, proxy_url, cookie_header, extra_cands, state).await;
        }
      }
      let embedded_ap = extract_embedded_muse_approval(&ev, payload, ignored_approval_ids);
      let payload_hint = payload
        .get("approval_id")
        .or_else(|| payload.get("approvalId"))
        .or_else(|| ev.get("approval_id"))
        .or_else(|| ev.get("approvalId"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
      let is_terminal_approval_ev = [
        "resolved",
        "approved",
        "denied",
        "auto_allow",
        "dismissed",
        "expired",
        "cancelled",
        "completed",
      ]
      .iter()
      .any(|kw| ev_low.contains(kw));
      let payload_status = payload
        .get("status")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
      let payload_is_terminal = !payload_status.is_empty()
        && is_muse_terminal_approval_status(&payload_status);
      if !is_terminal_approval_ev
        && !payload_is_terminal
        && (is_explicit_muse_approval_event(&ev_low)
          || payload_hint.is_some()
          || embedded_ap.is_some())
      {
        if let Some(approval) = fetch_matching_pending_approval_with_retry(
          conn,
          ignored_approval_ids,
          &state.baseline_other_approval_ids,
          state.session_id.as_deref(),
          !state.strict_session_scope,
        )
        .await
        {
          if let Some(res) = try_handle_muse_approval(
            conn,
            proxy_url,
            cookie_header,
            state,
            ignored_approval_ids,
            auto_approve,
            auto_rounds,
            idle_deadline,
            hard_deadline,
            approval,
          )
          .await
          {
            return Some(res);
          }
          return None;
        }
        if let Some(approval) = embedded_ap {
          if let Some(res) = try_handle_muse_approval(
            conn,
            proxy_url,
            cookie_header,
            state,
            ignored_approval_ids,
            auto_approve,
            auto_rounds,
            idle_deadline,
            hard_deadline,
            approval,
          )
          .await
          {
            return Some(res);
          }
          return None;
        }
        state.saw_unmatched_approval_signal = true;
        eprintln!("[muse-event] approval-like event without sentinel item: {}", ev_name);
      }
      None
    }
  }
}

async fn drain_muse_queued_sub_lines(
  conn: &mut MuseNoiseConn,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  state: &mut MuseStreamState,
  progress_tx: &Option<tokio::sync::mpsc::UnboundedSender<String>>,
  ignored_approval_ids: &mut HashSet<String>,
  auto_approve: Option<&MuseInlineAutoApprove<'_>>,
  auto_rounds: &mut usize,
  idle_deadline: &mut tokio::time::Instant,
  hard_deadline: tokio::time::Instant,
  chat_stream_id: Option<u64>,
) -> Option<ProtocolOutcome<ProtocolReply>> {
  Box::pin(async move {
    while let Some(line) = conn.queued_sub_lines.pop_front() {
      if let Some(res) = Box::pin(process_muse_event_line(
        conn,
        proxy_url,
        cookie_header,
        &line,
        state,
        progress_tx,
        ignored_approval_ids,
        auto_approve,
        auto_rounds,
        idle_deadline,
        hard_deadline,
      ))
      .await
      {
        return Some(res);
      }
    }
    if chat_stream_id.is_some_and(|sid| conn.ended_stream_ids.contains(&sid)) {
      state.chat_stream_ended = true;
      if state.saw_message_done
        && state.active_subagent_count == 0
        && !is_muse_blocking_activity(&state.last_activity_code)
        && state.settle_deadline.is_none()
        && muse_can_arm_settle(state)
      {
        state.settle_deadline = Some(tokio::time::Instant::now() + Duration::from_millis(2500));
      }
    }
    None
  })
  .await
}

#[allow(dead_code)]
async fn stream_muse_reply(
  conn: &mut MuseNoiseConn,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  sent_node_id: String,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  ignored_approval_ids: HashSet<String>,
  chat_stream_id: Option<u64>,
  auto_approve: Option<&MuseInlineAutoApprove<'_>>,
) -> ProtocolOutcome<ProtocolReply> {
  stream_muse_reply_with_session(
    conn,
    proxy_url,
    cookie_header,
    sent_node_id,
    None,
    None,
    None,
    None,
    progress_tx,
    ignored_approval_ids,
    chat_stream_id,
    auto_approve,
  )
  .await
}

#[allow(clippy::too_many_arguments)]
async fn stream_muse_reply_with_session(
  conn: &mut MuseNoiseConn,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  sent_node_id: String,
  session_id: Option<String>,
  prompt_hint: Option<&str>,
  baseline_history_seq: Option<i64>,
  pre_send_approval_ids: Option<HashSet<String>>,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  ignored_approval_ids: HashSet<String>,
  chat_stream_id: Option<u64>,
  auto_approve: Option<&MuseInlineAutoApprove<'_>>,
) -> ProtocolOutcome<ProtocolReply> {
  Box::pin(stream_muse_reply_core_ext(
    conn,
    None,
    proxy_url,
    cookie_header,
    sent_node_id,
    session_id,
    progress_tx,
    ignored_approval_ids,
    chat_stream_id,
    auto_approve,
    540,
    false,
    None,
    baseline_history_seq,
    false,
    prompt_hint,
    pre_send_approval_ids,
    false,
    None,
  ))
  .await
  .0
}

#[allow(clippy::too_many_arguments)]
async fn stream_muse_reply_core(
  conn: &mut MuseNoiseConn,
  account_uuid: Option<&str>,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  sent_node_id: String,
  session_id: Option<String>,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  ignored_approval_ids: HashSet<String>,
  chat_stream_id: Option<u64>,
  auto_approve: Option<&MuseInlineAutoApprove<'_>>,
  hard_timeout_secs: u64,
  studio_no_thumb: bool,
  expected_media_kind: Option<&str>,
  strict_session_scope: bool,
  activity_sink: Option<Arc<MuseActivitySink>>,
) -> (ProtocolOutcome<ProtocolReply>, Vec<MuseMediaCandidate>, Vec<Value>) {
  Box::pin(stream_muse_reply_core_ext(
    conn,
    account_uuid,
    proxy_url,
    cookie_header,
    sent_node_id,
    session_id,
    progress_tx,
    ignored_approval_ids,
    chat_stream_id,
    auto_approve,
    hard_timeout_secs,
    studio_no_thumb,
    expected_media_kind,
    None,
    false,
    None,
    None,
    strict_session_scope,
    activity_sink,
  ))
  .await
}

/// Checks remote strict turn history before completing a post-approval resumed stream.
/// Returns `(keep_waiting, progressed)`: `keep_waiting` is true ONLY when remote history confirms
/// the turn is STILL in progress and we have not stagnated across 3 consecutive checks (~12s).
async fn reconcile_strict_resume_turn_from_history(
  conn: &mut MuseNoiseConn,
  state: &mut MuseStreamState,
  progress_tx: &Option<tokio::sync::mpsc::UnboundedSender<String>>,
) -> (bool, bool) {
  if state.post_deny_resume {
    return (false, false);
  }
  let clean_nid = state.sent_node_id.trim();
  if clean_nid.is_empty() {
    return (false, false);
  }
  let hist_path = muse_history_path_with_limit(state.session_id.as_deref(), 60);
  let Ok((st, hist_val)) = conn
    .unary_json(SERVICE_DAEMON, "GET", &hist_path, &[], Duration::from_secs(10))
    .await
  else {
    return (false, false);
  };
  if !(200..300).contains(&st) {
    return (false, false);
  }
  let analysis = headless::analyze_strict_muse_history_turn(&hist_val, clean_nid, 60);
  if !analysis.found {
    return (false, false);
  }
  let mut progressed = false;
  if analysis.text.trim().len() > state.reply_text.trim().len() {
    state.reply_text = analysis.text.clone();
    progressed = true;
    if let Some(ref tx) = progress_tx {
      let _ = tx.send(state.reply_text.clone());
    }
  }
  if !analysis.cands.is_empty() {
    let before_len = state.captured_candidates.len();
    let mut existing: HashMap<String, usize> = state
      .captured_candidates
      .iter()
      .enumerate()
      .map(|(i, c)| (c.dedup_key.clone(), i))
      .collect();
    for cand in analysis.cands {
      push_or_update_muse_candidate(&mut state.captured_candidates, &mut existing, cand);
    }
    if state.captured_candidates.len() > before_len {
      progressed = true;
    }
  }
  let sig = (
    analysis.text.trim().len(),
    state.captured_candidates.len(),
    analysis.history_event_count,
  );
  if state.last_resume_reconcile_sig == Some(sig) && !progressed {
    state.resume_reconcile_stagnant_count = state.resume_reconcile_stagnant_count.saturating_add(1);
  } else {
    state.last_resume_reconcile_sig = Some(sig);
    state.resume_reconcile_stagnant_count = 0;
    progressed = true;
  }
  let keep_waiting = analysis.still_in_progress && state.resume_reconcile_stagnant_count < 15;
  (keep_waiting, progressed)
}

#[allow(clippy::too_many_arguments)]
async fn stream_muse_reply_core_ext(
  conn: &mut MuseNoiseConn,
  account_uuid: Option<&str>,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  sent_node_id: String,
  session_id: Option<String>,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  mut ignored_approval_ids: HashSet<String>,
  chat_stream_id: Option<u64>,
  auto_approve: Option<&MuseInlineAutoApprove<'_>>,
  hard_timeout_secs: u64,
  studio_no_thumb: bool,
  expected_media_kind: Option<&str>,
  baseline_history_seq: Option<i64>,
  post_deny_resume: bool,
  prompt_hint: Option<&str>,
  pre_send_approval_ids: Option<HashSet<String>>,
  strict_session_scope: bool,
  activity_sink: Option<Arc<MuseActivitySink>>,
) -> (ProtocolOutcome<ProtocolReply>, Vec<MuseMediaCandidate>, Vec<Value>) {
  let started_at = tokio::time::Instant::now();
  let hard_deadline = started_at + Duration::from_secs(hard_timeout_secs.max(60));
  let mut idle_deadline = (started_at + Duration::from_secs(150)).min(hard_deadline);
  let mut last_probe_at = Instant::now();
  let mut last_studio_hist_poll_at = Instant::now();
  let mut last_reply_hist_poll_at = Instant::now();
  let mut fatal_reconnects = 0u32;
  let mut auto_rounds = 0usize;
  let baseline_other_approval_ids: HashSet<String> = match pre_send_approval_ids {
    Some(ids) => ids,
    None => {
      let sid_opt = session_id.as_deref().map(str::trim).filter(|s| !s.is_empty());
      conn
        .fetch_all_pending_approvals()
        .await
        .into_iter()
        .filter(|req| match sid_opt {
          Some(sid) => {
            let conv = req.conversation_id.as_deref().map(str::trim).unwrap_or("");
            conv.is_empty() || conv != sid
          }
          None => !ignored_approval_ids.contains(&req.approval_id),
        })
        .map(|req| req.approval_id)
        .collect()
    }
  };
  let mut state = MuseStreamState {
    reply_text: String::new(),
    media: MuseTempMediaVec::new(),
    seen_media_keys: HashSet::new(),
    captured_candidates: Vec::new(),
    widgets: HashMap::new(),
    raw_widgets: Vec::new(),
    account_uuid: account_uuid
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .map(ToString::to_string),
    prompt_hint: prompt_hint.unwrap_or("").to_string(),
    studio_no_thumb,
    expected_media_kind: expected_media_kind
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .map(ToString::to_string),
    sent_node_id,
    session_id,
    origin_id: None,
    execution_id: None,
    ignored_execution_ids: HashSet::new(),
    seen_message_ids: HashSet::new(),
    root_agent_id: None,
    active_subagent_count: 0,
    appended_msg_ids: HashSet::new(),
    last_emit_at: Instant::now(),
    last_emit_len: 0,
    last_text_at: Instant::now(),
    cur_msg_has_text: false,
    need_paragraph_sep: false,
    saw_message_done: false,
    last_activity_code: String::new(),
    chat_stream_ended: false,
    last_meaningful_event_at: Instant::now(),
    settle_deadline: None,
    root_completed_bubbles: 0,
    last_status_sig: None,
    had_progress_event: false,
    baseline_other_approval_ids,
    baseline_history_seq,
    saw_unmatched_approval_signal: false,
    post_deny_resume,
    completed_msg_ids: HashSet::new(),
    completed_bubble_texts: HashSet::new(),
    cur_bubble_start_offset: 0,
    cur_bubble_text: String::new(),
    last_foreign_activity_at: None,
    saw_any_event: false,
    strict_session_scope,
    activity_sink,
    resume_reconcile_stagnant_count: 0,
    last_resume_reconcile_sig: None,
  };
  let mut chat_stream_err_status: Option<u64> = None;
  let mut chat_stream_err_body: Vec<u8> = Vec::new();

  'stream_wait: loop {
    while tokio::time::Instant::now() < idle_deadline && tokio::time::Instant::now() < hard_deadline {
    if let Some(res) = drain_muse_queued_sub_lines(
      conn,
      proxy_url,
      cookie_header,
      &mut state,
      &progress_tx,
      &mut ignored_approval_ids,
      auto_approve,
      &mut auto_rounds,
      &mut idle_deadline,
      hard_deadline,
      chat_stream_id,
    )
    .await
    {
      return (res, state.captured_candidates, state.raw_widgets);
    }
    if state.had_progress_event {
      idle_deadline = (tokio::time::Instant::now() + Duration::from_secs(120)).min(hard_deadline);
      state.had_progress_event = false;
    }

    let now = tokio::time::Instant::now();
    if let Some(sd) = state.settle_deadline {
      if now >= sd {
        if let Some(approval) = fetch_matching_pending_approval(
          conn,
          &ignored_approval_ids,
          &state.baseline_other_approval_ids,
          state.session_id.as_deref(),
        )
        .await
        {
          if let Some(res) = try_handle_muse_approval(
            conn,
            proxy_url,
            cookie_header,
            &mut state,
            &mut ignored_approval_ids,
            auto_approve,
            &mut auto_rounds,
            &mut idle_deadline,
            hard_deadline,
            approval,
          )
          .await
          {
            return (res, state.captured_candidates, state.raw_widgets);
          }
          continue;
        }
        if let Some(res) = drain_muse_queued_sub_lines(
          conn,
          proxy_url,
          cookie_header,
          &mut state,
          &progress_tx,
          &mut ignored_approval_ids,
          auto_approve,
          &mut auto_rounds,
          &mut idle_deadline,
          hard_deadline,
          chat_stream_id,
        )
        .await
        {
          return (res, state.captured_candidates, state.raw_widgets);
        }
        if muse_can_arm_settle(&state) {
          if chat_stream_id.is_none() && !state.sent_node_id.trim().is_empty() {
            let (keep_waiting, progressed) =
              reconcile_strict_resume_turn_from_history(conn, &mut state, &progress_tx).await;
            if keep_waiting {
              state.settle_deadline = Some(tokio::time::Instant::now() + Duration::from_secs(4));
              if progressed {
                idle_deadline =
                  (tokio::time::Instant::now() + Duration::from_secs(45)).min(hard_deadline);
              }
              continue;
            }
          }
          let cur_trim = state.reply_text.trim();
          let looks_truncated = cur_trim.chars().count() < 40
            || !matches!(
              cur_trim.chars().last(),
              Some('。' | '！' | '？' | '.' | '!' | '?' | '`' | ')' | '）' | ']' | '】' | '"' | '”')
            );
          if looks_truncated
            && (!state.sent_node_id.trim().is_empty()
              || state.baseline_history_seq.is_some()
              || !state.seen_message_ids.is_empty())
          {
            let recovered =
              try_recover_muse_reply_from_history(conn, proxy_url, cookie_header, &mut state).await;
            if recovered {
              if let Some(ref tx) = progress_tx {
                let _ = tx.send(state.reply_text.clone());
              }
            }
          }
          finalize_muse_reply_media(conn, proxy_url, cookie_header, &mut state).await;
          eprintln!(
            "[muse-stream] exit reason=settle elapsed={}s text_len={} media={}",
            started_at.elapsed().as_secs(),
            state.reply_text.len(),
            state.media.len()
          );
          return (
            ProtocolOutcome::Ok(ProtocolReply {
              text: state.reply_text.clone(),
              media: state.media.take(),
              thread_url: None,
            }),
            state.captured_candidates,
            state.raw_widgets,
          );
        }
        state.settle_deadline = None;
      }
    }

    if muse_awaiting_expected_media(&state)
      && last_studio_hist_poll_at.elapsed() >= Duration::from_secs(10)
    {
      last_studio_hist_poll_at = Instant::now();
      if poll_studio_history_into_stream_state(
        conn,
        proxy_url,
        cookie_header,
        &mut state,
        &progress_tx,
      )
      .await
        && state.active_subagent_count == 0
        && !is_muse_blocking_activity(&state.last_activity_code)
      {
        state.settle_deadline = Some(tokio::time::Instant::now() + Duration::from_millis(1500));
      }
    }

    if (!state.sent_node_id.trim().is_empty()
      || state.baseline_history_seq.is_some()
      || !state.seen_message_ids.is_empty())
      && (!muse_state_has_output(&state) || !state.saw_message_done || fatal_reconnects > 0)
      && started_at.elapsed() >= Duration::from_secs(12)
      && state.last_meaningful_event_at.elapsed() >= Duration::from_secs(8)
      && last_reply_hist_poll_at.elapsed()
        >= Duration::from_secs(if fatal_reconnects > 0 { 6 } else { 12 })
    {
      last_reply_hist_poll_at = Instant::now();
      if try_recover_muse_reply_from_history(conn, proxy_url, cookie_header, &mut state).await {
        if let Some(ref tx) = progress_tx {
          if !state.reply_text.trim().is_empty() {
            let _ = tx.send(state.reply_text.clone());
            state.last_emit_at = Instant::now();
            state.last_emit_len = state.reply_text.len();
          }
        }
        idle_deadline = (tokio::time::Instant::now() + Duration::from_secs(45)).min(hard_deadline);
        if state.active_subagent_count == 0
          && !is_muse_blocking_activity(&state.last_activity_code)
          && state.settle_deadline.is_none()
        {
          state.settle_deadline = Some(tokio::time::Instant::now() + Duration::from_millis(2500));
        }
      }
    }

    let approval_probe_interval = if started_at.elapsed() >= Duration::from_secs(30) {
      Duration::from_millis(4000)
    } else {
      Duration::from_millis(2000)
    };
    if state.last_text_at.elapsed() >= Duration::from_secs(1)
      && last_probe_at.elapsed() >= approval_probe_interval
    {
      last_probe_at = Instant::now();
      if let Some(approval) = fetch_matching_pending_approval(
        conn,
        &ignored_approval_ids,
        &state.baseline_other_approval_ids,
        state.session_id.as_deref(),
      )
      .await
      {
        if let Some(res) = try_handle_muse_approval(
          conn,
          proxy_url,
          cookie_header,
          &mut state,
          &mut ignored_approval_ids,
          auto_approve,
          &mut auto_rounds,
          &mut idle_deadline,
          hard_deadline,
          approval,
        )
        .await
        {
          return (res, state.captured_candidates, state.raw_widgets);
        }
        continue;
      }
      if let Some(res) = drain_muse_queued_sub_lines(
        conn,
        proxy_url,
        cookie_header,
        &mut state,
        &progress_tx,
        &mut ignored_approval_ids,
        auto_approve,
        &mut auto_rounds,
        &mut idle_deadline,
        hard_deadline,
        chat_stream_id,
      )
      .await
      {
        return (res, state.captured_candidates, state.raw_widgets);
      }
    }

    let read_timeout = match state.settle_deadline {
      Some(sd) => Duration::from_millis(2500)
        .min(sd.saturating_duration_since(tokio::time::Instant::now()))
        .max(Duration::from_millis(10)),
      None => Duration::from_millis(2500),
    };

    let ev = match conn.read_next_event(read_timeout).await {
      Ok(ev) => ev,
      Err(MuseReadErr::Timeout) => {
        let awaiting_expected = muse_awaiting_expected_media(&state);
        let no_active_wait =
          state.active_subagent_count == 0 && !is_muse_blocking_activity(&state.last_activity_code);
        let quiet_elapsed = state.last_meaningful_event_at.elapsed();
        let expected_fallback_ready = if !awaiting_expected || !state.saw_message_done || !no_active_wait {
          false
        } else {
          let async_promised = muse_text_promises_async_media(&state.reply_text);
          let effective_kind = muse_effective_expected_media_kind(&state);
          if !async_promised && muse_text_looks_like_refusal_or_error(&state.reply_text) {
            quiet_elapsed >= Duration::from_secs(25)
          } else if effective_kind == Some("video") {
            let wait_secs = if async_promised || state.expected_media_kind.is_some() {
              360
            } else {
              300
            };
            quiet_elapsed >= Duration::from_secs(wait_secs)
          } else if effective_kind == Some("image") {
            let wait_secs = if async_promised || state.expected_media_kind.is_some() {
              180
            } else {
              120
            };
            quiet_elapsed >= Duration::from_secs(wait_secs)
          } else if async_promised && state.expected_media_kind.is_none() {
            let wait_secs = if state.chat_stream_ended { 45 } else { 90 };
            quiet_elapsed >= Duration::from_secs(wait_secs)
          } else {
            // Bound audio / any / future explicit expected_media_kind instead of hanging until hard_timeout.
            quiet_elapsed >= Duration::from_secs(180)
          }
        };
        if awaiting_expected && !expected_fallback_ready {
          idle_deadline = (tokio::time::Instant::now() + Duration::from_secs(45)).min(hard_deadline);
        } else if quiet_elapsed < Duration::from_secs(300)
          && (is_muse_waiting_activity(&state.last_activity_code)
            || is_muse_active_activity(&state.last_activity_code)
            || state.active_subagent_count > 0
            || state
              .last_foreign_activity_at
              .is_some_and(|t| t.elapsed() < Duration::from_secs(45)))
        {
          idle_deadline = (tokio::time::Instant::now() + Duration::from_secs(90)).min(hard_deadline);
        }
        if state.saw_unmatched_approval_signal
          && !muse_state_has_output(&state)
          && no_active_wait
          && !is_muse_active_activity(&state.last_activity_code)
          && quiet_elapsed >= Duration::from_secs(20)
        {
          if let Some(approval) = fetch_matching_pending_approval_with_retry(
            conn,
            &ignored_approval_ids,
            &state.baseline_other_approval_ids,
            state.session_id.as_deref(),
            !state.strict_session_scope,
          )
          .await
          {
            if let Some(res) = try_handle_muse_approval(
              conn,
              proxy_url,
              cookie_header,
              &mut state,
              &mut ignored_approval_ids,
              auto_approve,
              &mut auto_rounds,
              &mut idle_deadline,
              hard_deadline,
              approval,
            )
            .await
            {
              return (res, state.captured_candidates, state.raw_widgets);
            }
            continue;
          }
          if !state.sent_node_id.trim().is_empty()
            || state.baseline_history_seq.is_some()
            || !state.seen_message_ids.is_empty()
          {
            let _ =
              try_recover_muse_reply_from_history(conn, proxy_url, cookie_header, &mut state).await;
            if muse_state_has_output(&state) {
              state.saw_unmatched_approval_signal = false;
              if let Some(ref tx) = progress_tx {
                let _ = tx.send(state.reply_text.clone());
              }
              continue;
            }
          }
          break;
        }
        if state.post_deny_resume
          && !muse_state_has_output(&state)
          && no_active_wait
          && quiet_elapsed >= Duration::from_secs(10)
        {
          let _ = try_recover_muse_reply_from_history(conn, proxy_url, cookie_header, &mut state).await;
          if muse_state_has_output(&state) {
            finalize_muse_reply_media(conn, proxy_url, cookie_header, &mut state).await;
            return (
              ProtocolOutcome::Ok(ProtocolReply {
                text: state.reply_text.clone(),
                media: state.media.take(),
                thread_url: None,
              }),
              state.captured_candidates,
              state.raw_widgets,
            );
          }
          return (
            ProtocolOutcome::Ok(ProtocolReply {
              text: "已拒绝 Muse 审批请求，任务已停止继续执行。".to_string(),
              media: Vec::new(),
              thread_url: None,
            }),
            state.captured_candidates,
            state.raw_widgets,
          );
        }
        let quiet_ready = if awaiting_expected {
          expected_fallback_ready
        } else {
          state.saw_message_done
            && muse_state_has_output(&state)
            && ((no_active_wait && quiet_elapsed >= Duration::from_secs(8))
              || (state.chat_stream_ended && quiet_elapsed >= Duration::from_secs(15))
              || quiet_elapsed >= Duration::from_secs(90))
        };
        if quiet_ready {
          if let Some(approval) = fetch_matching_pending_approval(
            conn,
            &ignored_approval_ids,
            &state.baseline_other_approval_ids,
            state.session_id.as_deref(),
          )
          .await
          {
            if let Some(res) = try_handle_muse_approval(
              conn,
              proxy_url,
              cookie_header,
              &mut state,
              &mut ignored_approval_ids,
              auto_approve,
              &mut auto_rounds,
              &mut idle_deadline,
              hard_deadline,
              approval,
            )
            .await
            {
              return (res, state.captured_candidates, state.raw_widgets);
            }
            continue;
          }
          if chat_stream_id.is_none() && !state.sent_node_id.trim().is_empty() {
            let (keep_waiting, progressed) =
              reconcile_strict_resume_turn_from_history(conn, &mut state, &progress_tx).await;
            if keep_waiting {
              state.settle_deadline = Some(tokio::time::Instant::now() + Duration::from_secs(4));
              if progressed {
                idle_deadline =
                  (tokio::time::Instant::now() + Duration::from_secs(45)).min(hard_deadline);
              }
              continue;
            }
          }
          if state.media.is_empty()
            && state.captured_candidates.is_empty()
            && (awaiting_expected
              || muse_text_mentions_media_kind(&state.reply_text).is_some()
              || muse_text_mentions_media_kind(&state.prompt_hint).is_some())
          {
            let _ = try_recover_muse_reply_from_history(conn, proxy_url, cookie_header, &mut state).await;
          }
          finalize_muse_reply_media(conn, proxy_url, cookie_header, &mut state).await;
          eprintln!(
            "[muse-stream] exit reason=quiet_timeout elapsed={}s bubbles={} text_len={} media={}",
            started_at.elapsed().as_secs(),
            state.root_completed_bubbles,
            state.reply_text.len(),
            state.media.len()
          );
          return (
            ProtocolOutcome::Ok(ProtocolReply {
              text: state.reply_text.clone(),
              media: state.media.take(),
              thread_url: None,
            }),
            state.captured_candidates,
            state.raw_widgets,
          );
        }
        if let Some(sd) = state.settle_deadline {
          if tokio::time::Instant::now() >= sd {
            if let Some(approval) = fetch_matching_pending_approval(
              conn,
              &ignored_approval_ids,
              &state.baseline_other_approval_ids,
              state.session_id.as_deref(),
            )
            .await
            {
              if let Some(res) = try_handle_muse_approval(
                conn,
                proxy_url,
                cookie_header,
                &mut state,
                &mut ignored_approval_ids,
                auto_approve,
                &mut auto_rounds,
                &mut idle_deadline,
                hard_deadline,
                approval,
              )
              .await
              {
                return (res, state.captured_candidates, state.raw_widgets);
              }
              continue;
            }
            if muse_can_arm_settle(&state) {
              if chat_stream_id.is_none() && !state.sent_node_id.trim().is_empty() {
                let (keep_waiting, progressed) =
                  reconcile_strict_resume_turn_from_history(conn, &mut state, &progress_tx).await;
                if keep_waiting {
                  state.settle_deadline = Some(tokio::time::Instant::now() + Duration::from_secs(4));
                  if progressed {
                    idle_deadline =
                      (tokio::time::Instant::now() + Duration::from_secs(45)).min(hard_deadline);
                  }
                  continue;
                }
              }
              if state.media.is_empty()
                && state.captured_candidates.is_empty()
                && (awaiting_expected
                  || muse_text_mentions_media_kind(&state.reply_text).is_some()
                  || muse_text_mentions_media_kind(&state.prompt_hint).is_some())
              {
                let _ =
                  try_recover_muse_reply_from_history(conn, proxy_url, cookie_header, &mut state)
                    .await;
              }
              finalize_muse_reply_media(conn, proxy_url, cookie_header, &mut state).await;
              eprintln!(
                "[muse-stream] exit reason=settle_after_timeout elapsed={}s text_len={} media={}",
                started_at.elapsed().as_secs(),
                state.reply_text.len(),
                state.media.len()
              );
              return (
                ProtocolOutcome::Ok(ProtocolReply {
                  text: state.reply_text,
                  media: state.media.take(),
                  thread_url: None,
                }),
                state.captured_candidates,
                state.raw_widgets,
              );
            }
            state.settle_deadline = None;
          }
        }
        if state.last_text_at.elapsed() >= Duration::from_secs(1)
          && last_probe_at.elapsed() >= approval_probe_interval
        {
          last_probe_at = Instant::now();
          if let Some(approval) = fetch_matching_pending_approval(
            conn,
            &ignored_approval_ids,
            &state.baseline_other_approval_ids,
            state.session_id.as_deref(),
          )
          .await
          {
            if let Some(res) = try_handle_muse_approval(
              conn,
              proxy_url,
              cookie_header,
              &mut state,
              &mut ignored_approval_ids,
              auto_approve,
              &mut auto_rounds,
              &mut idle_deadline,
              hard_deadline,
              approval,
            )
            .await
            {
              return (res, state.captured_candidates, state.raw_widgets);
            }
            continue;
          }
        }
        continue;
      }
      Err(MuseReadErr::Fatal(_)) => {
        if muse_awaiting_expected_media(&state)
          && tokio::time::Instant::now() < hard_deadline
          && fatal_reconnects < 6
        {
          fatal_reconnects += 1;
          if reconnect_and_resubscribe_muse(
            conn,
            state.account_uuid.as_deref(),
            proxy_url,
            cookie_header,
            state.session_id.as_deref(),
          )
          .await
          {
            let _ = poll_studio_history_into_stream_state(
              conn,
              proxy_url,
              cookie_header,
              &mut state,
              &progress_tx,
            )
            .await;
            last_studio_hist_poll_at = Instant::now();
            idle_deadline =
              (tokio::time::Instant::now() + Duration::from_secs(45)).min(hard_deadline);
            if !muse_awaiting_expected_media(&state) {
              state.settle_deadline =
                Some(tokio::time::Instant::now() + Duration::from_millis(1500));
            }
            continue;
          }
        } else if tokio::time::Instant::now() < hard_deadline && fatal_reconnects < 5 {
          fatal_reconnects += 1;
          if reconnect_and_resubscribe_muse(
            conn,
            state.account_uuid.as_deref(),
            proxy_url,
            cookie_header,
            state.session_id.as_deref(),
          )
          .await
          {
            if !state.sent_node_id.trim().is_empty()
              || state.baseline_history_seq.is_some()
              || !state.seen_message_ids.is_empty()
            {
              let _ = try_recover_muse_reply_from_history(conn, proxy_url, cookie_header, &mut state).await;
            }
            last_reply_hist_poll_at = Instant::now();
            if muse_state_has_output(&state) && state.saw_message_done {
              state.settle_deadline =
                Some(tokio::time::Instant::now() + Duration::from_millis(800));
            }
            idle_deadline =
              (tokio::time::Instant::now() + Duration::from_secs(45)).min(hard_deadline);
            continue;
          }
        }
        break;
      }
    };

    match ev {
      MuseStreamEvent::Response {
        stream_id,
        status,
        body,
        end_body,
      } => {
        if chat_stream_id == Some(stream_id) && !(200..300).contains(&status) {
          chat_stream_err_status = Some(status);
          chat_stream_err_body.extend_from_slice(&body);
          if end_body {
            let detail = serde_json::from_slice::<Value>(&chat_stream_err_body)
              .map(|v| format_muse_fs_error_detail(&v))
              .unwrap_or_else(|_| {
                String::from_utf8_lossy(&chat_stream_err_body)
                  .split_whitespace()
                  .collect::<Vec<_>>()
                  .join(" ")
                  .chars()
                  .take(180)
                  .collect()
              });
            let msg = if detail.is_empty() {
              format!("Muse chat.stream 返回 HTTP {status}")
            } else {
              format!("Muse chat.stream 返回 HTTP {status}: {detail}")
            };
            let outcome = if status == 401 || status == 403 {
              ProtocolOutcome::NeedsAuth(msg)
            } else {
              ProtocolOutcome::FallbackWebView(msg)
            };
            return (outcome, state.captured_candidates, state.raw_widgets);
          }
          continue;
        }
        if chat_stream_id == Some(stream_id) && end_body {
          state.chat_stream_ended = true;
          if state.saw_message_done
            && state.active_subagent_count == 0
            && !is_muse_blocking_activity(&state.last_activity_code)
            && state.settle_deadline.is_none()
            && muse_can_arm_settle(&state)
          {
            let settle_ms = if state.media.is_empty() && state.reply_text.trim().chars().count() <= 100 {
              5000
            } else {
              2500
            };
            state.settle_deadline = Some(tokio::time::Instant::now() + Duration::from_millis(settle_ms));
          }
        }
        conn.push_stream_bytes(stream_id, &body, end_body);
      }
      MuseStreamEvent::BodyChunk {
        stream_id,
        data,
        end_body,
      } => {
        if chat_stream_id == Some(stream_id) {
          if let Some(status) = chat_stream_err_status {
            chat_stream_err_body.extend_from_slice(&data);
            if end_body {
              let detail = serde_json::from_slice::<Value>(&chat_stream_err_body)
                .map(|v| format_muse_fs_error_detail(&v))
                .unwrap_or_else(|_| {
                  String::from_utf8_lossy(&chat_stream_err_body)
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
                    .chars()
                    .take(180)
                    .collect()
                });
              let msg = if detail.is_empty() {
                format!("Muse chat.stream 返回 HTTP {status}")
              } else {
                format!("Muse chat.stream 返回 HTTP {status}: {detail}")
              };
              let outcome = if status == 401 || status == 403 {
                ProtocolOutcome::NeedsAuth(msg)
              } else {
                ProtocolOutcome::FallbackWebView(msg)
              };
              return (outcome, state.captured_candidates, state.raw_widgets);
            }
            continue;
          }
        }
        if chat_stream_id == Some(stream_id) && end_body {
          state.chat_stream_ended = true;
          if state.saw_message_done
            && state.active_subagent_count == 0
            && !is_muse_blocking_activity(&state.last_activity_code)
            && state.settle_deadline.is_none()
            && muse_can_arm_settle(&state)
          {
            let settle_ms = if state.media.is_empty() && state.reply_text.trim().chars().count() <= 100 {
              5000
            } else {
              2500
            };
            state.settle_deadline = Some(tokio::time::Instant::now() + Duration::from_millis(settle_ms));
          }
        }
        conn.push_stream_bytes(stream_id, &data, end_body);
      }
      MuseStreamEvent::Reset {
        stream_id,
        code,
        reason,
      } => {
        if chat_stream_id == Some(stream_id) {
          state.chat_stream_ended = true;
          if !muse_state_has_output(&state) && !state.saw_message_done {
            let trimmed_reason = reason.trim();
            return (
              ProtocolOutcome::FallbackWebView(if trimmed_reason.is_empty() {
                format!("Muse chat.stream 重置({code})")
              } else {
                format!("Muse chat.stream 重置({code}): {trimmed_reason}")
              }),
              state.captured_candidates,
              state.raw_widgets,
            );
          }
          if state.saw_message_done
            && state.active_subagent_count == 0
            && !is_muse_blocking_activity(&state.last_activity_code)
            && state.settle_deadline.is_none()
            && muse_can_arm_settle(&state)
          {
            let settle_ms = if state.media.is_empty() && state.reply_text.trim().chars().count() <= 100 {
              5000
            } else {
              2500
            };
            state.settle_deadline = Some(tokio::time::Instant::now() + Duration::from_millis(settle_ms));
          }
        }
      }
    }

    if let Some(res) = drain_muse_queued_sub_lines(
      conn,
      proxy_url,
      cookie_header,
      &mut state,
      &progress_tx,
      &mut ignored_approval_ids,
      auto_approve,
      &mut auto_rounds,
      &mut idle_deadline,
      hard_deadline,
      chat_stream_id,
    )
    .await
    {
      return (res, state.captured_candidates, state.raw_widgets);
    }
    if state.had_progress_event {
      idle_deadline = (tokio::time::Instant::now() + Duration::from_secs(120)).min(hard_deadline);
      state.had_progress_event = false;
    }
  }

  if tokio::time::Instant::now() < hard_deadline {
    let allow_any_new = !state.strict_session_scope
      && (!muse_state_has_output(&state) || state.saw_unmatched_approval_signal);
    let mut final_approval = fetch_matching_pending_approval_ext(
      conn,
      &ignored_approval_ids,
      &state.baseline_other_approval_ids,
      state.session_id.as_deref(),
      allow_any_new,
    )
    .await;
    if final_approval.is_none()
      && fatal_reconnects > 0
      && reconnect_and_resubscribe_muse(
        conn,
        state.account_uuid.as_deref(),
        proxy_url,
        cookie_header,
        state.session_id.as_deref(),
      )
      .await
    {
      final_approval = fetch_matching_pending_approval_ext(
        conn,
        &ignored_approval_ids,
        &state.baseline_other_approval_ids,
        state.session_id.as_deref(),
        allow_any_new,
      )
      .await;
    }
    if let Some(approval) = final_approval {
      if let Some(res) = try_handle_muse_approval(
        conn,
        proxy_url,
        cookie_header,
        &mut state,
        &mut ignored_approval_ids,
        auto_approve,
        &mut auto_rounds,
        &mut idle_deadline,
        hard_deadline,
        approval,
      )
      .await
      {
        return (res, state.captured_candidates, state.raw_widgets);
      }
      if tokio::time::Instant::now() < idle_deadline {
        continue 'stream_wait;
      }
    }
  }

  if muse_awaiting_expected_media(&state)
    && (!state.sent_node_id.trim().is_empty() || state.baseline_history_seq.is_some())
  {
    let _ = poll_studio_history_into_stream_state(
      conn,
      proxy_url,
      cookie_header,
      &mut state,
      &progress_tx,
    )
    .await;
  }

  if ((state.reply_text.trim().is_empty()
    && state.media.is_empty()
    && state.captured_candidates.is_empty())
    || fatal_reconnects > 0
    || !state.saw_message_done)
    && (!state.sent_node_id.trim().is_empty()
      || state.baseline_history_seq.is_some()
      || !state.seen_message_ids.is_empty())
  {
    try_recover_muse_reply_from_history(conn, proxy_url, cookie_header, &mut state).await;
    if !muse_state_has_output(&state)
      && fatal_reconnects > 0
      && reconnect_and_resubscribe_muse(
        conn,
        state.account_uuid.as_deref(),
        proxy_url,
        cookie_header,
        state.session_id.as_deref(),
      )
      .await
    {
      try_recover_muse_reply_from_history(conn, proxy_url, cookie_header, &mut state).await;
    }
  }

  if !muse_state_has_output(&state) {
    if let Some(approval) = fetch_matching_pending_approval_ext(
      conn,
      &ignored_approval_ids,
      &state.baseline_other_approval_ids,
      state.session_id.as_deref(),
      !state.strict_session_scope,
    )
    .await
    {
      if let Some(res) = try_handle_muse_approval(
        conn,
        proxy_url,
        cookie_header,
        &mut state,
        &mut ignored_approval_ids,
        auto_approve,
        &mut auto_rounds,
        &mut idle_deadline,
        hard_deadline,
        approval,
      )
      .await
      {
        return (res, state.captured_candidates, state.raw_widgets);
      }
      if tokio::time::Instant::now() < idle_deadline {
        continue 'stream_wait;
      }
    }
  }

  if !muse_state_has_output(&state)
    && tokio::time::Instant::now() + Duration::from_secs(4) < hard_deadline
    && (fatal_reconnects > 0
      || state.last_foreign_activity_at.is_some()
      || is_muse_active_activity(&state.last_activity_code))
  {
    tokio::time::sleep(Duration::from_millis(2500)).await;
    try_recover_muse_reply_from_history(conn, proxy_url, cookie_header, &mut state).await;
  }

  break 'stream_wait;
  }

  if muse_state_has_output(&state) {
    finalize_muse_reply_media(conn, proxy_url, cookie_header, &mut state).await;
    eprintln!(
      "[muse-stream] exit reason=loop_end elapsed={}s bubbles={} text_len={} media={}",
      started_at.elapsed().as_secs(),
      state.root_completed_bubbles,
      state.reply_text.len(),
      state.media.len()
    );
    (
      ProtocolOutcome::Ok(ProtocolReply {
        text: state.reply_text.clone(),
        media: state.media.take(),
        thread_url: None,
      }),
      state.captured_candidates,
      state.raw_widgets,
    )
  } else if state.post_deny_resume {
    (
      ProtocolOutcome::Ok(ProtocolReply {
        text: "已拒绝 Muse 审批请求，任务已停止继续执行。".to_string(),
        media: Vec::new(),
        thread_url: None,
      }),
      state.captured_candidates,
      state.raw_widgets,
    )
  } else if state.saw_unmatched_approval_signal {
    eprintln!(
      "[muse-stream] exit reason=unmatched_approval elapsed={}s",
      started_at.elapsed().as_secs()
    );
    (
      ProtocolOutcome::FallbackWebView(
        "Muse 触发了未暴露到原生审批接口的交互确认卡，请打开该 Muse 账号窗口完成确认后点击「同步回复」"
          .to_string(),
      ),
      state.captured_candidates,
      state.raw_widgets,
    )
  } else {
    let elapsed = started_at.elapsed().as_secs();
    let seen_foreign = state.last_foreign_activity_at.is_some();
    eprintln!(
      "[muse-stream] exit reason=fallback_empty elapsed={}s reconnects={} last_act={} saw_foreign={} has_seq={} saw_any={}",
      elapsed,
      fatal_reconnects,
      state.last_activity_code,
      seen_foreign,
      state.baseline_history_seq.is_some(),
      state.saw_any_event
    );
    let detail = if fatal_reconnects > 0 {
      format!(
        "Muse 原生协议暂未收到完整回复（长连接中断，已重连 {fatal_reconnects} 次，耗时 {elapsed}s），请点击「同步回复」或稍后重试"
      )
    } else if seen_foreign || is_muse_active_activity(&state.last_activity_code) {
      format!(
        "Muse 原生协议暂未收到完整回复（当前会话仍在执行上一轮或后台任务，等待 {elapsed}s 未出正文），请稍后点击「同步回复」"
      )
    } else if tokio::time::Instant::now() >= hard_deadline {
      format!(
        "Muse 原生协议暂未收到完整回复（已达最长等待 {elapsed}s），请点击「同步回复」或稍后重试"
      )
    } else {
      format!(
        "Muse 原生协议暂未收到完整回复（等待 {elapsed}s 未收到事件流，可能服务端排队或网络波动），请点击「同步回复」或稍后重试"
      )
    };
    (
      ProtocolOutcome::FallbackWebView(detail),
      state.captured_candidates,
      state.raw_widgets,
    )
  }
}

async fn fetch_matching_pending_approval_strict(
  conn: &mut MuseNoiseConn,
  ignored_ids: &HashSet<String>,
  session_id: Option<&str>,
) -> Option<DirectApprovalRequest> {
  let clean_sid = session_id.map(str::trim).filter(|s| !s.is_empty());
  conn
    .fetch_all_pending_approvals_with_sessions()
    .await
    .into_iter()
    .find(|item| {
      !ignored_ids.contains(&item.request.approval_id)
        && clean_sid.is_none_or(|sid| item.session_ids.iter().any(|c| c == sid))
    })
    .map(|item| item.request)
}

fn select_matching_pending_approval(
  items: &[MuseParsedApproval],
  ignored_ids: &HashSet<String>,
  baseline_other_ids: &HashSet<String>,
  session_id: Option<&str>,
  allow_newly_appeared_any_session: bool,
) -> (Option<DirectApprovalRequest>, bool) {
  let clean_sid = session_id.map(str::trim).filter(|s| !s.is_empty());
  let filtered: Vec<&MuseParsedApproval> = items
    .iter()
    .filter(|item| !ignored_ids.contains(&item.request.approval_id))
    .collect();
  if filtered.is_empty() {
    return (None, false);
  }
  if let Some(sid) = clean_sid {
    if let Some(exact) = filtered
      .iter()
      .find(|item| item.session_ids.iter().any(|c| c == sid))
    {
      return (Some(exact.request.clone()), false);
    }
    if let Some(unscoped) = filtered.iter().find(|item| {
      item.session_ids.is_empty()
        && !baseline_other_ids.contains(&item.request.approval_id)
        && !crate::extensions::is_studio_manual_approval(
          &item.request.approval_id,
          item.request.conversation_id.as_deref(),
        )
        && !headless::is_headless_manual_approval_protected_for_sessions(
          &item.request.approval_id,
          &item.session_ids,
          item.request.conversation_id.as_deref(),
        )
    }) {
      return (Some(unscoped.request.clone()), false);
    }
    if allow_newly_appeared_any_session {
      if let Some(sub_ap) = filtered.iter().find(|item| {
        !baseline_other_ids.contains(&item.request.approval_id)
          && !crate::extensions::is_studio_manual_approval(
            &item.request.approval_id,
            item.request.conversation_id.as_deref(),
          )
          && !headless::is_headless_manual_approval_protected_for_sessions(
            &item.request.approval_id,
            &item.session_ids,
            item.request.conversation_id.as_deref(),
          )
      }) {
        return (Some(sub_ap.request.clone()), true);
      }
    }
    (None, false)
  } else {
    let found = filtered.into_iter().find(|item| {
      !baseline_other_ids.contains(&item.request.approval_id)
        && !crate::extensions::is_studio_manual_approval(
          &item.request.approval_id,
          item.request.conversation_id.as_deref(),
        )
        && !headless::is_headless_manual_approval_protected_for_sessions(
          &item.request.approval_id,
          &item.session_ids,
          item.request.conversation_id.as_deref(),
        )
    });
    (found.map(|i| i.request.clone()), false)
  }
}

async fn fetch_matching_pending_approval_ext(
  conn: &mut MuseNoiseConn,
  ignored_ids: &HashSet<String>,
  baseline_other_ids: &HashSet<String>,
  session_id: Option<&str>,
  allow_newly_appeared_any_session: bool,
) -> Option<DirectApprovalRequest> {
  let all = conn.fetch_all_pending_approvals_with_sessions().await;
  let (picked, matched_cross_session) = select_matching_pending_approval(
    &all,
    ignored_ids,
    baseline_other_ids,
    session_id,
    allow_newly_appeared_any_session,
  );
  if let Some(ref req) = picked {
    if matched_cross_session {
      let id_prefix: String = req.approval_id.chars().take(8).collect();
      let sid_count = all
        .iter()
        .find(|i| i.request.approval_id == req.approval_id)
        .map(|i| i.session_ids.len())
        .unwrap_or(0);
      let hint = req.display_hint.as_deref().unwrap_or("-");
      let msg = format!(
        "matched cross-session approval id={id_prefix} session_id_count={sid_count} hint={hint}"
      );
      eprintln!("[muse-approval] {msg}");
      crate::observability::log_event("INFO", "muse.approval", &msg);
    }
  } else if allow_newly_appeared_any_session && !all.is_empty() {
    let in_baseline = all
      .iter()
      .filter(|i| baseline_other_ids.contains(&i.request.approval_id))
      .count();
    let with_sids = all.iter().filter(|i| !i.session_ids.is_empty()).count();
    eprintln!(
      "[muse-approval] unmatched pending items={} in_baseline={} with_sids={} baseline_total={}",
      all.len(),
      in_baseline,
      with_sids,
      baseline_other_ids.len()
    );
  }
  picked
}

async fn fetch_matching_pending_approval(
  conn: &mut MuseNoiseConn,
  ignored_ids: &HashSet<String>,
  baseline_other_ids: &HashSet<String>,
  session_id: Option<&str>,
) -> Option<DirectApprovalRequest> {
  fetch_matching_pending_approval_ext(conn, ignored_ids, baseline_other_ids, session_id, false)
    .await
}

async fn fetch_matching_pending_approval_with_retry(
  conn: &mut MuseNoiseConn,
  ignored_ids: &HashSet<String>,
  baseline_other_ids: &HashSet<String>,
  session_id: Option<&str>,
  allow_newly_appeared_any_session: bool,
) -> Option<DirectApprovalRequest> {
  if let Some(ap) = fetch_matching_pending_approval_ext(
    conn,
    ignored_ids,
    baseline_other_ids,
    session_id,
    allow_newly_appeared_any_session,
  )
  .await
  {
    return Some(ap);
  }
  for delay_ms in [350u64, 650u64] {
    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
    if let Some(ap) = fetch_matching_pending_approval_ext(
      conn,
      ignored_ids,
      baseline_other_ids,
      session_id,
      allow_newly_appeared_any_session,
    )
    .await
    {
      return Some(ap);
    }
  }
  None
}

#[cfg_attr(not(desktop), allow(dead_code))]
pub async fn send_and_stream_reply(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  prompt: &str,
  attachments: &[DirectUploadAttachment],
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
) -> ProtocolOutcome<ProtocolReply> {
  send_and_stream_reply_with_auto_approve(
    proxy_url,
    cookie_header,
    prompt,
    attachments,
    progress_tx,
    None,
    None,
  )
  .await
}

pub async fn send_and_stream_reply_with_auto_approve(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  prompt: &str,
  attachments: &[DirectUploadAttachment],
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  auto_approve: Option<&MuseInlineAutoApprove<'_>>,
  checkpoint: Option<SubmissionCheckpoint<'_, bool>>,
) -> ProtocolOutcome<ProtocolReply> {
  send_and_stream_reply_in_session(
    proxy_url,
    cookie_header,
    None,
    prompt,
    attachments,
    progress_tx,
    auto_approve,
    checkpoint,
  )
  .await
}

pub async fn send_fresh_session_stream_reply(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  prompt: &str,
  attachments: &[DirectUploadAttachment],
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  auto_approve: Option<&MuseInlineAutoApprove<'_>>,
  checkpoint: Option<SubmissionCheckpoint<'_, bool>>,
) -> ProtocolOutcome<ProtocolReply> {
  if cookie_header.trim().is_empty() {
    return ProtocolOutcome::NeedsAuth("缺少 Muse 登录 Cookie".to_string());
  }
  let client = match build_protocol_http_client(proxy_url, 30) {
    Ok(c) => c,
    Err(e) => return ProtocolOutcome::FallbackWebView(e),
  };
  let mut conn = match connect_muse_noise(&client, proxy_url, cookie_header).await {
    ProtocolOutcome::Ok(c) => c,
    ProtocolOutcome::NeedsAuth(m) => return ProtocolOutcome::NeedsAuth(m),
    ProtocolOutcome::FallbackWebView(m) => return ProtocolOutcome::FallbackWebView(m),
    ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
  };
  let sid = match start_isolated_muse_session_on_conn(&mut conn, "").await {
    Ok(s) => s,
    Err(err) => return ProtocolOutcome::FallbackWebView(err),
  };
  let res = Box::pin(send_on_connected_muse(
    &mut conn,
    proxy_url,
    cookie_header,
    Some(&sid),
    prompt,
    attachments,
    progress_tx,
    auto_approve,
    checkpoint,
  ))
  .await;
  attach_muse_thread_url(res, &sid)
}

fn side_chat_account_lock(account_uuid: &str) -> Arc<tokio::sync::Mutex<()>> {
  static LOCKS: OnceLock<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> = OnceLock::new();
  let key = account_uuid.trim().to_ascii_lowercase();
  let map = LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
  let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
  Arc::clone(
    guard
      .entry(key)
      .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
  )
}

pub const BRAIN_SIDE_CHAT_TITLE: &str = "叠号内置大脑旁聊";

pub async fn send_side_chat_prompt(
  account_uuid: &str,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  prompt: &str,
) -> ProtocolOutcome<ProtocolReply> {
  send_side_chat_prompt_with_title(account_uuid, "叠号翻译旁聊", proxy_url, cookie_header, prompt)
    .await
}

pub async fn send_side_chat_prompt_with_title(
  account_uuid: &str,
  title: &str,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  prompt: &str,
) -> ProtocolOutcome<ProtocolReply> {
  if cookie_header.trim().is_empty() {
    return ProtocolOutcome::NeedsAuth("缺少 Muse 登录 Cookie".to_string());
  }
  let _side_chat_guard = side_chat_account_lock(account_uuid).lock_owned().await;
  let client = match build_protocol_http_client(proxy_url, 30) {
    Ok(c) => c,
    Err(e) => return ProtocolOutcome::FallbackWebView(e),
  };
  let mut conn = match connect_muse_noise(&client, proxy_url, cookie_header).await {
    ProtocolOutcome::Ok(c) => c,
    ProtocolOutcome::NeedsAuth(m) => return ProtocolOutcome::NeedsAuth(m),
    ProtocolOutcome::FallbackWebView(m) => return ProtocolOutcome::FallbackWebView(m),
    ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
  };

  let clean_title = title.trim();
  let cache_key = format!("{}::{}", account_uuid.trim().to_ascii_lowercase(), clean_title);

  for attempt in 0..2 {
    let sid = match ensure_side_chat_session(&mut conn, account_uuid, clean_title).await {
      Ok(s) => s,
      Err(err) => return ProtocolOutcome::FallbackWebView(err),
    };

    let base_path = muse_history_path_with_limit(Some(&sid), 1);
    let (base_st, base_val) = match conn
      .unary_json(SERVICE_DAEMON, "GET", &base_path, &[], Duration::from_secs(10))
      .await
    {
      Ok(v) => v,
      Err(err) => return ProtocolOutcome::FallbackWebView(format!("读取旁聊基线失败: {err}")),
    };
    if matches!(base_st, 404 | 410) {
      if attempt == 0 {
        if let Ok(mut map) = side_chat_cache().lock() {
          map.remove(&cache_key);
        }
        continue;
      }
      return ProtocolOutcome::FallbackWebView(format!("Muse 旁聊会话不可用 (HTTP {base_st})"));
    }
    if !(200..300).contains(&base_st) {
      let detail = format_muse_fs_error_detail(&base_val);
      return ProtocolOutcome::FallbackWebView(if detail.is_empty() {
        format!("读取旁聊基线失败 (HTTP {base_st})")
      } else {
        format!("读取旁聊基线失败 (HTTP {base_st}): {detail}")
      });
    }
    let base_root = match unwrap_muse_api_result(&base_val) {
      Ok(r) => r,
      Err(detail) => {
        if attempt == 0
          && (detail.contains("404") || detail.to_ascii_lowercase().contains("not found"))
        {
          if let Ok(mut map) = side_chat_cache().lock() {
            map.remove(&cache_key);
          }
          continue;
        }
        return ProtocolOutcome::FallbackWebView(format!("读取旁聊基线失败: {detail}"));
      }
    };
    let baseline: i64 = base_root
      .get("chat_events")
      .or_else(|| base_root.get("data").and_then(|d| d.get("chat_events")))
      .and_then(|v| v.as_array())
      .map(|evs| {
        evs
          .iter()
          .filter_map(|e| e.get("seq").and_then(|s| s.as_i64()))
          .max()
          .unwrap_or(0)
      })
      .unwrap_or(0);

    let mut startup_retries = 0usize;
    const STARTUP_BACKOFF_MS: &[u64] = &[2000, 3000, 4000, 5000];
    let poll_path = muse_history_path_with_limit(Some(&sid), 10);
    let mut node_id;
    let mut stream_sid;
    'side_retry: loop {
      node_id = Uuid::new_v4().hyphenated().to_string();
      let chat_body = serde_json::json!({
        "items": [{ "type": "text", "text": prompt }],
        "node_id": node_id,
        "capabilities": {},
        "session_id": sid,
      })
      .to_string();
      stream_sid = conn.alloc_stream_id();
      if let Err(e) = conn
        .send_request_with_id(stream_sid, SERVICE_DAEMON, "POST", "/chat/stream", chat_body.as_bytes())
        .await
      {
        return ProtocolOutcome::FallbackWebView(format!("Muse 旁聊发送失败: {e}"));
      }

      let deadline = tokio::time::Instant::now() + Duration::from_secs(45);
      while tokio::time::Instant::now() < deadline {
        if let Some(stream_err) = conn.stream_errors.remove(&stream_sid) {
          if is_muse_startup_not_ready_error(&stream_err) && startup_retries < STARTUP_BACKOFF_MS.len() {
            let wait_ms = STARTUP_BACKOFF_MS[startup_retries];
            startup_retries += 1;
            eprintln!(
              "[muse-side] daemon startup_not_ready, retrying in {}ms ({}/{})",
              wait_ms,
              startup_retries,
              STARTUP_BACKOFF_MS.len()
            );
            tokio::time::sleep(Duration::from_millis(wait_ms)).await;
            continue 'side_retry;
          }
          return ProtocolOutcome::FallbackWebView(format!("Muse 旁聊请求失败: {stream_err}"));
        }
        tokio::time::sleep(Duration::from_millis(700)).await;
        let Ok((st, hist_val)) = conn
          .unary_json(SERVICE_DAEMON, "GET", &poll_path, &[], Duration::from_secs(10))
          .await
        else {
          continue;
        };
        if let Some(stream_err) = conn.stream_errors.remove(&stream_sid) {
          if is_muse_startup_not_ready_error(&stream_err) && startup_retries < STARTUP_BACKOFF_MS.len() {
            let wait_ms = STARTUP_BACKOFF_MS[startup_retries];
            startup_retries += 1;
            eprintln!(
              "[muse-side] daemon startup_not_ready, retrying in {}ms ({}/{})",
              wait_ms,
              startup_retries,
              STARTUP_BACKOFF_MS.len()
            );
            tokio::time::sleep(Duration::from_millis(wait_ms)).await;
            continue 'side_retry;
          }
          return ProtocolOutcome::FallbackWebView(format!("Muse 旁聊请求失败: {stream_err}"));
        }
        if !(200..300).contains(&st) {
          continue;
        }
        let Ok(root) = unwrap_muse_api_result(&hist_val) else {
          continue;
        };
        let Some(events) = root
          .get("chat_events")
          .or_else(|| root.get("data").and_then(|d| d.get("chat_events")))
          .and_then(|v| v.as_array())
        else {
          continue;
        };
        let mut sorted: Vec<&Value> = events.iter().collect();
        sorted.sort_by_key(|ev| ev.get("seq").and_then(|s| s.as_i64()).unwrap_or(0));

        let mut matched_user_seq = baseline;
        let mut matched_user_msg_id: Option<String> = None;
        for ev in &sorted {
          let seq = ev.get("seq").and_then(|s| s.as_i64()).unwrap_or(0);
          if seq <= baseline {
            continue;
          }
          if history_entry_role(ev) == "user" && muse_user_matches(ev, &node_id) {
            matched_user_seq = seq;
            matched_user_msg_id = muse_field(ev, "message_id")
              .or_else(|| muse_field(ev, "id"))
              .map(ToString::to_string);
          }
        }
        if baseline == 0 && matched_user_msg_id.is_none() {
          continue;
        }

        for ev in sorted {
          let ev_name = ev
            .get("event_name")
            .or_else(|| ev.get("event"))
            .and_then(|v| v.as_str());
          if ev_name != Some("message.assistant") {
            continue;
          }
          let seq = ev.get("seq").and_then(|s| s.as_i64()).unwrap_or(0);
          if seq <= matched_user_seq {
            continue;
          }
          let payload = ev.get("payload").unwrap_or(ev);
          let reply_to = ev
            .get("reply_to_message_id")
            .or_else(|| payload.get("reply_to_message_id"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
          if let (Some(expected_uid), Some(target)) = (matched_user_msg_id.as_deref(), reply_to) {
            if target != expected_uid {
              continue;
            }
          }
          let msg_id = payload
            .get("message_id")
            .or_else(|| ev.get("message_id"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
          if let (Some(target), Some(mid)) = (reply_to, msg_id) {
            if target == mid {
              continue;
            }
          }
          let status_low = payload
            .get("status")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
          if status_low.is_empty()
            || matches!(
              status_low.as_str(),
              "streaming" | "pending" | "in_progress" | "running" | "generating"
            )
          {
            continue;
          }
          let reply_text = payload
            .get("display_text")
            .or_else(|| payload.get("content"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
          if let Some(text) = reply_text {
            return ProtocolOutcome::Ok(ProtocolReply {
              text,
              media: Vec::new(),
              thread_url: None,
            });
          }
        }
      }
      break;
    }

    return ProtocolOutcome::FallbackWebView("Muse 旁聊等待翻译回复超时，请稍后重试".to_string());
  }
  ProtocolOutcome::FallbackWebView("Muse 旁聊会话重建失败".to_string())
}

pub fn format_muse_session_thread_url(session_id: &str) -> String {
  format!("muse://session/{}", session_id.trim())
}

pub fn parse_muse_session_id_from_thread_url(thread_url: &str) -> Option<String> {
  let trimmed = thread_url.trim();
  if trimmed.is_empty() {
    return None;
  }
  if let Some(rest) = trimmed.strip_prefix("muse://session/") {
    let sid = rest.split(['?', '#']).next().unwrap_or("").trim();
    if !sid.is_empty() {
      return Some(sid.to_string());
    }
    return None;
  }
  let parsed = url::Url::parse(trimmed).ok()?;
  for (k, v) in parsed.query_pairs() {
    if matches!(k.as_ref(), "session_id" | "session" | "sid") {
      let sid = v.trim();
      if !sid.is_empty() {
        return Some(sid.to_string());
      }
    }
  }
  let segs: Vec<&str> = parsed
    .path_segments()
    .map(|s| s.filter(|p| !p.is_empty()).collect())
    .unwrap_or_default();
  if segs.len() >= 2 && matches!(segs[0], "session" | "sessions" | "chat" | "c" | "s") {
    let sid = segs[1].trim();
    if !sid.is_empty() {
      return Some(sid.to_string());
    }
  }
  None
}

fn attach_muse_thread_url(
  outcome: ProtocolOutcome<ProtocolReply>,
  session_id: &str,
) -> ProtocolOutcome<ProtocolReply> {
  let clean = session_id.trim();
  if clean.is_empty() {
    return outcome;
  }
  let url = format_muse_session_thread_url(clean);
  match outcome {
    ProtocolOutcome::Ok(mut reply) => {
      if reply.thread_url.is_none() {
        reply.thread_url = Some(url);
      }
      ProtocolOutcome::Ok(reply)
    }
    ProtocolOutcome::NeedsApproval {
      partial_text,
      thread_url,
      approval,
    } => ProtocolOutcome::NeedsApproval {
      partial_text,
      thread_url: thread_url.or(Some(url)),
      approval,
    },
    other => other,
  }
}

pub(crate) fn is_muse_session_not_found_error(msg: &str) -> bool {
  let lower = msg.to_ascii_lowercase();
  if lower.contains("workspace_file_not_found")
    || lower.contains("approval_not_found")
    || lower.contains("/fs/raw")
    || lower.contains("/fs/read")
    || lower.contains("/fs/list")
    || lower.contains("/approvals/")
    || msg.contains("工作区文件不存在")
    || msg.contains("工作区目录不存在")
    || msg.contains("审批不存在")
  {
    return false;
  }
  lower.contains("session_not_found")
    || lower.contains("session not found")
    || lower.contains("conversation not found")
    || ((lower.contains("http 404") || lower.contains("status 404") || lower.contains("not found"))
      && (lower.contains("/chat/subscribe")
        || lower.contains("/chat/stream")
        || lower.contains("/chat/history")
        || lower.contains("/api/session")
        || lower.contains("chat.stream")
        || lower.contains("session")
        || msg.contains("会话")))
}

fn is_muse_startup_not_ready_error(msg: &str) -> bool {
  let low = msg.to_ascii_lowercase();
  if low.contains("startup_not_ready")
    || low.contains("daemon startup")
    || low.contains("daemon_starting")
  {
    return true;
  }
  (low.contains("http 502") || low.contains("http 503"))
    && (low.contains("not ready") || low.contains("not available") || low.contains("starting"))
}

fn is_muse_chat_stream_explicit_http_rejection(msg: &str) -> bool {
  msg.contains("Muse chat.stream 返回 HTTP ")
}

#[allow(clippy::too_many_arguments)]
pub async fn send_group_session_stream_reply(
  account_uuid: &str,
  group_title: &str,
  bound_thread_url: Option<&str>,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  prompt: &str,
  attachments: &[DirectUploadAttachment],
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  auto_approve: Option<&MuseInlineAutoApprove<'_>>,
  checkpoint: Option<SubmissionCheckpoint<'_, bool>>,
) -> ProtocolOutcome<ProtocolReply> {
  send_group_session_stream_reply_with_thread(
    account_uuid,
    group_title,
    bound_thread_url,
    proxy_url,
    cookie_header,
    prompt,
    attachments,
    progress_tx,
    auto_approve,
    checkpoint,
  )
  .await
  .0
}

#[allow(clippy::too_many_arguments)]
pub async fn send_group_session_stream_reply_with_thread(
  account_uuid: &str,
  group_title: &str,
  bound_thread_url: Option<&str>,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  prompt: &str,
  attachments: &[DirectUploadAttachment],
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  auto_approve: Option<&MuseInlineAutoApprove<'_>>,
  checkpoint: Option<SubmissionCheckpoint<'_, bool>>,
) -> (ProtocolOutcome<ProtocolReply>, Option<String>) {
  if cookie_header.trim().is_empty() {
    return (ProtocolOutcome::NeedsAuth("缺少 Muse 登录 Cookie".to_string()), None);
  }
  let _side_chat_guard = side_chat_account_lock(account_uuid).lock_owned().await;
  let client = match build_protocol_http_client(proxy_url, 30) {
    Ok(c) => c,
    Err(e) => return (ProtocolOutcome::FallbackWebView(e), None),
  };
  let mut conn = match connect_muse_noise(&client, proxy_url, cookie_header).await {
    ProtocolOutcome::Ok(c) => c,
    ProtocolOutcome::NeedsAuth(m) => return (ProtocolOutcome::NeedsAuth(m), None),
    ProtocolOutcome::FallbackWebView(m) => return (ProtocolOutcome::FallbackWebView(m), None),
    ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
  };

  if let Some(bound_sid) = bound_thread_url.and_then(parse_muse_session_id_from_thread_url) {
    let res = Box::pin(send_on_connected_muse(
      &mut conn,
      proxy_url,
      cookie_header,
      Some(&bound_sid),
      prompt,
      attachments,
      progress_tx.clone(),
      auto_approve,
      checkpoint,
    ))
    .await;
    match res {
      ProtocolOutcome::FallbackWebView(ref msg) if is_muse_session_not_found_error(msg) => {
        if let Some(cp) = checkpoint {
          let _ = cp(false).await;
        }
        if let ProtocolOutcome::Ok(fresh_conn) = connect_muse_noise(&client, proxy_url, cookie_header).await {
          conn = fresh_conn;
        }
      }
      other => {
        let turl = Some(format_muse_session_thread_url(&bound_sid));
        return (attach_muse_thread_url(other, &bound_sid), turl);
      }
    }
  }

  let clean_title = group_title.trim();
  let cache_key = format!("{}::{}", account_uuid.trim().to_ascii_lowercase(), clean_title);

  for attempt in 0..2 {
    if attempt > 0 {
      if let ProtocolOutcome::Ok(fresh_conn) = connect_muse_noise(&client, proxy_url, cookie_header).await {
        conn = fresh_conn;
      }
    }
    let sid = match ensure_side_chat_session(&mut conn, account_uuid, clean_title).await {
      Ok(s) => s,
      Err(err) => return (ProtocolOutcome::FallbackWebView(err), None),
    };
    let turl = Some(format_muse_session_thread_url(&sid));
    let res = Box::pin(send_on_connected_muse(
      &mut conn,
      proxy_url,
      cookie_header,
      Some(&sid),
      prompt,
      attachments,
      progress_tx.clone(),
      auto_approve,
      checkpoint,
    ))
    .await;
    match res {
      ProtocolOutcome::FallbackWebView(ref msg)
        if attempt == 0 && is_muse_session_not_found_error(msg) =>
      {
        if let Some(cp) = checkpoint {
          let _ = cp(false).await;
        }
        if let Ok(mut map) = side_chat_cache().lock() {
          map.remove(&cache_key);
        }
        continue;
      }
      other => return (attach_muse_thread_url(other, &sid), turl),
    }
  }
  (ProtocolOutcome::FallbackWebView("Muse 群聊专属会话重建失败".to_string()), None)
}

#[allow(clippy::too_many_arguments)]
pub async fn send_side_chat_stream_reply(
  account_uuid: &str,
  title: &str,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  prompt: &str,
  attachments: &[DirectUploadAttachment],
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  auto_approve: Option<&MuseInlineAutoApprove<'_>>,
  checkpoint: Option<SubmissionCheckpoint<'_, bool>>,
) -> ProtocolOutcome<ProtocolReply> {
  if cookie_header.trim().is_empty() {
    return ProtocolOutcome::NeedsAuth("缺少 Muse 登录 Cookie".to_string());
  }
  let _side_chat_guard = side_chat_account_lock(account_uuid).lock_owned().await;
  let client = match build_protocol_http_client(proxy_url, 30) {
    Ok(c) => c,
    Err(e) => return ProtocolOutcome::FallbackWebView(e),
  };
  let mut conn = match connect_muse_noise(&client, proxy_url, cookie_header).await {
    ProtocolOutcome::Ok(c) => c,
    ProtocolOutcome::NeedsAuth(m) => return ProtocolOutcome::NeedsAuth(m),
    ProtocolOutcome::FallbackWebView(m) => return ProtocolOutcome::FallbackWebView(m),
    ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
  };

  let clean_title = title.trim();
  let cache_key = format!("{}::{}", account_uuid.trim().to_ascii_lowercase(), clean_title);

  for attempt in 0..2 {
    if attempt > 0 {
      if let ProtocolOutcome::Ok(fresh_conn) = connect_muse_noise(&client, proxy_url, cookie_header).await {
        conn = fresh_conn;
      }
    }
    let sid = match ensure_side_chat_session(&mut conn, account_uuid, clean_title).await {
      Ok(s) => s,
      Err(err) => return ProtocolOutcome::FallbackWebView(err),
    };
    let res = Box::pin(send_on_connected_muse(
      &mut conn,
      proxy_url,
      cookie_header,
      Some(&sid),
      prompt,
      attachments,
      progress_tx.clone(),
      auto_approve,
      checkpoint,
    ))
    .await;
    match res {
      ProtocolOutcome::FallbackWebView(ref msg)
        if attempt == 0 && is_muse_session_not_found_error(msg) =>
      {
        if let Some(cp) = checkpoint {
          let _ = cp(false).await;
        }
        if let Ok(mut map) = side_chat_cache().lock() {
          map.remove(&cache_key);
        }
        continue;
      }
      other => return other,
    }
  }
  ProtocolOutcome::FallbackWebView("Muse 旁聊会话重建失败".to_string())
}

async fn send_and_stream_reply_in_session(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  session_id: Option<&str>,
  prompt: &str,
  attachments: &[DirectUploadAttachment],
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  auto_approve: Option<&MuseInlineAutoApprove<'_>>,
  checkpoint: Option<SubmissionCheckpoint<'_, bool>>,
) -> ProtocolOutcome<ProtocolReply> {
  if cookie_header.trim().is_empty() {
    return ProtocolOutcome::NeedsAuth("缺少 Muse 登录 Cookie".to_string());
  }
  let client = match build_protocol_http_client(proxy_url, 30) {
    Ok(c) => c,
    Err(e) => return ProtocolOutcome::FallbackWebView(e),
  };

  let mut conn = match connect_muse_noise(&client, proxy_url, cookie_header).await {
    ProtocolOutcome::Ok(c) => c,
    ProtocolOutcome::NeedsAuth(m) => return ProtocolOutcome::NeedsAuth(m),
    ProtocolOutcome::FallbackWebView(m) => return ProtocolOutcome::FallbackWebView(m),
    ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
  };

  send_on_connected_muse(
    &mut conn,
    proxy_url,
    cookie_header,
    session_id,
    prompt,
    attachments,
    progress_tx,
    auto_approve,
    checkpoint,
  )
  .await
}

#[allow(clippy::too_many_arguments)]
async fn send_on_connected_muse(
  conn: &mut MuseNoiseConn,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  session_id: Option<&str>,
  prompt: &str,
  attachments: &[DirectUploadAttachment],
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  auto_approve: Option<&MuseInlineAutoApprove<'_>>,
  checkpoint: Option<SubmissionCheckpoint<'_, bool>>,
) -> ProtocolOutcome<ProtocolReply> {
  let clean_sid = session_id.map(str::trim).filter(|s| !s.is_empty());
  let sub_body = if let Some(sid) = clean_sid {
    serde_json::json!({ "delta_stream": true, "session_id": sid }).to_string()
  } else {
    serde_json::json!({ "delta_stream": true }).to_string()
  };

  const STARTUP_BACKOFF_MS: &[u64] = &[2000, 3000, 4000, 5000, 6000];
  let mut transport_retried = false;
  let mut startup_retries = 0usize;
  let mut need_reconnect = false;

  loop {
    if std::mem::take(&mut need_reconnect) {
      evict_muse_creds_cache(cookie_header, proxy_url);
      let client = match build_protocol_http_client(proxy_url, 30) {
        Ok(c) => c,
        Err(e) => return ProtocolOutcome::FallbackWebView(e),
      };
      match connect_muse_noise_with_refresh(&client, proxy_url, cookie_header, true).await {
        ProtocolOutcome::Ok(fresh_conn) => {
          *conn = fresh_conn;
        }
        ProtocolOutcome::NeedsAuth(m) => return ProtocolOutcome::NeedsAuth(m),
        ProtocolOutcome::FallbackWebView(m) => return ProtocolOutcome::FallbackWebView(m),
        ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
      }
    }

    if let Err(e) = conn
      .send_request_with_id(1, SERVICE_DAEMON, "POST", "/chat/subscribe", sub_body.as_bytes())
      .await
    {
      if !transport_retried {
        transport_retried = true;
        tokio::time::sleep(Duration::from_millis(300)).await;
        need_reconnect = true;
        continue;
      }
      return ProtocolOutcome::FallbackWebView(format!("Muse chat.subscribe 发送失败: {e}"));
    }
    if let Err(e) = conn.await_subscribe_ack(Duration::from_millis(1200)).await {
      if is_muse_startup_not_ready_error(&e) && startup_retries < STARTUP_BACKOFF_MS.len() {
        let wait_ms = STARTUP_BACKOFF_MS[startup_retries];
        startup_retries += 1;
        eprintln!(
          "[muse-stream] subscribe startup_not_ready, retrying in {}ms ({}/{})",
          wait_ms,
          startup_retries,
          STARTUP_BACKOFF_MS.len()
        );
        tokio::time::sleep(Duration::from_millis(wait_ms)).await;
        need_reconnect = true;
        continue;
      }
      if !transport_retried && !is_muse_session_not_found_error(&e) {
        transport_retried = true;
        tokio::time::sleep(Duration::from_millis(300)).await;
        need_reconnect = true;
        continue;
      }
      return ProtocolOutcome::FallbackWebView(format!("Muse chat.subscribe 连接中断: {e}"));
    }

    let mut items = if attachments.is_empty() {
      Vec::new()
    } else {
      match upload_muse_attachments(conn, attachments).await {
        Ok(v) => v,
        Err(e) => {
          if !transport_retried
            && (e.contains("发送帧失败") || e.contains("连接已关闭") || e.contains("Broken pipe"))
          {
            transport_retried = true;
            tokio::time::sleep(Duration::from_millis(300)).await;
            need_reconnect = true;
            continue;
          }
          return ProtocolOutcome::FallbackWebView(e);
        }
      }
    };
    let effective_prompt = if prompt.trim().is_empty() && !items.is_empty() {
      "请查看并处理我上传的附件。"
    } else {
      prompt
    };
    if !effective_prompt.trim().is_empty() || items.is_empty() {
      items.push(serde_json::json!({ "type": "text", "text": effective_prompt }));
    }

    let base_hist_path = muse_history_path_with_limit(clean_sid, 1);
    let mut baseline_history_seq = None;
    for hist_attempt in 0..2 {
      match conn
        .unary_json(SERVICE_DAEMON, "GET", &base_hist_path, &[], Duration::from_secs(6))
        .await
      {
        Ok((st, val)) if (200..300).contains(&st) => {
          baseline_history_seq = muse_history_latest_meta(&val).0;
          break;
        }
        Ok(_) => break,
        Err(_) if hist_attempt == 0 => {
          tokio::time::sleep(Duration::from_millis(250)).await;
        }
        Err(_) => break,
      }
    }
    let pre_send_approval_ids = Some(
      conn
        .fetch_all_pending_approvals()
        .await
        .into_iter()
        .map(|r| r.approval_id)
        .collect(),
    );

    let node_id = Uuid::new_v4().hyphenated().to_string();
    let mut chat_json = serde_json::json!({
      "items": items,
      "node_id": node_id,
      "capabilities": ["delta_stream"]
    });
    if let Some(sid) = clean_sid {
      chat_json["session_id"] = serde_json::Value::String(sid.to_string());
    }
    let chat_body = chat_json.to_string();
    let stream_sid = conn.alloc_stream_id();
    if let Some(cp) = checkpoint {
      if let Err(error) = cp(true).await {
        return ProtocolOutcome::FallbackWebView(error);
      }
    }
    match conn
      .send_request_with_id_checked(
        stream_sid,
        SERVICE_DAEMON,
        "POST",
        "/chat/stream",
        chat_body.as_bytes(),
      )
      .await
    {
      Ok(()) => {}
      Err((false, e)) => {
        if let Some(cp) = checkpoint {
          let _ = cp(false).await;
        }
        if !transport_retried {
          transport_retried = true;
          tokio::time::sleep(Duration::from_millis(300)).await;
          need_reconnect = true;
          continue;
        }
        return ProtocolOutcome::FallbackWebView(format!("Muse chat.stream 发送失败: {e}"));
      }
      Err((true, e)) => {
        return ProtocolOutcome::FallbackWebView(format!("Muse chat.stream 发送失败: {e}"));
      }
    }

    let outcome = Box::pin(stream_muse_reply_with_session(
      conn,
      proxy_url,
      cookie_header,
      node_id,
      clean_sid.map(ToString::to_string),
      Some(prompt),
      baseline_history_seq,
      pre_send_approval_ids,
      progress_tx.clone(),
      HashSet::new(),
      Some(stream_sid),
      auto_approve,
    ))
    .await;

    if let ProtocolOutcome::FallbackWebView(ref msg) = outcome {
      if is_muse_startup_not_ready_error(msg) {
        if let Some(cp) = checkpoint {
          let _ = cp(false).await;
        }
        if startup_retries < STARTUP_BACKOFF_MS.len() {
          let wait_ms = STARTUP_BACKOFF_MS[startup_retries];
          startup_retries += 1;
          eprintln!(
            "[muse-stream] daemon startup_not_ready, retrying in {}ms ({}/{})",
            wait_ms,
            startup_retries,
            STARTUP_BACKOFF_MS.len()
          );
          tokio::time::sleep(Duration::from_millis(wait_ms)).await;
          need_reconnect = true;
          continue;
        }
        return outcome;
      }
    }
    if let ProtocolOutcome::FallbackWebView(ref msg) | ProtocolOutcome::NeedsAuth(ref msg) = outcome
    {
      if is_muse_chat_stream_explicit_http_rejection(msg) {
        if let Some(cp) = checkpoint {
          let _ = cp(false).await;
        }
      }
    }
    return outcome;
  }
}

#[allow(clippy::too_many_arguments)]
pub async fn resolve_approval_and_resume_in_session(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  session_id: Option<&str>,
  approval_id: &str,
  decision: &str,
  expected_message_revision: Option<i64>,
  allow_always_scope: Option<&str>,
  extra_ignored_ids: Option<&HashSet<String>>,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
) -> ProtocolOutcome<ProtocolReply> {
  resolve_approval_and_resume_in_session_with_auto_approve(
    proxy_url,
    cookie_header,
    session_id,
    approval_id,
    decision,
    expected_message_revision,
    allow_always_scope,
    extra_ignored_ids,
    progress_tx,
    None,
  )
  .await
}

#[allow(clippy::too_many_arguments)]
pub async fn resolve_approval_and_resume_in_session_with_auto_approve(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  session_id: Option<&str>,
  approval_id: &str,
  decision: &str,
  expected_message_revision: Option<i64>,
  allow_always_scope: Option<&str>,
  extra_ignored_ids: Option<&HashSet<String>>,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  auto_approve: Option<&MuseInlineAutoApprove<'_>>,
) -> ProtocolOutcome<ProtocolReply> {
  if cookie_header.trim().is_empty() {
    return ProtocolOutcome::NeedsAuth("缺少 Muse 登录 Cookie".to_string());
  }
  let clean_aid = approval_id.trim();
  if clean_aid.is_empty() {
    return ProtocolOutcome::FallbackWebView("Muse 审批缺少 approval_id".to_string());
  }
  if clean_aid.contains('/')
    || clean_aid.contains('?')
    || clean_aid.contains('#')
    || clean_aid.contains('\\')
    || clean_aid.contains("..")
  {
    return ProtocolOutcome::FallbackWebView("Muse 审批 ID 格式无效".to_string());
  }
  let client = match build_protocol_http_client(proxy_url, 25) {
    Ok(c) => c,
    Err(e) => return ProtocolOutcome::FallbackWebView(e),
  };

  let mut conn = match connect_muse_noise(&client, proxy_url, cookie_header).await {
    ProtocolOutcome::Ok(c) => c,
    ProtocolOutcome::NeedsAuth(m) => return ProtocolOutcome::NeedsAuth(m),
    ProtocolOutcome::FallbackWebView(m) => return ProtocolOutcome::FallbackWebView(m),
    ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
  };

  let clean_sid = session_id.map(str::trim).filter(|s| !s.is_empty());
  let hist_path = muse_history_path_with_limit(clean_sid, 20);
  let (baseline_seq, last_user_node_id) = match conn
    .unary_json(SERVICE_DAEMON, "GET", &hist_path, &[], Duration::from_secs(6))
    .await
  {
    Ok((st, val)) if (200..300).contains(&st) => muse_history_latest_meta(&val),
    _ => (None, None),
  };

  let sub_body = if let Some(sid) = clean_sid {
    serde_json::json!({ "delta_stream": true, "session_id": sid }).to_string()
  } else {
    serde_json::json!({ "delta_stream": true }).to_string()
  };
  if let Err(e) = conn
    .send_request_with_id(1, SERVICE_DAEMON, "POST", "/chat/subscribe", sub_body.as_bytes())
    .await
  {
    return ProtocolOutcome::FallbackWebView(format!("Muse chat.subscribe 发送失败: {e}"));
  }
  if let Err(e) = conn.await_subscribe_ack(Duration::from_secs(2)).await {
    return ProtocolOutcome::FallbackWebView(format!("Muse chat.subscribe 连接中断: {e}"));
  }

  match decide_muse_approval_reliable(
    &mut conn,
    clean_aid,
    decision,
    expected_message_revision,
    allow_always_scope,
    Duration::from_secs(15),
  )
  .await
  {
    MuseDecideOutcome::Resolved(_) | MuseDecideOutcome::AlreadyResolved(_) => {}
    MuseDecideOutcome::NeedsAuth => {
      return ProtocolOutcome::NeedsAuth("Muse 登录已过期".to_string());
    }
    MuseDecideOutcome::NotFound(status, resp_val) => {
      let safe_val = sanitize_muse_error_text(&resp_val.to_string(), 400);
      return ProtocolOutcome::FallbackWebView(format!(
        "Muse 审批不存在或已过期 (approval_not_found, HTTP {status}): {safe_val}"
      ));
    }
    MuseDecideOutcome::HttpError(status, resp_val) => {
      let safe_val = sanitize_muse_error_text(&resp_val.to_string(), 400);
      return ProtocolOutcome::FallbackWebView(format!("Muse 审批提交返回 HTTP {status}: {safe_val}"));
    }
    MuseDecideOutcome::TransportError(e) => {
      let safe_err = sanitize_muse_error_text(&e, 400);
      return ProtocolOutcome::FallbackWebView(format!("Muse 提交审批失败: {safe_err}"));
    }
  }

  let mut ignored_ids = extra_ignored_ids.cloned().unwrap_or_default();
  ignored_ids.insert(clean_aid.to_string());
  let outcome = Box::pin(stream_muse_reply_core_ext(
    &mut conn,
    None,
    proxy_url,
    cookie_header,
    last_user_node_id.unwrap_or_default(),
    clean_sid.map(ToString::to_string),
    progress_tx,
    ignored_ids,
    None,
    auto_approve,
    360,
    false,
    None,
    baseline_seq,
    is_muse_negative_decision(decision),
    None,
    None,
    false,
    None,
  ))
  .await
  .0;
  if let Some(sid) = clean_sid {
    attach_muse_thread_url(outcome, sid)
  } else {
    outcome
  }
}

pub async fn sync_session_reply_or_approval(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  session_id: Option<&str>,
) -> ProtocolOutcome<ProtocolReply> {
  if cookie_header.trim().is_empty() {
    return ProtocolOutcome::NeedsAuth("缺少 Muse 登录 Cookie".to_string());
  }
  let client = match build_protocol_http_client(proxy_url, 20) {
    Ok(c) => c,
    Err(e) => return ProtocolOutcome::FallbackWebView(e),
  };
  let mut conn = match connect_muse_noise(&client, proxy_url, cookie_header).await {
    ProtocolOutcome::Ok(c) => c,
    ProtocolOutcome::NeedsAuth(m) => return ProtocolOutcome::NeedsAuth(m),
    ProtocolOutcome::FallbackWebView(m) => return ProtocolOutcome::FallbackWebView(m),
    ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
  };
  let clean_sid = session_id.map(str::trim).filter(|s| !s.is_empty());
  let empty = HashSet::new();
  if let Some(mut approval) =
    fetch_matching_pending_approval(&mut conn, &empty, &empty, clean_sid).await
  {
    if let Some(sid) = clean_sid {
      if approval
        .conversation_id
        .as_deref()
        .map(str::trim)
        .is_none_or(|c| c.is_empty())
      {
        approval.conversation_id = Some(sid.to_string());
      }
    }
    return ProtocolOutcome::NeedsApproval {
      partial_text: String::new(),
      thread_url: clean_sid.map(format_muse_session_thread_url),
      approval,
    };
  }
  let hist_path = muse_history_path_with_limit(clean_sid, 40);
  let hist_val = match conn
    .unary_json(SERVICE_DAEMON, "GET", &hist_path, &[], Duration::from_secs(12))
    .await
  {
    Ok((st, val)) if (200..300).contains(&st) => val,
    Ok((st, _)) if st == 401 || st == 403 => {
      return ProtocolOutcome::NeedsAuth("Muse 登录已过期".to_string());
    }
    Ok((st, val)) => {
      return ProtocolOutcome::FallbackWebView(format!("Muse 历史查询失败 HTTP {st}: {val}"));
    }
    Err(err) => {
      return ProtocolOutcome::FallbackWebView(format!("Muse 历史查询失败: {err}"));
    }
  };
  let turn_entries = muse_studio_latest_history_turn(&hist_val);
  let text = extract_muse_reply_text_from_entries_with_options(&turn_entries, false);
  let cands = extract_muse_media_from_entries(&turn_entries);
  if text.trim().is_empty() && cands.is_empty() {
    if let Some(mut approval) =
      fetch_matching_pending_approval_ext(&mut conn, &empty, &empty, clean_sid, true).await
    {
      if let Some(sid) = clean_sid {
        approval.conversation_id = Some(sid.to_string());
      }
      return ProtocolOutcome::NeedsApproval {
        partial_text: String::new(),
        thread_url: clean_sid.map(format_muse_session_thread_url),
        approval,
      };
    }
    return ProtocolOutcome::FallbackWebView("Muse 服务端暂未生成可同步的回复内容".to_string());
  }
  let mut state = MuseStreamState {
    reply_text: text,
    media: MuseTempMediaVec::new(),
    seen_media_keys: HashSet::new(),
    captured_candidates: Vec::new(),
    widgets: HashMap::new(),
    raw_widgets: Vec::new(),
    account_uuid: None,
    prompt_hint: String::new(),
    studio_no_thumb: false,
    expected_media_kind: None,
    sent_node_id: String::new(),
    session_id: clean_sid.map(ToString::to_string),
    origin_id: None,
    execution_id: None,
    ignored_execution_ids: HashSet::new(),
    seen_message_ids: HashSet::new(),
    root_agent_id: None,
    active_subagent_count: 0,
    appended_msg_ids: HashSet::new(),
    last_emit_at: Instant::now(),
    last_emit_len: 0,
    last_text_at: Instant::now(),
    cur_msg_has_text: false,
    need_paragraph_sep: false,
    saw_message_done: true,
    last_activity_code: String::new(),
    chat_stream_ended: true,
    last_meaningful_event_at: Instant::now(),
    settle_deadline: None,
    root_completed_bubbles: 1,
    last_status_sig: None,
    had_progress_event: false,
    baseline_other_approval_ids: HashSet::new(),
    baseline_history_seq: None,
    saw_unmatched_approval_signal: false,
    post_deny_resume: false,
    completed_msg_ids: HashSet::new(),
    completed_bubble_texts: HashSet::new(),
    cur_bubble_start_offset: 0,
    cur_bubble_text: String::new(),
    last_foreign_activity_at: None,
    saw_any_event: false,
    strict_session_scope: false,
    activity_sink: None,
    resume_reconcile_stagnant_count: 0,
    last_resume_reconcile_sig: None,
  };
  collect_muse_widgets_from_value(&hist_val, &mut state.widgets);
  for entry in &turn_entries {
    collect_muse_widgets_from_value(entry, &mut state.widgets);
  }
  refresh_muse_reply_widgets(&mut state, &None);
  if !cands.is_empty() {
    resolve_muse_media_candidates(&mut conn, proxy_url, cookie_header, cands, &mut state).await;
  }
  finalize_muse_reply_media(&mut conn, proxy_url, cookie_header, &mut state).await;
  ProtocolOutcome::Ok(ProtocolReply {
    text: state.reply_text.clone(),
    media: state.media.take(),
    thread_url: clean_sid.map(format_muse_session_thread_url),
  })
}

pub(crate) enum MuseFollowupEvent {
  Completed {
    text: String,
    media: Vec<GroupMediaAttachment>,
  },
  NeedsApproval {
    approval: DirectApprovalRequest,
  },
}

fn muse_history_latest_seqs(hist_val: &Value) -> (i64, i64) {
  let entries = muse_history_entries_sorted(hist_val);
  let mut max_seq = 0i64;
  let mut max_user_seq = 0i64;
  for ev in entries {
    let seq = ev.get("seq").and_then(|s| s.as_i64()).unwrap_or(0);
    if seq > max_seq {
      max_seq = seq;
    }
    if history_entry_role(ev) == "user" && seq > max_user_seq {
      max_user_seq = seq;
    }
  }
  (max_seq, max_user_seq)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_muse_session_followup_watcher(
  proxy_url: Option<url::Url>,
  cookie_header: String,
  session_id: Option<String>,
  initial_reply_text: String,
  initial_media_count: usize,
  ignored_approval_ids: HashSet<String>,
  max_watch_secs: u64,
  mut cancel_rx: tokio::sync::watch::Receiver<bool>,
  tx: tokio::sync::mpsc::UnboundedSender<MuseFollowupEvent>,
) {
  let clean_sid = session_id
    .as_deref()
    .map(str::trim)
    .filter(|s| !s.is_empty());
  if cookie_header.trim().is_empty() {
    return;
  }
  let Ok(client) = build_protocol_http_client(proxy_url.as_ref(), 25) else {
    return;
  };
  let mut conn: Option<MuseNoiseConn> = None;
  let hist_path = muse_history_path_with_limit(clean_sid, 40);
  let mut baseline_max_seq = 0i64;
  let mut baseline_user_seq = 0i64;
  let mut baseline_initialized = false;
  let mut last_emitted_text = initial_reply_text.trim().to_string();
  let mut last_emitted_media_count = initial_media_count;
  let mut seen_approval_ids: HashSet<String> = ignored_approval_ids;
  let mut attempted_media_keys: HashSet<String> = HashSet::new();

  let deadline = tokio::time::Instant::now() + Duration::from_secs(max_watch_secs.clamp(60, 900));
  let mut first_tick = true;

  while tokio::time::Instant::now() < deadline {
    if *cancel_rx.borrow() {
      break;
    }
    if !first_tick {
      tokio::select! {
        _ = tokio::time::sleep(Duration::from_secs(8)) => {}
        _ = cancel_rx.changed() => {
          if *cancel_rx.borrow() {
            break;
          }
        }
      }
    }
    first_tick = false;
    if *cancel_rx.borrow() {
      break;
    }

    if conn.is_none() {
      match connect_muse_noise(&client, proxy_url.as_ref(), &cookie_header).await {
        ProtocolOutcome::Ok(c) => conn = Some(c),
        ProtocolOutcome::NeedsAuth(_) => break,
        ProtocolOutcome::FallbackWebView(_) | ProtocolOutcome::NeedsApproval { .. } => {
          continue;
        }
      }
    }
    let Some(c) = conn.as_mut() else {
      continue;
    };

    let hist_val = match c
      .unary_json(SERVICE_DAEMON, "GET", &hist_path, &[], Duration::from_secs(12))
      .await
    {
      Ok((st, val)) if (200..300).contains(&st) => val,
      Ok((st, _)) if st == 401 || st == 403 => break,
      Ok(_) | Err(_) => {
        conn = None;
        continue;
      }
    };

    let (cur_max_seq, cur_user_seq) = muse_history_latest_seqs(&hist_val);
    let was_initialized = baseline_initialized;
    if !baseline_initialized {
      baseline_max_seq = cur_max_seq;
      baseline_user_seq = cur_user_seq;
      baseline_initialized = true;
    } else if cur_user_seq > baseline_user_seq {
      break;
    }

    {
      let empty = HashSet::new();
      if let Some(mut approval) =
        fetch_matching_pending_approval(c, &seen_approval_ids, &empty, clean_sid).await
      {
        if let Some(sid) = clean_sid {
          if approval
            .conversation_id
            .as_deref()
            .map(str::trim)
            .is_none_or(|s| s.is_empty())
          {
            approval.conversation_id = Some(sid.to_string());
          }
        }
        seen_approval_ids.insert(approval.approval_id.clone());
        let _ = tx.send(MuseFollowupEvent::NeedsApproval { approval });
        break;
      }
    }

    let turn_entries = muse_studio_latest_history_turn(&hist_val);
    let raw_text = extract_muse_reply_text_from_entries_with_options(&turn_entries, false);
    let cands = extract_muse_media_from_entries(&turn_entries);
    let has_new_seq = was_initialized && cur_max_seq > baseline_max_seq;
    let has_untried_media = cands
      .iter()
      .any(|cand| !attempted_media_keys.contains(&cand.dedup_key));
    let text_grew = !raw_text.trim().is_empty()
      && raw_text.trim() != last_emitted_text.as_str()
      && raw_text.trim().len() > last_emitted_text.len() + 4;
    if !has_new_seq && !has_untried_media && !text_grew {
      continue;
    }
    for cand in &cands {
      attempted_media_keys.insert(cand.dedup_key.clone());
    }

    let mut state = MuseStreamState {
      reply_text: raw_text,
      media: MuseTempMediaVec::new(),
      seen_media_keys: HashSet::new(),
      captured_candidates: Vec::new(),
      widgets: HashMap::new(),
      raw_widgets: Vec::new(),
      account_uuid: None,
      prompt_hint: String::new(),
      studio_no_thumb: false,
      expected_media_kind: None,
      sent_node_id: String::new(),
      session_id: clean_sid.map(ToString::to_string),
      origin_id: None,
      execution_id: None,
      ignored_execution_ids: HashSet::new(),
      seen_message_ids: HashSet::new(),
      root_agent_id: None,
      active_subagent_count: 0,
      appended_msg_ids: HashSet::new(),
      last_emit_at: Instant::now(),
      last_emit_len: 0,
      last_text_at: Instant::now(),
      cur_msg_has_text: false,
      need_paragraph_sep: false,
      saw_message_done: true,
      last_activity_code: String::new(),
      chat_stream_ended: true,
      last_meaningful_event_at: Instant::now(),
      settle_deadline: None,
      root_completed_bubbles: 1,
      last_status_sig: None,
      had_progress_event: false,
      baseline_other_approval_ids: HashSet::new(),
      baseline_history_seq: None,
      saw_unmatched_approval_signal: false,
      post_deny_resume: false,
      completed_msg_ids: HashSet::new(),
      completed_bubble_texts: HashSet::new(),
      cur_bubble_start_offset: 0,
      cur_bubble_text: String::new(),
      last_foreign_activity_at: None,
      saw_any_event: false,
      strict_session_scope: false,
      activity_sink: None,
      resume_reconcile_stagnant_count: 0,
      last_resume_reconcile_sig: None,
    };
    collect_muse_widgets_from_value(&hist_val, &mut state.widgets);
    for entry in &turn_entries {
      collect_muse_widgets_from_value(entry, &mut state.widgets);
    }
    refresh_muse_reply_widgets(&mut state, &None);
    if !cands.is_empty() {
      resolve_muse_media_candidates(c, proxy_url.as_ref(), &cookie_header, cands, &mut state).await;
    }
    finalize_muse_reply_media(c, proxy_url.as_ref(), &cookie_header, &mut state).await;

    let final_text = state.reply_text.trim().to_string();
    let media_improved = state.media.len() > last_emitted_media_count;
    let text_improved = !final_text.is_empty() && final_text != last_emitted_text;
    baseline_max_seq = cur_max_seq;

    if media_improved || text_improved {
      last_emitted_text = final_text.clone();
      last_emitted_media_count = state.media.len();
      let got_new_media = state.media.len() > initial_media_count;
      let has_video = state.media.iter().any(|m| m.kind.eq_ignore_ascii_case("video"));
      let still_expecting_video = muse_text_mentions_media_kind(&final_text) == Some("video")
        && muse_text_promises_async_media(&final_text)
        && !has_video;
      if let Err(send_err) = tx.send(MuseFollowupEvent::Completed {
        text: final_text,
        media: state.media.take(),
      }) {
        if let MuseFollowupEvent::Completed { media, .. } = send_err.0 {
          cleanup_muse_temp_media(&media);
        }
        break;
      }
      if got_new_media && !still_expecting_video {
        break;
      }
    }
  }
}

#[allow(dead_code)]
pub async fn resolve_approval_and_resume(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  approval_id: &str,
  decision: &str,
  expected_message_revision: Option<i64>,
  allow_always_scope: Option<&str>,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
) -> ProtocolOutcome<ProtocolReply> {
  resolve_approval_and_resume_in_session(
    proxy_url,
    cookie_header,
    None,
    approval_id,
    decision,
    expected_message_revision,
    allow_always_scope,
    None,
    progress_tx,
  )
  .await
}

#[allow(dead_code)]
pub async fn poll_and_decide_pending_approvals<F>(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  pick_decision: F,
) -> Result<(usize, bool), String>
where
  F: Fn(&DirectApprovalRequest) -> Option<String>,
{
  poll_and_decide_pending_approvals_for_account(None, proxy_url, cookie_header, pick_decision).await
}

pub async fn poll_and_decide_pending_approvals_for_account<F>(
  account_uuid: Option<&str>,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  pick_decision: F,
) -> Result<(usize, bool), String>
where
  F: Fn(&DirectApprovalRequest) -> Option<String>,
{
  if cookie_header.trim().is_empty() {
    return Ok((0, false));
  }
  let clean_acct = account_uuid.map(str::trim).filter(|s| !s.is_empty());
  if clean_acct.is_some_and(has_active_headless_manual_approval_for_account) {
    return Ok((0, false));
  }
  let client = build_protocol_http_client(proxy_url, 15)?;
  let noise_out = if let Some(acct) = clean_acct {
    connect_muse_noise_for_account(&client, proxy_url, cookie_header, acct).await
  } else {
    connect_muse_noise(&client, proxy_url, cookie_header).await
  };
  let mut conn = match noise_out {
    ProtocolOutcome::Ok(c) => c,
    ProtocolOutcome::NeedsAuth(m) | ProtocolOutcome::FallbackWebView(m) => return Err(m),
    ProtocolOutcome::NeedsApproval { .. } => return Ok((0, false)),
  };
  let pending = conn.fetch_all_pending_approvals_with_sessions().await;
  if pending.is_empty() {
    return Ok((0, false));
  }
  let deadline = std::time::Instant::now() + Duration::from_secs(28);
  let mut resolved_count = 0usize;
  let mut has_more = false;
  for item in pending {
    if std::time::Instant::now() >= deadline {
      has_more = true;
      break;
    }
    if clean_acct.is_some_and(has_active_headless_manual_approval_for_account) {
      break;
    }
    let req = item.request;
    let studio_protected = crate::extensions::is_studio_manual_approval(
      &req.approval_id,
      req.conversation_id.as_deref(),
    ) || item
      .session_ids
      .iter()
      .any(|sid| crate::extensions::is_studio_manual_approval(&req.approval_id, Some(sid.as_str())));
    let headless_protected = headless::is_headless_manual_approval_protected_for_sessions(
      &req.approval_id,
      &item.session_ids,
      req.conversation_id.as_deref(),
    );
    if studio_protected || headless_protected {
      continue;
    }
    let Some(raw_decision) = pick_decision(&req) else {
      continue;
    };
    match decide_muse_approval_reliable(
      &mut conn,
      &req.approval_id,
      &raw_decision,
      req.message_revision,
      req.allow_always_scope.as_deref(),
      Duration::from_secs(6),
    )
    .await
    {
      MuseDecideOutcome::Resolved(_) => {
        resolved_count += 1;
      }
      MuseDecideOutcome::AlreadyResolved(_)
      | MuseDecideOutcome::NotFound(_, _)
      | MuseDecideOutcome::HttpError(_, _) => {}
      MuseDecideOutcome::NeedsAuth => {
        if resolved_count == 0 {
          return Err("muse_approval_needs_auth".to_string());
        }
        break;
      }
      MuseDecideOutcome::TransportError(err) => {
        if resolved_count == 0 {
          return Err(err);
        }
        has_more = true;
        break;
      }
    }
  }
  Ok((resolved_count, has_more))
}

#[allow(dead_code)]
pub(crate) struct MuseStudioSendParams {
  pub account_uuid: String,
  pub proxy_url: Option<url::Url>,
  pub cookie_header: String,
  pub session_id: Option<String>,
  pub session_title: String,
  pub request_node_id: String,
  pub prompt: String,
  pub attachments: Vec<DirectUploadAttachment>,
  pub hard_timeout_secs: u64,
  pub allow_thumbnail_fallback: bool,
  pub max_media_bytes: usize,
  pub auto_approve_policy: MuseAutoApprovePolicy,
  pub expected_media_kind: Option<String>,
  pub inject_file_manifest: bool,
  pub should_skip_remote_dedup_media_download:
    Option<Arc<dyn Fn(&str, &str) -> bool + Send + Sync>>,
  pub activity_sink: Option<Arc<MuseActivitySink>>,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub(crate) struct MuseStudioMediaItem {
  pub kind: String,
  pub name: Option<String>,
  pub mime_type: Option<String>,
  pub remote_path: Option<String>,
  pub remote_url: Option<String>,
  pub bytes: Option<Vec<u8>>,
  pub source_variant: Option<String>,
  pub discovery_source: Option<String>,
  pub download_error: Option<String>,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub(crate) enum MuseStudioOutcome {
  Completed {
    session_id: String,
    request_node_id: String,
    text: String,
    media: Vec<MuseStudioMediaItem>,
    widgets: Vec<Value>,
    /// True when recovered from remote `/chat/history` (idempotent replay / history recovery)
    /// rather than live real-time execution; triggers immutable snapshot preference & cross-session
    /// workspace overwrite protection.
    from_remote_history: bool,
    is_latest_turn: bool,
    turn_completed_at_ms: Option<u64>,
  },
  NeedsApproval {
    session_id: String,
    request_node_id: String,
    approval: DirectApprovalRequest,
  },
  ApprovalNotFound(String),
  NeedsVerify {
    session_id: String,
    request_node_id: String,
    reason: String,
  },
  SessionNotFound(String),
  NeedsAuth(String),
  FailedBeforeSubmit(String),
}

fn format_isolated_session_start_body() -> String {
  serde_json::json!({
    "method": "/api/session/start",
    "params": {
      "origin": "fresh",
      "lifecycle": "persistent"
    }
  })
  .to_string()
}

async fn start_isolated_muse_session_on_conn(
  conn: &mut MuseNoiseConn,
  title: &str,
) -> Result<String, String> {
  let start_body = format_isolated_session_start_body();
  let (st, start_val) = conn
    .unary_json(
      SERVICE_DAEMON,
      "POST",
      "/session/start",
      start_body.as_bytes(),
      Duration::from_secs(15),
    )
    .await?;
  if !(200..300).contains(&st) {
    let detail = format_muse_fs_error_detail(&start_val);
    return Err(if detail.is_empty() {
      format!("创建 Muse 独立工作会话失败 (HTTP {st})")
    } else {
      format!("创建 Muse 独立工作会话失败 (HTTP {st}): {detail}")
    });
  }
  let _ = unwrap_muse_api_result(&start_val)
    .map_err(|detail| format!("创建 Muse 独立工作会话失败: {detail}"))?;
  let sid = extract_muse_session_id(&start_val).ok_or_else(|| {
    let snippet: String = start_val.to_string().chars().take(200).collect();
    format!("Muse /session/start 未返回 session_id: {snippet}")
  })?;
  let clean_title = title.trim();
  if !clean_title.is_empty() {
    let rename_body = serde_json::json!({
      "session_id": sid,
      "title": clean_title,
    })
    .to_string();
    let _ = conn
      .unary_json(
        SERVICE_DAEMON,
        "POST",
        "/session/rename",
        rename_body.as_bytes(),
        Duration::from_secs(8),
      )
      .await;
  }
  Ok(sid)
}

#[allow(dead_code)]
pub(crate) async fn create_isolated_muse_session(
  account_uuid: &str,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  title: &str,
) -> Result<String, String> {
  if cookie_header.trim().is_empty() {
    return Err("缺少 Muse 登录 Cookie".to_string());
  }
  let mut last_err = String::new();
  for attempt in 0..2 {
    let (mut conn, pool_key, reused) = match headless::acquire_unary_noise_conn(
      account_uuid,
      proxy_url,
      cookie_header,
      30,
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
    match start_isolated_muse_session_on_conn(&mut conn, title).await {
      Ok(sid) => {
        headless::release_pooled_unary_noise_conn(&pool_key, conn);
        return Ok(sid);
      }
      Err(err) => {
        last_err = err;
        // Non-idempotent POST /session/start: retry ONLY if the reused pooled socket failed
        // strictly BEFORE sending any frame (never retry on timeout, read EOF, or API error).
        if attempt == 0 && reused && conn.last_err_pre_send {
          continue;
        }
        return Err(last_err);
      }
    }
  }
  Err(last_err)
}

fn default_studio_approval_picker(approval: &DirectApprovalRequest) -> Option<String> {
  crate::session_manager::pick_protocol_auto_approve_decision(
    &crate::providers::ProviderId::muse(),
    approval,
  )
}

fn once_only_studio_approval_picker(approval: &DirectApprovalRequest) -> Option<String> {
  crate::session_manager::pick_protocol_auto_approve_decision_once_only(
    &crate::providers::ProviderId::muse(),
    approval,
  )
}

async fn resolve_studio_single_candidate(
  conn: &mut MuseNoiseConn,
  account_uuid: Option<&str>,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  cand: &MuseMediaCandidate,
  allow_thumbnail_fallback: bool,
  max_media_bytes: usize,
) -> MuseStudioMediaItem {
  let max_bytes = max_media_bytes.clamp(1024 * 1024, MUSE_MAX_LOCAL_STREAM_BYTES as usize);
  let discovery_source = cand.discovery_source.clone();
  match &cand.source {
    MuseMediaSource::DataUrl(data_url) => {
      if let Some((meta, b64)) = data_url.strip_prefix("data:").and_then(|s| s.split_once(',')) {
        let mime = meta
          .split(';')
          .next()
          .map(str::trim)
          .filter(|s| !s.is_empty())
          .map(ToString::to_string);
        match base64::engine::general_purpose::STANDARD.decode(b64.trim()) {
          Ok(bytes) if !bytes.is_empty() && bytes.len() <= max_bytes => MuseStudioMediaItem {
            kind: cand.kind.clone(),
            name: cand.name.clone(),
            mime_type: mime.or_else(|| cand.mime_type.clone()),
            remote_path: None,
            remote_url: None,
            bytes: Some(bytes),
            source_variant: Some("inline".to_string()),
            discovery_source,
            download_error: None,
          },
          Ok(_) => MuseStudioMediaItem {
            kind: cand.kind.clone(),
            name: cand.name.clone(),
            mime_type: mime.or_else(|| cand.mime_type.clone()),
            remote_path: None,
            remote_url: None,
            bytes: None,
            source_variant: Some("inline".to_string()),
            discovery_source,
            download_error: Some("内联媒体体积超限或为空".to_string()),
          },
          Err(e) => MuseStudioMediaItem {
            kind: cand.kind.clone(),
            name: cand.name.clone(),
            mime_type: mime.or_else(|| cand.mime_type.clone()),
            remote_path: None,
            remote_url: None,
            bytes: None,
            source_variant: Some("inline".to_string()),
            discovery_source,
            download_error: Some(format!("解码内联媒体失败: {e}")),
          },
        }
      } else {
        MuseStudioMediaItem {
          kind: cand.kind.clone(),
          name: cand.name.clone(),
          mime_type: cand.mime_type.clone(),
          remote_path: None,
          remote_url: None,
          bytes: None,
          source_variant: Some("inline".to_string()),
          discovery_source,
          download_error: Some("无效的 data URL".to_string()),
        }
      }
    }
    MuseMediaSource::DaemonPath(path) => {
      let canonical_remote_path = normalize_muse_daemon_rel_path(path)
        .map(|rel| {
          if rel.starts_with("workspace/") {
            rel
          } else {
            format!("workspace/{rel}")
          }
        })
        .unwrap_or_else(|| path.clone());
      let allow_image_thumb = allow_thumbnail_fallback && cand.kind == "image";
      let mut fetched = conn
        .fetch_daemon_file_bytes_with_source(path, max_bytes, allow_image_thumb)
        .await;
      if fetched.is_none() {
        if let Ok(client) = build_protocol_http_client(proxy_url, 30) {
          if let ProtocolOutcome::Ok(mut fresh_conn) = connect_muse_noise_with_refresh_tagged(
            &client,
            proxy_url,
            cookie_header,
            false,
            account_uuid,
          )
          .await
          {
            fetched = fresh_conn
              .fetch_daemon_file_bytes_with_source(path, max_bytes, allow_image_thumb)
              .await;
            *conn = fresh_conn;
          }
        }
      }
      if let Some((bytes, detected_mime, is_thumb)) = fetched {
        let mime = if is_thumb {
          detected_mime
            .or_else(|| cand.mime_type.clone())
            .or_else(|| infer_mime_from_ext(path).map(ToString::to_string))
        } else {
          cand
            .mime_type
            .clone()
            .or(detected_mime)
            .or_else(|| infer_mime_from_ext(path).map(ToString::to_string))
        };
        MuseStudioMediaItem {
          kind: cand.kind.clone(),
          name: cand.name.clone().or_else(|| {
            path
              .split(['?', '#'])
              .next()
              .and_then(|s| s.rsplit('/').next())
              .filter(|s| !s.is_empty())
              .map(ToString::to_string)
          }),
          mime_type: mime,
          remote_path: Some(canonical_remote_path),
          remote_url: cand.fallback_http_url.clone(),
          bytes: Some(bytes),
          source_variant: Some(if is_thumb { "thumbnail" } else { "original" }.to_string()),
          discovery_source,
          download_error: None,
        }
      } else if let Some(ref fallback_url) = cand.fallback_http_url {
        // fallback_http_url is strictly variants.original (never variants.thumbnail).
        let fallback_mime = cand
          .mime_type
          .as_deref()
          .or_else(|| infer_mime_from_ext(path))
          .unwrap_or("application/octet-stream");
        if let Some((bytes, mime)) =
          fetch_muse_http_bytes(proxy_url, cookie_header, fallback_url, fallback_mime, max_bytes).await
        {
          MuseStudioMediaItem {
            kind: cand.kind.clone(),
            name: cand.name.clone(),
            mime_type: Some(mime),
            remote_path: Some(canonical_remote_path),
            remote_url: Some(fallback_url.clone()),
            bytes: Some(bytes),
            source_variant: Some("original".to_string()),
            discovery_source,
            download_error: None,
          }
        } else if allow_image_thumb {
          if let Some(ref thumb_url) = cand.fallback_thumbnail_url {
            if let Some((bytes, mime)) = fetch_muse_http_bytes(
              proxy_url,
              cookie_header,
              thumb_url,
              "image/webp",
              max_bytes,
            )
            .await
            {
              return MuseStudioMediaItem {
                kind: cand.kind.clone(),
                name: cand.name.clone(),
                mime_type: Some(mime),
                remote_path: Some(canonical_remote_path),
                remote_url: Some(thumb_url.clone()),
                bytes: Some(bytes),
                source_variant: Some("thumbnail".to_string()),
                discovery_source,
                download_error: None,
              };
            }
          }
          MuseStudioMediaItem {
            kind: cand.kind.clone(),
            name: cand.name.clone(),
            mime_type: cand.mime_type.clone(),
            remote_path: Some(canonical_remote_path),
            remote_url: Some(fallback_url.clone()),
            bytes: None,
            source_variant: None,
            discovery_source,
            download_error: Some(format!("拉取 Muse 远端原件失败: {path}")),
          }
        } else {
          MuseStudioMediaItem {
            kind: cand.kind.clone(),
            name: cand.name.clone(),
            mime_type: cand.mime_type.clone(),
            remote_path: Some(canonical_remote_path),
            remote_url: Some(fallback_url.clone()),
            bytes: None,
            source_variant: None,
            discovery_source,
            download_error: Some(format!("拉取 Muse 远端原件失败: {path}")),
          }
        }
      } else if allow_image_thumb && cand.fallback_thumbnail_url.is_some() {
        // Only image candidates with allow_thumbnail_fallback=true may fall back to variants.thumbnail;
        // video candidates NEVER silently fall back to JPEG/WebP cover thumbnails.
        let thumb_url = cand.fallback_thumbnail_url.as_ref().unwrap();
        if let Some((bytes, mime)) =
          fetch_muse_http_bytes(proxy_url, cookie_header, thumb_url, "image/webp", max_bytes).await
        {
          MuseStudioMediaItem {
            kind: cand.kind.clone(),
            name: cand.name.clone(),
            mime_type: Some(mime),
            remote_path: Some(canonical_remote_path),
            remote_url: Some(thumb_url.clone()),
            bytes: Some(bytes),
            source_variant: Some("thumbnail".to_string()),
            discovery_source,
            download_error: None,
          }
        } else {
          MuseStudioMediaItem {
            kind: cand.kind.clone(),
            name: cand.name.clone(),
            mime_type: cand.mime_type.clone(),
            remote_path: Some(canonical_remote_path),
            remote_url: Some(thumb_url.clone()),
            bytes: None,
            source_variant: None,
            discovery_source,
            download_error: Some(format!("读取 Muse Daemon 原件及缩略图均失败: {path}")),
          }
        }
      } else {
        MuseStudioMediaItem {
          kind: cand.kind.clone(),
          name: cand.name.clone(),
          mime_type: cand.mime_type.clone(),
          remote_path: Some(canonical_remote_path),
          remote_url: None,
          bytes: None,
          source_variant: None,
          discovery_source,
          download_error: Some(format!("读取 Muse Daemon 原件失败: {path}")),
        }
      }
    }
    MuseMediaSource::HttpUrl(url) => {
      if cand.is_thumbnail_source && (!allow_thumbnail_fallback || cand.kind == "video") {
        return MuseStudioMediaItem {
          kind: cand.kind.clone(),
          name: cand.name.clone(),
          mime_type: cand.mime_type.clone(),
          remote_path: None,
          remote_url: Some(url.clone()),
          bytes: None,
          source_variant: Some("thumbnail".to_string()),
          discovery_source,
          download_error: Some(if cand.kind == "video" {
            "视频候选缺少原件地址（已拒绝使用封面缩略图冒充视频）".to_string()
          } else {
            "已禁用缩略图回退且缺少原件地址".to_string()
          }),
        };
      }
      let is_first_party = crate::protocol_client::is_provider_first_party_media_url(
        &crate::providers::ProviderId::muse(),
        url,
      );
      if !is_first_party && headless::is_html_webpage_http_url(url, cand.mime_type.as_deref()) {
        MuseStudioMediaItem {
          kind: "document".to_string(),
          name: cand.name.clone(),
          mime_type: Some("text/html".to_string()),
          remote_path: None,
          remote_url: Some(url.clone()),
          bytes: None,
          source_variant: Some("external_url".to_string()),
          discovery_source,
          download_error: None,
        }
      } else {
        let fallback_mime = cand
          .mime_type
          .as_deref()
          .or_else(|| infer_mime_from_ext(url))
          .unwrap_or("application/octet-stream");
        if let Some((bytes, mime)) =
          fetch_muse_http_bytes(proxy_url, cookie_header, url, fallback_mime, max_bytes).await
        {
          let variant = if cand.is_thumbnail_source {
            "thumbnail"
          } else if is_first_party {
            "original"
          } else {
            "external_url"
          };
          MuseStudioMediaItem {
            kind: cand.kind.clone(),
            name: cand.name.clone(),
            mime_type: Some(mime),
            remote_path: None,
            remote_url: Some(url.clone()),
            bytes: Some(bytes),
            source_variant: Some(variant.to_string()),
            discovery_source,
            download_error: None,
          }
        } else {
          MuseStudioMediaItem {
            kind: cand.kind.clone(),
            name: cand.name.clone(),
            mime_type: cand.mime_type.clone(),
            remote_path: None,
            remote_url: Some(url.clone()),
            bytes: None,
            source_variant: None,
            discovery_source,
            download_error: Some(format!(
              "下载 HTTP 原件失败: {}",
              sanitize_muse_error_text(url, 240)
            )),
          }
        }
      }
    }
  }
}

async fn fetch_muse_http_bytes(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  url: &str,
  fallback_mime: &str,
  max_bytes: usize,
) -> Option<(Vec<u8>, String)> {
  let provider_id = crate::providers::ProviderId::muse();
  let try_once = |use_cookie: bool| {
    let pid = provider_id.clone();
    let ck = if use_cookie { cookie_header } else { "" };
    async move {
      crate::protocol_client::fetch_media_bytes_with_limit(
        proxy_url,
        &pid,
        ck,
        url,
        fallback_mime,
        max_bytes,
        180,
      )
      .await
    }
  };
  if url.contains("media_grant=") {
    if let Some(res) = try_once(false).await {
      return Some(res);
    }
    if cookie_header.trim().is_empty()
      || !crate::protocol_client::is_provider_first_party_media_url(&provider_id, url)
    {
      tokio::time::sleep(Duration::from_millis(600)).await;
      return try_once(false).await;
    }
  }
  if let Some(res) = try_once(true).await {
    return Some(res);
  }
  tokio::time::sleep(Duration::from_millis(600)).await;
  try_once(true).await
}

async fn collect_studio_media_items(
  conn: &mut MuseNoiseConn,
  account_uuid: Option<&str>,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  candidates: &[MuseMediaCandidate],
  allow_thumbnail_fallback: bool,
  max_media_bytes: usize,
) -> Vec<MuseStudioMediaItem> {
  let mut out = Vec::with_capacity(candidates.len());
  for cand in candidates {
    out.push(
      resolve_studio_single_candidate(
        conn,
        account_uuid,
        proxy_url,
        cookie_header,
        cand,
        allow_thumbnail_fallback,
        max_media_bytes,
      )
      .await,
    );
  }
  out
}

fn append_workspace_diff_candidates(
  cands: &mut Vec<MuseMediaCandidate>,
  uploaded_paths: &HashSet<String>,
  before_ws: Option<&HashMap<String, headless::WorkspaceFileFingerprint>>,
  after_ws: Option<&HashMap<String, headless::WorkspaceFileFingerprint>>,
) {
  let (Some(before), Some(after)) = (before_ws, after_ws) else {
    return;
  };
  let changed = headless::diff_muse_workspace_snapshots(before, after);
  if changed.is_empty() {
    return;
  }
  let mut seen: HashMap<String, usize> = cands
    .iter()
    .enumerate()
    .map(|(i, c)| (c.dedup_key.clone(), i))
    .collect();
  for rel in changed {
    if is_muse_user_uploaded_path(&rel) {
      continue;
    }
    let norm = rel.trim().trim_start_matches('/');
    if uploaded_paths
      .iter()
      .any(|u| u.trim().trim_start_matches('/').eq_ignore_ascii_case(norm))
    {
      continue;
    }
    let dedup_key = format!("daemon:{rel}");
    if seen.contains_key(&dedup_key) {
      continue;
    }
    let mime = infer_mime_from_ext(&rel).map(ToString::to_string);
    let name = rel
      .rsplit('/')
      .next()
      .filter(|s| !s.is_empty())
      .map(ToString::to_string);
    let kind = classify_media_kind(&rel, mime.as_deref(), name.as_deref()).to_string();
    push_or_update_muse_candidate(
      cands,
      &mut seen,
      MuseMediaCandidate {
        dedup_key,
        kind,
        mime_type: mime,
        name,
        source: MuseMediaSource::DaemonPath(rel),
        fallback_http_url: None,
        fallback_thumbnail_url: None,
        is_thumbnail_source: false,
        discovery_source: Some("workspace_diff".to_string()),
      },
    );
  }
}

fn collect_studio_candidates_and_text_from_entries(
  entries: Vec<&Value>,
) -> (String, Vec<MuseMediaCandidate>) {
  let text = extract_muse_reply_text_from_entries(&entries);
  let media_entries: Vec<&Value> = entries
    .into_iter()
    .filter(|e| history_entry_role(e) != "user")
    .collect();
  let mut cands = extract_muse_media_from_entries(&media_entries);
  let mut seen: HashMap<String, usize> = cands
    .iter()
    .enumerate()
    .map(|(i, c)| (c.dedup_key.clone(), i))
    .collect();
  for cand in collect_markdown_relative_daemon_images(&text) {
    push_or_update_muse_candidate(&mut cands, &mut seen, cand);
  }
  for cand in collect_muse_bracket_media_tags(&text) {
    push_or_update_muse_candidate(&mut cands, &mut seen, cand);
  }
  for cand in collect_plain_daemon_media_paths(&text) {
    push_or_update_muse_candidate(&mut cands, &mut seen, cand);
  }
  for item in crate::protocol_client::extract_markdown_media(&text) {
    let source = if is_muse_daemon_ref_str(&item.url) {
      let rel = normalize_muse_daemon_rel_path(&item.url).unwrap_or_else(|| item.url.clone());
      MuseMediaSource::DaemonPath(rel)
    } else {
      MuseMediaSource::HttpUrl(item.url.clone())
    };
    push_or_update_muse_candidate(
      &mut cands,
      &mut seen,
      MuseMediaCandidate {
        dedup_key: format!("md:{}", item.url),
        kind: item.kind,
        mime_type: item.mime_type,
        name: item.name,
        source,
        fallback_http_url: None,
        fallback_thumbnail_url: None,
        is_thumbnail_source: false,
        discovery_source: None,
      },
    );
  }
  let filtered_cands = filter_out_muse_uploaded_candidates(cands, &HashSet::new());
  (text, filtered_cands)
}

fn collect_studio_history_candidates_and_text(
  hist_val: &Value,
  request_node_id: &str,
) -> (String, Vec<MuseMediaCandidate>) {
  let entries = muse_studio_history_turn(hist_val, request_node_id);
  collect_studio_candidates_and_text_from_entries(entries)
}

fn collect_studio_latest_turn_candidates_and_text(
  hist_val: &Value,
) -> (String, Vec<MuseMediaCandidate>) {
  let entries = muse_studio_latest_history_turn(hist_val);
  collect_studio_candidates_and_text_from_entries(entries)
}

#[allow(dead_code)]
pub(crate) async fn send_studio_muse_request<F, Fut>(
  params: MuseStudioSendParams,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  on_before_send: F,
) -> MuseStudioOutcome
where
  F: FnOnce(String, String) -> Fut,
  Fut: std::future::Future<Output = Result<(), String>>,
{
  if params.cookie_header.trim().is_empty() {
    return MuseStudioOutcome::NeedsAuth("缺少 Muse 登录 Cookie".to_string());
  }
  let request_node_id = params.request_node_id.trim().to_string();
  if request_node_id.is_empty() {
    return MuseStudioOutcome::FailedBeforeSubmit("缺少 request_node_id".to_string());
  }
  let _manual_approval_guard = headless::HeadlessManualApprovalAccountGuard::acquire(
    &params.account_uuid,
    params.auto_approve_policy == MuseAutoApprovePolicy::Off,
  );
  let explicit_sid = params
    .session_id
    .as_deref()
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(ToString::to_string);
  let mut _session_guard = match explicit_sid.as_deref() {
    Some(existing) => Some(
      headless::muse_session_lock(&params.account_uuid, Some(existing))
        .lock_owned()
        .await,
    ),
    None => None,
  };
  let mut _manual_session_guard = explicit_sid.as_deref().map(|existing| {
    headless::HeadlessManualApprovalSessionGuard::acquire(
      existing,
      params.auto_approve_policy == MuseAutoApprovePolicy::Off,
    )
  });
  if let Some(ref sink) = params.activity_sink {
    sink.set_phase("connecting");
  }
  let client = match build_protocol_http_client(params.proxy_url.as_ref(), 30) {
    Ok(c) => c,
    Err(e) => return MuseStudioOutcome::FailedBeforeSubmit(e),
  };
  let mut conn = match connect_muse_noise_for_account(
    &client,
    params.proxy_url.as_ref(),
    &params.cookie_header,
    &params.account_uuid,
  )
  .await
  {
    ProtocolOutcome::Ok(c) => c,
    ProtocolOutcome::NeedsAuth(m) => return MuseStudioOutcome::NeedsAuth(m),
    ProtocolOutcome::FallbackWebView(m) => return MuseStudioOutcome::FailedBeforeSubmit(m),
    ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
  };

  let sid = match explicit_sid.as_deref() {
    Some(existing) => {
      // Fail-closed pre-check + remote idempotency guard: query last 20 events in the same 1 RTT
      // so (a) deleted/foreign sessions fail fast with session_not_found, and
      // (b) a caller-reused request_node_id already landed on remote (e.g. post-restart) NEVER duplicates execution!
      let probe_path = muse_history_path_with_limit(Some(existing), 20);
      match conn
        .unary_json(SERVICE_DAEMON, "GET", &probe_path, &[], Duration::from_secs(8))
        .await
      {
        Ok((st, _)) if st == 401 || st == 403 => {
          return MuseStudioOutcome::NeedsAuth("Muse 登录已过期".to_string());
        }
        Ok((st, val)) if st == 404 => {
          let detail = format_muse_fs_error_detail(&val);
          return MuseStudioOutcome::SessionNotFound(if detail.is_empty() {
            format!("指定 Muse 会话不存在或不属于当前账号 (session_id={existing}, HTTP 404)")
          } else {
            format!("指定 Muse 会话不存在或不属于当前账号 (HTTP 404): {detail}")
          });
        }
        Ok((st, val)) if !(200..300).contains(&st) => {
          let detail = format_muse_fs_error_detail(&val);
          let msg = if detail.is_empty() {
            format!("校验 Muse 会话失败 (HTTP {st})")
          } else {
            format!("校验 Muse 会话失败 (HTTP {st}): {detail}")
          };
          if is_muse_session_not_found_error(&msg) {
            return MuseStudioOutcome::SessionNotFound(msg);
          }
          return MuseStudioOutcome::FailedBeforeSubmit(msg);
        }
        Ok((_, val)) => {
          if let Err(detail) = unwrap_muse_api_result(&val) {
            if is_muse_session_not_found_error(&detail) {
              return MuseStudioOutcome::SessionNotFound(format!(
                "指定 Muse 会话不存在或已失效: {detail}"
              ));
            }
          }
          let mut existing_turn = headless::analyze_strict_muse_history_turn(&val, &request_node_id, 20);
          if !existing_turn.found && existing_turn.history_truncated {
            let wide_path = muse_history_path_with_limit(Some(existing), 200);
            if let Ok((wst, wval)) = conn
              .unary_json(SERVICE_DAEMON, "GET", &wide_path, &[], Duration::from_secs(10))
              .await
            {
              if (200..300).contains(&wst) {
                existing_turn = headless::analyze_strict_muse_history_turn(&wval, &request_node_id, 200);
              }
            }
          }
          if existing_turn.found {
            if existing_turn.is_latest_turn {
              if let Some(approval) = fetch_matching_pending_approval_strict(
                &mut conn,
                &HashSet::new(),
                Some(existing),
              )
              .await
              {
                if params.auto_approve_policy == MuseAutoApprovePolicy::Off {
                  mark_headless_manual_waiting_approval(
                    Some(existing),
                    Some(&approval.approval_id),
                  );
                }
                return MuseStudioOutcome::NeedsApproval {
                  session_id: existing.to_string(),
                  request_node_id,
                  approval,
                };
              }
            }
            if existing_turn.still_in_progress {
              return MuseStudioOutcome::NeedsVerify {
                session_id: existing.to_string(),
                request_node_id,
                reason: "远端会话已存在相同 request_node_id 且正在执行中（已自动拦截重复提交，请通过 diehao_get_session_turn 跟踪）".to_string(),
              };
            }
            let filtered_existing =
              filter_out_muse_uploaded_candidates(existing_turn.cands, &HashSet::new());
            let skip_dedup_download = params
              .should_skip_remote_dedup_media_download
              .as_ref()
              .is_some_and(|check| check(existing, &request_node_id));
            let media = if skip_dedup_download || filtered_existing.is_empty() {
              Vec::new()
            } else {
              collect_studio_media_items(
                &mut conn,
                Some(&params.account_uuid),
                params.proxy_url.as_ref(),
                &params.cookie_header,
                &filtered_existing,
                params.allow_thumbnail_fallback,
                params.max_media_bytes,
              )
              .await
            };
            return MuseStudioOutcome::Completed {
              session_id: existing.to_string(),
              request_node_id,
              text: strip_muse_sandbox_markdown_placeholders(&existing_turn.text),
              media,
              widgets: existing_turn.raw_widgets,
              from_remote_history: true,
              is_latest_turn: existing_turn.is_latest_turn,
              turn_completed_at_ms: existing_turn.turn_completed_at_ms,
            };
          }
          if existing_turn.history_event_count == 0 {
            match headless::verify_muse_session_exists_in_list(&mut conn, existing).await {
              Ok(Some(false)) => {
                return MuseStudioOutcome::SessionNotFound(format!(
                  "指定 Muse 会话不存在、已删除或不属于当前账号 (session_id={existing})"
                ));
              }
              Err(e) if e == "auth_expired" => {
                return MuseStudioOutcome::NeedsAuth("Muse 登录已过期".to_string());
              }
              _ => {}
            }
          }
        }
        Err(e) => {
          return MuseStudioOutcome::FailedBeforeSubmit(format!("校验 Muse 会话失败: {e}"));
        }
      }
      existing.to_string()
    }
    None => {
      if let Some(ref sink) = params.activity_sink {
        sink.set_phase("creating_session");
      }
      match start_isolated_muse_session_on_conn(&mut conn, &params.session_title).await {
        Ok(created) => {
          _session_guard = Some(
            headless::muse_session_lock(&params.account_uuid, Some(&created))
              .lock_owned()
              .await,
          );
          _manual_session_guard = Some(headless::HeadlessManualApprovalSessionGuard::acquire(
            &created,
            params.auto_approve_policy == MuseAutoApprovePolicy::Off,
          ));
          created
        }
        Err(err) => return MuseStudioOutcome::FailedBeforeSubmit(err),
      }
    }
  };

  let sub_body = serde_json::json!({ "delta_stream": true, "session_id": sid }).to_string();
  let mut transport_retried = false;
  let mut need_reconnect = false;
  let mut items = loop {
    if std::mem::take(&mut need_reconnect) {
      evict_muse_creds_cache(&params.cookie_header, params.proxy_url.as_ref());
      match connect_muse_noise_with_refresh_tagged(
        &client,
        params.proxy_url.as_ref(),
        &params.cookie_header,
        true,
        Some(&params.account_uuid),
      )
      .await
      {
        ProtocolOutcome::Ok(fresh_conn) => {
          conn = fresh_conn;
        }
        ProtocolOutcome::NeedsAuth(m) => return MuseStudioOutcome::NeedsAuth(m),
        ProtocolOutcome::FallbackWebView(m) => return MuseStudioOutcome::FailedBeforeSubmit(m),
        ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
      }
    }
    if let Err(e) = conn
      .send_request_with_id(1, SERVICE_DAEMON, "POST", "/chat/subscribe", sub_body.as_bytes())
      .await
    {
      if !transport_retried {
        transport_retried = true;
        tokio::time::sleep(Duration::from_millis(300)).await;
        need_reconnect = true;
        continue;
      }
      return MuseStudioOutcome::FailedBeforeSubmit(format!("Muse chat.subscribe 发送失败: {e}"));
    }
    if let Err(e) = conn.await_subscribe_ack(Duration::from_secs(2)).await {
      if is_muse_session_not_found_error(&e) {
        return MuseStudioOutcome::SessionNotFound(format!("指定 Muse 会话不存在或已失效: {e}"));
      }
      if !transport_retried {
        transport_retried = true;
        tokio::time::sleep(Duration::from_millis(300)).await;
        need_reconnect = true;
        continue;
      }
      return MuseStudioOutcome::FailedBeforeSubmit(format!("Muse chat.subscribe 连接中断: {e}"));
    }
    if params.attachments.is_empty() {
      break Vec::new();
    }
    if let Some(ref sink) = params.activity_sink {
      sink.set_phase("uploading");
    }
    match upload_muse_attachments_with_progress(&mut conn, &params.attachments, progress_tx.as_ref()).await {
      Ok(v) => break v,
      Err(e) => {
        let e_low = e.to_ascii_lowercase();
        let retryable_drop = e.contains("发送帧失败")
          || e.contains("连接已关闭")
          || e_low.contains("broken pipe")
          || e_low.contains("connection reset")
          || e_low.contains("unexpected eof")
          || e_low.contains("10054");
        if !transport_retried && retryable_drop {
          transport_retried = true;
          tokio::time::sleep(Duration::from_millis(300)).await;
          need_reconnect = true;
          continue;
        }
        return MuseStudioOutcome::FailedBeforeSubmit(e);
      }
    }
  };
  let uploaded_paths: HashSet<String> = items
    .iter()
    .filter_map(|item| item.get("path").and_then(|v| v.as_str()))
    .map(|s| s.trim().trim_start_matches('/').to_string())
    .filter(|s| !s.is_empty())
    .collect();
  let base_prompt = if params.prompt.trim().is_empty() && !items.is_empty() {
    "请查看并处理我上传的参考素材。"
  } else {
    params.prompt.as_str()
  };
  let effective_prompt = if params.inject_file_manifest {
    append_muse_uploaded_file_manifest(base_prompt, &items)
  } else {
    base_prompt.to_string()
  };
  if !effective_prompt.trim().is_empty() || items.is_empty() {
    items.push(serde_json::json!({ "type": "text", "text": effective_prompt }));
  }

  let ws_turn_guard = headless::AccountWorkspaceTurnGuard::enter(&params.account_uuid);
  let before_ws = if ws_turn_guard.was_exclusive() {
    headless::snapshot_muse_workspace_files_fast(&mut conn, Duration::from_secs(8)).await
  } else {
    None
  };

  let chat_json = serde_json::json!({
    "items": items,
    "node_id": request_node_id,
    "session_id": sid,
    "capabilities": ["delta_stream"]
  });
  let chat_body = chat_json.to_string();
  if let Err(err) = on_before_send(sid.clone(), request_node_id.clone()).await {
    return MuseStudioOutcome::FailedBeforeSubmit(err);
  }

  let auto_enabled = params.auto_approve_policy != MuseAutoApprovePolicy::Off;
  let auto_flag = std::sync::atomic::AtomicBool::new(auto_enabled);
  let inline_auto_once = MuseInlineAutoApprove {
    enabled: &auto_flag,
    max_rounds: 24,
    pick_decision: &once_only_studio_approval_picker,
  };
  let inline_auto_always = MuseInlineAutoApprove {
    enabled: &auto_flag,
    max_rounds: 24,
    pick_decision: &default_studio_approval_picker,
  };
  let inline_auto_opt = match params.auto_approve_policy {
    MuseAutoApprovePolicy::Off => None,
    MuseAutoApprovePolicy::SafeOnce => Some(&inline_auto_once),
    MuseAutoApprovePolicy::SafeAlways => Some(&inline_auto_always),
  };
  if let Some(ref sink) = params.activity_sink {
    sink.set_phase("streaming");
  }
  const STARTUP_BACKOFF_MS: &[u64] = &[2000, 3000, 4000, 5000];
  let mut startup_retries = 0usize;
  let (outcome, cands, raw_widgets) = loop {
    let stream_sid = conn.alloc_stream_id();
    match conn
      .send_request_with_id_checked(
        stream_sid,
        SERVICE_DAEMON,
        "POST",
        "/chat/stream",
        chat_body.as_bytes(),
      )
      .await
    {
      Ok(()) => {}
      Err((false, e)) => {
        return MuseStudioOutcome::FailedBeforeSubmit(format!("Muse chat.stream 发送失败: {e}"));
      }
      Err((true, e)) => {
        return MuseStudioOutcome::NeedsVerify {
          session_id: sid,
          request_node_id,
          reason: format!("Muse chat.stream 写入中断（需核实是否已提交）: {e}"),
        };
      }
    }

    let (res, cands, widgets) = stream_muse_reply_core(
      &mut conn,
      Some(&params.account_uuid),
      params.proxy_url.as_ref(),
      &params.cookie_header,
      request_node_id.clone(),
      Some(sid.clone()),
      progress_tx.clone(),
      HashSet::new(),
      Some(stream_sid),
      inline_auto_opt,
      params.hard_timeout_secs,
      // Always skip in-stream media downloads: collect_studio_media_items downloads
      // right after stream completion (avoids 2x download bandwidth/RAM & %TEMP% leaks).
      true,
      params.expected_media_kind.as_deref(),
      true,
      params.activity_sink.clone(),
    )
    .await;
    if let ProtocolOutcome::FallbackWebView(ref reason) = res {
      if is_muse_startup_not_ready_error(reason) && startup_retries < STARTUP_BACKOFF_MS.len() {
        let wait_ms = STARTUP_BACKOFF_MS[startup_retries];
        startup_retries += 1;
        eprintln!(
          "[muse-studio] daemon startup_not_ready, retrying in {}ms ({}/{})",
          wait_ms,
          startup_retries,
          STARTUP_BACKOFF_MS.len()
        );
        tokio::time::sleep(Duration::from_millis(wait_ms)).await;
        continue;
      }
    }
    break (res, cands, widgets);
  };

  match outcome {
    ProtocolOutcome::Ok(reply) => {
      let mut filtered_cands = filter_out_muse_uploaded_candidates(cands, &uploaded_paths);
      if before_ws.is_some() && ws_turn_guard.was_exclusive() {
        let after_ws =
          headless::snapshot_muse_workspace_files_fast(&mut conn, Duration::from_secs(8)).await;
        if ws_turn_guard.was_exclusive() {
          append_workspace_diff_candidates(
            &mut filtered_cands,
            &uploaded_paths,
            before_ws.as_ref(),
            after_ws.as_ref(),
          );
        }
      }
      if !filtered_cands.is_empty() {
        if let Some(ref sink) = params.activity_sink {
          sink.set_phase("downloading_media");
        }
      }
      let media = collect_studio_media_items(
        &mut conn,
        Some(&params.account_uuid),
        params.proxy_url.as_ref(),
        &params.cookie_header,
        &filtered_cands,
        params.allow_thumbnail_fallback,
        params.max_media_bytes,
      )
      .await;
      MuseStudioOutcome::Completed {
        session_id: sid,
        request_node_id,
        text: strip_muse_sandbox_markdown_placeholders(&reply.text),
        media,
        widgets: raw_widgets,
        from_remote_history: false,
        is_latest_turn: true,
        turn_completed_at_ms: None,
      }
    }
    ProtocolOutcome::NeedsApproval { approval, .. } => {
      if params.auto_approve_policy == MuseAutoApprovePolicy::Off {
        mark_headless_manual_waiting_approval(Some(&sid), Some(&approval.approval_id));
      }
      MuseStudioOutcome::NeedsApproval {
        session_id: sid,
        request_node_id,
        approval,
      }
    }
    ProtocolOutcome::NeedsAuth(m) => MuseStudioOutcome::NeedsAuth(m),
    ProtocolOutcome::FallbackWebView(reason) => {
      if is_muse_session_not_found_error(&reason) {
        MuseStudioOutcome::SessionNotFound(reason)
      } else if is_muse_chat_stream_explicit_http_rejection(&reason) {
        MuseStudioOutcome::FailedBeforeSubmit(reason)
      } else {
        MuseStudioOutcome::NeedsVerify {
          session_id: sid,
          request_node_id,
          reason,
        }
      }
    }
  }
}

#[allow(dead_code)]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn resolve_studio_muse_approval_and_resume(
  account_uuid: &str,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  session_id: &str,
  request_node_id: &str,
  approval_id: &str,
  decision: &str,
  expected_message_revision: Option<i64>,
  allow_always_scope: Option<&str>,
  hard_timeout_secs: u64,
  allow_thumbnail_fallback: bool,
  max_media_bytes: usize,
  expected_media_kind: Option<&str>,
  auto_approve_policy: MuseAutoApprovePolicy,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  activity_sink: Option<Arc<MuseActivitySink>>,
) -> MuseStudioOutcome {
  if cookie_header.trim().is_empty() {
    return MuseStudioOutcome::NeedsAuth("缺少 Muse 登录 Cookie".to_string());
  }
  let clean_sid = session_id.trim();
  let clean_aid = approval_id.trim();
  if clean_sid.is_empty() || clean_aid.is_empty() {
    return MuseStudioOutcome::NeedsVerify {
      session_id: clean_sid.to_string(),
      request_node_id: request_node_id.to_string(),
      reason: "审批缺少 session_id 或 approval_id".to_string(),
    };
  }
  let is_negative = is_muse_negative_decision(decision);
  let effective_policy = if is_negative {
    MuseAutoApprovePolicy::Off
  } else {
    auto_approve_policy
  };
  let protect_manual = effective_policy == MuseAutoApprovePolicy::Off || is_negative;
  let _manual_approval_guard =
    headless::HeadlessManualApprovalAccountGuard::acquire(account_uuid, protect_manual);
  let _manual_session_guard =
    headless::HeadlessManualApprovalSessionGuard::acquire(clean_sid, protect_manual);
  let _session_guard = headless::muse_session_lock(account_uuid, Some(clean_sid))
    .lock_owned()
    .await;
  if let Some(ref sink) = activity_sink {
    sink.set_phase("connecting");
  }
  let client = match build_protocol_http_client(proxy_url, 25) {
    Ok(c) => c,
    Err(e) => {
      return MuseStudioOutcome::NeedsVerify {
        session_id: clean_sid.to_string(),
        request_node_id: request_node_id.to_string(),
        reason: e,
      };
    }
  };
  let mut conn = match connect_muse_noise_for_account(&client, proxy_url, cookie_header, account_uuid).await {
    ProtocolOutcome::Ok(c) => c,
    ProtocolOutcome::NeedsAuth(m) => return MuseStudioOutcome::NeedsAuth(m),
    ProtocolOutcome::FallbackWebView(m) => {
      return MuseStudioOutcome::NeedsVerify {
        session_id: clean_sid.to_string(),
        request_node_id: request_node_id.to_string(),
        reason: m,
      };
    }
    ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
  };

  let pre_hist_path = muse_history_path_with_limit(Some(clean_sid), 10);
  let mut baseline_seq = match conn
    .unary_json(SERVICE_DAEMON, "GET", &pre_hist_path, &[], Duration::from_secs(6))
    .await
  {
    Ok((st, val)) if (200..300).contains(&st) => muse_history_latest_meta(&val).0,
    _ => None,
  };
  let ws_turn_guard = headless::AccountWorkspaceTurnGuard::enter(account_uuid);
  let before_ws = if ws_turn_guard.was_exclusive() {
    headless::snapshot_muse_workspace_files_fast(&mut conn, Duration::from_secs(8)).await
  } else {
    None
  };

  let sub_body = serde_json::json!({ "delta_stream": true, "session_id": clean_sid }).to_string();
  if let Err(e) = conn
    .send_request_with_id(1, SERVICE_DAEMON, "POST", "/chat/subscribe", sub_body.as_bytes())
    .await
  {
    return MuseStudioOutcome::NeedsVerify {
      session_id: clean_sid.to_string(),
      request_node_id: request_node_id.to_string(),
      reason: format!("Muse chat.subscribe 失败: {e}"),
    };
  }
  if let Err(e) = conn.await_subscribe_ack(Duration::from_secs(2)).await {
    if is_muse_session_not_found_error(&e) {
      return MuseStudioOutcome::SessionNotFound(format!("指定 Muse 会话不存在或已失效: {e}"));
    }
    return MuseStudioOutcome::NeedsVerify {
      session_id: clean_sid.to_string(),
      request_node_id: request_node_id.to_string(),
      reason: format!("Muse chat.subscribe 连接中断: {e}"),
    };
  }

  let mut was_already_resolved = false;
  match decide_muse_approval_reliable(
    &mut conn,
    clean_aid,
    decision,
    expected_message_revision,
    allow_always_scope,
    Duration::from_secs(15),
  )
  .await
  {
    MuseDecideOutcome::Resolved(_) => {
      clear_headless_manual_waiting_approval(
        if effective_policy == MuseAutoApprovePolicy::Off {
          None
        } else {
          Some(clean_sid)
        },
        Some(clean_aid),
      );
    }
    MuseDecideOutcome::AlreadyResolved(_) => {
      // If approval was already resolved before we sent decide, the reply may already exist at
      // seq <= baseline_seq; clear baseline_seq so scoped strict-turn recovery can pick it up,
      // and mark `was_already_resolved` so completion routes through `from_remote_history` protection.
      was_already_resolved = true;
      baseline_seq = None;
      clear_headless_manual_waiting_approval(
        if effective_policy == MuseAutoApprovePolicy::Off {
          None
        } else {
          Some(clean_sid)
        },
        Some(clean_aid),
      );
    }
    MuseDecideOutcome::NotFound(st, val) => {
      let safe_val = sanitize_muse_error_text(&val.to_string(), 320);
      return MuseStudioOutcome::ApprovalNotFound(format!(
        "指定 Muse 审批不存在、已失效或不属于当前状态 (approval_not_found, HTTP {st}): {safe_val}"
      ));
    }
    MuseDecideOutcome::NeedsAuth => {
      return MuseStudioOutcome::NeedsAuth("Muse 登录已过期".to_string());
    }
    MuseDecideOutcome::HttpError(st, val) => {
      let safe_val = sanitize_muse_error_text(&val.to_string(), 400);
      return MuseStudioOutcome::NeedsVerify {
        session_id: clean_sid.to_string(),
        request_node_id: request_node_id.to_string(),
        reason: format!("Muse 审批提交返回 HTTP {st}: {safe_val}"),
      };
    }
    MuseDecideOutcome::TransportError(e) => {
      let safe_err = sanitize_muse_error_text(&e, 400);
      return MuseStudioOutcome::NeedsVerify {
        session_id: clean_sid.to_string(),
        request_node_id: request_node_id.to_string(),
        reason: format!("Muse 提交审批失败: {safe_err}"),
      };
    }
  }

  let auto_flag = std::sync::atomic::AtomicBool::new(effective_policy != MuseAutoApprovePolicy::Off);
  let inline_auto_once = MuseInlineAutoApprove {
    enabled: &auto_flag,
    max_rounds: 24,
    pick_decision: &once_only_studio_approval_picker,
  };
  let inline_auto_always = MuseInlineAutoApprove {
    enabled: &auto_flag,
    max_rounds: 24,
    pick_decision: &default_studio_approval_picker,
  };
  let inline_auto_opt = match effective_policy {
    MuseAutoApprovePolicy::Off => None,
    MuseAutoApprovePolicy::SafeOnce => Some(&inline_auto_once),
    MuseAutoApprovePolicy::SafeAlways => Some(&inline_auto_always),
  };
  if let Some(ref sink) = activity_sink {
    sink.set_phase("streaming");
  }

  let mut ignored = HashSet::new();
  ignored.insert(clean_aid.to_string());
  let (outcome, cands, raw_widgets) = Box::pin(stream_muse_reply_core_ext(
    &mut conn,
    Some(account_uuid),
    proxy_url,
    cookie_header,
    request_node_id.to_string(),
    Some(clean_sid.to_string()),
    progress_tx,
    ignored,
    None,
    inline_auto_opt,
    hard_timeout_secs,
    // Always skip in-stream media downloads: collect_studio_media_items downloads right after.
    true,
    expected_media_kind,
    baseline_seq,
    is_negative,
    None,
    None,
    true,
    activity_sink.clone(),
  ))
  .await;

  match outcome {
    ProtocolOutcome::Ok(reply) => {
      let mut final_text = reply.text;
      let mut final_cands = cands;
      let mut final_widgets = raw_widgets;
      let mut final_is_latest_turn = true;
      let mut final_turn_completed_at_ms: Option<u64> = None;
      // Final authoritative strict-turn check so short post-approval bubbles never truncate.
      if !request_node_id.trim().is_empty() {
        let hist_path = muse_history_path_with_limit(Some(clean_sid), 60);
        if let Ok((st, hist_val)) = conn
          .unary_json(SERVICE_DAEMON, "GET", &hist_path, &[], Duration::from_secs(10))
          .await
        {
          if (200..300).contains(&st) {
            let analysis = headless::analyze_strict_muse_history_turn(&hist_val, request_node_id, 60);
            if analysis.found {
              final_is_latest_turn = analysis.is_latest_turn;
              final_turn_completed_at_ms = analysis.turn_completed_at_ms;
            }
            if analysis.found && analysis.text.trim().len() > final_text.trim().len() {
              final_text = analysis.text;
            }
            if analysis.found && !analysis.cands.is_empty() {
              let mut existing: HashMap<String, usize> = final_cands
                .iter()
                .enumerate()
                .map(|(i, c)| (c.dedup_key.clone(), i))
                .collect();
              for cand in analysis.cands {
                push_or_update_muse_candidate(&mut final_cands, &mut existing, cand);
              }
            }
            if analysis.found && !analysis.raw_widgets.is_empty() {
              final_widgets = merge_raw_widgets(&final_widgets, &analysis.raw_widgets);
            }
          }
        }
      }
      let empty_uploads = HashSet::new();
      let mut filtered_cands = filter_out_muse_uploaded_candidates(final_cands, &empty_uploads);
      if !was_already_resolved && before_ws.is_some() && ws_turn_guard.was_exclusive() {
        let after_ws =
          headless::snapshot_muse_workspace_files_fast(&mut conn, Duration::from_secs(8)).await;
        if ws_turn_guard.was_exclusive() {
          append_workspace_diff_candidates(
            &mut filtered_cands,
            &empty_uploads,
            before_ws.as_ref(),
            after_ws.as_ref(),
          );
        }
      }
      if !filtered_cands.is_empty() {
        if let Some(ref sink) = activity_sink {
          sink.set_phase("downloading_media");
        }
      }
      let media = collect_studio_media_items(
        &mut conn,
        Some(account_uuid),
        proxy_url,
        cookie_header,
        &filtered_cands,
        allow_thumbnail_fallback,
        max_media_bytes,
      )
      .await;
      MuseStudioOutcome::Completed {
        session_id: clean_sid.to_string(),
        request_node_id: request_node_id.to_string(),
        text: strip_muse_sandbox_markdown_placeholders(&final_text),
        media,
        widgets: final_widgets,
        from_remote_history: was_already_resolved,
        is_latest_turn: final_is_latest_turn,
        turn_completed_at_ms: final_turn_completed_at_ms,
      }
    }
    ProtocolOutcome::NeedsApproval { approval, .. } => {
      if effective_policy == MuseAutoApprovePolicy::Off {
        mark_headless_manual_waiting_approval(Some(clean_sid), Some(&approval.approval_id));
      }
      MuseStudioOutcome::NeedsApproval {
        session_id: clean_sid.to_string(),
        request_node_id: request_node_id.to_string(),
        approval,
      }
    }
    ProtocolOutcome::NeedsAuth(m) => MuseStudioOutcome::NeedsAuth(m),
    ProtocolOutcome::FallbackWebView(reason) => MuseStudioOutcome::NeedsVerify {
      session_id: clean_sid.to_string(),
      request_node_id: request_node_id.to_string(),
      reason,
    },
  }
}

#[allow(dead_code)]
pub(crate) async fn sync_studio_muse_request_result(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  session_id: &str,
  request_node_id: &str,
  allow_thumbnail_fallback: bool,
  max_media_bytes: usize,
) -> MuseStudioOutcome {
  if cookie_header.trim().is_empty() {
    return MuseStudioOutcome::NeedsAuth("缺少 Muse 登录 Cookie".to_string());
  }
  let clean_sid = session_id.trim();
  let clean_nid = request_node_id.trim();
  if clean_sid.is_empty() || clean_nid.is_empty() {
    return MuseStudioOutcome::NeedsVerify {
      session_id: clean_sid.to_string(),
      request_node_id: clean_nid.to_string(),
      reason: "缺少会话或请求标识，无法核对远端状态".to_string(),
    };
  }
  let client = match build_protocol_http_client(proxy_url, 25) {
    Ok(c) => c,
    Err(e) => {
      return MuseStudioOutcome::NeedsVerify {
        session_id: clean_sid.to_string(),
        request_node_id: clean_nid.to_string(),
        reason: e,
      };
    }
  };
  let mut conn = match connect_muse_noise(&client, proxy_url, cookie_header).await {
    ProtocolOutcome::Ok(c) => c,
    ProtocolOutcome::NeedsAuth(m) => return MuseStudioOutcome::NeedsAuth(m),
    ProtocolOutcome::FallbackWebView(m) => {
      return MuseStudioOutcome::NeedsVerify {
        session_id: clean_sid.to_string(),
        request_node_id: clean_nid.to_string(),
        reason: m,
      };
    }
    ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
  };

  if let Some(approval) =
    fetch_matching_pending_approval_strict(&mut conn, &HashSet::new(), Some(clean_sid)).await
  {
    return MuseStudioOutcome::NeedsApproval {
      session_id: clean_sid.to_string(),
      request_node_id: clean_nid.to_string(),
      approval,
    };
  }

  let hist_path = muse_history_path_with_limit(Some(clean_sid), 60);
  match conn
    .unary_json(SERVICE_DAEMON, "GET", &hist_path, &[], Duration::from_secs(12))
    .await
  {
    Ok((st, _)) if st == 401 || st == 403 => {
      MuseStudioOutcome::NeedsAuth("Muse 登录已过期".to_string())
    }
    Ok((st, val)) if (200..300).contains(&st) => {
      let strict_analysis = headless::analyze_strict_muse_history_turn(&val, clean_nid, 60);
      let has_user_entry = strict_analysis.found;
      let (mut text, cands) = collect_studio_history_candidates_and_text(&val, clean_nid);
      let mut filtered_cands = filter_out_muse_uploaded_candidates(cands, &HashSet::new());
      if text.trim().is_empty() && filtered_cands.is_empty() && !has_user_entry {
        let (fallback_text, fallback_cands) =
          collect_studio_latest_turn_candidates_and_text(&val);
        text = fallback_text;
        filtered_cands = filter_out_muse_uploaded_candidates(fallback_cands, &HashSet::new());
      }
      if !text.trim().is_empty() || !filtered_cands.is_empty() {
        let media = collect_studio_media_items(
          &mut conn,
          None,
          proxy_url,
          cookie_header,
          &filtered_cands,
          allow_thumbnail_fallback,
          max_media_bytes,
        )
        .await;
        MuseStudioOutcome::Completed {
          session_id: clean_sid.to_string(),
          request_node_id: clean_nid.to_string(),
          text: strip_muse_sandbox_markdown_placeholders(&text),
          media,
          widgets: strict_analysis.raw_widgets,
          from_remote_history: true,
          is_latest_turn: strict_analysis.is_latest_turn,
          turn_completed_at_ms: strict_analysis.turn_completed_at_ms,
        }
      } else {
        MuseStudioOutcome::NeedsVerify {
          session_id: clean_sid.to_string(),
          request_node_id: clean_nid.to_string(),
          reason: if has_user_entry {
            "远端会话已有该请求记录，暂未返回完成产物".to_string()
          } else {
            "原会话中暂未查到该请求回执，请稍后重试核实".to_string()
          },
        }
      }
    }
    Ok((st, val)) => MuseStudioOutcome::NeedsVerify {
      session_id: clean_sid.to_string(),
      request_node_id: clean_nid.to_string(),
      reason: format!("查询 Muse 会话历史返回 HTTP {st}: {val}"),
    },
    Err(e) => MuseStudioOutcome::NeedsVerify {
      session_id: clean_sid.to_string(),
      request_node_id: clean_nid.to_string(),
      reason: format!("查询 Muse 会话历史失败: {e}"),
    },
  }
}

#[allow(dead_code)]
pub(crate) async fn download_studio_muse_media(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  remote_path: Option<&str>,
  remote_url: Option<&str>,
  fallback_mime: Option<&str>,
  max_media_bytes: usize,
) -> Result<(Vec<u8>, String), String> {
  if cookie_header.trim().is_empty() {
    return Err("缺少 Muse 登录 Cookie".to_string());
  }
  let max_bytes = max_media_bytes.clamp(1024 * 1024, MUSE_MAX_LOCAL_STREAM_BYTES as usize);
  let fallback = fallback_mime.unwrap_or("application/octet-stream");
  if let Some(rp) = remote_path.map(str::trim).filter(|s| !s.is_empty()) {
    for attempt in 0..2 {
      if attempt > 0 {
        tokio::time::sleep(Duration::from_millis(500)).await;
      }
      if let Ok(client) = build_protocol_http_client(proxy_url, 30) {
        if let ProtocolOutcome::Ok(mut conn) =
          connect_muse_noise(&client, proxy_url, cookie_header).await
        {
          if let Some((bytes, detected_mime)) = conn.fetch_daemon_file_bytes(rp, max_bytes, false).await {
            let mime = fallback_mime
              .map(ToString::to_string)
              .or(detected_mime)
              .or_else(|| infer_mime_from_ext(rp).map(ToString::to_string))
              .unwrap_or_else(|| fallback.to_string());
            return Ok((bytes, mime));
          }
        }
      }
    }
  }
  if let Some(ru) = remote_url.map(str::trim).filter(|s| !s.is_empty()) {
    if let Some((bytes, mime)) =
      fetch_muse_http_bytes(proxy_url, cookie_header, ru, fallback, max_bytes).await
    {
      return Ok((bytes, mime));
    }
  }
  Err("无法从 Muse 远端拉取原件".to_string())
}

#[allow(dead_code)]
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MuseSpaceEntry {
  pub slug: String,
  pub name: String,
  pub runtime: String,
  pub entry: Option<String>,
  pub path: String,
  pub url: Option<String>,
}

const MUSE_SPACE_PREVIEW_CACHE_CAP: usize = 32;
static MUSE_SPACE_PREVIEW_CACHE: OnceLock<Mutex<VecDeque<(String, String)>>> = OnceLock::new();

fn muse_space_preview_cache() -> &'static Mutex<VecDeque<(String, String)>> {
  MUSE_SPACE_PREVIEW_CACHE.get_or_init(|| Mutex::new(VecDeque::new()))
}

#[allow(dead_code)]
pub(crate) fn register_muse_space_preview_html(html: String) -> String {
  let token = Uuid::new_v4().simple().to_string();
  if let Ok(mut cache) = muse_space_preview_cache().lock() {
    while cache.len() >= MUSE_SPACE_PREVIEW_CACHE_CAP {
      cache.pop_front();
    }
    cache.push_back((token.clone(), html));
  }
  #[cfg(windows)]
  {
    format!("http://musespace.localhost/preview/{token}")
  }
  #[cfg(not(windows))]
  {
    format!("musespace://localhost/preview/{token}")
  }
}

#[allow(dead_code)]
pub(crate) fn lookup_muse_space_preview_html(token: &str) -> Option<String> {
  let clean = token.trim();
  if clean.is_empty() {
    return None;
  }
  let cache = muse_space_preview_cache().lock().ok()?;
  cache
    .iter()
    .rev()
    .find(|(k, _)| k == clean)
    .map(|(_, html)| html.clone())
}

fn default_muse_space_url(slug: &str) -> Option<String> {
  let clean = slug.trim().trim_matches('/');
  if clean.is_empty() {
    None
  } else {
    Some(format!("https://muse.ai/spaces/{clean}"))
  }
}

fn extract_html_attr_value(tag: &str, attr_name: &str) -> Option<String> {
  let lower_tag = tag.to_ascii_lowercase();
  let bytes = lower_tag.as_bytes();
  let attr_bytes = attr_name.as_bytes();
  let mut i = 0;
  while i + attr_bytes.len() < bytes.len() {
    let prev_ok = i == 0 || bytes[i - 1].is_ascii_whitespace();
    if prev_ok && &bytes[i..i + attr_bytes.len()] == attr_bytes {
      let mut j = i + attr_bytes.len();
      while j < bytes.len() && bytes[j].is_ascii_whitespace() {
        j += 1;
      }
      if j < bytes.len() && bytes[j] == b'=' {
        j += 1;
        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
          j += 1;
        }
        if j >= bytes.len() {
          return None;
        }
        let quote = bytes[j];
        if quote == b'"' || quote == b'\'' {
          let start = j + 1;
          if let Some(rel_end) = tag[start..].find(quote as char) {
            return Some(tag[start..start + rel_end].trim().to_string());
          }
          return None;
        } else {
          let start = j;
          let mut end = start;
          while end < tag.len()
            && !tag.as_bytes()[end].is_ascii_whitespace()
            && tag.as_bytes()[end] != b'>'
          {
            end += 1;
          }
          return Some(tag[start..end].trim().to_string());
        }
      }
    }
    i += 1;
  }
  None
}

fn resolve_muse_space_asset_path(base_dir: &str, raw_ref: &str) -> Option<String> {
  let trimmed = raw_ref.trim();
  if trimmed.is_empty() {
    return None;
  }
  let lower = trimmed.to_ascii_lowercase();
  if lower.starts_with("http://")
    || lower.starts_with("https://")
    || lower.starts_with("//")
    || lower.starts_with("data:")
    || lower.starts_with("blob:")
    || lower.starts_with('#')
    || lower.starts_with("javascript:")
  {
    return None;
  }
  let no_query = trimmed.split(['?', '#']).next().unwrap_or("").trim();
  if no_query.is_empty() || no_query.contains("..") || no_query.contains('\\') {
    return None;
  }
  let joined = if let Some(stripped) = no_query.strip_prefix('/') {
    stripped.to_string()
  } else {
    let rel = no_query.trim_start_matches("./");
    if base_dir.is_empty() {
      rel.to_string()
    } else {
      format!("{}/{}", base_dir.trim_end_matches('/'), rel)
    }
  };
  let mut parts = Vec::new();
  for seg in joined.split('/') {
    if seg.is_empty() || seg == "." {
      continue;
    }
    if seg == ".." {
      return None;
    }
    parts.push(seg);
  }
  if parts.is_empty() {
    None
  } else {
    Some(parts.join("/"))
  }
}

fn is_plausible_muse_html(raw: &str) -> bool {
  let trimmed = raw.trim_start();
  !trimmed.is_empty() && !trimmed.starts_with('{') && trimmed.contains('<')
}

async fn inline_muse_space_local_assets(
  conn: &mut MuseNoiseConn,
  entry_path: &str,
  html: String,
) -> String {
  const MAX_INLINE_FILES: usize = 12;
  const MAX_INLINE_BYTES: usize = 1024 * 1024;
  let base_dir = entry_path
    .rsplit_once('/')
    .map(|(dir, _)| dir)
    .unwrap_or("");
  let mut inlined = 0usize;

  // Inline local <link ... rel="stylesheet" ... href="...">
  let mut out = String::with_capacity(html.len());
  let mut cursor = 0usize;
  let lower_html = html.to_ascii_lowercase();
  while inlined < MAX_INLINE_FILES {
    let Some(rel_pos) = lower_html[cursor..].find("<link") else {
      break;
    };
    let start = cursor + rel_pos;
    let after_name = start + 5;
    let next_ok = html
      .as_bytes()
      .get(after_name)
      .map(|b| b.is_ascii_whitespace() || *b == b'>' || *b == b'/')
      .unwrap_or(false);
    if !next_ok {
      out.push_str(&html[cursor..after_name]);
      cursor = after_name;
      continue;
    }
    let Some(end_rel) = html[start..].find('>') else {
      break;
    };
    let end = start + end_rel + 1;
    let tag = &html[start..end];
    let rel_attr = extract_html_attr_value(tag, "rel")
      .map(|s| s.to_ascii_lowercase())
      .unwrap_or_default();
    let href_attr = extract_html_attr_value(tag, "href");
    if rel_attr.split_whitespace().any(|w| w == "stylesheet") {
      if let Some(asset_path) = href_attr
        .as_deref()
        .and_then(|h| resolve_muse_space_asset_path(base_dir, h))
      {
        if let Some(bytes) = conn
          .fetch_daemon_raw_only(&asset_path, MAX_INLINE_BYTES)
          .await
        {
          if let Ok(css) = String::from_utf8(bytes) {
            out.push_str(&html[cursor..start]);
            out.push_str("<style>");
            out.push_str(&css.replace("</style", "<\\/style").replace("</STYLE", "<\\/STYLE"));
            out.push_str("</style>");
            cursor = end;
            inlined += 1;
            continue;
          }
        }
      }
    }
    out.push_str(&html[cursor..end]);
    cursor = end;
  }
  out.push_str(&html[cursor..]);

  // Inline local <script ... src="..."></script>
  let step1 = out;
  let lower_s1 = step1.to_ascii_lowercase();
  let mut final_out = String::with_capacity(step1.len());
  let mut cur = 0usize;
  while inlined < MAX_INLINE_FILES {
    let Some(rel_pos) = lower_s1[cur..].find("<script") else {
      break;
    };
    let start = cur + rel_pos;
    let after_name = start + 7;
    let next_ok = step1
      .as_bytes()
      .get(after_name)
      .map(|b| b.is_ascii_whitespace() || *b == b'>' || *b == b'/')
      .unwrap_or(false);
    if !next_ok {
      final_out.push_str(&step1[cur..after_name]);
      cur = after_name;
      continue;
    }
    let Some(open_end_rel) = step1[start..].find('>') else {
      break;
    };
    let open_end = start + open_end_rel + 1;
    let open_tag = &step1[start..open_end];
    let Some(close_rel) = lower_s1[open_end..].find("</script>") else {
      final_out.push_str(&step1[cur..open_end]);
      cur = open_end;
      continue;
    };
    let full_end = open_end + close_rel + "</script>".len();
    if let Some(asset_path) = extract_html_attr_value(open_tag, "src")
      .as_deref()
      .and_then(|s| resolve_muse_space_asset_path(base_dir, s))
    {
      if let Some(bytes) = conn
        .fetch_daemon_raw_only(&asset_path, MAX_INLINE_BYTES)
        .await
      {
        if let Ok(js) = String::from_utf8(bytes) {
          let safe_js = js
            .replace("</script", "<\\/script")
            .replace("</SCRIPT", "<\\/SCRIPT");
          final_out.push_str(&step1[cur..start]);
          if let Some(t) = extract_html_attr_value(open_tag, "type") {
            let escaped = t.replace('"', "&quot;");
            final_out.push_str(&format!("<script type=\"{escaped}\">"));
          } else {
            final_out.push_str("<script>");
          }
          final_out.push_str(&safe_js);
          final_out.push_str("</script>");
          cur = full_end;
          inlined += 1;
          continue;
        }
      }
    }
    final_out.push_str(&step1[cur..full_end]);
    cur = full_end;
  }
  final_out.push_str(&step1[cur..]);
  final_out
}

#[allow(dead_code)]
pub(crate) async fn list_muse_spaces(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
) -> Result<Vec<MuseSpaceEntry>, String> {
  if cookie_header.trim().is_empty() {
    return Err("缺少 Muse 登录 Cookie".to_string());
  }
  let client = build_protocol_http_client(proxy_url, 20)?;
  let mut conn = match connect_muse_noise(&client, proxy_url, cookie_header).await {
    ProtocolOutcome::Ok(c) => c,
    ProtocolOutcome::NeedsAuth(m) | ProtocolOutcome::FallbackWebView(m) => return Err(m),
    ProtocolOutcome::NeedsApproval { .. } => {
      return Err("建立 Muse 连接前存在待审批请求".to_string());
    }
  };

  let mut found: Vec<MuseSpaceEntry> = Vec::new();
  let mut seen_slugs: HashSet<String> = HashSet::new();

  // Probe HTTP /spaces endpoint first if daemon exposes it
  if let Ok((st, val)) = conn
    .unary_json(SERVICE_DAEMON, "GET", "/spaces", &[], Duration::from_secs(8))
    .await
  {
    if (200..300).contains(&st) {
      let root_val = val.get("result").unwrap_or(&val);
      let arr_opt = root_val
        .as_array()
        .or_else(|| root_val.get("spaces").and_then(|v| v.as_array()))
        .or_else(|| root_val.get("items").and_then(|v| v.as_array()))
        .or_else(|| root_val.get("data").and_then(|v| v.as_array()));
      if let Some(arr) = arr_opt {
        for item in arr {
          let slug = item
            .get("slug")
            .or_else(|| item.get("id"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("");
          if slug.is_empty() || !seen_slugs.insert(slug.to_string()) {
            continue;
          }
          let name = item
            .get("name")
            .or_else(|| item.get("title"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(slug)
            .to_string();
          let runtime = item
            .get("runtime")
            .and_then(|v| v.as_str())
            .unwrap_or("static")
            .to_string();
          let entry = item
            .get("entry")
            .and_then(|v| v.as_str())
            .map(ToString::to_string);
          let path = item
            .get("path")
            .and_then(|v| v.as_str())
            .map(ToString::to_string)
            .unwrap_or_else(|| {
              if runtime.contains("ts") {
                format!("workspace/ts-spaces/{slug}")
              } else {
                format!("workspace/spaces/{slug}")
              }
            });
          let url = item
            .get("url")
            .or_else(|| item.get("space_url"))
            .or_else(|| item.get("spaceUrl"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or_else(|| default_muse_space_url(slug));
          found.push(MuseSpaceEntry {
            slug: slug.to_string(),
            name,
            runtime,
            entry,
            path,
            url,
          });
        }
      }
    }
  }

  // Fallback: probe daemon filesystem roots used by Muse Spaces
  for (root, default_runtime) in [
    ("workspace/ts-spaces", "ts"),
    ("workspace/spaces", "static"),
  ] {
    let body = serde_json::json!({ "path": root }).to_string();
    let list_res = conn
      .unary_json(
        SERVICE_DAEMON,
        "POST",
        "/fs/list",
        body.as_bytes(),
        Duration::from_secs(10),
      )
      .await;
    let Ok((st, val)) = list_res else {
      continue;
    };
    if !(200..300).contains(&st) {
      continue;
    }
    let root_val = val.get("result").unwrap_or(&val);
    let entries = root_val
      .as_array()
      .or_else(|| root_val.get("entries").and_then(|v| v.as_array()))
      .or_else(|| root_val.get("items").and_then(|v| v.as_array()))
      .or_else(|| root_val.get("files").and_then(|v| v.as_array()));
    let Some(entries) = entries else {
      continue;
    };
    for ent in entries {
      let raw_name = ent
        .get("name")
        .or_else(|| ent.get("path"))
        .and_then(|v| v.as_str())
        .or_else(|| ent.as_str())
        .unwrap_or("")
        .trim();
      if raw_name.is_empty() || raw_name.starts_with('.') {
        continue;
      }
      let is_dir = ent
        .get("is_dir")
        .or_else(|| ent.get("isDir"))
        .and_then(|v| v.as_bool())
        .or_else(|| {
          ent
            .get("type")
            .and_then(|v| v.as_str())
            .map(|t| t.eq_ignore_ascii_case("dir") || t.eq_ignore_ascii_case("directory"))
        })
        .unwrap_or(true);
      if !is_dir {
        continue;
      }
      let slug = raw_name
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or(raw_name)
        .trim();
      if slug.is_empty() || !seen_slugs.insert(slug.to_string()) {
        continue;
      }
      let space_path = format!("{root}/{slug}");
      let mut name = slug.to_string();
      let mut runtime = default_runtime.to_string();
      let mut entry = Some("index.html".to_string());
      let mut url = default_muse_space_url(slug);
      if let Some(meta_bytes) = conn
        .fetch_daemon_raw_only(&format!("{space_path}/space.json"), 64 * 1024)
        .await
      {
        if let Ok(meta) = serde_json::from_slice::<Value>(&meta_bytes) {
          if let Some(n) = meta.get("name").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) {
            name = n.to_string();
          }
          if let Some(r) = meta.get("runtime").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) {
            runtime = r.to_string();
          }
          if let Some(e) = meta
            .get("entry")
            .or_else(|| meta.get("main"))
            .or_else(|| meta.get("html"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
          {
            entry = Some(e.to_string());
          }
          if let Some(u) = meta
            .get("url")
            .or_else(|| meta.get("space_url"))
            .or_else(|| meta.get("spaceUrl"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
          {
            url = Some(u.to_string());
          }
        }
      }
      found.push(MuseSpaceEntry {
        slug: slug.to_string(),
        name,
        runtime,
        entry,
        path: space_path,
        url,
      });
    }
  }

  Ok(found)
}

#[allow(dead_code)]
pub(crate) async fn read_muse_space_html(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  space_slug_or_path: &str,
) -> Result<String, String> {
  if cookie_header.trim().is_empty() {
    return Err("缺少 Muse 登录 Cookie".to_string());
  }
  let clean = space_slug_or_path.trim().trim_matches('/');
  if clean.is_empty() || clean.contains("..") {
    return Err("无效的空间路径或 slug".to_string());
  }
  let client = build_protocol_http_client(proxy_url, 20)?;
  let mut conn = match connect_muse_noise(&client, proxy_url, cookie_header).await {
    ProtocolOutcome::Ok(c) => c,
    ProtocolOutcome::NeedsAuth(m) | ProtocolOutcome::FallbackWebView(m) => return Err(m),
    ProtocolOutcome::NeedsApproval { .. } => {
      return Err("建立 Muse 连接前存在待审批请求".to_string());
    }
  };
  let mut roots = Vec::new();
  if clean.contains('/') {
    roots.push(clean.to_string());
  } else {
    roots.push(format!("workspace/ts-spaces/{clean}"));
    roots.push(format!("workspace/spaces/{clean}"));
    roots.push(format!("workspace/{clean}"));
  }
  for root in roots {
    let mut entry = "index.html".to_string();
    if let Some(meta_bytes) = conn
      .fetch_daemon_raw_only(&format!("{root}/space.json"), 64 * 1024)
      .await
    {
      if let Ok(meta) = serde_json::from_slice::<Value>(&meta_bytes) {
        if let Some(e) = meta
          .get("entry")
          .or_else(|| meta.get("main"))
          .or_else(|| meta.get("html"))
          .and_then(|v| v.as_str())
          .map(str::trim)
          .filter(|s| !s.is_empty())
        {
          if !e.contains("..") {
            entry = e.trim_start_matches('/').to_string();
          }
        }
      }
    }
    let mut candidates = vec![
      format!("{root}/{entry}"),
      format!("{root}/index.html"),
      format!("{root}/dist/index.html"),
      format!("{root}/client/dist/index.html"),
      format!("{root}/.space-build/index.html"),
      format!("{root}/public/index.html"),
    ];
    let mut seen_cand = HashSet::new();
    candidates.retain(|c| seen_cand.insert(c.clone()));
    for cand in candidates {
      if let Some(bytes) = conn
        .fetch_daemon_raw_only(&cand, 4 * 1024 * 1024)
        .await
      {
        if let Ok(html) = String::from_utf8(bytes) {
          if is_plausible_muse_html(&html) {
            return Ok(inline_muse_space_local_assets(&mut conn, &cand, html).await);
          }
        }
      }
    }
  }
  let encoded_clean = clean
    .split('/')
    .filter(|seg| !seg.is_empty())
    .map(percent_encode_path_segment)
    .collect::<Vec<_>>()
    .join("/");
  for endpoint in [
    format!("/spaces/{encoded_clean}"),
    format!("/spaces/{encoded_clean}/index.html"),
  ] {
    if let Ok((st, bytes)) = conn
      .unary_raw_with_idle_timeout(
        SERVICE_DAEMON,
        "GET",
        &endpoint,
        &[],
        Duration::from_secs(12),
        Duration::from_secs(20),
      )
      .await
    {
      if (200..300).contains(&st) {
        if let Some((payload, _)) = extract_muse_fs_read_envelope_bytes(bytes, 4 * 1024 * 1024) {
          if let Ok(html) = String::from_utf8(payload) {
            if is_plausible_muse_html(&html) {
              return Ok(html);
            }
          }
        }
      }
    }
  }
  Err("未找到该空间的静态 HTML 入口（交互型 TS 空间请点击「在账号中打开」）".to_string())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn pb_codec_roundtrip_and_noise_pattern_valid() {
    let encoded = PbWriter::new()
      .uint(1, 42)
      .string(2, "/chat/stream")
      .bool(5, true)
      .finish();
    let decoded = pb_decode(&encoded).unwrap();
    assert_eq!(pb_get(&decoded, 1).unwrap().int, Some(42));
    assert_eq!(pb_get(&decoded, 2).unwrap().bytes, Some(b"/chat/stream".as_slice()));
    assert_eq!(pb_get(&decoded, 5).unwrap().int, Some(1));
    assert!(snow::Builder::new(NOISE_PATTERN.parse().unwrap()).generate_keypair().is_ok());

    assert_eq!(
      resolve_noise_ws_url("https://us-east.metaaivm.com").as_str(),
      "wss://us-east.metaaivm.com/v1/noise"
    );
    assert_eq!(
      resolve_noise_ws_url("gw2.metaaivm.com:8443").as_str(),
      "wss://gw2.metaaivm.com:8443/v1/noise"
    );
    assert_eq!(resolve_noise_ws_url("vm-123.internal").as_str(), DEFAULT_MUSE_NOISE_WS);
    assert_eq!(resolve_noise_ws_url("10.0.0.5:8080").as_str(), DEFAULT_MUSE_NOISE_WS);
    assert_eq!(resolve_noise_ws_url("").as_str(), DEFAULT_MUSE_NOISE_WS);
  }

  #[test]
  fn parse_muse_subscription_rsc_extracts_usage_and_topup() {
    let rsc = "0:[\"$\",\"$L1\",null,{}]\n1:{\"subscription\":{\"subscriptionType\":\"PAID\",\"tier\":{\"name\":\"Plus\"},\"usage\":{\"state\":\"ACTIVE\",\"percentUsed\":42.4,\"quotaStatus\":\"NORMAL\"},\"topupBalance\":30,\"topupTotal\":100}}\n";
    let (qt, rem, detail) = parse_muse_subscription_response(rsc).expect("should parse rsc");
    assert_eq!(qt.as_deref(), Some("已使用 42%"));
    assert_eq!(rem, Some(58));
    assert_eq!(detail.plan_label, "Plus");
    assert_eq!(detail.plan_used_percent, Some(42));
    assert_eq!(detail.extra_label.as_deref(), Some("额外的使用额度"));
    assert_eq!(detail.extra_value.as_deref(), Some("已使用 70%"));
    assert_eq!(detail.extra_used_percent, Some(70));
    assert_eq!(
      extract_muse_sub_action_id_from_script("createServerReference)(\"40e0249eeae158685b6a8d0c3b203f53dd4f2c7d63\",\"x\",\"fetchSubscriptionAction\")").as_deref(),
      Some("40e0249eeae158685b6a8d0c3b203f53dd4f2c7d63")
    );
  }

  #[test]
  fn detect_mime_and_collect_multi_bubble_transcript_media() {
    assert_eq!(
      detect_mime_from_magic(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]),
      Some("image/png")
    );
    assert_eq!(detect_mime_from_magic(&[0xFF, 0xD8, 0xFF, 0xE0]), Some("image/jpeg"));
    assert_eq!(detect_mime_from_magic(b"%PDF-1.7"), Some("application/pdf"));

    let transcript = serde_json::json!({
      "messages": [
        { "role": "user", "content": [{ "type": "text", "text": "画一张南极图" }] },
        { "role": "assistant", "content": [{ "type": "text", "text": "生成好了，南极的冰原风光。" }] },
        {
          "role": "assistant",
          "content": [
            { "type": "image", "data_base64": "aGVsbG8=", "mime_type": "image/png", "filename": "antarctica.png" }
          ]
        },
        {
          "role": "tool",
          "content": [
            { "type": "image_url", "image_url": { "url": "/fs/raw/workspace/out.jpg" } }
          ]
        },
        { "role": "assistant", "content": [{ "type": "text", "text": "想要换个风格的话跟我说一声。" }] }
      ]
    });
    let msgs = transcript.get("messages").and_then(|v| v.as_array()).unwrap();
    let start_idx = msgs
      .iter()
      .rposition(|m| m.get("role").and_then(|r| r.as_str()) == Some("user"))
      .map(|idx| idx + 1)
      .unwrap_or(0);
    let mut cands = Vec::new();
    for m in &msgs[start_idx..] {
      cands.extend(collect_muse_media_candidates(m));
    }
    assert_eq!(cands.len(), 2);
    assert_eq!(cands[0].kind, "image");
    assert!(matches!(cands[0].source, MuseMediaSource::DataUrl(ref u) if u == "data:image/png;base64,aGVsbG8="));
    assert_eq!(cands[1].kind, "image");
    assert!(matches!(cands[1].source, MuseMediaSource::DaemonPath(ref p) if p == "workspace/out.jpg"));
  }

  #[test]
  fn normalize_daemon_path_and_extract_resources_and_tool_call_metadata() {
    assert_eq!(
      normalize_muse_daemon_rel_path("sandbox://workspace/antarctica.png?v=1").as_deref(),
      Some("workspace/antarctica.png")
    );
    assert_eq!(
      normalize_muse_daemon_rel_path("https://vm.metaaivm.com/media/raw/workspace/a/b.jpg?w=800").as_deref(),
      Some("workspace/a/b.jpg")
    );
    assert_eq!(
      normalize_muse_daemon_rel_path("/home/hatch/workspace/img.webp").as_deref(),
      Some("workspace/img.webp")
    );
    assert_eq!(
      normalize_muse_daemon_rel_path("/fs/raw/workspace/pic.png").as_deref(),
      Some("workspace/pic.png")
    );

    let top_ev = serde_json::json!({
      "event": "delta.message_done",
      "resources": [
        { "kind": "image", "uri": "sandbox://workspace/top_res.png", "mime_type": "image/png" }
      ],
      "display_text": "完成：![南极](sandbox://workspace/display_img.png)"
    });
    let mut top_cands = collect_muse_media_candidates(top_ev.get("resources").unwrap());
    top_cands.extend(collect_markdown_relative_daemon_images(
      top_ev.get("display_text").unwrap().as_str().unwrap(),
    ));
    assert_eq!(top_cands.len(), 2);
    assert!(matches!(top_cands[0].source, MuseMediaSource::DaemonPath(ref p) if p == "workspace/top_res.png"));
    assert!(matches!(top_cands[1].source, MuseMediaSource::DaemonPath(ref p) if p == "workspace/display_img.png"));

    let transcript_str = serde_json::json!({
      "messages": [
        {
          "role": "assistant",
          "content": [
            {
              "type": "tool_call",
              "result": {
                "metadata": {
                  "file_type": "image",
                  "file_paths": ["/home/hatch/workspace/file_path_img.png"],
                  "output": "{\"media_paths\":[\"workspace/out_media.jpg\"],\"media_type\":\"image\"}"
                }
              },
              "resources": [
                { "kind": "image", "uri": "sandbox://workspace/tool_res.png", "mime_type": "image/png" }
              ]
            },
            {
              "type": "text",
              "text": "图片如下：![preview](sandbox://workspace/md_sandbox.png)"
            }
          ]
        }
      ]
    })
    .to_string();
    let parsed_t = parse_muse_transcript(Some(&Value::String(transcript_str))).unwrap();
    let t_cands = collect_muse_media_candidates(&parsed_t);
    let paths: Vec<&str> = t_cands
      .iter()
      .filter_map(|c| match &c.source {
        MuseMediaSource::DaemonPath(p) => Some(p.as_str()),
        _ => None,
      })
      .collect();
    assert!(paths.contains(&"workspace/file_path_img.png"));
    assert!(paths.contains(&"workspace/out_media.jpg"));
    assert!(paths.contains(&"workspace/tool_res.png"));
    assert!(paths.contains(&"workspace/md_sandbox.png"));
    assert_eq!(
      strip_muse_sandbox_markdown_placeholders("生成好了\n\n![img](sandbox://workspace/a.png)\n\n\n想要换个风格吗"),
      "生成好了\n\n想要换个风格吗"
    );
  }

  #[test]
  fn extract_variants_bracket_tags_subagent_and_history_turn_scoping() {
    let media_grant_url = "https://vm.metaaivm.com/media/raw/workspace/rain.png?media_grant=abc.def";
    let res_obj = serde_json::json!({
      "event": "delta.presentation",
      "payload": {
        "data": {
          "resources": [{
            "kind": "image",
            "uri": "sandbox://workspace/rain.png",
            "mime_type": "image/png",
            "metadata": serde_json::json!({
              "media": {
                "resource_id": "res_1",
                "version": "1",
                "path": "workspace/rain.png",
                "kind": "image",
                "mime_type": "image/png",
                "variants": {
                  "original": media_grant_url
                }
              }
            }).to_string()
          }]
        }
      }
    });
    let cands = collect_muse_media_candidates(&res_obj);
    assert_eq!(cands.len(), 1);
    assert!(matches!(cands[0].source, MuseMediaSource::DaemonPath(ref p) if p == "workspace/rain.png"));
    assert_eq!(cands[0].fallback_http_url.as_deref(), Some(media_grant_url));

    let variants_only = serde_json::json!({
      "media": {
        "variants": { "thumbnail": "https://cdn.example.com/thumb.webp?media_grant=xyz" }
      }
    });
    let vc = collect_muse_media_candidates(&variants_only);
    assert_eq!(vc.len(), 1);
    assert!(matches!(vc[0].source, MuseMediaSource::HttpUrl(ref u) if u == "https://cdn.example.com/thumb.webp?media_grant=xyz"));

    let tagged = "生成好了 [image:image/png workspace/gen/a.png] [0123456789abcdef01.jpg] [file:application/pdf workspace/doc.pdf] [普通括号]";
    let bc = collect_muse_bracket_media_tags(tagged);
    assert_eq!(bc.len(), 3);
    assert!(matches!(bc[0].source, MuseMediaSource::DaemonPath(ref p) if p == "workspace/gen/a.png"));
    assert!(matches!(bc[1].source, MuseMediaSource::DaemonPath(ref p) if p == "0123456789abcdef01.jpg"));
    assert_eq!(bc[2].kind, "document");
    assert_eq!(strip_muse_sandbox_markdown_placeholders(tagged), "生成好了    [普通括号]".trim());

    let nested_sub = serde_json::json!({
      "event": "delta.message_done",
      "payload": {
        "transcript": {
          "messages": [{
            "role": "assistant",
            "content": [{
              "type": "sub_agent",
              "content": [{
                "type": "tool_call",
                "result": {
                  "metadata": {
                    "output": serde_json::json!({
                      "stdout": serde_json::json!({
                        "media_paths": ["workspace/sub/final.png"]
                      }).to_string()
                    }).to_string()
                  }
                }
              }]
            }]
          }]
        }
      }
    });
    let sc = collect_muse_media_candidates(&nested_sub);
    assert_eq!(sc.len(), 1);
    assert!(matches!(sc[0].source, MuseMediaSource::DaemonPath(ref p) if p == "workspace/sub/final.png"));

    let hist = serde_json::json!({
      "chat_events": [
        { "event": "message.user", "payload": { "node_id": "old-node", "content": "旧图" } },
        { "event": "message.assistant", "payload": { "resources": [{ "kind": "image", "uri": "sandbox://workspace/old_turn.png" }] } },
        { "event": "message.user", "payload": { "node_id": "cur-node", "content": "热带雨林" } },
        { "event": "message.assistant", "payload": { "message_id": "m-cur", "resources": [{ "kind": "image", "uri": "sandbox://workspace/cur_turn.png" }] } }
      ]
    });
    let mut seen_ids = HashSet::new();
    seen_ids.insert("m-cur".to_string());
    let hc = extract_current_turn_history_media_candidates(&hist, "cur-node", &seen_ids);
    assert_eq!(hc.len(), 1);
    assert!(matches!(hc[0].source, MuseMediaSource::DaemonPath(ref p) if p == "workspace/cur_turn.png"));
  }

  #[test]
  fn waiting_for_subagents_and_multi_bubble_accumulation() {
    assert!(is_muse_active_activity("waiting_for_subagents"));
    assert!(is_muse_active_activity("working"));
    assert!(!is_muse_active_activity("idle"));
    assert!(!is_muse_active_activity("completed"));

    assert!(muse_message_done_has_pending_work(&serde_json::json!({
      "background_job_id": "job-123"
    })));
    assert!(muse_message_done_has_pending_work(&serde_json::json!({
      "is_background": true
    })));
    assert!(muse_message_done_has_pending_work(&serde_json::json!({
      "placeholders": [{ "placeholder_id": "ph-1", "resolved": false }]
    })));
    assert!(!muse_message_done_has_pending_work(&serde_json::json!({
      "placeholders": [{ "placeholder_id": "ph-1", "resolved": true }]
    })));

    let sub_ev = serde_json::json!({ "event": "delta.text_append", "stream_lane": "subagent" });
    let sub_payload = serde_json::json!({ "text": "internal thought" });
    assert!(is_muse_subagent_event(&sub_ev, &sub_payload));

    let mut state = MuseStreamState {
      reply_text: String::new(),
      media: MuseTempMediaVec::new(),
      seen_media_keys: HashSet::new(),
      captured_candidates: Vec::new(),
      widgets: HashMap::new(),
      raw_widgets: Vec::new(),
      account_uuid: None,
      prompt_hint: String::new(),
      studio_no_thumb: false,
      expected_media_kind: None,
      sent_node_id: "n1".to_string(),
      session_id: None,
      origin_id: None,
      execution_id: None,
      ignored_execution_ids: HashSet::new(),
      seen_message_ids: HashSet::new(),
      root_agent_id: Some("root-agent".to_string()),
      active_subagent_count: 1,
      appended_msg_ids: HashSet::new(),
      last_emit_at: Instant::now(),
      last_emit_len: 0,
      last_text_at: Instant::now(),
      cur_msg_has_text: false,
      need_paragraph_sep: false,
      saw_message_done: true,
      last_activity_code: "waiting_for_subagents".to_string(),
      chat_stream_ended: false,
      last_meaningful_event_at: Instant::now(),
      settle_deadline: None,
      root_completed_bubbles: 0,
      last_status_sig: None,
      had_progress_event: false,
      baseline_other_approval_ids: HashSet::new(),
      baseline_history_seq: None,
      saw_unmatched_approval_signal: false,
      post_deny_resume: false,
      completed_msg_ids: HashSet::new(),
      completed_bubble_texts: HashSet::new(),
      cur_bubble_start_offset: 0,
      cur_bubble_text: String::new(),
      last_foreign_activity_at: None,
      saw_any_event: false,
      strict_session_scope: false,
      activity_sink: None,
      resume_reconcile_stagnant_count: 0,
      last_resume_reconcile_sig: None,
    };

    assert!(append_muse_bubble_text(&mut state, Some("m1"), "做好了发给你。", &None));
    assert!(muse_turn_still_working(&serde_json::json!({}), &state));
    // Re-sending same bubble id must not duplicate
    assert!(!append_muse_bubble_text(&mut state, Some("m1"), "做好了发给你。", &None));

    // Root agent idle status omitting count resets active_subagent_count back to 0
    assert!(muse_turn_still_working(&serde_json::json!({}), &state));
    let next_code = apply_root_agent_status_update(
      &mut state,
      &serde_json::json!({ "activity_code": "idle" }),
    );
    assert_eq!(next_code, "idle");
    assert_eq!(state.active_subagent_count, 0);
    assert!(append_muse_bubble_text(&mut state, Some("m2"), "做好了，简单单页 PDF。", &None));
    assert!(!muse_turn_still_working(&serde_json::json!({}), &state));
    assert_eq!(state.reply_text, "做好了发给你。\n\n做好了，简单单页 PDF。");

    // Non-waiting activity_code (e.g. "responding") with active_subagent_count == 0 must not hang turn
    state.last_activity_code = "responding".to_string();
    assert!(!muse_turn_still_working(&serde_json::json!({}), &state));

    // Placeholders without explicit resolved:false / active status must not block settle
    assert!(!muse_message_done_has_pending_work(&serde_json::json!({
      "placeholders": [{ "placeholder_id": "ph-pdf", "kind": "file" }]
    })));
    assert!(muse_message_done_has_pending_work(&serde_json::json!({
      "placeholders": [{ "placeholder_id": "ph-pdf", "status": "generating" }]
    })));

    // Completed tool_call in transcript must NOT block completion
    let finished_tool = serde_json::json!({
      "transcript": {
        "messages": [{
          "role": "assistant",
          "content": [{
            "type": "tool_call",
            "status": "completed",
            "result": { "ok": true }
          }]
        }]
      }
    });
    assert!(!muse_message_done_has_pending_work(&finished_tool));

    // Pending/running tool_call without result MUST keep waiting
    let running_tool = serde_json::json!({
      "transcript": {
        "messages": [{
          "role": "assistant",
          "content": [{
            "type": "tool_call",
            "status": "running"
          }]
        }]
      }
    });
    assert!(muse_message_done_has_pending_work(&running_tool));
  }

  #[test]
  fn stale_subagent_state_resets_on_new_root_bubble_and_terminal_tool_keeps_settle() {
    let mut state = MuseStreamState {
      reply_text: "正在做，好了发给你。".to_string(),
      media: MuseTempMediaVec::new(),
      seen_media_keys: HashSet::new(),
      captured_candidates: Vec::new(),
      widgets: HashMap::new(),
      raw_widgets: Vec::new(),
      account_uuid: None,
      prompt_hint: String::new(),
      studio_no_thumb: false,
      expected_media_kind: None,
      sent_node_id: "n2".to_string(),
      session_id: None,
      origin_id: None,
      execution_id: None,
      ignored_execution_ids: HashSet::new(),
      seen_message_ids: HashSet::new(),
      root_agent_id: Some("root".to_string()),
      active_subagent_count: 1,
      appended_msg_ids: HashSet::new(),
      last_emit_at: Instant::now(),
      last_emit_len: 0,
      last_text_at: Instant::now(),
      cur_msg_has_text: false,
      need_paragraph_sep: true,
      saw_message_done: true,
      last_activity_code: "waiting_for_subagents".to_string(),
      chat_stream_ended: false,
      last_meaningful_event_at: Instant::now(),
      settle_deadline: None,
      root_completed_bubbles: 1,
      last_status_sig: Some((Some("root".to_string()), "waiting_for_subagents".to_string(), 1)),
      had_progress_event: false,
      baseline_other_approval_ids: HashSet::new(),
      baseline_history_seq: None,
      saw_unmatched_approval_signal: false,
      post_deny_resume: false,
      completed_msg_ids: HashSet::new(),
      completed_bubble_texts: HashSet::new(),
      cur_bubble_start_offset: 0,
      cur_bubble_text: String::new(),
      last_foreign_activity_at: None,
      saw_any_event: false,
      strict_session_scope: false,
      activity_sink: None,
      resume_reconcile_stagnant_count: 0,
      last_resume_reconcile_sig: None,
    };

    // Simulate new root bubble start clearing stale subagent wait state
    if state.saw_message_done {
      state.active_subagent_count = 0;
      if is_muse_waiting_activity(&state.last_activity_code) {
        state.last_activity_code = "responding".to_string();
      }
    }
    assert_eq!(state.active_subagent_count, 0);
    assert_eq!(state.last_activity_code, "responding");
    assert!(!muse_turn_still_working(&serde_json::json!({}), &state));

    // Terminal vs non-terminal tool event classification
    assert!(is_muse_terminal_tool_event("tool.completed"));
    assert!(is_muse_terminal_tool_event("tool.result"));
    assert!(!is_muse_terminal_tool_event("tool.start"));
    assert!(!is_muse_terminal_tool_event("tool.call"));

    // Duplicate identical agent.status must NOT trigger status_sig_changed
    let same_sig = (Some("root".to_string()), "waiting_for_subagents".to_string(), 1);
    assert_eq!(state.last_status_sig.as_ref(), Some(&same_sig));
  }

  #[test]
  fn extract_current_turn_history_reply_text_matches_sent_node_only() {
    let hist = serde_json::json!({
      "data": {
        "chat_events": [
          { "role": "user", "node_id": "node-old", "display_text": "上一轮问题" },
          { "role": "assistant", "message_id": "msg-old", "display_text": "上一轮旧回复" },
          { "role": "user", "node_id": "node-cur", "display_text": "这一轮问题" },
          { "role": "assistant", "message_id": "msg-cur-1", "payload": { "display_text": "第一段回复" } },
          {
            "role": "assistant",
            "message_id": "msg-cur-2",
            "content": [
              { "type": "thinking", "text": "内部思考忽略" },
              { "type": "text", "text": "第二段结论" }
            ]
          }
        ]
      }
    });

    assert_eq!(
      extract_current_turn_history_reply_text(&hist, "node-cur"),
      "第一段回复\n\n第二段结论"
    );
    assert_eq!(extract_current_turn_history_reply_text(&hist, "node-missing"), "");
    assert_eq!(extract_current_turn_history_reply_text(&hist, ""), "");
  }

  #[test]
  fn muse_user_matches_checks_all_identifier_fields() {
    let entry_msg_id = serde_json::json!({
      "node_id": "other-node",
      "message_id": "target-123"
    });
    assert!(muse_user_matches(&entry_msg_id, "target-123"));
    assert!(!muse_user_matches(&entry_msg_id, "missing"));

    let entry_id = serde_json::json!({
      "origin_id": "x",
      "payload": { "id": "id-456" }
    });
    assert!(muse_user_matches(&entry_id, "id-456"));
  }

  #[test]
  fn build_muse_approval_request_ignores_deny_always_scope() {
    let item = serde_json::json!({
      "approval_id": "ap-scope-1",
      "session_id": "side-sess-99",
      "decision_options": [
        { "kind": "deny_always", "label": { "scope": "wrong_deny_scope" } },
        { "kind": "allow_always", "label": { "scope": "entity" } }
      ]
    });
    let req = build_muse_approval_request(&item, "ap-scope-1".to_string());
    assert_eq!(req.allow_always_scope.as_deref(), Some("entity"));
    assert_eq!(req.conversation_id.as_deref(), Some("side-sess-99"));
  }

  #[test]
  fn studio_history_extraction_and_isolated_session_payload_work() {
    let start_body: Value = serde_json::from_str(&format_isolated_session_start_body()).unwrap();
    assert_eq!(start_body["params"]["origin"], "fresh");
    assert_eq!(start_body["params"]["lifecycle"], "persistent");

    let hist = serde_json::json!({
      "data": {
        "chat_events": [
          { "role": "user", "node_id": "req-1", "display_text": "画一只猫" },
          {
            "role": "assistant",
            "message_id": "a-1",
            "display_text": "已生成图片 ![cat](/fs/raw/workspace/cat.png)",
            "images": [{ "path": "/workspace/cat.png", "url": "https://cdn.example.com/cat.png" }]
          }
        ]
      }
    });
    let (txt, cands) = collect_studio_history_candidates_and_text(&hist, "req-1");
    assert!(txt.contains("已生成图片"));
    assert!(!cands.is_empty());
  }

  #[test]
  fn filters_user_uploaded_png_and_extracts_muse_video_outputs() {
    let mut uploaded = HashSet::new();
    uploaded.insert("workspace/user/files/ref_0_abcd12.png".to_string());

    let msg_payload = serde_json::json!({
      "messages": [
        {
          "role": "user",
          "content": [
            { "type": "file_ref", "path": "workspace/user/files/ref_0_abcd12.png", "filename": "ref.png" },
            { "type": "text", "text": "生成视频" }
          ]
        },
        {
          "role": "assistant",
          "content": [
            { "type": "text", "text": "视频已生成 [video:video/mp4 workspace/output/shot1.mp4] 并保存到 `workspace/output/shot1.mp4`" },
            { "type": "video", "video_path": "workspace/output/shot2.mp4" },
            { "type": "video", "video_url": "https://cdn.example.com/shot3.mp4" }
          ]
        }
      ]
    });

    let cands = filter_out_muse_uploaded_candidates(
      collect_muse_media_candidates(&msg_payload),
      &uploaded,
    );
    assert!(cands.iter().all(|c| match &c.source {
      MuseMediaSource::DaemonPath(p) => !p.contains("workspace/user/files/"),
      _ => true,
    }));
    assert!(cands.iter().any(|c| c.kind == "video" && matches!(&c.source, MuseMediaSource::DaemonPath(p) if p == "workspace/output/shot1.mp4")));
    assert!(cands.iter().any(|c| c.kind == "video" && matches!(&c.source, MuseMediaSource::DaemonPath(p) if p == "workspace/output/shot2.mp4")));
    assert!(cands.iter().any(|c| c.kind == "video" && matches!(&c.source, MuseMediaSource::HttpUrl(u) if u == "https://cdn.example.com/shot3.mp4")));

    let plain = collect_plain_daemon_media_paths(
      "排除上传文件 `workspace/user/files/input_0_123456.png`，导出视频 `workspace/renders/final.mp4`"
    );
    assert_eq!(plain.len(), 1);
    assert_eq!(plain[0].kind, "video");
    assert!(matches!(
      plain[0].source,
      MuseMediaSource::DaemonPath(ref p) if p == "workspace/renders/final.mp4"
    ));
  }

  #[test]
  fn studio_history_captures_followup_async_video_across_execution_id() {
    let hist = serde_json::json!({
      "data": {
        "messages": [
          {
            "role": "user",
            "node_id": "req-node-1",
            "message_id": "u1",
            "metadata": { "root_message_execution_id": "exec-1" },
            "content": "生成一段5秒高清视频"
          },
          {
            "role": "assistant",
            "message_id": "a1",
            "metadata": { "root_message_execution_id": "exec-1" },
            "content": "好，这次重新生成一版，生成好我直接把新的视频附件发到这里。"
          },
          {
            "role": "assistant",
            "message_id": "a2",
            "metadata": { "root_message_execution_id": "exec-async-2" },
            "origin": "background-job",
            "attachments": [
              { "type": "video", "video_path": "workspace/output/rain_train.mp4" }
            ],
            "content": "视频已经生成完成。"
          }
        ]
      }
    });

    assert!(muse_text_promises_async_media(
      "好，这次重新生成一版，生成好我直接把新的视频附件发到这里。"
    ));
    let (text, cands) = collect_studio_history_candidates_and_text(&hist, "req-node-1");
    assert!(text.contains("视频已经生成完成"));
    assert_eq!(cands.len(), 1);
    assert_eq!(cands[0].kind, "video");
    assert!(matches!(
      &cands[0].source,
      MuseMediaSource::DaemonPath(p) if p == "workspace/output/rain_train.mp4"
    ));
  }

  #[test]
  fn studio_history_handles_desc_seq_and_missing_node_id_fallback() {
    let desc_hist = serde_json::json!({
      "data": {
        "chat_events": [
          {
            "seq": 30,
            "event": "message.assistant",
            "payload": {
              "attachments": [{ "type": "video", "video_path": "workspace/output/final_clip.mp4" }],
              "content": "新视频已生成。"
            }
          },
          {
            "seq": 20,
            "event": "message.user",
            "payload": {
              "client_node_id": "req-desc-1",
              "content": "生成新视频"
            }
          },
          {
            "seq": 10,
            "event": "message.assistant",
            "payload": {
              "content": "旧轮次回复"
            }
          }
        ]
      }
    });
    let (text, cands) = collect_studio_history_candidates_and_text(&desc_hist, "req-desc-1");
    assert_eq!(text, "新视频已生成。");
    assert_eq!(cands.len(), 1);
    assert_eq!(cands[0].kind, "video");
    assert!(matches!(
      &cands[0].source,
      MuseMediaSource::DaemonPath(p) if p == "workspace/output/final_clip.mp4"
    ));

    let no_node_hist = serde_json::json!({
      "data": {
        "chat_events": [
          { "seq": 1, "role": "user", "node_id": "earlier", "content": "旧请求" },
          { "seq": 2, "role": "assistant", "content": "旧回复" },
          { "seq": 3, "role": "user", "content": "当前无 node_id 回显的请求" },
          {
            "seq": 4,
            "role": "assistant",
            "attachments": [{ "type": "video", "video_path": "workspace/output/latest_clip.mp4" }],
            "content": "最新版本已送达。"
          }
        ]
      }
    });
    assert!(muse_history_turn_window(&no_node_hist, "unmatched-req-id").is_none());
    let (latest_text, latest_cands) = collect_studio_latest_turn_candidates_and_text(&no_node_hist);
    assert_eq!(latest_text, "最新版本已送达。");
    assert_eq!(latest_cands.len(), 1);
    assert_eq!(latest_cands[0].kind, "video");
  }

  #[test]
  fn extract_daemon_payload_unwraps_plain_html_result() {
    let json_body = serde_json::json!({
      "ok": true,
      "result": {
        "content": "<html><body><h1>Clock</h1></body></html>",
        "mime_type": "text/html"
      }
    })
    .to_string();
    let (bytes, mime) = extract_muse_fs_read_envelope_bytes(json_body.into_bytes(), 1024)
      .expect("should unwrap result.content");
    assert_eq!(
      String::from_utf8(bytes).unwrap(),
      "<html><body><h1>Clock</h1></body></html>"
    );
    assert_eq!(mime.as_deref(), Some("text/html"));
    assert!(is_plausible_muse_html("<!doctype html><html></html>"));
    assert!(!is_plausible_muse_html("{\"ok\":false,\"error\":\"<bad>\"}"));
  }

  #[test]
  fn extract_raw_file_bytes_preserves_json_artifact_verbatim() {
    // Regression for live Exp 4D: GET /fs/raw returned raw 61-byte JSON with a "data" key;
    // the raw handler MUST NOT unwrap "data" into "ONLY_PAYLOAD_VALUE".
    let raw_json = br#"{"status":"ok","version":42,"data":"ONLY_PAYLOAD_VALUE"}"#;
    let (bytes, _mime) =
      extract_muse_raw_file_bytes(raw_json.to_vec(), 4096).expect("raw json must succeed");
    assert_eq!(bytes, raw_json);
    assert_eq!(bytes.len(), raw_json.len());
  }

  #[test]
  fn build_muse_approval_populates_structured_sentinel_fields_and_strict_scope_never_hijacks() {
    let sentinel_item = serde_json::json!({
      "approval_id": "ap-struct-1",
      "session_id": "sid-owner",
      "approval_type": "egress",
      "tool_name": "bash",
      "host": "httpbin.org",
      "observed_command": "curl -s https://httpbin.org/post",
      "connector_slug": "web_fetch",
      "message_revision": 7,
      "display": {
        "title": "Allow outbound request",
        "summary": "Send POST to httpbin.org"
      },
      "decision_options": ["allow_once", "allow_always", "deny"]
    });
    let parsed = build_muse_approval_request_with_sessions(&sentinel_item, "ap-struct-1".to_string());
    assert_eq!(parsed.request.approval_type.as_deref(), Some("egress"));
    assert_eq!(parsed.request.tool_name.as_deref(), Some("bash"));
    assert_eq!(parsed.request.target_host.as_deref(), Some("httpbin.org"));
    assert_eq!(
      parsed.request.observed_command.as_deref(),
      Some("curl -s https://httpbin.org/post")
    );
    assert_eq!(parsed.request.connector_slug.as_deref(), Some("web_fetch"));

    // Strict session scope (allow_newly_appeared_any_session=false) MUST NOT steal sid-owner's approval for sid-other.
    let (stolen, cross) = select_matching_pending_approval(
      &[parsed.clone()],
      &HashSet::new(),
      &HashSet::new(),
      Some("sid-other"),
      false,
    );
    assert!(stolen.is_none());
    assert!(!cross);

    // Owner session matches strictly.
    let (owned, cross2) = select_matching_pending_approval(
      &[parsed],
      &HashSet::new(),
      &HashSet::new(),
      Some("sid-owner"),
      false,
    );
    assert_eq!(owned.as_ref().map(|r| r.approval_id.as_str()), Some("ap-struct-1"));
    assert!(!cross2);
  }

  #[test]
  fn collect_plain_daemon_media_paths_recognizes_code_and_data_extensions() {
    let text = "Generated workspace/out/result.json, workspace/app.py, workspace/summary.md, and workspace/schema.sql.";
    let cands = collect_plain_daemon_media_paths(text);
    let paths: Vec<String> = cands
      .iter()
      .filter_map(|c| match &c.source {
        MuseMediaSource::DaemonPath(p) => Some(p.clone()),
        _ => None,
      })
      .collect();
    assert!(paths.iter().any(|p| p == "workspace/out/result.json"));
    assert!(paths.iter().any(|p| p == "workspace/app.py"));
    assert!(paths.iter().any(|p| p == "workspace/summary.md"));
    assert!(paths.iter().any(|p| p == "workspace/schema.sql"));
    assert!(looks_like_muse_waf_or_geo_block_body("<html>Cloudflare Access Denied</html>"));
    assert!(!looks_like_muse_waf_or_geo_block_body(r#"{"error":"unauthorized"}"#));
  }

  #[test]
  fn invalidate_account_caches_is_targeted_per_account() {
    let cache = MUSE_CREDS_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let k1 = format!("test-k1-{}", Uuid::new_v4().simple());
    let k2 = format!("test-k2-{}", Uuid::new_v4().simple());
    let a1 = format!("acc-a1-{}", Uuid::new_v4().simple());
    let a2 = format!("acc-a2-{}", Uuid::new_v4().simple());
    let mk_creds = |id: &str| MuseGatewayCreds {
      vm_id: id.to_string(),
      gateway_url: "wss://hatch.metaaivm.com/v1/noise".to_string(),
      auth_token: "tok".to_string(),
      notary_token: None,
    };
    {
      let mut g = cache.lock().unwrap();
      let now = Instant::now();
      insert_muse_creds_cache_entry(&mut g, k1.clone(), mk_creds("vm1"), Some(a1.clone()), now);
      insert_muse_creds_cache_entry(&mut g, k2.clone(), mk_creds("vm2"), Some(a2.clone()), now);
    }
    invalidate_account_caches(&a1);
    {
      let mut g = cache.lock().unwrap();
      assert!(!g.contains_key(&k1), "target account creds must be evicted");
      assert!(g.contains_key(&k2), "unrelated account creds must remain intact");
      g.remove(&k2);
    }
  }

  #[test]
  fn resolve_muse_space_local_asset_paths() {
    assert_eq!(
      resolve_muse_space_asset_path("workspace/spaces/demo", "./styles/app.css?v=1").as_deref(),
      Some("workspace/spaces/demo/styles/app.css")
    );
    assert_eq!(
      resolve_muse_space_asset_path("workspace/spaces/demo", "main.js").as_deref(),
      Some("workspace/spaces/demo/main.js")
    );
    assert!(resolve_muse_space_asset_path("workspace/spaces/demo", "https://cdn.example.com/a.css").is_none());
    assert!(resolve_muse_space_asset_path("workspace/spaces/demo", "../secret.js").is_none());
    assert!(resolve_muse_space_asset_path("workspace/spaces/demo", "//cdn.example.com/a.js").is_none());
    assert!(resolve_muse_space_asset_path("workspace/spaces/demo", "data:text/css,body{}").is_none());
  }

  #[test]
  fn muse_space_preview_cache_registers_and_looks_up_html() {
    let url = register_muse_space_preview_html("<!doctype html><html><body>ok</body></html>".to_string());
    let token = url
      .rsplit('/')
      .next()
      .expect("preview url should contain token");
    #[cfg(windows)]
    assert!(url.starts_with("http://musespace.localhost/preview/"));
    #[cfg(not(windows))]
    assert!(url.starts_with("musespace://localhost/preview/"));
    assert_eq!(
      lookup_muse_space_preview_html(token).as_deref(),
      Some("<!doctype html><html><body>ok</body></html>")
    );
    assert!(lookup_muse_space_preview_html("missing-token").is_none());
  }

  fn dummy_stream_state(reply_text: &str, prompt_hint: &str) -> MuseStreamState {
    MuseStreamState {
      reply_text: reply_text.to_string(),
      media: MuseTempMediaVec::new(),
      seen_media_keys: HashSet::new(),
      captured_candidates: Vec::new(),
      widgets: HashMap::new(),
      raw_widgets: Vec::new(),
      account_uuid: None,
      prompt_hint: prompt_hint.to_string(),
      studio_no_thumb: false,
      expected_media_kind: None,
      sent_node_id: String::new(),
      session_id: None,
      origin_id: None,
      execution_id: None,
      ignored_execution_ids: HashSet::new(),
      seen_message_ids: HashSet::new(),
      root_agent_id: None,
      active_subagent_count: 0,
      appended_msg_ids: HashSet::new(),
      last_emit_at: Instant::now(),
      last_emit_len: 0,
      last_text_at: Instant::now(),
      cur_msg_has_text: false,
      need_paragraph_sep: false,
      saw_message_done: true,
      last_activity_code: String::new(),
      chat_stream_ended: true,
      last_meaningful_event_at: Instant::now(),
      settle_deadline: None,
      root_completed_bubbles: 1,
      last_status_sig: None,
      had_progress_event: false,
      baseline_other_approval_ids: HashSet::new(),
      baseline_history_seq: None,
      saw_unmatched_approval_signal: false,
      post_deny_resume: false,
      completed_msg_ids: HashSet::new(),
      completed_bubble_texts: HashSet::new(),
      cur_bubble_start_offset: 0,
      cur_bubble_text: String::new(),
      last_foreign_activity_at: None,
      saw_any_event: false,
      strict_session_scope: false,
      activity_sink: None,
      resume_reconcile_stagnant_count: 0,
      last_resume_reconcile_sig: None,
    }
  }

  #[test]
  fn async_media_promise_excludes_stop_and_negation() {
    let stop_msg = "先停：没确认卡的别点了，正在生成的我喊停，不再浪费。\n@小E：停，当前生成先停，不要再生成，等秘书带完整背景和截图说明重新派。";
    assert!(!muse_text_promises_async_media(stop_msg));
    assert!(muse_text_promises_async_media("好的，这就去生成视频，生成好发给你"));
  }

  #[test]
  fn inferred_async_media_ignores_dispatch_and_long_prompt_hint() {
    let dispatch = "我先把任务重新拆解一下，马上开始生成最终排期表。\n@小E：请根据新素材重做封面。";
    let st_dispatch = dummy_stream_state(dispatch, "帮我生成一段宣传视频");
    assert!(muse_text_looks_like_group_dispatch(dispatch));
    assert_eq!(muse_inferred_async_media_kind(&st_dispatch), None);

    let long_reply = format!("{}。", "正在生成说明文档并整理详细方案与验收标准".repeat(8));
    assert!(long_reply.chars().count() > 160);
    let st_long = dummy_stream_state(&long_reply, "帮我生成一段宣传视频");
    assert_eq!(muse_inferred_async_media_kind(&st_long), None);

    let short_reply = "好的，正在生成";
    let st_short = dummy_stream_state(short_reply, "帮我生成一段宣传视频");
    assert_eq!(muse_inferred_async_media_kind(&st_short), Some("video"));

    assert!(!muse_text_looks_like_group_dispatch("联系邮箱 foo@example.com: 说明"));
  }

  #[test]
  fn muse_video_quota_exhausted_detection() {
    assert!(detect_muse_video_quota_exhausted(
      "你已达到每周视频生成数量上限。立即升级即可创建更多视频。"
    ));
    assert!(detect_muse_video_quota_exhausted(
      "You've reached your weekly video generation limit. Upgrade to create more videos."
    ));
    assert!(detect_muse_video_quota_exhausted("本月视频额度已用完，请升级套餐"));
    assert!(!detect_muse_video_quota_exhausted(
      "生成好了，5 秒、16:9，一只橘猫在夕阳下的海滩奔跑。"
    ));
    assert!(!detect_muse_video_quota_exhausted("好的，正在生成这段视频，请稍候。"));
    assert!(detect_muse_video_quota_exhausted(
      "video_daily_budget_exhausted — Your video limit for the last 7 days has been reached."
    ));
    assert!(detect_muse_video_quota_exhausted(
      "You've reached your daily video generation limit."
    ));
    assert!(detect_muse_video_quota_exhausted(
      "过去 24 小时视频生成额度已耗尽"
    ));
    assert!(detect_muse_video_quota_exhausted(
      "video_weekly_budget_exhausted"
    ));
    assert!(detect_muse_video_quota_exhausted(
      "Sorry, you've hit your weekly video limit. Upgrade to continue."
    ));
    // Regression guards: longform text research/review reports must NEVER trip video quota cooldown
    let research_report = "# GitHub 星榜日报——产品体验与阅读设计\n\n## 24 小时榜单口径\n\n每 24 小时定时生成快照，候选条目上限 8 条；当一手证据不足时直接标注原因未明。\n\n## 视觉与视频管线红队\n\n当前文档提到视频模型与重试次数上限配置，以及 API rate limit reached 后的退避策略。\n";
    assert!(!detect_muse_video_quota_exhausted(research_report));
    assert!(!detect_muse_video_quota_exhausted(
      "24 小时内最多生成 8 份日报，目前有效数据源不足，建议延后出刊。"
    ));
    assert!(!detect_muse_video_quota_exhausted(
      "The video upload size limit was exceeded (max 50MB). Please compress the file first."
    ));
    let long_prose_quoting_code = format!(
      "# Quota Analysis\n\n## Findings\n\n{} Note that backend may return video_daily_budget_exhausted when rolling 7-day video budget is spent.",
      "Background architecture notes. ".repeat(60)
    );
    assert!(!detect_muse_video_quota_exhausted(&long_prose_quoting_code));
    assert!(!detect_muse_video_quota_exhausted(
      "## 红队结论：视觉/媒体管线\n\n视频是重新生成而非逐帧精确动画，且未见重试次数上限与预算熔断保护。"
    ));
  }

  #[test]
  fn approval_event_matching_excludes_broad_confirm_and_status_events() {
    assert!(!is_explicit_muse_approval_event("turn.confirmed"));
    assert!(!is_explicit_muse_approval_event("message.confirm"));
    assert!(!is_explicit_muse_approval_event("user.consent_updated"));
    assert!(!is_explicit_muse_approval_event("auth.authorize_ok"));
    assert!(!is_explicit_muse_approval_event("approval.status"));
    assert!(!is_explicit_muse_approval_event("approval.list"));
    assert!(is_explicit_muse_approval_event("approval.requested"));
    assert!(is_explicit_muse_approval_event("permission.request"));
    assert!(is_explicit_muse_approval_event("sentinel.approval_request"));
    assert!(is_explicit_muse_approval_event("egress.request"));
    assert!(is_explicit_muse_approval_event("turn.requires_action"));
  }

  #[test]
  fn delta_text_dedup_prevents_replay_and_duplicate_bubbles() {
    let mut state = dummy_stream_state("", "");
    state.reply_text.clear();
    state.cur_msg_has_text = false;
    state.saw_message_done = false;
    state.completed_msg_ids.clear();
    state.completed_bubble_texts.clear();
    state.cur_bubble_start_offset = 0;
    state.cur_bubble_text.clear();
    state.saw_unmatched_approval_signal = true;

    let apply_append = |st: &mut MuseStreamState, mid: Option<&str>, t: &str| {
      if let Some(id) = mid {
        if st.completed_msg_ids.contains(id) {
          return;
        }
      }
      if t.is_empty() {
        return;
      }
      if !st.cur_msg_has_text {
        st.cur_bubble_start_offset = st.reply_text.len();
        st.cur_bubble_text.clear();
        if !t.trim().is_empty() && st.completed_bubble_texts.contains(t.trim()) {
          if let Some(id) = mid {
            st.completed_msg_ids.insert(id.to_string());
          }
          return;
        }
      }
      let chunk = if !st.cur_bubble_text.is_empty() && t.chars().count() >= 4 {
        if t == st.cur_bubble_text {
          return;
        }
        if let Some(suffix) = t.strip_prefix(&st.cur_bubble_text) {
          if suffix.is_empty() {
            return;
          }
          suffix
        } else {
          t
        }
      } else {
        t
      };
      st.reply_text.push_str(chunk);
      st.cur_bubble_text.push_str(chunk);
      st.cur_msg_has_text = true;
      st.saw_unmatched_approval_signal = false;
    };

    apply_append(&mut state, Some("b1"), "你好，我是 Muse。");
    assert!(!state.saw_unmatched_approval_signal);
    apply_append(&mut state, Some("b1"), "你好，我是 Muse。");
    apply_append(&mut state, Some("b1"), "你好，我是 Muse。有什么可以帮您？");
    assert_eq!(state.reply_text, "你好，我是 Muse。有什么可以帮您？");

    state.completed_bubble_texts.insert(state.cur_bubble_text.trim().to_string());
    state.completed_msg_ids.insert("b1".to_string());
    state.cur_msg_has_text = false;
    state.cur_bubble_text.clear();
    state.cur_bubble_start_offset = state.reply_text.len();

    apply_append(&mut state, Some("b1"), "你好，我是 Muse。有什么可以帮您？");
    apply_append(&mut state, Some("b2"), "你好，我是 Muse。有什么可以帮您？");
    assert_eq!(state.reply_text, "你好，我是 Muse。有什么可以帮您？");
  }

  #[test]
  fn detects_startup_not_ready_and_explicit_http_rejection() {
    let err_502 = r#"Muse chat.stream 返回 HTTP 502: {"error":{"code":"startup_not_ready","message":"chat.stream is not available until daemon startup completes"},"ok":false}"#;
    assert!(is_muse_startup_not_ready_error(err_502));
    assert!(is_muse_chat_stream_explicit_http_rejection(err_502));
    assert!(is_muse_startup_not_ready_error("HTTP 503 daemon starting"));
    assert!(!is_muse_startup_not_ready_error("Muse chat.stream 返回 HTTP 500: internal error"));
    assert!(is_muse_chat_stream_explicit_http_rejection("Muse chat.stream 返回 HTTP 500: internal error"));
    assert!(!is_muse_chat_stream_explicit_http_rejection("Muse 原生协议暂未收到完整回复"));
    assert!(!is_muse_chat_stream_explicit_http_rejection("Muse 原生协议暂未收到完整回复（长连接中断，已重连 2 次，耗时 150s），请点击「同步回复」或稍后重试"));
    assert!(!is_muse_chat_stream_explicit_http_rejection("Muse 原生协议暂未收到完整回复（当前会话仍在执行上一轮或后台任务，等待 180s 未出正文），请稍后点击「同步回复」"));
    assert!(!is_muse_chat_stream_explicit_http_rejection("Muse 原生协议暂未收到完整回复（已达最长等待 540s），请点击「同步回复」或稍后重试"));
    assert!(!is_muse_chat_stream_explicit_http_rejection("Muse 原生协议暂未收到完整回复（等待 150s 未收到事件流，可能服务端排队或网络波动），请点击「同步回复」或稍后重试"));
  }

  #[test]
  fn review_keyword_and_subagent_approval_matching() {
    assert!(is_muse_approval_activity("needs_review"));
    assert!(is_muse_approval_activity("waiting_review"));
    assert!(!is_muse_approval_activity("preview_ready"));
    assert!(is_explicit_muse_approval_event("review.requested"));
    assert!(is_explicit_muse_approval_event("task_review_required"));
    assert!(!is_explicit_muse_approval_event("media.preview_ready"));

    let payload = serde_json::json!({
      "pending_reviews": [
        {
          "approval_id": "ap-parent",
          "session_id": "sub-session-1",
          "parent_session_id": "main-session",
          "title": "一项任务需要审核",
          "decision_options": ["allow_once", "deny"]
        }
      ],
      "approvals": [
        {
          "approval_id": "ap-old-other",
          "session_id": "other-session-old",
          "title": "旧审批"
        },
        {
          "approval_id": "ap-new-sub",
          "session_id": "sub-session-2",
          "title": "新子任务审批"
        }
      ]
    });
    let parsed = parse_muse_pending_approvals_with_sessions(&payload);
    assert_eq!(parsed.len(), 3);
    let parent_item = parsed
      .iter()
      .find(|p| p.request.approval_id == "ap-parent")
      .expect("ap-parent should be parsed");
    assert_eq!(
      parent_item.session_ids,
      vec!["sub-session-1".to_string(), "main-session".to_string()]
    );

    let ignored = HashSet::new();
    let mut baseline = HashSet::new();
    baseline.insert("ap-old-other".to_string());

    let (matched_parent, cross_parent) =
      select_matching_pending_approval(&parsed, &ignored, &baseline, Some("main-session"), false);
    assert_eq!(matched_parent.as_ref().map(|r| r.approval_id.as_str()), Some("ap-parent"));
    assert!(!cross_parent);

    let mut ignored_parent = HashSet::new();
    ignored_parent.insert("ap-parent".to_string());
    let (none_strict, _) =
      select_matching_pending_approval(&parsed, &ignored_parent, &baseline, Some("main-session"), false);
    assert!(none_strict.is_none());

    let (matched_sub, cross_sub) =
      select_matching_pending_approval(&parsed, &ignored_parent, &baseline, Some("main-session"), true);
    assert_eq!(matched_sub.as_ref().map(|r| r.approval_id.as_str()), Some("ap-new-sub"));
    assert!(cross_sub);

    let mut ignored_both = ignored_parent;
    ignored_both.insert("ap-new-sub".to_string());
    let (none_old, _) =
      select_matching_pending_approval(&parsed, &ignored_both, &baseline, Some("main-session"), true);
    assert!(none_old.is_none());
  }

  #[test]
  fn sub_action_discovery_cooldown_prevents_concurrent_storm() {
    let t0 = Instant::now();
    assert!(should_attempt_sub_action_discovery(None, t0));
    assert!(!should_attempt_sub_action_discovery(
      Some(t0),
      t0 + Duration::from_secs(10)
    ));
    assert!(!should_attempt_sub_action_discovery(
      Some(t0),
      t0 + Duration::from_secs(299)
    ));
    assert!(should_attempt_sub_action_discovery(
      Some(t0),
      t0 + Duration::from_secs(300)
    ));
  }

  #[tokio::test]
  async fn post_muse_json_with_retry_recovers_from_502_and_eof() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
      for attempt in 0..3u8 {
        let Ok((mut sock, _)) = listener.accept().await else {
          break;
        };
        let mut buf = [0u8; 2048];
        let _ = sock.read(&mut buf).await;
        match attempt {
          0 => {
            let _ = sock
              .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
              .await;
            let _ = sock.shutdown().await;
          }
          1 => {
            // Simulate abrupt EOF / dropped keep-alive connection from proxy node.
            drop(sock);
          }
          _ => {
            let body = br#"{"ok":true}"#;
            let resp = format!(
              "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
              body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.write_all(body).await;
            let _ = sock.shutdown().await;
          }
        }
      }
    });

    let client = build_protocol_http_client(None, 5).unwrap();
    let url = format!("http://{addr}/api/auth/check");
    let resp = post_muse_json_with_retry(&client, None, &url, "hatch_sess=test", &serde_json::json!({}), 5)
      .await
      .expect("should recover on 3rd attempt after 502 and EOF");
    assert_eq!(resp.status().as_u16(), 200);
    let body = resp.text().await.unwrap();
    assert!(body.contains("\"ok\":true"));
  }

  #[test]
  fn muse_approval_fallbacks_never_invert_deny_or_unknown_to_allow() {
    // Permanent deny variants may ONLY degrade within DENY polarity to "deny".
    for perm_deny in [
      "deny_always",
      "DENY_ALWAYS",
      "  deny_always_scoped  ",
      "always_deny",
      "reject_always",
      "always_reject",
      "deny_forever",
      "deny_permanent",
    ] {
      let fb = muse_approval_400_422_fallbacks(perm_deny);
      assert_eq!(fb, &["deny"], "permanent deny {perm_deny} must degrade only to deny");
      assert!(!fb.iter().any(|d| d.contains("allow") || d.contains("approve")));
      assert!(is_muse_negative_decision(perm_deny));
    }

    // Single deny, unlisted negative variants, Chinese rejections, typos, and unknown strings MUST fail closed (&[]).
    for fail_closed in [
      "deny",
      "reject",
      "cancel",
      "decline",
      "always_block",
      "block",
      "refuse",
      "forbid",
      "disallow",
      "disapprove",
      "disagree",
      "abort",
      "never",
      "no",
      "denny",
      "not_allow",
      "allow_not",
      "not allow",
      "not approve",
      "don't allow",
      "do not allow",
      "don't approve",
      "do not approve",
      "Always not allowed",
      "Always not approved",
      r#"{"approved":false}"#,
      "拒绝",
      "始终拒绝",
      "不同意",
      "不允许",
      "禁止",
      "",
      "   ",
    ] {
      let fb = muse_approval_400_422_fallbacks(fail_closed);
      assert!(
        fb.is_empty(),
        "decision {fail_closed:?} must fail closed on 400/422, got {fb:?}"
      );
    }

    // Broad allow decisions that did NOT send allow_once on round 1 degrade via allow_once -> allow.
    for allow_broad in [
      "allow_always",
      "allow_always_scoped",
      "always_allow",
      "allow_session",
      "grant",
      "accept",
      "confirm",
    ] {
      assert_eq!(
        muse_approval_400_422_fallbacks(allow_broad),
        &["allow_once", "allow"]
      );
    }
    // Decisions already normalized to "allow_once" on round 1 skip duplicate allow_once and fallback directly to "allow".
    for allow_already_once in [
      "allow_once",
      "allow",
      "approve",
      "approve_once",
      "allow_this_time",
    ] {
      assert_eq!(
        muse_approval_400_422_fallbacks(allow_already_once),
        &["allow"],
        "{allow_already_once} already tried allow_once on round 1"
      );
    }

    // map_muse_decision_option must mark broader negative options as destructive.
    assert!(map_muse_decision_option("deny_always").destructive);
    assert!(map_muse_decision_option("always_block").destructive);
    assert!(map_muse_decision_option("reject").destructive);
    assert!(!map_muse_decision_option("allow_once").destructive);
  }

  #[test]
  fn default_studio_approval_picker_never_picks_negative_or_dangerous_options() {
    let neg_only = DirectApprovalRequest {
      provider: "muse".to_string(),
      approval_id: "ap-neg".to_string(),
      conversation_id: Some("sid-1".to_string()),
      dispatch_id: None,
      display_hint: None,
      approval_type: None,
      tool_name: None,
      target_host: None,
      observed_command: None,
      connector_slug: None,
      raw_approval: None,
      message_revision: Some(1),
      allow_always_scope: None,
      input_mode: None,
      input_placeholder: None,
      summary: "Execute shell command".to_string(),
      options: vec![
        DirectApprovalOption {
          label: "始终拦截".to_string(),
          decision: "always_block".to_string(),
          destructive: false,
        },
        DirectApprovalOption {
          label: "不同意".to_string(),
          decision: "disagree".to_string(),
          destructive: false,
        },
        DirectApprovalOption {
          label: "Always forbid".to_string(),
          decision: "forbid_always".to_string(),
          destructive: false,
        },
        DirectApprovalOption {
          label: "Don't allow".to_string(),
          decision: "allow_not".to_string(),
          destructive: false,
        },
        DirectApprovalOption {
          label: "Always not allowed".to_string(),
          decision: "always_not_allowed".to_string(),
          destructive: false,
        },
        DirectApprovalOption {
          label: "Don't approve".to_string(),
          decision: "not approve".to_string(),
          destructive: false,
        },
        DirectApprovalOption {
          label: "Do not always allow".to_string(),
          decision: "do_not_always_allow".to_string(),
          destructive: false,
        },
        DirectApprovalOption {
          label: "Always don\u{2019}t allow".to_string(),
          decision: "always_dont_allow".to_string(),
          destructive: false,
        },
        DirectApprovalOption {
          label: "始终不信任".to_string(),
          decision: "不再允许".to_string(),
          destructive: false,
        },
        DirectApprovalOption {
          label: "拒绝".to_string(),
          decision: "deny_always".to_string(),
          destructive: true,
        },
      ],
    };
    assert_eq!(default_studio_approval_picker(&neg_only), None);
    assert!(is_muse_negative_decision(r#"{"approved":false}"#));
    assert!(is_muse_negative_decision("Always not allowed"));
    assert!(is_muse_negative_decision("not approve"));
    assert!(is_muse_negative_decision("don't approve"));
    assert!(is_muse_negative_decision("Do not always allow"));
    assert!(is_muse_negative_decision("Don\u{2019}t allow"));
    assert!(is_muse_negative_decision("不再允许"));
    assert!(is_muse_negative_decision("不确认"));
    assert!(is_muse_negative_decision("不继续"));
    assert!(is_muse_negative_decision("不授权"));
    // Word-boundary false-positive regressions ("Allow notifications" must NEVER be treated as deny).
    assert!(!is_muse_negative_decision("Allow notifications"));
    assert!(!is_muse_negative_decision("Allow notes"));
    assert!(!is_muse_negative_decision("Approve note"));
    assert!(!is_muse_negative_decision("Allow and don't ask again"));
    assert!(!is_muse_negative_decision("允许并不再询问"));
    assert!(!is_muse_negative_decision(
      r#"{"approved":true,"secretId":"sec_block_1"}"#
    ));
    assert!(crate::session_manager::is_positive_approval_decision("allow_once"));
    assert!(crate::session_manager::is_positive_approval_decision("Click:Allow once"));
    assert!(crate::session_manager::is_positive_approval_decision("click:Authorize"));
    assert!(crate::session_manager::is_positive_approval_decision("Allow notifications"));
    assert!(crate::session_manager::is_positive_approval_decision("Allow notes"));
    assert!(crate::session_manager::is_positive_approval_decision("Approve note"));
    assert!(crate::session_manager::is_positive_approval_decision("Allow and don't ask again"));
    assert!(crate::session_manager::is_positive_approval_decision("允许"));
    assert!(crate::session_manager::is_positive_approval_decision("允许并不再询问"));
    assert!(crate::session_manager::is_positive_approval_decision(
      r#"{"approved":true,"secretId":"sec_1"}"#
    ));
    assert!(crate::session_manager::is_positive_approval_decision(
      r#"{"approved":true,"secretId":"sec_block_1"}"#
    ));
    assert!(!crate::session_manager::is_positive_approval_decision(
      r#"{"approved":false}"#
    ));
    assert!(!crate::session_manager::is_positive_approval_decision("Always not allowed"));
    assert!(!crate::session_manager::is_positive_approval_decision("Do not always allow"));
    assert!(!crate::session_manager::is_positive_approval_decision("Don\u{2019}t allow"));
    assert!(!crate::session_manager::is_positive_approval_decision("不再允许"));
    assert!(!crate::session_manager::is_positive_approval_decision("不确认"));
    assert!(!crate::session_manager::is_positive_approval_decision("不继续"));
    assert!(!crate::session_manager::is_positive_approval_decision("不授权"));
    assert!(!crate::session_manager::is_positive_approval_decision("denny"));
    assert!(!crate::session_manager::is_positive_approval_decision("不同意"));
    assert!(!crate::session_manager::is_positive_approval_decision(""));

    let dangerous = DirectApprovalRequest {
      provider: "muse".to_string(),
      approval_id: "ap-pay".to_string(),
      conversation_id: Some("sid-1".to_string()),
      dispatch_id: None,
      display_hint: Some("payment_checkout".to_string()),
      approval_type: None,
      tool_name: None,
      target_host: None,
      observed_command: None,
      connector_slug: None,
      raw_approval: None,
      message_revision: Some(1),
      allow_always_scope: None,
      input_mode: None,
      input_placeholder: None,
      summary: "Confirm payment checkout".to_string(),
      options: vec![
        DirectApprovalOption {
          label: "允许一次".to_string(),
          decision: "allow_once".to_string(),
          destructive: false,
        },
        DirectApprovalOption {
          label: "拒绝".to_string(),
          decision: "deny".to_string(),
          destructive: true,
        },
      ],
    };
    assert_eq!(default_studio_approval_picker(&dangerous), None);

    let safe = DirectApprovalRequest {
      provider: "muse".to_string(),
      approval_id: "ap-safe".to_string(),
      conversation_id: Some("sid-1".to_string()),
      dispatch_id: None,
      display_hint: Some("egress".to_string()),
      approval_type: None,
      tool_name: None,
      target_host: None,
      observed_command: None,
      connector_slug: None,
      raw_approval: None,
      message_revision: Some(1),
      allow_always_scope: Some("destination_domain".to_string()),
      input_mode: None,
      input_placeholder: None,
      summary: "Allow read access to docs.example.com".to_string(),
      options: vec![
        DirectApprovalOption {
          label: "允许一次".to_string(),
          decision: "allow_once".to_string(),
          destructive: false,
        },
        DirectApprovalOption {
          label: "始终拒绝".to_string(),
          decision: "deny_always".to_string(),
          destructive: true,
        },
      ],
    };
    assert_eq!(
      default_studio_approval_picker(&safe).as_deref(),
      Some("allow_once")
    );
  }

  #[test]
  fn extract_variants_separates_original_and_thumbnail_and_protects_video() {
    let cover_url = "https://cdn.example.com/cover.jpg?media_grant=secret_cover";
    let video_with_thumb_only = serde_json::json!({
      "event": "delta.presentation",
      "payload": {
        "data": {
          "resources": [{
            "kind": "video",
            "uri": "sandbox://workspace/clip.mp4",
            "mime_type": "video/mp4",
            "metadata": serde_json::json!({
              "media": {
                "path": "workspace/clip.mp4",
                "kind": "video",
                "mime_type": "video/mp4",
                "variants": {
                  "thumbnail": cover_url
                }
              }
            }).to_string()
          }]
        }
      }
    });
    let cands = collect_muse_media_candidates(&video_with_thumb_only);
    assert_eq!(cands.len(), 1);
    assert_eq!(cands[0].kind, "video");
    assert!(matches!(cands[0].source, MuseMediaSource::DaemonPath(ref p) if p == "workspace/clip.mp4"));
    // Crucial: variants.thumbnail MUST NOT populate fallback_http_url (original-only slot).
    assert_eq!(cands[0].fallback_http_url, None);
    assert_eq!(cands[0].fallback_thumbnail_url.as_deref(), Some(cover_url));
    assert!(!cands[0].is_thumbnail_source);

    let thumb_only_node = serde_json::json!({
      "media": {
        "variants": { "thumbnail": cover_url }
      }
    });
    let thumb_cands = collect_muse_media_candidates(&thumb_only_node);
    assert_eq!(thumb_cands.len(), 1);
    assert!(thumb_cands[0].is_thumbnail_source);

    let orig_and_thumb_node = serde_json::json!({
      "media": {
        "variants": {
          "original": "https://cdn.example.com/full.png?media_grant=secret_orig",
          "thumbnail": cover_url
        }
      }
    });
    let orig_cands = collect_muse_media_candidates(&orig_and_thumb_node);
    assert_eq!(orig_cands.len(), 1);
    assert!(!orig_cands[0].is_thumbnail_source);
    assert!(matches!(
      orig_cands[0].source,
      MuseMediaSource::HttpUrl(ref u) if u.contains("/full.png")
    ));

    // Thumbnail-only video node without mime_type must preserve kind="video" (never downgrade to image).
    let video_thumb_only_node = serde_json::json!({
      "kind": "video",
      "variants": { "thumbnail": cover_url }
    });
    let vt_cands = collect_muse_media_candidates(&video_thumb_only_node);
    assert_eq!(vt_cands.len(), 1);
    assert_eq!(vt_cands[0].kind, "video");
    assert!(vt_cands[0].is_thumbnail_source);

    // Nested metadata.media.variants.thumbnail without repeating "path" must NOT emit a duplicate standalone image candidate.
    let video_nested_no_inner_path = serde_json::json!({
      "kind": "video",
      "uri": "sandbox://workspace/clip2.mp4",
      "mime_type": "video/mp4",
      "metadata": {
        "media": {
          "variants": { "thumbnail": cover_url }
        }
      }
    });
    let vn_cands = collect_muse_media_candidates(&video_nested_no_inner_path);
    assert_eq!(vn_cands.len(), 1, "must not duplicate video cover as standalone image");
    assert_eq!(vn_cands[0].kind, "video");
    assert_eq!(vn_cands[0].fallback_http_url, None);
    assert_eq!(vn_cands[0].fallback_thumbnail_url.as_deref(), Some(cover_url));
  }

  #[test]
  fn sanitize_muse_error_text_strips_tokens_and_truncates_utf8_safely() {
    let raw = "WS failed for wss://hatch.example.com/v1/noise?vm_id=vm1&auth_token=TOP_SECRET_1&notary_token=TOP_SECRET_2&app_id=hatch-web and https://vm.example.com/a.png?media_grant=GRANT_99&X-Amz-Signature=SIG_88";
    let clean = sanitize_muse_error_text(raw, 400);
    assert!(!clean.contains("TOP_SECRET_1"), "leaked auth_token: {clean}");
    assert!(!clean.contains("TOP_SECRET_2"), "leaked notary_token: {clean}");
    assert!(!clean.contains("GRANT_99"), "leaked media_grant: {clean}");
    assert!(!clean.contains("SIG_88"), "leaked X-Amz-Signature: {clean}");
    assert!(clean.contains("auth_token=<redacted>"));
    assert!(clean.contains("notary_token=<redacted>"));
    assert!(clean.contains("media_grant=<redacted>"));
    assert!(clean.contains("X-Amz-Signature=<redacted>"));
    assert!(clean.contains("app_id=hatch-web"));

    let zh = format!("审批失败返回原始错误：{}", "测".repeat(50));
    let trunc = sanitize_muse_error_text(&zh, 20);
    assert!(trunc.ends_with('…'));
    assert_eq!(trunc.chars().count(), 21);
  }

  #[test]
  fn extract_embedded_muse_approval_ignores_generic_review_parts() {
    let ignored = HashSet::new();
    let ev = serde_json::json!({});
    let payload_review = serde_json::json!({
      "transcript": {
        "messages": [{
          "role": "assistant",
          "content": [{ "type": "review", "id": "rev-1", "title": "Summary" }]
        }]
      }
    });
    assert!(extract_embedded_muse_approval(&ev, &payload_review, &ignored).is_none());

    let payload_pending = serde_json::json!({
      "transcript": {
        "messages": [{
          "role": "assistant",
          "content": [{
            "type": "approval_request",
            "id": "ap-real-1",
            "status": "pending",
            "title": "Allow tool"
          }]
        }]
      }
    });
    let found = extract_embedded_muse_approval(&ev, &payload_pending, &ignored)
      .expect("real pending approval request should be extracted");
    assert_eq!(found.approval_id, "ap-real-1");

    let payload_skipped = serde_json::json!({
      "transcript": {
        "messages": [{
          "role": "assistant",
          "content": [{
            "type": "approval_request",
            "id": "ap-skip-1",
            "status": "skipped",
            "title": "Skipped"
          }]
        }]
      }
    });
    assert!(extract_embedded_muse_approval(&ev, &payload_skipped, &ignored).is_none());
  }

  #[test]
  fn append_muse_uploaded_file_manifest_lists_video_refs_and_filters_echo() {
    let ref_path = "workspace/user/files/clip002_0_deadbe.mp4";
    let items = vec![
      serde_json::json!({
        "type": "image",
        "mime_type": "image/png",
        "data_base64": "AAAA",
        "filename": "frame.png",
      }),
      serde_json::json!({
        "type": "file_ref",
        "mime_type": "video/mp4",
        "path": ref_path,
        "filename": "002.mp4",
      }),
    ];
    let prompt = append_muse_uploaded_file_manifest("根据参考视频续拍", &items);
    assert!(prompt.contains("[已上传至工作区的参考附件]"));
    assert!(prompt.contains("002.mp4 (video/mp4)：/workspace/user/files/clip002_0_deadbe.mp4"));
    assert!(prompt.contains("工作区相对路径：workspace/user/files/clip002_0_deadbe.mp4"));
    assert!(!prompt.contains("frame.png"));

    let deduped = append_muse_uploaded_file_manifest(&prompt, &items);
    assert_eq!(deduped, prompt);

    let uploaded = HashSet::from([ref_path.to_string()]);
    let msg_payload = serde_json::json!({
      "messages": [
        {
          "role": "assistant",
          "content": [
            { "type": "video", "video_path": ref_path },
            { "type": "video", "video_path": "workspace/output/new_video.mp4" }
          ]
        }
      ]
    });
    let filtered = filter_out_muse_uploaded_candidates(
      collect_muse_media_candidates(&msg_payload),
      &uploaded,
    );
    assert_eq!(filtered.len(), 1);
    assert!(matches!(
      filtered[0].source,
      MuseMediaSource::DaemonPath(ref p) if p == "workspace/output/new_video.mp4"
    ));
  }

  #[test]
  fn muse_waiting_activity_recognizes_busy_states() {
    for code in [
      "thinking",
      "working",
      "processing",
      "planning",
      "rendering",
      "generating",
      "queued",
      "busy",
      "searching",
      "reading",
      "writing",
      "browsing",
      "running",
    ] {
      assert!(is_muse_waiting_activity(code), "expected waiting activity for {code}");
    }
    assert!(!is_muse_waiting_activity("idle"));
    assert!(!is_muse_waiting_activity("completed"));
  }

  #[test]
  fn build_muse_approval_request_extracts_host_explanation_and_observed_command() {
    let item = serde_json::json!({
      "title": "需要外发确认",
      "host": "groupchat.tiybai.com",
      "policy_subject": "drive.tiybai.com",
      "short_explanation": "将向外部地址发送文件",
      "observed_command": "curl -X POST https://groupchat.tiybai.com/upload"
    });
    let req = build_muse_approval_request(&item, "ap-host-1".to_string());
    assert!(req.summary.contains("将向外部地址发送文件"));
    assert!(req.summary.contains("groupchat.tiybai.com"));
    assert!(req.summary.contains("curl -X POST"));
  }

  #[test]
  fn muse_text_promises_async_media_catches_two_stage_video_notices() {
    assert!(muse_text_promises_async_media(
      "已开始参考附件图生成 5 秒竖屏视频，成片做好后我直接发你 MP4。"
    ));
    assert!(muse_text_promises_async_media(
      "正在为你生成这段视频，稍后直接发到这里。"
    ));
    assert!(!muse_text_promises_async_media(
      "不要生成视频了，我只是先问问方案。"
    ));
  }

  #[test]
  fn extract_rotated_hatch_sess_handles_double_set_cookie_clear_and_new_in_both_orders() {
    let old_tok = "old_hatch_sess_token_0123456789abcdef_0123456789abcdef";
    let new_tok = "new_hatch_sess_token_fedcba9876543210_fedcba9876543210";
    let sent = format!("other=1; hatch_sess={old_tok}");

    // Order 1: real muse.ai sequence — clear host-only first, then issue .muse.ai token
    let mut headers = reqwest::header::HeaderMap::new();
    headers.append(
      reqwest::header::SET_COOKIE,
      reqwest::header::HeaderValue::from_static(
        "hatch_sess=; Max-Age=0; Path=/; SameSite=Lax; HttpOnly; Secure",
      ),
    );
    headers.append(
      reqwest::header::SET_COOKIE,
      reqwest::header::HeaderValue::from_str(&format!(
        "hatch_sess={new_tok}; Max-Age=2592000; Path=/; Domain=.muse.ai; SameSite=Lax; HttpOnly; Secure"
      ))
      .unwrap(),
    );
    let rot = extract_rotated_hatch_sess_at(&headers, &sent, 1_767_000_000)
      .expect("must extract new hatch_sess after Max-Age=0 clear header");
    assert_eq!(rot.value, new_tok);
    assert_eq!(rot.domain, ".muse.ai");
    assert_eq!(rot.path, "/");
    assert!(rot.secure);
    assert!(rot.http_only);
    assert_eq!(rot.same_site.as_deref(), Some("lax"));
    assert_eq!(rot.max_age_secs, Some(2_592_000));

    // Order 2: reverse sequence — new token first, then clear header must NOT erase it
    let mut rev_headers = reqwest::header::HeaderMap::new();
    rev_headers.append(
      reqwest::header::SET_COOKIE,
      reqwest::header::HeaderValue::from_str(&format!(
        "hatch_sess={new_tok}; Max-Age=2592000; Path=/; Domain=.muse.ai; SameSite=Lax; HttpOnly; Secure"
      ))
      .unwrap(),
    );
    rev_headers.append(
      reqwest::header::SET_COOKIE,
      reqwest::header::HeaderValue::from_static(
        "hatch_sess=; Max-Age=0; Path=/; SameSite=Lax; HttpOnly; Secure",
      ),
    );
    let rot_rev = extract_rotated_hatch_sess_at(&rev_headers, &sent, 1_767_000_000)
      .expect("reverse order clear header must not clear extracted token");
    assert_eq!(rot_rev.value, new_tok);
  }

  #[test]
  fn extract_rotated_hatch_sess_rejects_clearing_invalid_same_and_foreign_domain() {
    let old_tok = "old_hatch_sess_token_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let new_tok = "new_hatch_sess_token_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let sent = format!("hatch_sess={old_tok}");
    let now_secs = 1_767_000_000;

    // Clearing-only (Max-Age=0)
    let mut h_clear = reqwest::header::HeaderMap::new();
    h_clear.append(
      reqwest::header::SET_COOKIE,
      reqwest::header::HeaderValue::from_static("hatch_sess=; Max-Age=0; Path=/"),
    );
    assert!(extract_rotated_hatch_sess_at(&h_clear, &sent, now_secs).is_none());

    // Negative Max-Age even with long value
    let mut h_neg = reqwest::header::HeaderMap::new();
    h_neg.append(
      reqwest::header::SET_COOKIE,
      reqwest::header::HeaderValue::from_str(&format!(
        "hatch_sess={new_tok}; Max-Age=-1; Path=/; Domain=.muse.ai"
      ))
      .unwrap(),
    );
    assert!(extract_rotated_hatch_sess_at(&h_neg, &sent, now_secs).is_none());

    // Expired HTTP date without Max-Age (IMF-fixdate, pre-1970, ANSI C asctime, and unparseable fail-closed)
    for bad_exp in [
      "Thu, 01 Jan 1970 00:00:00 GMT",
      "Wed, 31 Dec 1969 23:59:59 GMT",
      "Sun Nov  6 08:49:37 1994",
      "not-a-valid-http-date",
    ] {
      let mut h_past = reqwest::header::HeaderMap::new();
      h_past.append(
        reqwest::header::SET_COOKIE,
        reqwest::header::HeaderValue::from_str(&format!(
          "hatch_sess={new_tok}; Expires={bad_exp}; Path=/; Domain=.muse.ai"
        ))
        .unwrap(),
      );
      assert!(
        extract_rotated_hatch_sess_at(&h_past, &sent, now_secs).is_none(),
        "must reject expired or unparseable Expires={bad_exp}"
      );
    }

    // Future HTTP date without Max-Age should succeed
    let mut h_future = reqwest::header::HeaderMap::new();
    h_future.append(
      reqwest::header::SET_COOKIE,
      reqwest::header::HeaderValue::from_str(&format!(
        "hatch_sess={new_tok}; Expires=Wed, 30 Dec 2099 12:00:00 GMT; Path=/; Domain=.muse.ai; Secure; HttpOnly"
      ))
      .unwrap(),
    );
    let fut = extract_rotated_hatch_sess_at(&h_future, &sent, now_secs)
      .expect("future Expires must yield valid rotated token");
    assert_eq!(fut.value, new_tok);
    assert!(fut.max_age_secs.is_some_and(|s| s >= 60));

    // Too short (< 32 chars)
    let mut h_short = reqwest::header::HeaderMap::new();
    h_short.append(
      reqwest::header::SET_COOKIE,
      reqwest::header::HeaderValue::from_static("hatch_sess=short_val; Max-Age=2592000; Domain=.muse.ai"),
    );
    assert!(extract_rotated_hatch_sess_at(&h_short, &sent, now_secs).is_none());

    // Identical value (no rotation)
    let mut h_same = reqwest::header::HeaderMap::new();
    h_same.append(
      reqwest::header::SET_COOKIE,
      reqwest::header::HeaderValue::from_str(&format!(
        "hatch_sess={old_tok}; Max-Age=2592000; Domain=.muse.ai"
      ))
      .unwrap(),
    );
    assert!(extract_rotated_hatch_sess_at(&h_same, &sent, now_secs).is_none());

    // Foreign or subdomain scope
    for bad_dom in [".evil.com", "sub.muse.ai", "notmuse.ai"] {
      let mut h_dom = reqwest::header::HeaderMap::new();
      h_dom.append(
        reqwest::header::SET_COOKIE,
        reqwest::header::HeaderValue::from_str(&format!(
          "hatch_sess={new_tok}; Max-Age=2592000; Domain={bad_dom}"
        ))
        .unwrap(),
      );
      assert!(
        extract_rotated_hatch_sess_at(&h_dom, &sent, now_secs).is_none(),
        "must reject domain {bad_dom}"
      );
    }
  }

  #[test]
  fn evaluate_auth_check_response_only_records_rotation_on_2xx_and_ok_true() {
    let old_tok = "auth_gate_old_hatch_sess_0000000000000000000000000001";
    let new_tok = "auth_gate_new_hatch_sess_0000000000000000000000000002";
    let sent = format!("hatch_sess={old_tok}");
    let mut headers = reqwest::header::HeaderMap::new();
    headers.append(
      reqwest::header::SET_COOKIE,
      reqwest::header::HeaderValue::from_static("hatch_sess=; Max-Age=0; Path=/"),
    );
    headers.append(
      reqwest::header::SET_COOKIE,
      reqwest::header::HeaderValue::from_str(&format!(
        "hatch_sess={new_tok}; Max-Age=2592000; Path=/; Domain=.muse.ai; SameSite=Lax; HttpOnly; Secure"
      ))
      .unwrap(),
    );

    // 401, 403, 500, and 200+ok:false must NEVER record rotation
    let _ = evaluate_auth_check_response(401, &headers, r#"{"ok":true}"#, &sent);
    assert!(take_rotated_hatch_sess(&sent).is_none());

    let _ = evaluate_auth_check_response(403, &headers, r#"{"ok":true}"#, &sent);
    assert!(take_rotated_hatch_sess(&sent).is_none());

    let _ = evaluate_auth_check_response(500, &headers, r#"{"ok":true}"#, &sent);
    assert!(take_rotated_hatch_sess(&sent).is_none());

    let _ = evaluate_auth_check_response(200, &headers, r#"{"ok":false}"#, &sent);
    assert!(take_rotated_hatch_sess(&sent).is_none());

    // Only 200 + ok:true records rotation
    let out = evaluate_auth_check_response(200, &headers, r#"{"ok":true}"#, &sent);
    assert!(matches!(out, ProtocolOutcome::Ok(true)));
    let rot = take_rotated_hatch_sess(&sent).expect("200 + ok:true must record rotated token");
    assert_eq!(rot.value, new_tok);
    assert!(take_rotated_hatch_sess(&sent).is_none());
  }

  #[test]
  fn waf_or_geo_block_detector_excludes_json_auth_errors() {
    assert!(!looks_like_muse_waf_or_geo_block_body(
      r#"{"error":"forbidden","message":"session expired"}"#
    ));
    assert!(!looks_like_muse_waf_or_geo_block_body(
      r#"{"error":"access denied","code":"unauthorized"}"#
    ));
    assert!(looks_like_muse_waf_or_geo_block_body(
      "<!DOCTYPE html><html><title>Just a moment...</title><body>cf-ray: 12345</body></html>"
    ));
    assert!(looks_like_muse_waf_or_geo_block_body(
      r#"{"error":"not available in your country"}"#
    ));
  }

  #[test]
  fn invalidate_account_caches_evicts_untagged_and_target_keeps_other_tagged() {
    let cache = MUSE_CREDS_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let k_target = format!("test-target-{}", Uuid::new_v4().simple());
    let k_untagged = format!("test-untagged-{}", Uuid::new_v4().simple());
    let k_other = format!("test-other-{}", Uuid::new_v4().simple());
    let a_target = format!("acc-target-{}", Uuid::new_v4().simple());
    let a_other = format!("acc-other-{}", Uuid::new_v4().simple());
    let mk_creds = |id: &str| MuseGatewayCreds {
      vm_id: id.to_string(),
      gateway_url: "wss://hatch.metaaivm.com/v1/noise".to_string(),
      auth_token: "tok".to_string(),
      notary_token: None,
    };
    {
      let mut g = cache.lock().unwrap();
      let now = Instant::now();
      insert_muse_creds_cache_entry(
        &mut g,
        k_target.clone(),
        mk_creds("vm-t"),
        Some(a_target.clone()),
        now,
      );
      insert_muse_creds_cache_entry(&mut g, k_untagged.clone(), mk_creds("vm-u"), None, now);
      insert_muse_creds_cache_entry(
        &mut g,
        k_other.clone(),
        mk_creds("vm-o"),
        Some(a_other.clone()),
        now,
      );
    }
    invalidate_account_caches(&a_target);
    {
      let mut g = cache.lock().unwrap();
      assert!(!g.contains_key(&k_target), "target account creds must be evicted");
      assert!(!g.contains_key(&k_untagged), "untagged creds must be fail-closed evicted");
      assert!(g.contains_key(&k_other), "unrelated tagged account creds must remain intact");
      g.remove(&k_other);
    }
  }

  #[test]
  fn headless_manual_approval_session_guard_protects_all_session_ids() {
    let sid = format!("sess-manual-{}", Uuid::new_v4().simple());
    let other_sid = format!("sess-other-{}", Uuid::new_v4().simple());
    let aid = format!("appr-{}", Uuid::new_v4().simple());
    let sessions = vec![other_sid.clone(), sid.clone()];
    assert!(!headless::is_headless_manual_approval_protected_for_sessions(
      &aid,
      &sessions,
      Some(&other_sid),
    ));
    {
      let _guard = headless::HeadlessManualApprovalSessionGuard::acquire(&sid, true);
      assert!(headless::is_headless_manual_approval_protected_for_sessions(
        &aid,
        &sessions,
        Some(&other_sid),
      ));
    }
    assert!(!headless::is_headless_manual_approval_protected_for_sessions(
      &aid,
      &sessions,
      Some(&other_sid),
    ));
  }

  #[test]
  fn native_passthrough_fixes_url_decode_magic_fences_open_activity_and_error_isolation() {
    // 1. HTTP URL percent-decoding prevents %20 -> %2520 double encoding while blocking traversal.
    assert_eq!(
      normalize_muse_daemon_rel_path("https://vm.metaaivm.com/fs/raw/workspace/my%20file%20v1.png").as_deref(),
      Some("workspace/my file v1.png")
    );
    assert_eq!(
      normalize_muse_daemon_rel_path("HTTPS://vm.metaaivm.com/fs/raw/workspace/my%20file.png").as_deref(),
      Some("workspace/my file.png")
    );
    assert!(normalize_muse_daemon_rel_path("https://vm.metaaivm.com/fs/raw/workspace/%2e%2e/secret").is_none());
    assert!(normalize_muse_daemon_rel_path("https://vm.metaaivm.com/fs/raw/workspace/%252e%252e/secret").is_none());
    assert!(normalize_muse_daemon_rel_path("https://vm.metaaivm.com/fs/raw/workspace/sub/../secret").is_none());
    assert!(normalize_muse_daemon_rel_path("sandbox://workspace/%2e%2e/secret").is_none());
    assert!(normalize_muse_daemon_rel_path("/etc/passwd").is_none());
    assert!(normalize_muse_daemon_rel_path("sandbox:///etc/passwd").is_none());
    assert!(normalize_muse_daemon_rel_path("/fs/raw/etc/passwd").is_none());
    assert!(normalize_muse_daemon_rel_path("/home/hatch/.bashrc").is_none());

    // Extended secret redaction in sanitize_muse_error_text & sanitize_raw_approval_value.
    let raw_cmd = "curl -H 'Authorization: Bearer SECRET_JWT' -H 'Cookie: hatch_sess=SESS123' https://u:p@proxy.local:8080/x?api_key=K1";
    let safe_cmd = sanitize_muse_error_text(raw_cmd, 500);
    for leaked in ["SECRET_JWT", "SESS123", "u:p@", "K1"] {
      assert!(!safe_cmd.contains(leaked), "leaked {leaked} in {safe_cmd}");
    }
    let raw_ap2 = serde_json::json!({
      "X-Api-Key": "KEY_SECRET",
      "user_jwt": "JWT_SECRET",
      "observed_command": raw_cmd,
      "ok": true
    });
    let safe_ap2 = sanitize_raw_approval_value(&raw_ap2, 0);
    assert!(safe_ap2.get("X-Api-Key").is_none());
    assert!(safe_ap2.get("user_jwt").is_none());
    assert_eq!(safe_ap2["ok"], true);
    assert!(!safe_ap2["observed_command"].as_str().unwrap().contains("SESS123"));

    // Scoped baseline_seq history recovery must NOT steal replies after a subsequent user message.
    let hist_two_turns = serde_json::json!({
      "chat_events": [
        { "seq": 1, "event": "message.user", "payload": { "node_id": "n1", "content": "q1" } },
        { "seq": 2, "event": "message.assistant", "payload": { "message_id": "a1", "status": "completed", "display_text": "ans1" } },
        { "seq": 3, "event": "message.user", "payload": { "node_id": "n2", "content": "q2" } },
        { "seq": 4, "event": "message.assistant", "payload": { "message_id": "a2", "status": "completed", "display_text": "ans2" } }
      ]
    });
    let scoped = muse_history_entries_after_seq_scoped(&hist_two_turns, 1, "n1");
    assert_eq!(scoped.len(), 1);
    assert_eq!(extract_muse_reply_text_from_entries(&scoped), "ans1");
    let scoped_empty = muse_history_entries_after_seq_scoped(&hist_two_turns, 2, "n1");
    assert!(scoped_empty.is_empty(), "must not cross message.user n2 to steal ans2");

    // Nested fence with info string inside outer fence must NOT prematurely close outer fence.
    let nested_md = "````markdown\n```python\n![keep](workspace/inner.png)\n```\n````\n![drop](workspace/outer.png)";
    let stripped_nested = strip_muse_sandbox_markdown_placeholders(nested_md);
    assert!(stripped_nested.contains("workspace/inner.png"));
    assert!(!stripped_nested.contains("workspace/outer.png"));

    // 2. ftyp magic brands distinguish HEIC/AVIF/M4A/MOV from MP4.
    assert_eq!(detect_mime_from_magic(b"\x00\x00\x00\x18ftypheic\x00\x00"), Some("image/heic"));
    assert_eq!(detect_mime_from_magic(b"\x00\x00\x00\x18ftypavif\x00\x00"), Some("image/avif"));
    assert_eq!(detect_mime_from_magic(b"\x00\x00\x00\x18ftypM4A \x00\x00"), Some("audio/mp4"));
    assert_eq!(detect_mime_from_magic(b"\x00\x00\x00\x18ftypqt  \x00\x00"), Some("video/quicktime"));
    assert_eq!(detect_mime_from_magic(b"\x00\x00\x00\x18ftypisom\x00\x00"), Some("video/mp4"));

    // 3. Fenced code blocks preserve literal sandbox markdown examples; outside code fences still strips.
    let md = "Real image: ![img](workspace/out.png)\n```markdown\nExample: ![keep](workspace/example.png)\n[image:image/png workspace/keep.png]\n```\nDone.";
    let stripped = strip_muse_sandbox_markdown_placeholders(md);
    assert!(!stripped.contains("workspace/out.png"));
    assert!(stripped.contains("![keep](workspace/example.png)"));
    assert!(stripped.contains("[image:image/png workspace/keep.png]"));

    // 4. Open-set blocking activity preserves unknown future native modes while allowing idle/responding to settle.
    assert!(!is_muse_blocking_activity("idle"));
    assert!(!is_muse_blocking_activity("responding"));
    assert!(is_muse_blocking_activity("running_tool"));
    assert!(is_muse_blocking_activity("future_native_canvas_mode"));

    // 5. Workspace/approval 404 errors must NEVER misclassify as session_not_found.
    assert!(!is_muse_session_not_found_error("远端工作区文件不存在 (workspace_file_not_found, HTTP 404): workspace/a.txt"));
    assert!(!is_muse_session_not_found_error("GET /fs/raw/workspace/a.txt 返回 HTTP 404"));
    assert!(!is_muse_session_not_found_error("指定 Muse 审批不存在 (approval_not_found, HTTP 404)"));
    assert!(is_muse_session_not_found_error("Muse /chat/subscribe 返回 HTTP 404: session not found"));

    // 6. Raw approval & widget passthrough sanitize secret keys while keeping unknown structured fields.
    let raw_ap = serde_json::json!({
      "approval_id": "ap-future",
      "future_capability_scope": "mcp_server_write",
      "cookie": "hatch_sess=SECRET",
      "nested": { "auth_token": "SECRET_TOK", "safe_flag": true }
    });
    let sanitized = sanitize_raw_approval_value(&raw_ap, 0);
    assert_eq!(sanitized["future_capability_scope"], "mcp_server_write");
    assert!(sanitized.get("cookie").is_none());
    assert!(sanitized["nested"].get("auth_token").is_none());
    assert_eq!(sanitized["nested"]["safe_flag"], true);

    let mut raw_widgets = Vec::new();
    collect_muse_raw_widgets_from_value(
      &serde_json::json!({
        "event": "delta.presentation",
        "payload": {
          "widget_id": "w-1",
          "kind": "future_interactive_chart",
          "data": { "series": [1, 2, 3] }
        }
      }),
      &mut raw_widgets,
    );
    assert_eq!(raw_widgets.len(), 1);
    assert_eq!(raw_widgets[0]["kind"], "future_interactive_chart");

    // Sparse follow-up widget frame for same widget_id must NOT clobber rich data; anonymous widgets dedup.
    upsert_raw_widget_entry(
      &mut raw_widgets,
      &serde_json::json!({
        "event": "delta.presentation",
        "payload": {
          "widget_id": "w-1",
          "kind": "future_interactive_chart",
          "status": "finalized"
        }
      }),
    );
    assert_eq!(raw_widgets.len(), 1);
    assert_eq!(raw_widgets[0]["data"]["series"], serde_json::json!([1, 2, 3]));
    assert_eq!(raw_widgets[0]["status"], "finalized");
    let anon = serde_json::json!({ "kind": "inline_badge", "title": "Verified" });
    upsert_raw_widget_entry(&mut raw_widgets, &anon);
    upsert_raw_widget_entry(&mut raw_widgets, &anon);
    assert_eq!(raw_widgets.len(), 2);
    assert_eq!(raw_widgets[1]["title"], "Verified");

    // Sparse `data: {}` or partial `data` update must NOT clobber rich `data` keys;
    // `merge_raw_widgets` prioritizes primary entries even when total > 32, and enforces a single 16 KiB budget.
    upsert_raw_widget_entry(
      &mut raw_widgets,
      &serde_json::json!({
        "widget_id": "w-1",
        "kind": "future_interactive_chart",
        "data": {}
      }),
    );
    assert_eq!(raw_widgets[0]["data"]["series"], serde_json::json!([1, 2, 3]));
    upsert_raw_widget_entry(
      &mut raw_widgets,
      &serde_json::json!({
        "widget_id": "w-1",
        "data": { "unit": "ms", "series": [] }
      }),
    );
    assert_eq!(raw_widgets[0]["data"]["series"], serde_json::json!([1, 2, 3]));
    assert_eq!(raw_widgets[0]["data"]["unit"], "ms");

    let primary_many: Vec<Value> = (0..20)
      .map(|i| serde_json::json!({ "widget_id": format!("p-{i}"), "kind": "card", "data": { "p": i } }))
      .collect();
    let secondary_many: Vec<Value> = (0..25)
      .map(|i| serde_json::json!({ "widget_id": format!("s-{i}"), "kind": "card", "data": { "s": i } }))
      .collect();
    let merged_many = merge_raw_widgets(&primary_many, &secondary_many);
    assert_eq!(merged_many.len(), 32);
    for i in 0..20 {
      assert_eq!(merged_many[i]["widget_id"], format!("p-{i}"));
    }

    // Envelope-wrapped >32 session widgets + presentation_id + payload.transcript widgets survive turn scoping.
    let mut big_widgets_map = serde_json::Map::new();
    for i in 0..40 {
      big_widgets_map.insert(
        format!("w-sess-{i:02}"),
        serde_json::json!({ "presentation_id": format!("w-sess-{i:02}"), "kind": "options", "data": { "idx": i } }),
      );
    }
    let hist_wrapped = serde_json::json!({
      "result": {
        "widgets": Value::Object(big_widgets_map),
        "chat_events": [
          { "seq": 1, "event": "message.user", "payload": { "node_id": "n-late", "content": "pick" } },
          {
            "seq": 2,
            "event": "message.assistant",
            "payload": {
              "message_id": "m-late",
              "status": "completed",
              "display_text": "Choose [[hatch_widget:w-sess-38]]",
              "transcript": "{\"presentations\":[{\"presentation_id\":\"w-tr-1\",\"kind\":\"table\",\"data\":{\"rows\":2}}]}"
            }
          }
        ]
      }
    });
    let late_turn = headless::analyze_strict_muse_history_turn(&hist_wrapped, "n-late", 60);
    let late_ids: Vec<&str> = late_turn.raw_widgets.iter().filter_map(|w| w["widget_id"].as_str()).collect();
    assert!(late_ids.contains(&"w-sess-38"), "must find 39th top-level widget inside result envelope");
    assert!(late_ids.contains(&"w-tr-1"), "must extract presentation_id widget from payload.transcript");
    assert!(!late_ids.contains(&"w-sess-00"), "must not leak unreferenced earlier session widgets");

    // Single shared 16 KiB budget across many top-level widget fields.
    let mut giant = serde_json::Map::new();
    giant.insert("widget_id".to_string(), serde_json::json!("w-giant"));
    giant.insert("kind".to_string(), serde_json::json!("custom"));
    for i in 0..30 {
      giant.insert(format!("f{i}"), serde_json::json!("a".repeat(1500)));
    }
    let mut giant_out = Vec::new();
    upsert_raw_widget_entry(&mut giant_out, &Value::Object(giant));
    assert_eq!(giant_out.len(), 1);
    let giant_bytes = serde_json::to_vec(&giant_out[0]).unwrap().len();
    assert!(giant_bytes <= 18_000, "shared budget must cap total widget bytes, got {giant_bytes}");

    // Turn-scoped widget extraction must NOT leak Turn 1 widgets into Turn 2 or vice versa.
    let hist_widgets = serde_json::json!({
      "widgets": {
        "w-top-1": { "kind": "options", "data": { "options": ["One"] } },
        "w-top-2": { "kind": "options", "data": { "options": ["Two"] } }
      },
      "chat_events": [
        { "seq": 1, "event": "message.user", "payload": { "node_id": "n-1", "content": "q1" } },
        { "seq": 2, "event": "delta.presentation", "payload": { "widget_id": "w-ev-1", "kind": "card", "data": { "v": 1 } } },
        { "seq": 3, "event": "message.assistant", "payload": { "message_id": "m-1", "status": "completed", "display_text": "Pick [[hatch_widget:w-top-1]]" } },
        { "seq": 4, "event": "message.user", "payload": { "node_id": "n-2", "content": "q2" } },
        { "seq": 5, "event": "delta.presentation", "payload": { "widget_id": "w-ev-2", "kind": "card", "data": { "v": 2 } } },
        { "seq": 6, "event": "message.assistant", "payload": { "message_id": "m-2", "status": "completed", "display_text": "Done [[hatch_widget:w-top-2]]" } }
      ]
    });
    let a1 = headless::analyze_strict_muse_history_turn(&hist_widgets, "n-1", 60);
    let a1_ids: Vec<&str> = a1.raw_widgets.iter().filter_map(|w| w["widget_id"].as_str()).collect();
    assert!(a1_ids.contains(&"w-ev-1") && a1_ids.contains(&"w-top-1"));
    assert!(!a1_ids.contains(&"w-ev-2") && !a1_ids.contains(&"w-top-2"));
    let a2 = headless::analyze_strict_muse_history_turn(&hist_widgets, "n-2", 60);
    let a2_ids: Vec<&str> = a2.raw_widgets.iter().filter_map(|w| w["widget_id"].as_str()).collect();
    assert!(a2_ids.contains(&"w-ev-2") && a2_ids.contains(&"w-top-2"));
    assert!(!a2_ids.contains(&"w-ev-1") && !a2_ids.contains(&"w-top-1"));

    // 7. Sub-action discovery transport error uses 30s backoff instead of 300s clean-miss cooldown.
    let t0 = Instant::now();
    assert!(!should_attempt_sub_action_discovery_with_outcome(
      Some((t0, true)),
      t0 + Duration::from_secs(10),
    ));
    assert!(should_attempt_sub_action_discovery_with_outcome(
      Some((t0, true)),
      t0 + Duration::from_secs(31),
    ));
    assert!(!should_attempt_sub_action_discovery_with_outcome(
      Some((t0, false)),
      t0 + Duration::from_secs(60),
    ));

    // 8. Upstream v0.10.x 12s idle early-exit clears text-inferred media wait, while explicit expected_media_kind waits.
    let mut inferred_st = dummy_stream_state("正在生成视频，做好后发给你。", "");
    inferred_st.last_activity_code = "idle".to_string();
    inferred_st.last_meaningful_event_at = Instant::now() - Duration::from_secs(13);
    assert!(!muse_awaiting_expected_media(&inferred_st));

    let mut explicit_st = dummy_stream_state("正在生成视频，做好后发给你。", "");
    explicit_st.expected_media_kind = Some("video".to_string());
    explicit_st.last_activity_code = "idle".to_string();
    explicit_st.last_meaningful_event_at = Instant::now() - Duration::from_secs(13);
    assert!(muse_awaiting_expected_media(&explicit_st));
  }
}
