use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, Once, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const LOG_FILE_NAME: &str = "diagnostics.log";
const LOG_BACKUP_NAME: &str = "diagnostics.log.1";
const MAX_LOG_FILE_BYTES: u64 = 512 * 1024;
const MAX_RING_LINES: usize = 600;
const MAX_LINE_CHARS: usize = 600;
const MAX_FEATURE_MAP_KEYS: usize = 128;

static TELEMETRY_ENABLED: AtomicBool = AtomicBool::new(false);
static STATE: OnceLock<ObservabilityState> = OnceLock::new();
static PANIC_HOOK_ONCE: Once = Once::new();

struct ObservabilityState {
  app_data_dir: PathBuf,
  session_salt: String,
  log_lock: Mutex<VecDeque<String>>,
  feature_counts: Mutex<HashMap<String, u32>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticPreview {
  pub report_server_configured: bool,
  pub platform: String,
  pub app_version: String,
  pub os_info: String,
  pub log_lines: usize,
  pub byte_size: usize,
  pub meta: Value,
  pub logs_preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticSubmitResult {
  pub report_id: Option<String>,
  pub uploaded: bool,
  pub saved_local_path: Option<String>,
  pub log_lines: usize,
  pub byte_size: usize,
  pub message: String,
}

fn now_ms() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_millis() as u64)
    .unwrap_or(0)
}

fn civil_from_days(z_in: i64) -> (i64, u32, u32) {
  let z = z_in + 719_468;
  let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
  let doe = (z - era * 146_097) as u64;
  let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
  let y = (yoe as i64) + era * 400;
  let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  let mp = (5 * doy + 2) / 153;
  let d = doy - (153 * mp + 2) / 5 + 1;
  let m = if mp < 10 { mp + 3 } else { mp - 9 };
  let year = y + if m <= 2 { 1 } else { 0 };
  (year, m as u32, d as u32)
}

fn format_utc_timestamp_ms(ms: u64) -> String {
  let total_secs = (ms / 1000) as i64;
  let millis = ms % 1000;
  let days = total_secs.div_euclid(86_400);
  let sec_of_day = total_secs.rem_euclid(86_400);
  let (y, m, d) = civil_from_days(days);
  let hour = sec_of_day / 3600;
  let min = (sec_of_day % 3600) / 60;
  let sec = sec_of_day % 60;
  format!("{y:04}-{m:02}-{d:02} {hour:02}:{min:02}:{sec:02}.{millis:03}")
}

fn is_token_byte(b: u8) -> bool {
  b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'=' | b'+' | b'/')
}

fn is_email_char(b: u8) -> bool {
  b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

fn redact_header_lines(line: &str) -> String {
  let lower = line.to_ascii_lowercase();
  for name in [
    "proxy-authorization:",
    "authorization:",
    "set-cookie:",
    "cookie:",
    "x-api-key:",
    "x-auth-token:",
  ] {
    if let Some(pos) = lower.find(name) {
      let before_ok = pos == 0 || !line.as_bytes()[pos - 1].is_ascii_alphanumeric();
      if before_ok {
        let prefix_end = pos + name.len();
        let mut out = String::with_capacity(prefix_end + 18);
        out.push_str(&line[..prefix_end]);
        out.push_str(" <REDACTED_HEADER>");
        return out;
      }
    }
  }
  line.to_string()
}

fn redact_prefixed_tokens(input: &str) -> String {
  let mut out = String::with_capacity(input.len());
  let bytes = input.as_bytes();
  let mut i = 0usize;
  while i < bytes.len() {
    let rest = &input[i..];
    if rest.as_bytes().len() >= 7 && rest.as_bytes()[..7].eq_ignore_ascii_case(b"bearer ") {
      let boundary_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
      if boundary_ok {
        out.push_str(&input[i..i + 7]);
        let mut j = i + 7;
        while j < bytes.len() && bytes[j] == b' ' {
          out.push(' ');
          j += 1;
        }
        let start_tok = j;
        while j < bytes.len() && is_token_byte(bytes[j]) {
          j += 1;
        }
        if j > start_tok {
          out.push_str("<REDACTED_TOKEN>");
          i = j;
          continue;
        }
      }
    }
    if rest.starts_with("DHPRO1.") || rest.starts_with("DHPOL1.") || rest.starts_with("eyJ") {
      let boundary_ok =
        i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || matches!(bytes[i - 1], b'_' | b'-'));
      if boundary_ok {
        let mut j = i;
        while j < bytes.len() && is_token_byte(bytes[j]) {
          j += 1;
        }
        let tok = &input[i..j];
        let is_jwt = tok.starts_with("eyJ") && tok.split('.').count() >= 3 && tok.len() >= 24;
        let is_dh = (tok.starts_with("DHPRO1.") || tok.starts_with("DHPOL1.")) && tok.len() >= 14;
        if is_jwt || is_dh {
          out.push_str("<REDACTED_TOKEN>");
          i = j;
          continue;
        }
      }
    }
    if rest.starts_with("sk-") || rest.starts_with("ghp_") {
      let boundary_ok =
        i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || matches!(bytes[i - 1], b'_' | b'-'));
      if boundary_ok {
        let mut j = i + 3;
        while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'-' | b'_')) {
          j += 1;
        }
        if j - i >= 16 {
          out.push_str("<REDACTED_TOKEN>");
          i = j;
          continue;
        }
      }
    }
    let ch = rest.chars().next().unwrap();
    out.push(ch);
    i += ch.len_utf8();
  }
  out
}

fn redact_kv_secrets(input: &str) -> String {
  const SECRET_KEYS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "access_token",
    "accesstoken",
    "refresh_token",
    "refreshtoken",
    "auth_token",
    "authtoken",
    "api_key",
    "apikey",
    "passphrase",
    "session_id",
    "sessionid",
    "private_key",
    "privatekey",
    "cookie",
    "token",
  ];
  let mut out = String::with_capacity(input.len());
  let lower = input.to_ascii_lowercase();
  let bytes = input.as_bytes();
  let mut i = 0usize;
  while i < bytes.len() {
    let mut matched_end = None;
    for key in SECRET_KEYS {
      if lower[i..].starts_with(key) {
        let before_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        let after_idx = i + key.len();
        let after_ok = after_idx < bytes.len()
          && !(bytes[after_idx].is_ascii_alphanumeric() || bytes[after_idx] == b'_');
        if before_ok && after_ok {
          let mut k = after_idx;
          if k < bytes.len() && (bytes[k] == b'"' || bytes[k] == b'\'') {
            k += 1;
          }
          while k < bytes.len() && bytes[k] == b' ' {
            k += 1;
          }
          if k < bytes.len() && (bytes[k] == b'=' || bytes[k] == b':') {
            k += 1;
            while k < bytes.len() && bytes[k] == b' ' {
              k += 1;
            }
            if k < bytes.len() {
              if bytes[k] == b'"' || bytes[k] == b'\'' {
                out.push_str(&input[i..k]);
                let q = bytes[k];
                out.push(q as char);
                let mut v = k + 1;
                while v < bytes.len() && bytes[v] != q && bytes[v] != b'\n' && bytes[v] != b'\r' {
                  if bytes[v] == b'\\' && v + 1 < bytes.len() {
                    v += 1 + input[v + 1..].chars().next().map_or(0, char::len_utf8);
                  } else {
                    v += 1;
                  }
                }
                out.push_str("<REDACTED>");
                if v < bytes.len() && bytes[v] == q {
                  out.push(q as char);
                  v += 1;
                }
                matched_end = Some(v);
              } else if bytes[k] != b'<' {
                let mut v = k;
                while v < bytes.len()
                  && !bytes[v].is_ascii_whitespace()
                  && !matches!(bytes[v], b',' | b';' | b'&' | b'"' | b'\'' | b'}' | b')')
                {
                  v += 1;
                }
                if v > k {
                  out.push_str(&input[i..k]);
                  out.push_str("<REDACTED>");
                  matched_end = Some(v);
                }
              }
            }
          }
        }
        if matched_end.is_some() {
          break;
        }
      }
    }
    if let Some(next_i) = matched_end {
      i = next_i;
      continue;
    }
    let ch = input[i..].chars().next().unwrap();
    out.push(ch);
    i += ch.len_utf8();
  }
  out
}

fn redact_url_creds_emails_paths_phones(input: &str) -> String {
  let mut out = String::with_capacity(input.len());
  let bytes = input.as_bytes();
  let mut i = 0usize;
  while i < bytes.len() {
    if input[i..].starts_with("://") {
      out.push_str("://");
      let rest_start = i + 3;
      let mut end_authority = rest_start;
      while end_authority < bytes.len()
        && !bytes[end_authority].is_ascii_whitespace()
        && !matches!(bytes[end_authority], b'/' | b'?' | b'#' | b'"' | b'\'')
      {
        end_authority += 1;
      }
      let authority = &input[rest_start..end_authority];
      if let Some(at_pos) = authority.rfind('@') {
        if authority[..at_pos].contains(':') {
          out.push_str("<REDACTED_CRED>@");
          out.push_str(&authority[at_pos + 1..]);
          i = end_authority;
          continue;
        }
      }
      i = rest_start;
      continue;
    }

    let mut path_redacted = false;
    for prefix in ["/Users/", "/home/", "C:\\Users\\", "c:\\Users\\"] {
      if input[i..].starts_with(prefix) {
        let mut j = i + prefix.len();
        let start_name = j;
        while j < bytes.len()
          && !bytes[j].is_ascii_whitespace()
          && !matches!(bytes[j], b'/' | b'\\' | b'"' | b'\'' | b':' | b')' | b',')
        {
          j += 1;
        }
        if j > start_name {
          out.push_str(prefix);
          out.push_str("<USER>");
          i = j;
          path_redacted = true;
          break;
        }
      }
    }
    if path_redacted {
      continue;
    }

    if bytes[i] == b'@' && !out.is_empty() {
      let out_bytes = out.as_bytes();
      let mut local_start = out_bytes.len();
      while local_start > 0 && is_email_char(out_bytes[local_start - 1]) {
        local_start -= 1;
      }
      let mut dom_end = i + 1;
      let mut has_dot = false;
      while dom_end < bytes.len()
        && (bytes[dom_end].is_ascii_alphanumeric() || matches!(bytes[dom_end], b'.' | b'-'))
      {
        if bytes[dom_end] == b'.' {
          has_dot = true;
        }
        dom_end += 1;
      }
      if local_start < out_bytes.len() && has_dot && dom_end > i + 3 {
        out.truncate(local_start);
        out.push_str("<REDACTED_EMAIL>");
        i = dom_end;
        continue;
      }
    }

    if bytes[i] == b'1'
      && i + 11 <= bytes.len()
      && (i == 0 || !bytes[i - 1].is_ascii_digit())
      && (i + 11 == bytes.len() || !bytes[i + 11].is_ascii_digit())
      && (b'3'..=b'9').contains(&bytes[i + 1])
      && bytes[i + 2..i + 11].iter().all(|b| b.is_ascii_digit())
    {
      out.push_str("<REDACTED_PHONE>");
      i += 11;
      continue;
    }

    let ch = input[i..].chars().next().unwrap();
    out.push(ch);
    i += ch.len_utf8();
  }
  out
}

pub fn sanitize_diagnostic_text(input: &str) -> String {
  let mut lines_out = Vec::new();
  for line in input.lines() {
    let step1 = redact_header_lines(line);
    let step2 = redact_prefixed_tokens(&step1);
    let step3 = redact_kv_secrets(&step2);
    let step4 = redact_url_creds_emails_paths_phones(&step3);
    lines_out.push(step4);
  }
  lines_out.join("\n")
}

fn daily_rotating_telemetry_id(salt: &str, now_ms: u64) -> String {
  let utc_day = now_ms / 86_400_000;
  let mut hasher = Sha256::new();
  hasher.update(format!("diehao-telemetry-day-v1:{salt}:{utc_day}").as_bytes());
  let digest = hasher.finalize();
  let mut hex = String::with_capacity(32);
  for b in &digest[..16] {
    use std::fmt::Write as _;
    let _ = write!(hex, "{b:02x}");
  }
  format!("day-{hex}")
}

fn load_recent_lines_from_disk(path: &Path) -> VecDeque<String> {
  let mut ring = VecDeque::with_capacity(MAX_RING_LINES);
  let Ok(raw) = fs::read_to_string(path) else {
    return ring;
  };
  let sanitized = sanitize_diagnostic_text(&raw);
  let all: Vec<&str> = sanitized.lines().collect();
  let start = all.len().saturating_sub(200);
  for line in &all[start..] {
    if !line.trim().is_empty() {
      ring.push_back((*line).to_string());
    }
  }
  ring
}

fn install_panic_hook_once() {
  PANIC_HOOK_ONCE.call_once(|| {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
      let msg = if let Some(s) = info.payload().downcast_ref::<&str>() {
        (*s).to_string()
      } else if let Some(s) = info.payload().downcast_ref::<String>() {
        s.clone()
      } else {
        "panic occurred".to_string()
      };
      let loc = info
        .location()
        .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
        .unwrap_or_else(|| "unknown".to_string());
      log_event("PANIC", "runtime", &format!("{loc} {msg}"));
      prev(info);
    }));
  });
}

pub fn init(app_data_dir: PathBuf) {
  let _ = fs::create_dir_all(&app_data_dir);
  let _ = STATE.get_or_init(|| {
    let session_salt = Uuid::new_v4().hyphenated().to_string();
    let log_path = app_data_dir.join(LOG_FILE_NAME);
    let initial_ring = load_recent_lines_from_disk(&log_path);
    ObservabilityState {
      app_data_dir,
      session_salt,
      log_lock: Mutex::new(initial_ring),
      feature_counts: Mutex::new(HashMap::new()),
    }
  });
  install_panic_hook_once();
}

pub fn get_install_id() -> String {
  STATE
    .get()
    .map(|s| daily_rotating_telemetry_id(&s.session_salt, now_ms()))
    .unwrap_or_else(|| daily_rotating_telemetry_id("uninitialized", now_ms()))
}

pub fn set_telemetry_enabled(enabled: bool) {
  TELEMETRY_ENABLED.store(enabled, Ordering::Relaxed);
  if !enabled {
    if let Some(st) = STATE.get() {
      if let Ok(mut map) = st.feature_counts.lock() {
        map.clear();
      }
    }
  }
}

pub fn is_telemetry_enabled() -> bool {
  TELEMETRY_ENABLED.load(Ordering::Relaxed)
}

fn format_log_line(level: &str, category: &str, message: &str) -> String {
  let ts = format_utc_timestamp_ms(now_ms());
  let clean_msg = sanitize_diagnostic_text(message)
    .replace(['\r', '\n'], " ");
  let clipped: String = clean_msg.chars().take(MAX_LINE_CHARS).collect();
  let lvl = level.trim().to_ascii_uppercase();
  let cat = category.trim();
  format!(
    "[{ts}] [{}] [{}] {clipped}",
    if lvl.is_empty() { "INFO" } else { &lvl },
    if cat.is_empty() { "app" } else { cat }
  )
}

fn append_line_to_disk(st: &ObservabilityState, line: &str) {
  let log_path = st.app_data_dir.join(LOG_FILE_NAME);
  if let Ok(meta) = fs::metadata(&log_path) {
    if meta.len() >= MAX_LOG_FILE_BYTES {
      let backup_path = st.app_data_dir.join(LOG_BACKUP_NAME);
      let _ = fs::remove_file(&backup_path);
      let _ = fs::rename(&log_path, &backup_path);
    }
  }
  if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&log_path) {
    let _ = writeln!(file, "{line}");
  }
}

pub fn log_event(level: &str, category: &str, message: &str) {
  let formatted = format_log_line(level, category, message);
  let Some(st) = STATE.get() else {
    return;
  };
  let Ok(mut ring) = st.log_lock.lock() else {
    return;
  };
  if ring.len() >= MAX_RING_LINES {
    ring.pop_front();
  }
  ring.push_back(formatted.clone());
  append_line_to_disk(st, &formatted);
}

fn format_account_audit_payload(
  provider: &str,
  uuid: &str,
  action: &str,
  outcome: &str,
  detail: &str,
) -> (&'static str, String) {
  let short_id: String = uuid.trim().chars().take(8).collect();
  let outcome_low = outcome.to_ascii_lowercase();
  let level = if outcome_low.contains("logged_out")
    || outcome_low.contains("error")
    || outcome_low.contains("blocked")
    || outcome_low.contains("proxy")
  {
    "WARN"
  } else {
    "INFO"
  };
  let msg = format!(
    "provider={} id={} action={} outcome={} detail={}",
    provider.trim(),
    short_id,
    action.trim(),
    outcome.trim(),
    detail.trim()
  );
  (level, msg)
}

pub fn log_account_audit(provider: &str, uuid: &str, action: &str, outcome: &str, detail: &str) {
  let (level, msg) = format_account_audit_payload(provider, uuid, action, outcome, detail);
  log_event(level, "account.audit", &msg);
}

fn truncate_tail_utf8(raw: &str, max_bytes: usize) -> &str {
  if raw.len() <= max_bytes {
    return raw;
  }
  let mut start = raw.len() - max_bytes;
  while start < raw.len() && !raw.is_char_boundary(start) {
    start += 1;
  }
  &raw[start..]
}

pub fn read_sanitized_logs(max_bytes: usize) -> (String, usize) {
  let Some(st) = STATE.get() else {
    return (String::new(), 0);
  };
  let lines: Vec<String> = {
    let Ok(ring) = st.log_lock.lock() else {
      return (String::new(), 0);
    };
    if ring.is_empty() {
      let path = st.app_data_dir.join(LOG_FILE_NAME);
      load_recent_lines_from_disk(&path).into_iter().collect()
    } else {
      ring.iter().cloned().collect()
    }
  };
  let joined = lines.join("\n");
  let sanitized = sanitize_diagnostic_text(&joined);
  let capped = truncate_tail_utf8(&sanitized, max_bytes).to_string();
  let line_count = capped.lines().filter(|l| !l.trim().is_empty()).count();
  (capped, line_count)
}

pub fn is_valid_feature_name(raw: &str) -> bool {
  let clean = raw.trim();
  (1..=64).contains(&clean.len())
    && clean
      .bytes()
      .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
}

pub fn record_feature(feature: &str) {
  if !is_telemetry_enabled() {
    return;
  }
  let clean = feature.trim();
  if !is_valid_feature_name(clean) {
    return;
  }
  let Some(st) = STATE.get() else {
    return;
  };
  let Ok(mut map) = st.feature_counts.lock() else {
    return;
  };
  if map.len() >= MAX_FEATURE_MAP_KEYS && !map.contains_key(clean) {
    return;
  }
  let entry = map.entry(clean.to_string()).or_insert(0);
  *entry = entry.saturating_add(1);
}

fn take_pending_features(st: &ObservabilityState) -> HashMap<String, u32> {
  let Ok(mut map) = st.feature_counts.lock() else {
    return HashMap::new();
  };
  std::mem::take(&mut *map)
}

fn restore_pending_features(st: &ObservabilityState, failed: HashMap<String, u32>) {
  if !is_telemetry_enabled() || failed.is_empty() {
    return;
  }
  let Ok(mut map) = st.feature_counts.lock() else {
    return;
  };
  for (k, v) in failed {
    if map.len() >= MAX_FEATURE_MAP_KEYS && !map.contains_key(&k) {
      continue;
    }
    let entry = map.entry(k).or_insert(0);
    *entry = entry.saturating_add(v);
  }
}

pub fn normalized_platform_name() -> &'static str {
  if cfg!(target_os = "macos") {
    "macos"
  } else if cfg!(target_os = "windows") {
    "windows"
  } else if cfg!(target_os = "android") {
    "android"
  } else if cfg!(target_os = "ios") {
    "ios"
  } else if cfg!(target_os = "linux") {
    "linux"
  } else {
    std::env::consts::OS
  }
}

pub fn os_info_label() -> String {
  format!("{} / {}", normalized_platform_name(), std::env::consts::ARCH)
}

pub async fn flush_telemetry_once(
  base_url: &str,
  locale: &str,
) -> Result<usize, String> {
  if !is_telemetry_enabled() {
    return Ok(0);
  }
  let Some(st) = STATE.get() else {
    return Ok(0);
  };
  let pending = take_pending_features(st);
  let events: Vec<Value> = pending
    .iter()
    .map(|(feature, count)| json!({ "feature": feature, "count": count }))
    .collect();
  let count_len = events.len();
  let clean_base = base_url.trim().trim_end_matches('/');
  let url = format!("{clean_base}/v1/telemetry/batch");

  let client = crate::platform::new_reqwest_client_builder_with_alpn(true)
    .timeout(Duration::from_secs(8))
    .build()
    .map_err(|e| format!("创建遥测 HTTP 客户端失败: {e}"))?;

  let req = client.post(&url).json(&json!({
    "installId": daily_rotating_telemetry_id(&st.session_salt, now_ms()),
    "platform": normalized_platform_name(),
    "arch": std::env::consts::ARCH,
    "osVersion": os_info_label(),
    "appVersion": env!("CARGO_PKG_VERSION"),
    "locale": locale,
    "isPro": false,
    "events": events,
  }));

  match req.send().await {
    Ok(resp) if resp.status().is_success() => Ok(count_len),
    Ok(resp) => {
      restore_pending_features(st, pending);
      Err(format!("遥测上报 HTTP {}", resp.status().as_u16()))
    }
    Err(err) => {
      restore_pending_features(st, pending);
      Err(format!("遥测上报失败: {err}"))
    }
  }
}

pub async fn submit_diagnostic_report_to_server(
  base_url: &str,
  access_token: Option<&str>,
  summary: &str,
  meta: &Value,
  logs: &str,
) -> Result<String, String> {
  let clean_base = base_url.trim().trim_end_matches('/');
  let url = format!("{clean_base}/v1/diagnostics/report");

  let client = crate::platform::new_reqwest_client_builder_with_alpn(true)
    .timeout(Duration::from_secs(15))
    .build()
    .map_err(|e| format!("创建日志上报 HTTP 客户端失败: {e}"))?;

  let clean_summary = sanitize_diagnostic_text(summary);
  let clean_logs = sanitize_diagnostic_text(logs);
  let mut req = client.post(&url).json(&json!({
    "installId": get_install_id(),
    "platform": normalized_platform_name(),
    "appVersion": env!("CARGO_PKG_VERSION"),
    "osInfo": os_info_label(),
    "summary": clean_summary.chars().take(500).collect::<String>(),
    "meta": meta,
    "logs": clean_logs,
  }));
  if let Some(tok) = access_token.map(str::trim).filter(|s| !s.is_empty()) {
    req = req.bearer_auth(tok);
  }

  let resp = req.send().await.map_err(|e| format!("日志上报网络失败: {e}"))?;
  let status = resp.status();
  let body_text = resp.text().await.unwrap_or_default();
  if !status.is_success() {
    let msg = serde_json::from_str::<Value>(&body_text)
      .ok()
      .and_then(|v| v.get("message").and_then(|m| m.as_str()).map(ToString::to_string))
      .unwrap_or_else(|| format!("HTTP {}", status.as_u16()));
    return Err(format!("日志上报失败: {msg}"));
  }

  let parsed: Value = serde_json::from_str(&body_text)
    .map_err(|_| "日志上报响应格式异常".to_string())?;
  let report_id = parsed
    .get("reportId")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .ok_or_else(|| "服务端未返回工单号".to_string())?
    .to_string();
  Ok(report_id)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn sanitize_redacts_all_secret_categories_without_corrupting_normal_text() {
    let raw = "\
[2026-12-18 08:30:00.123] [WARN] [protocol] status=409 error=TLS handshake timeout 中文报错\n\
Cookie: __Secure-session=super_secret_cookie_val; cf_clearance=xyz\n\
Set-Cookie: sid=abc; HttpOnly\n\
Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjMifQ.signaturepart\n\
payload {\"accessToken\":\"sk-abc1234567890def\",\"password\":\"mySecret!\",\"cookie\":\"k=v\"} token=DHPRO1.abcdef1234567890\n\
proxy=http://alice:pass123@127.0.0.1:7890 user=ldjx@example.com phone=13800138000\n\
paths /Users/ldjx/Library/Application Support /home/bob/data C:\\Users\\Administrator\\AppData";

    let clean = sanitize_diagnostic_text(raw);

    assert!(clean.contains("status=409 error=TLS handshake timeout 中文报错"));
    assert!(!clean.contains("super_secret_cookie_val"));
    assert!(!clean.contains("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"));
    assert!(!clean.contains("sk-abc1234567890def"));
    assert!(!clean.contains("mySecret!"));
    assert!(!clean.contains("DHPRO1.abcdef1234567890"));
    assert!(!clean.contains("pass123"));
    assert!(!clean.contains("ldjx@example.com"));
    assert!(!clean.contains("13800138000"));
    assert!(!clean.contains("/Users/ldjx/"));
    assert!(!clean.contains("/home/bob/"));
    assert!(!clean.contains("C:\\Users\\Administrator\\"));

    assert!(clean.contains("<REDACTED_HEADER>"));
    assert!(clean.contains("<REDACTED_TOKEN>"));
    assert!(clean.contains("<REDACTED>"));
    assert!(clean.contains("<REDACTED_CRED>@127.0.0.1:7890"));
    assert!(clean.contains("<REDACTED_EMAIL>"));
    assert!(clean.contains("<REDACTED_PHONE>"));
    assert!(clean.contains("/Users/<USER>/Library"));
    assert!(clean.contains("/home/<USER>/data"));
    assert!(clean.contains("C:\\Users\\<USER>\\AppData"));
  }

  static TELEMETRY_TEST_LOCK: Mutex<()> = Mutex::new(());

  #[test]
  fn ring_buffer_and_telemetry_aggregation_work() {
    let dir = std::env::temp_dir().join(format!("maam-obs-test-{}", Uuid::new_v4().simple()));
    let st = ObservabilityState {
      app_data_dir: dir.clone(),
      session_salt: Uuid::new_v4().hyphenated().to_string(),
      log_lock: Mutex::new(VecDeque::new()),
      feature_counts: Mutex::new(HashMap::new()),
    };
    let _ = fs::create_dir_all(&dir);

    for idx in 0..10 {
      let line = format_log_line("INFO", "test", &format!("event-{idx} user=a@b.com"));
      st.log_lock.lock().unwrap().push_back(line);
    }
    let joined = st.log_lock.lock().unwrap().iter().cloned().collect::<Vec<_>>().join("\n");
    assert!(!joined.contains("a@b.com"));
    let tail = truncate_tail_utf8(&joined, 80);
    assert!(tail.len() <= 80);
    assert!(tail.contains("event-9"));

    {
      let mut map = st.feature_counts.lock().unwrap();
      map.insert("chat.direct.send".to_string(), 3);
    }
    let taken = take_pending_features(&st);
    assert_eq!(taken.get("chat.direct.send"), Some(&3));
    assert!(st.feature_counts.lock().unwrap().is_empty());

    {
      let _guard = TELEMETRY_TEST_LOCK.lock().unwrap();
      let prev_enabled = TELEMETRY_ENABLED.swap(true, Ordering::Relaxed);
      restore_pending_features(&st, taken);
      assert_eq!(st.feature_counts.lock().unwrap().get("chat.direct.send"), Some(&3));
      TELEMETRY_ENABLED.store(prev_enabled, Ordering::Relaxed);
    }

    let _ = fs::remove_dir_all(&dir);
  }

  #[test]
  fn telemetry_defaults_off_and_id_rotates_daily() {
    {
      let _guard = TELEMETRY_TEST_LOCK.lock().unwrap();
      assert!(!TELEMETRY_ENABLED.load(Ordering::Relaxed));
    }
    let id1 = daily_rotating_telemetry_id("salt-a", 1_700_000_000_000);
    let id1_same_day = daily_rotating_telemetry_id("salt-a", 1_700_000_000_000 + 3_600_000);
    let id2_next_day = daily_rotating_telemetry_id("salt-a", 1_700_000_000_000 + 86_400_000);
    let id_other_salt = daily_rotating_telemetry_id("salt-b", 1_700_000_000_000);
    assert_eq!(id1, id1_same_day);
    assert_ne!(id1, id2_next_day);
    assert_ne!(id1, id_other_salt);
    assert!(id1.starts_with("day-"));
    assert!((8..=64).contains(&id1.len()));
    assert!(id1.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
  }

  #[test]
  fn account_audit_formats_and_sanitizes_without_secrets() {
    let (lvl_warn, msg_warn) = format_account_audit_payload(
      "muse",
      "12345678-90ab-cdef-1234-567890abcdef",
      "auth_state",
      "logged_out",
      "muse_refresh_needs_auth user=alice@example.com",
    );
    assert_eq!(lvl_warn, "WARN");
    let line = format_log_line(lvl_warn, "account.audit", &msg_warn);
    assert!(line.contains("[WARN] [account.audit]"));
    assert!(line.contains("provider=muse id=12345678 action=auth_state outcome=logged_out"));
    assert!(!line.contains("90ab-cdef"));
    assert!(!line.contains("alice@example.com"));

    let (lvl_ok, _) = format_account_audit_payload(
      "muse",
      "12345678-90ab-cdef-1234-567890abcdef",
      "import_cookie",
      "ok",
      "count=2 keys=hatch_sess,hatch_one_tap",
    );
    assert_eq!(lvl_ok, "INFO");
  }
}
