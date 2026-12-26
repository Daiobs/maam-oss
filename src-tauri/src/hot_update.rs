#![allow(dead_code)]
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tauri::{AppHandle, Manager};
#[cfg(desktop)]
use tauri::Emitter;
use url::Url;

const FRONTEND_SIGN_PREFIX: &str = "DHFND1";
const RAW_SERVER_URL: &str = match option_env!("DIEHAO_SERVER_URL") {
  Some(v) => v,
  None => "",
};
const PRO_PUBLIC_KEY_B64: &str = match option_env!("DIEHAO_PRO_PUBLIC_KEY_B64") {
  Some(v) => v,
  None => "",
};
const MAX_PENDING_BOOTS: u32 = 2;
const MAX_BLOB_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FrontendBundleFile {
  pub path: String,
  pub sha256: String,
  #[serde(default)]
  pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FrontendBundleManifest {
  pub bundle_version: String,
  pub min_core_version: String,
  pub max_core_version: String,
  pub entry_js: String,
  #[serde(default)]
  pub entry_css: Vec<String>,
  #[serde(default)]
  pub notes: String,
  #[serde(default)]
  pub pub_date: String,
  pub files: Vec<FrontendBundleFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct HotDistState {
  #[serde(default)]
  active_version: String,
  #[serde(default)]
  core_version: String,
  #[serde(default)]
  pending_boot: u32,
  #[serde(default)]
  verified: bool,
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct FrontendHotUpdateCheck {
  pub available: bool,
  pub bundle_version: Option<String>,
  pub notes: Option<String>,
  pub changed_files: usize,
  pub total_files: usize,
  pub changed_bytes: u64,
  pub active_version: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FrontendLatestResp {
  #[serde(default)]
  version: i64,
  #[serde(default)]
  signature: String,
  #[serde(default)]
  raw_payload: String,
}

fn server_base_url() -> Option<String> {
  let clean = RAW_SERVER_URL.trim().trim_end_matches('/');
  let parsed = Url::parse(clean).ok()?;
  let is_loopback = parsed.scheme() == "http"
    && parsed
      .host_str()
      .is_some_and(|h| h.eq_ignore_ascii_case("127.0.0.1") || h.eq_ignore_ascii_case("localhost"));
  if parsed.scheme() == "https" || is_loopback {
    Some(clean.to_string())
  } else {
    None
  }
}

fn parse_verifying_key() -> Option<VerifyingKey> {
  let raw = PRO_PUBLIC_KEY_B64.trim();
  if raw.is_empty() {
    return None;
  }
  let bytes = URL_SAFE_NO_PAD
    .decode(raw)
    .or_else(|_| STANDARD.decode(raw))
    .ok()?;
  let arr: [u8; 32] = bytes.try_into().ok()?;
  VerifyingKey::from_bytes(&arr).ok()
}

fn verify_bundle_signature(version: i64, raw_payload: &str, signature_b64: &str) -> bool {
  let Some(vk) = parse_verifying_key() else {
    return false;
  };
  let sig_bytes = match URL_SAFE_NO_PAD
    .decode(signature_b64.trim())
    .or_else(|_| STANDARD.decode(signature_b64.trim()))
  {
    Ok(b) => b,
    Err(_) => return false,
  };
  let sig_arr: [u8; 64] = match sig_bytes.try_into() {
    Ok(a) => a,
    Err(_) => return false,
  };
  let sig = Signature::from_bytes(&sig_arr);
  let msg = format!("{FRONTEND_SIGN_PREFIX}.{version}.{raw_payload}");
  vk.verify(msg.as_bytes(), &sig).is_ok()
}

fn is_valid_sha256_hex(raw: &str) -> bool {
  raw.len() == 64 && raw.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_safe_rel_path(raw: &str) -> bool {
  let clean = raw.trim();
  if clean.is_empty()
    || clean.len() > 240
    || clean.starts_with('/')
    || clean.contains('\\')
    || clean.contains('\0')
  {
    return false;
  }
  clean.split('/').all(|seg| {
    !seg.is_empty()
      && seg != "."
      && seg != ".."
      && seg
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
  })
}

fn sha256_hex(bytes: &[u8]) -> String {
  let digest = Sha256::digest(bytes);
  let mut out = String::with_capacity(64);
  for b in digest {
    use std::fmt::Write as _;
    let _ = write!(&mut out, "{b:02x}");
  }
  out
}

fn parse_version_tuple(raw: &str) -> Option<(Vec<u64>, bool)> {
  let clean = raw.trim().trim_start_matches(['v', 'V']);
  if clean.is_empty() {
    return None;
  }
  let no_build = clean.split('+').next().unwrap_or(clean);
  let (core, is_pre) = match no_build.split_once('-') {
    Some((c, pre)) => (c, !pre.trim().is_empty()),
    None => (no_build, false),
  };
  let mut nums = Vec::new();
  for seg in core.split('.') {
    let trimmed = seg.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
      return None;
    }
    nums.push(trimmed.parse::<u64>().ok()?);
  }
  if nums.is_empty() {
    None
  } else {
    Some((nums, is_pre))
  }
}

fn cmp_version(a: &str, b: &str) -> Option<std::cmp::Ordering> {
  let (an, ap) = parse_version_tuple(a)?;
  let (bn, bp) = parse_version_tuple(b)?;
  let max_len = an.len().max(bn.len());
  for i in 0..max_len {
    let av = *an.get(i).unwrap_or(&0);
    let bv = *bn.get(i).unwrap_or(&0);
    if av != bv {
      return Some(av.cmp(&bv));
    }
  }
  Some(match (ap, bp) {
    (true, false) => std::cmp::Ordering::Less,
    (false, true) => std::cmp::Ordering::Greater,
    _ => std::cmp::Ordering::Equal,
  })
}

fn core_version_in_range(core: &str, min_core: &str, max_core: &str) -> bool {
  let ge_min = cmp_version(core, min_core).is_some_and(|o| o != std::cmp::Ordering::Less);
  let le_max = cmp_version(core, max_core).is_some_and(|o| o != std::cmp::Ordering::Greater);
  ge_min && le_max
}

fn hot_root_dir(app_data_dir: &Path) -> PathBuf {
  app_data_dir.join("hot_dist")
}

fn hot_blobs_dir(app_data_dir: &Path) -> PathBuf {
  hot_root_dir(app_data_dir).join("blobs")
}

fn hot_active_dir(app_data_dir: &Path) -> PathBuf {
  hot_root_dir(app_data_dir).join("active")
}

fn hot_state_path(app_data_dir: &Path) -> PathBuf {
  hot_root_dir(app_data_dir).join("state.json")
}

fn load_hot_state(app_data_dir: &Path) -> HotDistState {
  std::fs::read_to_string(hot_state_path(app_data_dir))
    .ok()
    .and_then(|s| serde_json::from_str::<HotDistState>(&s).ok())
    .unwrap_or_default()
}

fn save_hot_state(app_data_dir: &Path, state: &HotDistState) {
  let root = hot_root_dir(app_data_dir);
  let _ = std::fs::create_dir_all(&root);
  if let Ok(json) = serde_json::to_string(state) {
    let tmp = root.join("state.json.tmp");
    if std::fs::write(&tmp, json).is_ok() {
      let _ = std::fs::rename(&tmp, hot_state_path(app_data_dir));
    }
  }
}

pub fn clear_active_hot_bundle(app_data_dir: &Path) {
  let active = hot_active_dir(app_data_dir);
  if active.exists() {
    let _ = std::fs::remove_dir_all(&active);
  }
  let _ = std::fs::remove_file(hot_state_path(app_data_dir));
}

pub fn mark_hot_bundle_boot_ok(app_data_dir: &Path) {
  let path = hot_state_path(app_data_dir);
  if !path.is_file() {
    return;
  }
  let mut st = load_hot_state(app_data_dir);
  if !st.active_version.is_empty() && (st.pending_boot != 0 || !st.verified) {
    st.pending_boot = 0;
    st.verified = true;
    save_hot_state(app_data_dir, &st);
  }
}

pub fn active_hot_bundle_version(app: &AppHandle) -> Option<String> {
  let dir = app.path().app_data_dir().ok()?;
  let st = load_hot_state(&dir);
  if st.active_version.is_empty() || !hot_active_dir(&dir).join("manifest.json").is_file() {
    return None;
  }
  if st.core_version != env!("CARGO_PKG_VERSION") {
    return None;
  }
  Some(st.active_version)
}

fn mime_type_for_path(rel: &str) -> &'static str {
  let lower = rel.to_ascii_lowercase();
  if lower.ends_with(".js") || lower.ends_with(".mjs") {
    "text/javascript; charset=utf-8"
  } else if lower.ends_with(".css") {
    "text/css; charset=utf-8"
  } else if lower.ends_with(".html") {
    "text/html; charset=utf-8"
  } else if lower.ends_with(".json") {
    "application/json; charset=utf-8"
  } else if lower.ends_with(".svg") {
    "image/svg+xml"
  } else if lower.ends_with(".png") {
    "image/png"
  } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
    "image/jpeg"
  } else if lower.ends_with(".webp") {
    "image/webp"
  } else if lower.ends_with(".ico") {
    "image/x-icon"
  } else if lower.ends_with(".woff2") {
    "font/woff2"
  } else if lower.ends_with(".woff") {
    "font/woff"
  } else if lower.ends_with(".wasm") {
    "application/wasm"
  } else if lower.ends_with(".mp3") {
    "audio/mpeg"
  } else if lower.ends_with(".wav") {
    "audio/wav"
  } else if lower.ends_with(".ogg") {
    "audio/ogg"
  } else {
    "application/octet-stream"
  }
}

fn empty_response(status: u16) -> tauri::http::Response<Vec<u8>> {
  tauri::http::Response::builder()
    .status(status)
    .header("Access-Control-Allow-Origin", "*")
    .header("Cache-Control", "no-store")
    .body(Vec::new())
    .expect("static hotdist response")
}

pub fn serve_hotdist_request(
  app_data_dir: &Path,
  raw_path: &str,
) -> tauri::http::Response<Vec<u8>> {
  let clean = raw_path.trim_start_matches('/');
  if clean == "__rollback__" || clean == "__boot__.json" {
    clear_active_hot_bundle(app_data_dir);
    return empty_response(204);
  }
  empty_response(404)
}

fn build_http_client(timeout_secs: u64) -> Result<reqwest::Client, String> {
  crate::platform::new_reqwest_client_builder()
    .user_agent(format!(
      "multi-agent-account-manager/{}",
      env!("CARGO_PKG_VERSION")
    ))
    .connect_timeout(Duration::from_secs(10))
    .timeout(Duration::from_secs(timeout_secs))
    .build()
    .map_err(|e| format!("初始化网络客户端失败: {e}"))
}

async fn fetch_verified_manifest(
  server_base: &str,
) -> Result<Option<FrontendBundleManifest>, String> {
  let client = build_http_client(15)?;
  let url = format!("{server_base}/v1/frontend/latest");
  let resp = client
    .get(&url)
    .header("Accept", "application/json")
    .header("X-App-Version", env!("CARGO_PKG_VERSION"))
    .send()
    .await
    .map_err(|e| format!("获取前端热更新清单失败: {e}"))?;
  if !resp.status().is_success() {
    return Ok(None);
  }
  let body: FrontendLatestResp = resp
    .json()
    .await
    .map_err(|e| format!("解析前端热更新清单失败: {e}"))?;
  if body.version <= 0 || body.raw_payload.trim().is_empty() || body.signature.trim().is_empty() {
    return Ok(None);
  }
  if !verify_bundle_signature(body.version, &body.raw_payload, &body.signature) {
    return Ok(None);
  }
  let manifest: FrontendBundleManifest = serde_json::from_str(&body.raw_payload)
    .map_err(|e| format!("解析签名清单失败: {e}"))?;
  if manifest.bundle_version.trim().is_empty() || manifest.files.is_empty() {
    return Ok(None);
  }
  if !core_version_in_range(
    env!("CARGO_PKG_VERSION"),
    &manifest.min_core_version,
    &manifest.max_core_version,
  ) {
    return Ok(None);
  }
  if manifest
    .files
    .iter()
    .any(|f| !is_safe_rel_path(&f.path) || !is_valid_sha256_hex(&f.sha256))
  {
    return Ok(None);
  }
  let file_paths: HashSet<&str> = manifest.files.iter().map(|f| f.path.as_str()).collect();
  let entry_js_rel = match manifest.entry_js.strip_prefix('/') {
    Some(rel) if is_safe_rel_path(rel) && file_paths.contains(rel) => rel,
    _ => return Ok(None),
  };
  let _ = entry_js_rel;
  for css in &manifest.entry_css {
    match css.strip_prefix('/') {
      Some(rel) if is_safe_rel_path(rel) && file_paths.contains(rel) => {}
      _ => return Ok(None),
    }
  }
  Ok(Some(manifest))
}

fn has_valid_local_blob(blobs_dir: &Path, sha: &str, expected_size: u64) -> bool {
  let path = blobs_dir.join(sha);
  match std::fs::metadata(&path) {
    Ok(m) if m.is_file() => expected_size == 0 || m.len() == expected_size,
    _ => false,
  }
}

pub async fn check_frontend_hot_update(_app: &AppHandle) -> Option<FrontendHotUpdateCheck> {
  // Disabled in temporary OSS fork (maam-oss) to prevent official hot-updates from overwriting patches.
  None
}

fn emit_hot_progress(
  app: &AppHandle,
  stage: &str,
  downloaded: u64,
  total: Option<u64>,
  percent: Option<u8>,
  message: &str,
) {
  #[cfg(desktop)]
  {
    let _ = app.emit(
      "update-progress",
      crate::updater::UpdateProgressEvent {
        stage: stage.to_string(),
        downloaded,
        total,
        percent,
        message: message.to_string(),
      },
    );
  }
  #[cfg(not(desktop))]
  let _ = (app, stage, downloaded, total, percent, message);
}

static APPLY_IN_PROGRESS: AtomicBool = AtomicBool::new(false);

struct HotUpdateLockGuard;
impl Drop for HotUpdateLockGuard {
  fn drop(&mut self) {
    APPLY_IN_PROGRESS.store(false, Ordering::Release);
  }
}

pub async fn apply_frontend_hot_update(
  _app: &AppHandle,
) -> Result<crate::updater::InstallUpdateOutcome, String> {
  Err("当前为独立演进开源构建（叠号 OSS），已禁用官方前端增量热更新，请通过 Daiobs/maam-oss Release 更新。".to_string())
}

pub fn rollback_frontend_hot_update(app: &AppHandle) -> Result<(), String> {
  let app_data_dir = app
    .path()
    .app_data_dir()
    .map_err(|e| format!("无法获取应用数据目录: {e}"))?;
  clear_active_hot_bundle(&app_data_dir);
  Ok(())
}
