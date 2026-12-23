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
  if clean == "__rollback__" {
    clear_active_hot_bundle(app_data_dir);
    return empty_response(204);
  }
  if clean == "__boot__.json" {
    let manifest_path = hot_active_dir(app_data_dir).join("manifest.json");
    if !manifest_path.is_file() {
      return empty_response(204);
    }
    let mut st = load_hot_state(app_data_dir);
    let manifest: FrontendBundleManifest = match std::fs::read_to_string(&manifest_path)
      .ok()
      .and_then(|s| serde_json::from_str(&s).ok())
    {
      Some(m) => m,
      None => {
        clear_active_hot_bundle(app_data_dir);
        return empty_response(204);
      }
    };
    let core = env!("CARGO_PKG_VERSION");
    if !core_version_in_range(core, &manifest.min_core_version, &manifest.max_core_version) {
      clear_active_hot_bundle(app_data_dir);
      return empty_response(204);
    }
    if st.pending_boot >= MAX_PENDING_BOOTS {
      clear_active_hot_bundle(app_data_dir);
      return empty_response(204);
    }
    st.pending_boot = st.pending_boot.saturating_add(1);
    if st.active_version.is_empty() {
      st.active_version = manifest.bundle_version.clone();
    }
    if st.core_version.is_empty() {
      st.core_version = core.to_string();
    }
    save_hot_state(app_data_dir, &st);
    let payload = serde_json::json!({
      "bundleVersion": manifest.bundle_version,
      "entryJs": manifest.entry_js,
      "entryCss": manifest.entry_css,
    })
    .to_string();
    return tauri::http::Response::builder()
      .status(200)
      .header("Content-Type", "application/json; charset=utf-8")
      .header("Access-Control-Allow-Origin", "*")
      .header("Cache-Control", "no-store")
      .body(payload.into_bytes())
      .unwrap_or_else(|_| empty_response(500));
  }

  if !is_safe_rel_path(clean) {
    return empty_response(404);
  }
  let file_path = hot_active_dir(app_data_dir).join(clean);
  let bytes = match std::fs::read(&file_path) {
    Ok(b) => b,
    Err(_) => return empty_response(404),
  };
  let mime = mime_type_for_path(clean);
  tauri::http::Response::builder()
    .status(200)
    .header("Content-Type", mime)
    .header("Access-Control-Allow-Origin", "*")
    .header("Cache-Control", "public, max-age=31536000, immutable")
    .body(bytes)
    .unwrap_or_else(|_| empty_response(500))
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

pub async fn check_frontend_hot_update(app: &AppHandle) -> Option<FrontendHotUpdateCheck> {
  let server_base = server_base_url()?;
  if parse_verifying_key().is_none() {
    return None;
  }
  let app_data_dir = app.path().app_data_dir().ok()?;
  let active_ver = active_hot_bundle_version(app);
  let manifest = fetch_verified_manifest(&server_base).await.ok().flatten()?;
  if active_ver.as_deref() == Some(manifest.bundle_version.as_str()) {
    return Some(FrontendHotUpdateCheck {
      available: false,
      active_version: active_ver,
      ..Default::default()
    });
  }
  let blobs_dir = hot_blobs_dir(&app_data_dir);
  let mut changed_files = 0usize;
  let mut changed_bytes = 0u64;
  let mut seen_shas = HashSet::new();
  for f in &manifest.files {
    let sha = f.sha256.to_ascii_lowercase();
    if seen_shas.insert(sha.clone()) && !has_valid_local_blob(&blobs_dir, &sha, f.size) {
      changed_files += 1;
      changed_bytes = changed_bytes.saturating_add(f.size);
    }
  }
  Some(FrontendHotUpdateCheck {
    available: true,
    bundle_version: Some(manifest.bundle_version),
    notes: (!manifest.notes.trim().is_empty()).then_some(manifest.notes),
    changed_files,
    total_files: manifest.files.len(),
    changed_bytes,
    active_version: active_ver,
  })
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
  app: &AppHandle,
) -> Result<crate::updater::InstallUpdateOutcome, String> {
  if APPLY_IN_PROGRESS
    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
    .is_err()
  {
    return Err("正在应用热更新，请勿重复操作".to_string());
  }
  let _lock_guard = HotUpdateLockGuard;
  let server_base = server_base_url().ok_or_else(|| "未配置服务端地址，无法增量热更新".to_string())?;
  if parse_verifying_key().is_none() {
    return Err("当前构建未内置验签公钥，无法增量热更新".to_string());
  }
  let app_data_dir = app
    .path()
    .app_data_dir()
    .map_err(|e| format!("无法获取应用数据目录: {e}"))?;
  let manifest = fetch_verified_manifest(&server_base)
    .await?
    .ok_or_else(|| "暂无兼容当前内核的签名热更新包".to_string())?;

  let blobs_dir = hot_blobs_dir(&app_data_dir);
  std::fs::create_dir_all(&blobs_dir).map_err(|e| format!("创建热更新缓存目录失败: {e}"))?;

  let mut missing: Vec<(String, u64)> = Vec::new();
  let mut seen = HashSet::new();
  for f in &manifest.files {
    let sha = f.sha256.to_ascii_lowercase();
    if seen.insert(sha.clone()) && !has_valid_local_blob(&blobs_dir, &sha, f.size) {
      missing.push((sha, f.size));
    }
  }
  let total_bytes: u64 = missing.iter().map(|(_, s)| *s).sum();
  let mut done_bytes = 0u64;
  let client = build_http_client(45)?;

  emit_hot_progress(
    app,
    "downloading",
    0,
    Some(total_bytes),
    Some(0),
    &format!("正在下载增量资源 ({} 个变更文件)...", missing.len()),
  );

  for (idx, (sha, _size)) in missing.iter().enumerate() {
    let url = format!("{server_base}/v1/frontend/blobs/{sha}");
    let resp = client
      .get(&url)
      .header("X-App-Version", env!("CARGO_PKG_VERSION"))
      .send()
      .await
      .map_err(|e| format!("下载增量文件失败: {e}"))?;
    if !resp.status().is_success() {
      return Err(format!("下载增量文件失败 (HTTP {})", resp.status()));
    }
    let bytes = resp
      .bytes()
      .await
      .map_err(|e| format!("读取增量文件内容失败: {e}"))?;
    if bytes.len() > MAX_BLOB_BYTES {
      return Err("增量文件超过大小上限".to_string());
    }
    let actual_sha = sha256_hex(&bytes);
    if actual_sha != *sha {
      return Err("增量文件哈希校验失败".to_string());
    }
    let tmp = blobs_dir.join(format!("{sha}.tmp"));
    let dst = blobs_dir.join(sha);
    std::fs::write(&tmp, &bytes).map_err(|e| format!("写入缓存文件失败: {e}"))?;
    std::fs::rename(&tmp, &dst).map_err(|e| format!("保存缓存文件失败: {e}"))?;
    done_bytes = done_bytes.saturating_add(bytes.len() as u64);
    let pct = if total_bytes > 0 {
      ((done_bytes.saturating_mul(100)) / total_bytes).min(99) as u8
    } else {
      (((idx + 1) * 100) / missing.len().max(1)).min(99) as u8
    };
    emit_hot_progress(
      app,
      "downloading",
      done_bytes,
      Some(total_bytes),
      Some(pct),
      &format!("正在下载增量资源 ({}/{})...", idx + 1, missing.len()),
    );
  }

  let root = hot_root_dir(&app_data_dir);
  let staging = root.join("staging");
  let active = hot_active_dir(&app_data_dir);
  let old = root.join("active.old");
  if staging.exists() {
    let _ = std::fs::remove_dir_all(&staging);
  }
  std::fs::create_dir_all(&staging).map_err(|e| format!("创建暂存目录失败: {e}"))?;

  for f in &manifest.files {
    let sha = f.sha256.to_ascii_lowercase();
    let src = blobs_dir.join(&sha);
    let dst = staging.join(&f.path);
    if let Some(parent) = dst.parent() {
      std::fs::create_dir_all(parent).map_err(|e| format!("创建资源目录失败: {e}"))?;
    }
    std::fs::copy(&src, &dst).map_err(|e| format!("装配资源文件失败: {e}"))?;
  }
  let manifest_json = serde_json::to_string(&manifest)
    .map_err(|e| format!("序列化热更新清单失败: {e}"))?;
  std::fs::write(staging.join("manifest.json"), manifest_json)
    .map_err(|e| format!("写入热更新清单失败: {e}"))?;

  if old.exists() {
    let _ = std::fs::remove_dir_all(&old);
  }
  if active.exists() {
    std::fs::rename(&active, &old).map_err(|e| format!("切换旧版本目录失败: {e}"))?;
  }
  if let Err(e) = std::fs::rename(&staging, &active) {
    if old.exists() {
      let _ = std::fs::rename(&old, &active);
    }
    return Err(format!("激活热更新目录失败: {e}"));
  }
  if old.exists() {
    let _ = std::fs::remove_dir_all(&old);
  }

  save_hot_state(
    &app_data_dir,
    &HotDistState {
      active_version: manifest.bundle_version.clone(),
      core_version: env!("CARGO_PKG_VERSION").to_string(),
      pending_boot: 0,
      verified: false,
    },
  );

  // Prune blobs no longer referenced by the active manifest
  if let Ok(entries) = std::fs::read_dir(&blobs_dir) {
    for entry in entries.flatten() {
      let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
      if is_valid_sha256_hex(&name) && !seen.contains(&name) {
        let _ = std::fs::remove_file(entry.path());
      }
    }
  }

  emit_hot_progress(
    app,
    "ready",
    total_bytes,
    Some(total_bytes),
    Some(100),
    "增量热更新已就绪",
  );

  Ok(crate::updater::InstallUpdateOutcome {
    status: "hot_applied".to_string(),
    message: format!(
      "增量热更新 v{} 已就绪，正在刷新界面...",
      manifest.bundle_version
    ),
  })
}

pub fn rollback_frontend_hot_update(app: &AppHandle) -> Result<(), String> {
  let app_data_dir = app
    .path()
    .app_data_dir()
    .map_err(|e| format!("无法获取应用数据目录: {e}"))?;
  clear_active_hot_bundle(&app_data_dir);
  Ok(())
}
