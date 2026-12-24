use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{Mutex, OnceCell};
use url::Url;

const PRO_PUBLIC_KEY_B64: &str = match option_env!("DIEHAO_PRO_PUBLIC_KEY_B64") {
  Some(v) => v,
  None => "",
};

const SPONSORS_SIGN_PREFIX: &str = "DHSPN1";
static UI_ENGLISH: AtomicBool = AtomicBool::new(false);

pub fn set_ui_language(english: bool) {
  UI_ENGLISH.store(english, Ordering::Relaxed);
}

fn accept_language_header() -> &'static str {
  if UI_ENGLISH.load(Ordering::Relaxed) {
    "en"
  } else {
    "zh-CN"
  }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SponsorItem {
  pub id: String,
  pub name: String,
  #[serde(default)]
  pub logo_url: String,
  #[serde(default)]
  pub logo_dark_url: String,
  #[serde(default)]
  pub banner_url: String,
  #[serde(default)]
  pub poster_url: String,
  #[serde(default)]
  pub sidebar_image_url: String,
  #[serde(default)]
  pub mobile_banner_url: String,
  #[serde(default)]
  pub mobile_banner_en_url: String,
  #[serde(default)]
  pub desktop_banner_url: String,
  #[serde(default)]
  pub desktop_banner_en_url: String,
  #[serde(default = "default_banner_tone")]
  pub banner_tone: String,
  #[serde(default)]
  pub category: String,
  #[serde(default)]
  pub tagline: String,
  #[serde(default)]
  pub perks: Vec<String>,
  #[serde(default = "default_placements")]
  pub placements: Vec<String>,
  #[serde(default)]
  pub featured: bool,
  #[serde(default)]
  pub badge: String,
  #[serde(default = "default_badge_tone")]
  pub badge_tone: String,
  #[serde(default)]
  pub coupon_code: String,
  #[serde(default)]
  pub coupon_note: String,
  #[serde(default = "default_platforms")]
  pub platforms: Vec<String>,
  #[serde(default)]
  pub min_version: String,
  #[serde(default)]
  pub max_version: String,
  #[serde(default = "default_cta_text")]
  pub cta_text: String,
  pub link_url: String,
  #[serde(default)]
  pub weight: i64,
  #[serde(default)]
  pub duration_sec: u32,
  #[serde(default = "default_true")]
  pub enabled: bool,
  #[serde(default = "default_public_visibility")]
  pub visibility: String,
  #[serde(default)]
  pub start_at_ms: i64,
  #[serde(default)]
  pub end_at_ms: i64,
}

fn default_placements() -> Vec<String> {
  vec!["welfare".to_string()]
}

fn default_badge_tone() -> String {
  "accent".to_string()
}

fn default_banner_tone() -> String {
  "default".to_string()
}

fn default_platforms() -> Vec<String> {
  vec!["all".to_string()]
}

fn default_cta_text() -> String {
  "前往领取".to_string()
}

fn default_true() -> bool {
  true
}

fn default_public_visibility() -> String {
  "public".to_string()
}

fn default_sidebar_layout() -> String {
  "carousel".to_string()
}

fn default_carousel_interval_sec() -> u32 {
  6
}

fn default_carousel_order() -> String {
  "weight".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SponsorsPayload {
  pub enabled: bool,
  #[serde(default)]
  pub visibility: String,
  #[serde(default)]
  pub preview_mode: bool,
  #[serde(default)]
  pub banner_dismissible: bool,
  #[serde(default = "default_sidebar_layout")]
  pub sidebar_layout: String,
  #[serde(default = "default_carousel_interval_sec")]
  pub carousel_interval_sec: u32,
  #[serde(default = "default_carousel_order")]
  pub carousel_order: String,
  pub entry_text: String,
  pub entry_badge: String,
  pub title: String,
  pub subtitle: String,
  pub items: Vec<SponsorItem>,
  pub version: i64,
  pub updated_at_ms: i64,
}

impl SponsorsPayload {
  pub fn disabled() -> Self {
    Self {
      enabled: false,
      visibility: "off".to_string(),
      preview_mode: false,
      banner_dismissible: false,
      sidebar_layout: default_sidebar_layout(),
      carousel_interval_sec: default_carousel_interval_sec(),
      carousel_order: default_carousel_order(),
      entry_text: "赞助商".to_string(),
      entry_badge: String::new(),
      title: "赞助商".to_string(),
      subtitle: String::new(),
      items: Vec::new(),
      version: 0,
      updated_at_ms: 0,
    }
  }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LotteryPrize {
  pub name: String,
  #[serde(default)]
  pub name_en: String,
  pub kind: String,
  #[serde(default)]
  pub value: String,
  pub count: usize,
  #[serde(default)]
  pub link_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LotteryRound {
  pub id: String,
  pub title: String,
  #[serde(default)]
  pub title_en: String,
  #[serde(default)]
  pub description: String,
  #[serde(default)]
  pub description_en: String,
  #[serde(default)]
  pub prizes: Vec<LotteryPrize>,
  pub status: String,
  #[serde(default = "default_public_visibility")]
  pub visibility: String,
  #[serde(default)]
  pub require_device: bool,
  #[serde(default)]
  pub require_email: bool,
  #[serde(default)]
  pub min_account_age_hours: i64,
  #[serde(default)]
  pub start_at_ms: i64,
  #[serde(default)]
  pub draw_at_ms: i64,
  #[serde(default)]
  pub drawn_at_ms: i64,
  #[serde(default)]
  pub created_at_ms: i64,
  #[serde(default)]
  pub entry_count: i64,
  #[serde(default)]
  pub winner_count: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LotteryWinItem {
  pub id: String,
  #[serde(default)]
  pub round_id: String,
  #[serde(default)]
  pub round_title: String,
  #[serde(default)]
  pub round_title_en: String,
  pub prize_name: String,
  #[serde(default)]
  pub prize_name_en: String,
  pub prize_kind: String,
  #[serde(default)]
  pub prize_value: String,
  #[serde(default)]
  pub reward_code: String,
  #[serde(default)]
  pub link_url: String,
  #[serde(default)]
  pub status: String,
  #[serde(default = "default_empty_obj")]
  pub payload: Value,
  #[serde(default)]
  pub admin_note: String,
  #[serde(default)]
  pub created_at_ms: i64,
  #[serde(default)]
  pub issued_at_ms: i64,
  #[serde(default)]
  pub claimed_at_ms: i64,
}

fn default_empty_obj() -> Value {
  json!({})
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LotteryPublicWinner {
  pub username_masked: String,
  pub prize_name: String,
  #[serde(default)]
  pub prize_name_en: String,
  pub prize_kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LotteryCurrentPayload {
  pub logged_in: bool,
  #[serde(default)]
  pub preview_mode: bool,
  pub need_email_bind: bool,
  pub unclaimed_count: i64,
  pub round: Option<LotteryRound>,
  pub joined: bool,
  pub eligible: bool,
  pub ineligible_reason: String,
  pub my_win: Option<LotteryWinItem>,
  pub my_wins: Vec<LotteryWinItem>,
  pub winners: Vec<LotteryPublicWinner>,
}

impl LotteryCurrentPayload {
  pub fn empty() -> Self {
    Self {
      logged_in: false,
      preview_mode: false,
      need_email_bind: false,
      unclaimed_count: 0,
      round: None,
      joined: false,
      eligible: false,
      ineligible_reason: String::new(),
      my_win: None,
      my_wins: Vec::new(),
      winners: Vec::new(),
    }
  }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MyWinsPayload {
  pub logged_in: bool,
  pub unclaimed_count: i64,
  pub items: Vec<LotteryWinItem>,
}

impl MyWinsPayload {
  pub fn empty() -> Self {
    Self {
      logged_in: false,
      unclaimed_count: 0,
      items: Vec::new(),
    }
  }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LotteryJoinResult {
  pub round_id: String,
  pub joined: bool,
  pub already_joined: bool,
  pub entry_count: i64,
}

const SPONSORS_SOFT_TTL: Duration = Duration::from_secs(60);
const SPONSORS_OFFLINE_MAX_AGE: Duration = Duration::from_secs(7 * 24 * 3600);

struct SponsorsCacheEntry {
  cache_key: String,
  etag: String,
  fetched_at: Instant,
  cached_at: Instant,
  has_missing_images: bool,
  inlined_images: std::collections::HashMap<String, String>,
  payload: SponsorsPayload,
}

async fn fallback_cached_sponsors(
  cache_lock: &Mutex<Option<SponsorsCacheEntry>>,
  cache_key: &str,
  start_gen: u64,
) -> SponsorsPayload {
  let guard = cache_lock.lock().await;
  if SPONSORS_CACHE_GEN.load(Ordering::SeqCst) == start_gen {
    if let Some(ref entry) = *guard {
      if entry.cache_key == cache_key && entry.cached_at.elapsed() < SPONSORS_OFFLINE_MAX_AGE {
        return filter_active_sponsors(entry.payload.clone());
      }
    }
  }
  SponsorsPayload::disabled()
}

fn token_fingerprint(token: Option<&str>) -> String {
  let Some(raw) = token.map(str::trim).filter(|s| !s.is_empty()) else {
    return "anon".to_string();
  };
  let mut h: u64 = 0xcbf29ce484222325;
  for &b in raw.as_bytes() {
    h ^= b as u64;
    h = h.wrapping_mul(0x100000001b3);
  }
  format!("{h:016x}")
}

struct LotteryCacheEntry {
  cache_key: String,
  fetched_at: Instant,
  payload: LotteryCurrentPayload,
}

static SPONSORS_CACHE: OnceCell<Mutex<Option<SponsorsCacheEntry>>> = OnceCell::const_new();
static LOTTERY_CACHE: OnceCell<Mutex<Option<LotteryCacheEntry>>> = OnceCell::const_new();
static SPONSORS_CACHE_GEN: AtomicU64 = AtomicU64::new(0);
static LOTTERY_CACHE_GEN: AtomicU64 = AtomicU64::new(0);
static SHARED_HTTP_CLIENT: OnceLock<Result<reqwest::Client, String>> = OnceLock::new();

fn now_ms_i64() -> i64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_millis() as i64)
    .unwrap_or(0)
}

fn is_safe_http_url(raw: &str) -> bool {
  let Ok(parsed) = Url::parse(raw.trim()) else {
    return false;
  };
  matches!(parsed.scheme(), "https" | "http")
    && parsed.host_str().is_some_and(|h| !h.is_empty())
}

fn is_safe_external_link_url(raw: &str) -> bool {
  let Ok(parsed) = Url::parse(raw.trim()) else {
    return false;
  };
  parsed.scheme() == "https" && parsed.host_str().is_some_and(|h| !h.is_empty())
}

fn is_safe_data_image_url(raw: &str) -> bool {
  let clean = raw.trim();
  if clean.len() > 720 * 1024 {
    return false;
  }
  let lower = clean.to_ascii_lowercase();
  lower.starts_with("data:image/png;base64,")
    || lower.starts_with("data:image/jpeg;base64,")
    || lower.starts_with("data:image/jpg;base64,")
    || lower.starts_with("data:image/webp;base64,")
    || lower.starts_with("data:image/gif;base64,")
}

fn is_allowed_server_base(raw: &str) -> Option<String> {
  let clean = raw.trim().trim_end_matches('/');
  if clean.is_empty() {
    return None;
  }
  let parsed = Url::parse(clean).ok()?;
  if parsed.query().is_some() || parsed.fragment().is_some() {
    return None;
  }
  let allowed = parsed.scheme() == "https"
    || (parsed.scheme() == "http"
      && parsed.host_str().is_some_and(|h| {
        h.eq_ignore_ascii_case("127.0.0.1") || h.eq_ignore_ascii_case("localhost")
      }));
  if allowed {
    Some(clean.to_string())
  } else {
    None
  }
}

pub fn resolve_welfare_base_url(fallback_url: Option<&str>) -> Option<(String, bool)> {
  if let Some(official) = crate::self_hosted_sync::official_server_url() {
    if let Some(clean) = is_allowed_server_base(&official) {
      return Some((clean, true));
    }
  }
  if let Some(fb) = fallback_url.and_then(is_allowed_server_base) {
    return Some((fb, false));
  }
  None
}

fn resolve_same_origin_token<'a>(
  fallback_url: Option<&str>,
  token: Option<&'a str>,
  target_base: &str,
) -> Option<&'a str> {
  let clean_tok = token.map(str::trim).filter(|s| !s.is_empty())?;
  let origin_url = fallback_url.map(str::trim).filter(|s| !s.is_empty())?;
  if crate::self_hosted_sync::same_server_origin(origin_url, target_base) {
    Some(clean_tok)
  } else {
    None
  }
}

fn shared_http_client() -> Result<&'static reqwest::Client, String> {
  let res = SHARED_HTTP_CLIENT.get_or_init(|| {
    crate::platform::new_reqwest_client_builder()
      .user_agent(format!(
        "multi-agent-account-manager/{}",
        env!("CARGO_PKG_VERSION")
      ))
      .build()
      .map_err(|e| format!("初始化网络客户端失败: {e}"))
  });
  res.as_ref().map_err(Clone::clone)
}

async fn inline_sponsor_image_if_remote(raw_url: &str, max_bytes: usize) -> String {
  let clean = raw_url.trim();
  if clean.is_empty() {
    return String::new();
  }
  if is_safe_data_image_url(clean) {
    return clean.to_string();
  }
  if !is_safe_http_url(clean) {
    return String::new();
  }
  let Ok(client) = shared_http_client() else {
    return String::new();
  };
  let Ok(resp) = client
    .get(clean)
    .timeout(Duration::from_secs(5))
    .send()
    .await
  else {
    return String::new();
  };
  if !resp.status().is_success() {
    return String::new();
  }
  let mime = resp
    .headers()
    .get(reqwest::header::CONTENT_TYPE)
    .and_then(|v| v.to_str().ok())
    .unwrap_or("")
    .split(';')
    .next()
    .unwrap_or("")
    .trim()
    .to_ascii_lowercase();
  let safe_mime = match mime.as_str() {
    "image/png" => "image/png",
    "image/jpeg" | "image/jpg" => "image/jpeg",
    "image/webp" => "image/webp",
    "image/gif" => "image/gif",
    _ => return String::new(),
  };
  let Ok(bytes) = resp.bytes().await else {
    return String::new();
  };
  if bytes.is_empty() || bytes.len() > max_bytes {
    return String::new();
  }
  format!("data:{safe_mime};base64,{}", STANDARD.encode(&bytes))
}

fn filter_active_sponsors(mut payload: SponsorsPayload) -> SponsorsPayload {
  let now = now_ms_i64();
  payload.items.retain(|it| {
    it.enabled
      && (it.start_at_ms <= 0 || now >= it.start_at_ms)
      && (it.end_at_ms <= 0 || now < it.end_at_ms)
  });
  payload.enabled = !payload.items.is_empty();
  payload
}

fn decode_verifying_key(key_b64: &str) -> Result<VerifyingKey, String> {
  let clean = key_b64.trim();
  if clean.is_empty() {
    return Err("未配置验签公钥".to_string());
  }
  let bytes = URL_SAFE_NO_PAD
    .decode(clean)
    .or_else(|_| STANDARD.decode(clean))
    .map_err(|_| "验签公钥编码无效".to_string())?;
  let arr: [u8; 32] = bytes
    .try_into()
    .map_err(|_| "验签公钥长度无效".to_string())?;
  VerifyingKey::from_bytes(&arr).map_err(|_| "验签公钥格式无效".to_string())
}

fn verify_sponsors_signature(version: i64, raw_payload: &str, sig_b64: &str) -> Result<(), String> {
  if version <= 0 || raw_payload.trim().is_empty() || sig_b64.trim().is_empty() {
    return Err("赞助配置签名缺失".to_string());
  }
  let vk = decode_verifying_key(PRO_PUBLIC_KEY_B64)?;
  let sig_bytes = URL_SAFE_NO_PAD
    .decode(sig_b64.trim())
    .map_err(|_| "赞助配置签名编码无效".to_string())?;
  let sig_arr: [u8; 64] = sig_bytes
    .try_into()
    .map_err(|_| "赞助配置签名长度无效".to_string())?;
  let sig = Signature::from_bytes(&sig_arr);
  let msg = format!("{SPONSORS_SIGN_PREFIX}.{version}.{raw_payload}");
  vk.verify_strict(msg.as_bytes(), &sig)
    .map_err(|_| "赞助配置签名校验失败".to_string())
}

fn current_platform_tag() -> &'static str {
  #[cfg(any(target_os = "android", target_os = "ios"))]
  {
    "mobile"
  }
  #[cfg(not(any(target_os = "android", target_os = "ios")))]
  {
    "desktop"
  }
}

fn parse_semver_tuple(raw: &str) -> Option<(u64, u64, u64)> {
  let clean = raw.trim().trim_start_matches('v').trim_start_matches('V');
  if clean.is_empty() {
    return None;
  }
  let base = clean.split('-').next().unwrap_or(clean);
  let mut parts = base.split('.');
  let maj = parts.next()?.parse::<u64>().ok()?;
  let min = parts.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
  let pat = parts.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
  Some((maj, min, pat))
}

fn sponsor_matches_client(it: &SponsorItem) -> bool {
  let plat = current_platform_tag();
  let plat_ok = it.platforms.is_empty()
    || it
      .platforms
      .iter()
      .any(|p| p.eq_ignore_ascii_case("all") || p.eq_ignore_ascii_case(plat));
  if !plat_ok {
    return false;
  }
  if let Some(cur) = parse_semver_tuple(env!("CARGO_PKG_VERSION")) {
    if let Some(min_v) = parse_semver_tuple(&it.min_version) {
      if cur < min_v {
        return false;
      }
    }
    if let Some(max_v) = parse_semver_tuple(&it.max_version) {
      if cur > max_v {
        return false;
      }
    }
  }
  true
}

fn sanitize_sponsors(val: &Value, version: i64, updated_at_ms: i64) -> SponsorsPayload {
  let enabled = val
    .get("enabled")
    .and_then(|v| v.as_bool())
    .unwrap_or(false);
  if !enabled {
    return SponsorsPayload::disabled();
  }
  let entry_text = val
    .get("entryText")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .unwrap_or("赞助商")
    .to_string();
  let entry_badge = val
    .get("entryBadge")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .unwrap_or("")
    .to_string();
  let title = val
    .get("title")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .unwrap_or("赞助商")
    .to_string();
  let subtitle = val
    .get("subtitle")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .unwrap_or("")
    .to_string();

  let now = now_ms_i64();
  let mut items: Vec<SponsorItem> = val
    .get("items")
    .and_then(|v| v.as_array())
    .map(|arr| {
      arr
        .iter()
        .filter_map(|raw| serde_json::from_value::<SponsorItem>(raw.clone()).ok())
        .filter(|it| {
          it.enabled
            && !it.name.trim().is_empty()
            && is_safe_external_link_url(&it.link_url)
            && (it.start_at_ms <= 0 || now >= it.start_at_ms)
            && (it.end_at_ms <= 0 || now < it.end_at_ms)
            && sponsor_matches_client(it)
        })
        .map(|mut it| {
          for u in [
            &mut it.logo_url,
            &mut it.logo_dark_url,
            &mut it.banner_url,
            &mut it.poster_url,
            &mut it.sidebar_image_url,
            &mut it.mobile_banner_url,
            &mut it.mobile_banner_en_url,
            &mut it.desktop_banner_url,
            &mut it.desktop_banner_en_url,
          ] {
            if !u.is_empty() && !is_safe_data_image_url(u) && !is_safe_http_url(u) {
              u.clear();
            }
          }
          if it.poster_url.is_empty() && !it.banner_url.is_empty() {
            it.poster_url = it.banner_url.clone();
          }
          let tone = it.banner_tone.trim().to_ascii_lowercase();
          it.banner_tone = match tone.as_str() {
            "blue" | "emerald" | "amber" | "default" => tone,
            _ => "default".to_string(),
          };
          if it.placements.is_empty() {
            it.placements = default_placements();
          }
          it.duration_sec = it.duration_sec.min(120);
          it
        })
        .collect()
    })
    .unwrap_or_default();

  let carousel_order = match val
    .get("carouselOrder")
    .and_then(|v| v.as_str())
    .map(|s| s.trim().to_ascii_lowercase())
    .as_deref()
  {
    Some("manual") => "manual".to_string(),
    _ => "weight".to_string(),
  };
  let carousel_interval_sec = val
    .get("carouselIntervalSec")
    .and_then(|v| v.as_u64())
    .map(|v| v.clamp(2, 120) as u32)
    .unwrap_or(6);

  if carousel_order != "manual" {
    items.sort_by(|a, b| b.featured.cmp(&a.featured).then_with(|| b.weight.cmp(&a.weight)));
  }

  let visibility = val
    .get("visibility")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .unwrap_or("public")
    .to_string();
  let preview_mode = val
    .get("previewMode")
    .and_then(|v| v.as_bool())
    .unwrap_or(false);
  let banner_dismissible = val
    .get("bannerDismissible")
    .and_then(|v| v.as_bool())
    .unwrap_or(false);
  let sidebar_layout = match val
    .get("sidebarLayout")
    .and_then(|v| v.as_str())
    .map(|s| s.trim().to_ascii_lowercase())
    .as_deref()
  {
    Some("dual") => "dual".to_string(),
    _ => "carousel".to_string(),
  };

  SponsorsPayload {
    enabled: !items.is_empty(),
    visibility,
    preview_mode,
    banner_dismissible,
    sidebar_layout,
    carousel_interval_sec,
    carousel_order,
    entry_text,
    entry_badge,
    title,
    subtitle,
    items,
    version,
    updated_at_ms,
  }
}

pub async fn fetch_sponsors(
  fallback_url: Option<&str>,
  token: Option<&str>,
  force: bool,
) -> SponsorsPayload {
  let Some((base_url, is_official)) = resolve_welfare_base_url(fallback_url) else {
    return SponsorsPayload::disabled();
  };

  let clean_token = resolve_same_origin_token(fallback_url, token, &base_url);
  let cache_key = format!(
    "{}|{}|{}",
    base_url,
    token_fingerprint(clean_token),
    accept_language_header()
  );
  let start_gen = SPONSORS_CACHE_GEN.load(Ordering::SeqCst);

  let cache_lock = SPONSORS_CACHE
    .get_or_init(|| async { Mutex::new(None) })
    .await;

  let (prev_etag, prev_has_missing_images, prev_images) = {
    let guard = cache_lock.lock().await;
    if let Some(ref entry) = *guard {
      if entry.cache_key == cache_key {
        if !force && !entry.has_missing_images && entry.fetched_at.elapsed() < SPONSORS_SOFT_TTL {
          return filter_active_sponsors(entry.payload.clone());
        }
        (
          Some(entry.etag.clone()),
          entry.has_missing_images,
          entry.inlined_images.clone(),
        )
      } else {
        (None, false, std::collections::HashMap::new())
      }
    } else {
      (None, false, std::collections::HashMap::new())
    }
  };

  let Ok(client) = shared_http_client() else {
    return fallback_cached_sponsors(cache_lock, &cache_key, start_gen).await;
  };
  let url = format!("{base_url}/v1/sponsors/latest");
  let mut req = client
    .get(&url)
    .timeout(Duration::from_secs(6))
    .header("Accept-Language", accept_language_header());
  if let Some(tok) = clean_token {
    req = req.bearer_auth(tok);
  }
  if !force && !prev_has_missing_images {
    if let Some(etag) = prev_etag.as_deref().filter(|s| !s.is_empty()) {
      req = req.header(reqwest::header::IF_NONE_MATCH, etag);
    }
  }

  let resp = match req.send().await {
    Ok(r) => r,
    Err(_) => return fallback_cached_sponsors(cache_lock, &cache_key, start_gen).await,
  };

  if resp.status() == reqwest::StatusCode::NOT_MODIFIED {
    let mut guard = cache_lock.lock().await;
    if SPONSORS_CACHE_GEN.load(Ordering::SeqCst) == start_gen {
      if let Some(ref mut entry) = *guard {
        if entry.cache_key == cache_key {
          let now = Instant::now();
          entry.fetched_at = now;
          entry.cached_at = now;
          entry.payload = filter_active_sponsors(entry.payload.clone());
          return entry.payload.clone();
        }
      }
    }
    return SponsorsPayload::disabled();
  }

  if !resp.status().is_success() {
    return fallback_cached_sponsors(cache_lock, &cache_key, start_gen).await;
  }

  let etag = resp
    .headers()
    .get(reqwest::header::ETAG)
    .and_then(|v| v.to_str().ok())
    .unwrap_or("")
    .to_string();

  let Ok(body) = resp.json::<Value>().await else {
    return fallback_cached_sponsors(cache_lock, &cache_key, start_gen).await;
  };

  let version = body.get("version").and_then(|v| v.as_i64()).unwrap_or(0);
  let updated_at_ms = body.get("updatedAtMs").and_then(|v| v.as_i64()).unwrap_or(0);
  let raw_payload = body.get("rawPayload").and_then(|v| v.as_str()).unwrap_or("");
  let signature = body.get("signature").and_then(|v| v.as_str()).unwrap_or("");

  let require_sig = is_official && !PRO_PUBLIC_KEY_B64.trim().is_empty();
  let sponsors_val = if require_sig {
    if version <= 0 || verify_sponsors_signature(version, raw_payload, signature).is_err() {
      if version == 0
        && body
          .get("sponsors")
          .and_then(|s| s.get("enabled"))
          .and_then(|v| v.as_bool())
          == Some(false)
      {
        let mut guard = cache_lock.lock().await;
        if SPONSORS_CACHE_GEN.load(Ordering::SeqCst) == start_gen {
          *guard = None;
        }
      }
      return SponsorsPayload::disabled();
    }
    match serde_json::from_str::<Value>(raw_payload) {
      Ok(v) => v,
      Err(_) => return fallback_cached_sponsors(cache_lock, &cache_key, start_gen).await,
    }
  } else {
    body.get("sponsors").cloned().unwrap_or_else(|| json!({}))
  };

  let mut payload = sanitize_sponsors(&sponsors_val, version, updated_at_ms);
  let mut has_missing_images = false;
  let mut inlined_cache: std::collections::HashMap<String, String> =
    std::collections::HashMap::new();
  for item in &mut payload.items {
    let slots: [(&mut String, usize); 9] = [
      (&mut item.logo_url, 512 * 1024),
      (&mut item.logo_dark_url, 512 * 1024),
      (&mut item.banner_url, 1024 * 1024),
      (&mut item.poster_url, 1024 * 1024),
      (&mut item.sidebar_image_url, 1024 * 1024),
      (&mut item.mobile_banner_url, 1024 * 1024),
      (&mut item.mobile_banner_en_url, 1024 * 1024),
      (&mut item.desktop_banner_url, 1024 * 1024),
      (&mut item.desktop_banner_en_url, 1024 * 1024),
    ];
    for (field, max_bytes) in slots {
      if field.is_empty() || is_safe_data_image_url(field) {
        continue;
      }
      if let Some(cached) = inlined_cache.get(field.as_str()) {
        *field = cached.clone();
      } else {
        let orig = field.clone();
        let res = inline_sponsor_image_if_remote(&orig, max_bytes).await;
        let resolved = if res.is_empty() {
          has_missing_images = true;
          prev_images
            .get(&orig)
            .filter(|v| !v.is_empty())
            .cloned()
            .unwrap_or_default()
        } else {
          res
        };
        inlined_cache.insert(orig, resolved.clone());
        *field = resolved;
      }
    }
  }
  let mut guard = cache_lock.lock().await;
  if SPONSORS_CACHE_GEN.load(Ordering::SeqCst) == start_gen {
    let now = Instant::now();
    *guard = Some(SponsorsCacheEntry {
      cache_key,
      etag,
      fetched_at: now,
      cached_at: now,
      has_missing_images,
      inlined_images: inlined_cache,
      payload: payload.clone(),
    });
  }
  payload
}

pub async fn invalidate_sponsors_cache() {
  SPONSORS_CACHE_GEN.fetch_add(1, Ordering::SeqCst);
  if let Some(lock) = SPONSORS_CACHE.get() {
    let mut guard = lock.lock().await;
    *guard = None;
  }
}

pub async fn invalidate_lottery_cache() {
  LOTTERY_CACHE_GEN.fetch_add(1, Ordering::SeqCst);
  if let Some(lock) = LOTTERY_CACHE.get() {
    let mut guard = lock.lock().await;
    *guard = None;
  }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnnouncementItem {
  #[serde(default)]
  pub id: String,
  #[serde(default)]
  pub title: String,
  #[serde(default)]
  pub title_en: String,
  #[serde(default)]
  pub body: String,
  #[serde(default)]
  pub body_en: String,
  #[serde(default)]
  pub level: String,
  #[serde(default)]
  pub display_mode: String,
  #[serde(default)]
  pub action_text: String,
  #[serde(default)]
  pub action_text_en: String,
  #[serde(default)]
  pub action_url: String,
  #[serde(default)]
  pub pinned: bool,
  #[serde(default)]
  pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnnouncementsPayload {
  pub version: i64,
  pub updated_at_ms: i64,
  pub items: Vec<AnnouncementItem>,
}

impl AnnouncementsPayload {
  pub fn empty() -> Self {
    Self {
      version: 0,
      updated_at_ms: 0,
      items: Vec::new(),
    }
  }
}

struct AnnouncementsCacheEntry {
  cache_key: String,
  fetched_at: Instant,
  payload: AnnouncementsPayload,
}

static ANNOUNCEMENTS_CACHE: OnceCell<Mutex<Option<AnnouncementsCacheEntry>>> = OnceCell::const_new();

pub async fn fetch_announcements(
  fallback_url: Option<&str>,
  client_version: &str,
  force: bool,
) -> AnnouncementsPayload {
  let Some((base_url, _)) = resolve_welfare_base_url(fallback_url) else {
    return AnnouncementsPayload::empty();
  };
  let lang = accept_language_header();
  let cache_key = format!("{base_url}|{client_version}|{lang}");
  let cache_lock = ANNOUNCEMENTS_CACHE
    .get_or_init(|| async { Mutex::new(None) })
    .await;
  if !force {
    let guard = cache_lock.lock().await;
    if let Some(ref entry) = *guard {
      if entry.cache_key == cache_key && entry.fetched_at.elapsed() < Duration::from_secs(60) {
        return entry.payload.clone();
      }
    }
  }
  let Ok(client) = shared_http_client() else {
    return AnnouncementsPayload::empty();
  };
  let url = format!("{base_url}/v1/announcements/latest");
  let resp = match client
    .get(&url)
    .timeout(Duration::from_secs(6))
    .header("Accept-Language", lang)
    .header("X-Client-Version", client_version)
    .send()
    .await
  {
    Ok(r) if r.status().is_success() => r,
    _ => return AnnouncementsPayload::empty(),
  };
  let Ok(body) = resp.json::<Value>().await else {
    return AnnouncementsPayload::empty();
  };
  let mut items: Vec<AnnouncementItem> = body
    .get("items")
    .and_then(|v| serde_json::from_value(v.clone()).ok())
    .unwrap_or_default();
  for it in &mut items {
    if !it.action_url.is_empty() && !is_safe_external_link_url(&it.action_url) {
      it.action_url.clear();
    }
  }
  let payload = AnnouncementsPayload {
    version: body.get("version").and_then(|v| v.as_i64()).unwrap_or(0),
    updated_at_ms: body.get("updatedAtMs").and_then(|v| v.as_i64()).unwrap_or(0),
    items,
  };
  *cache_lock.lock().await = Some(AnnouncementsCacheEntry {
    cache_key,
    fetched_at: Instant::now(),
    payload: payload.clone(),
  });
  payload
}

pub async fn invalidate_announcements_cache() {
  if let Some(lock) = ANNOUNCEMENTS_CACHE.get() {
    *lock.lock().await = None;
  }
}

pub async fn invalidate_all_welfare_caches() {
  invalidate_sponsors_cache().await;
  invalidate_lottery_cache().await;
  invalidate_announcements_cache().await;
}

pub async fn fetch_current_lottery(
  fallback_url: Option<&str>,
  token: Option<&str>,
  force: bool,
) -> LotteryCurrentPayload {
  let Some((base_url, _)) = resolve_welfare_base_url(fallback_url) else {
    return LotteryCurrentPayload::empty();
  };

  let clean_token = resolve_same_origin_token(fallback_url, token, &base_url);
  let cache_key = format!("{}|{}", base_url, token_fingerprint(clean_token));
  let start_gen = LOTTERY_CACHE_GEN.load(Ordering::SeqCst);

  let cache_lock = LOTTERY_CACHE
    .get_or_init(|| async { Mutex::new(None) })
    .await;

  if !force {
    let guard = cache_lock.lock().await;
    if let Some(ref entry) = *guard {
      if entry.cache_key == cache_key && entry.fetched_at.elapsed() < Duration::from_secs(60) {
        return entry.payload.clone();
      }
    }
  }

  let Ok(client) = shared_http_client() else {
    return LotteryCurrentPayload::empty();
  };
  let url = format!("{base_url}/v1/lottery/current");
  let mut req = client
    .get(&url)
    .timeout(Duration::from_secs(6))
    .header("Accept-Language", accept_language_header());
  if let Some(tok) = clean_token {
    req = req.bearer_auth(tok);
  }

  let resp = match req.send().await {
    Ok(r) => r,
    Err(_) => return LotteryCurrentPayload::empty(),
  };
  if !resp.status().is_success() {
    return LotteryCurrentPayload::empty();
  }
  let Ok(body) = resp.json::<Value>().await else {
    return LotteryCurrentPayload::empty();
  };

  let mut round = body
    .get("round")
    .filter(|v| !v.is_null())
    .and_then(|v| serde_json::from_value::<LotteryRound>(v.clone()).ok());
  if let Some(ref mut r) = round {
    for p in &mut r.prizes {
      if !p.link_url.is_empty() && !is_safe_external_link_url(&p.link_url) {
        p.link_url.clear();
      }
    }
  }
  let mut my_win = body
    .get("myWin")
    .filter(|v| !v.is_null())
    .and_then(|v| serde_json::from_value::<LotteryWinItem>(v.clone()).ok());
  if let Some(ref mut w) = my_win {
    if !w.link_url.is_empty() && !is_safe_external_link_url(&w.link_url) {
      w.link_url.clear();
    }
  }
  let mut my_wins: Vec<LotteryWinItem> = body
    .get("myWins")
    .and_then(|v| serde_json::from_value::<Vec<LotteryWinItem>>(v.clone()).ok())
    .unwrap_or_default();
  if my_wins.is_empty() {
    if let Some(ref w) = my_win {
      my_wins.push(w.clone());
    }
  }
  for w in &mut my_wins {
    if !w.link_url.is_empty() && !is_safe_external_link_url(&w.link_url) {
      w.link_url.clear();
    }
  }
  let winners: Vec<LotteryPublicWinner> = body
    .get("winners")
    .and_then(|v| serde_json::from_value::<Vec<LotteryPublicWinner>>(v.clone()).ok())
    .unwrap_or_default();

  let unclaimed_count = body
    .get("unclaimedCount")
    .and_then(|v| v.as_i64())
    .unwrap_or_else(|| {
      my_wins
        .iter()
        .filter(|w| w.status == "issued")
        .count() as i64
    });

  let payload = LotteryCurrentPayload {
    logged_in: body
      .get("loggedIn")
      .and_then(|v| v.as_bool())
      .unwrap_or(clean_token.is_some()),
    preview_mode: body
      .get("previewMode")
      .and_then(|v| v.as_bool())
      .unwrap_or(false),
    need_email_bind: body
      .get("needEmailBind")
      .and_then(|v| v.as_bool())
      .unwrap_or(false),
    unclaimed_count,
    round,
    joined: body.get("joined").and_then(|v| v.as_bool()).unwrap_or(false),
    eligible: body.get("eligible").and_then(|v| v.as_bool()).unwrap_or(false),
    ineligible_reason: body
      .get("ineligibleReason")
      .and_then(|v| v.as_str())
      .unwrap_or("")
      .to_string(),
    my_win,
    my_wins,
    winners,
  };

  let mut guard = cache_lock.lock().await;
  if LOTTERY_CACHE_GEN.load(Ordering::SeqCst) == start_gen {
    *guard = Some(LotteryCacheEntry {
      cache_key,
      fetched_at: Instant::now(),
      payload: payload.clone(),
    });
  }
  payload
}

pub async fn fetch_my_wins(
  fallback_url: Option<&str>,
  token: Option<&str>,
) -> MyWinsPayload {
  let Some((base_url, _)) = resolve_welfare_base_url(fallback_url) else {
    return MyWinsPayload::empty();
  };
  let Some(tok) = resolve_same_origin_token(fallback_url, token, &base_url) else {
    return MyWinsPayload::empty();
  };
  let Ok(client) = shared_http_client() else {
    return MyWinsPayload::empty();
  };
  let url = format!("{base_url}/v1/lottery/my-wins");
  let resp = match client
    .get(&url)
    .timeout(Duration::from_secs(8))
    .header("Accept-Language", accept_language_header())
    .bearer_auth(tok)
    .send()
    .await
  {
    Ok(r) => r,
    Err(_) => return MyWinsPayload::empty(),
  };
  if !resp.status().is_success() {
    return MyWinsPayload::empty();
  }
  let Ok(body) = resp.json::<Value>().await else {
    return MyWinsPayload::empty();
  };
  let mut items: Vec<LotteryWinItem> = body
    .get("items")
    .and_then(|v| serde_json::from_value::<Vec<LotteryWinItem>>(v.clone()).ok())
    .unwrap_or_default();
  for w in &mut items {
    if !w.link_url.is_empty() && !is_safe_external_link_url(&w.link_url) {
      w.link_url.clear();
    }
  }
  let unclaimed_count = body
    .get("unclaimedCount")
    .and_then(|v| v.as_i64())
    .unwrap_or_else(|| items.iter().filter(|w| w.status == "issued").count() as i64);
  MyWinsPayload {
    logged_in: true,
    unclaimed_count,
    items,
  }
}

pub async fn claim_lottery_win(
  base_url: &str,
  token: &str,
  win_id: &str,
) -> Result<LotteryWinItem, String> {
  let clean_base = is_allowed_server_base(base_url)
    .ok_or_else(|| "服务端地址无效".to_string())?;
  let clean_id = win_id.trim();
  if clean_id.is_empty()
    || clean_id.len() > 128
    || !clean_id
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
  {
    return Err("中奖记录 ID 无效".to_string());
  }
  let client = shared_http_client()?;
  let url = format!("{clean_base}/v1/lottery/wins/{clean_id}/claim");
  let resp = client
    .post(&url)
    .timeout(Duration::from_secs(10))
    .header("Accept-Language", accept_language_header())
    .bearer_auth(token.trim())
    .send()
    .await
    .map_err(|e| format!("领取奖品失败: {e}"))?;
  let status = resp.status();
  let text = resp.text().await.unwrap_or_default();
  if !status.is_success() {
    return Err(extract_api_error(status, &text));
  }
  let val: Value = serde_json::from_str(&text)
    .map_err(|_| "领奖响应解析失败".to_string())?;
  invalidate_lottery_cache().await;
  let win_val = val
    .get("win")
    .cloned()
    .ok_or_else(|| "领奖响应缺少奖品信息".to_string())?;
  let mut win: LotteryWinItem = serde_json::from_value(win_val)
    .map_err(|_| "奖品数据解析失败".to_string())?;
  if !win.link_url.is_empty() && !is_safe_external_link_url(&win.link_url) {
    win.link_url.clear();
  }
  Ok(win)
}

fn extract_api_error(status: reqwest::StatusCode, body: &str) -> String {
  if let Ok(val) = serde_json::from_str::<Value>(body) {
    if let Some(msg) = val
      .get("message")
      .and_then(|v| v.as_str())
      .map(str::trim)
      .filter(|s| !s.is_empty())
    {
      return msg.to_string();
    }
  }
  format!("请求失败 ({})", status.as_u16())
}

pub async fn join_lottery(
  base_url: &str,
  token: &str,
  round_id: Option<String>,
) -> Result<LotteryJoinResult, String> {
  let clean_base = is_allowed_server_base(base_url)
    .ok_or_else(|| "服务端地址无效".to_string())?;
  let client = shared_http_client()?;
  let url = format!("{clean_base}/v1/lottery/join");
  let resp = client
    .post(&url)
    .timeout(Duration::from_secs(10))
    .header("Accept-Language", accept_language_header())
    .bearer_auth(token.trim())
    .json(&json!({ "roundId": round_id }))
    .send()
    .await
    .map_err(|e| format!("报名请求失败: {e}"))?;
  let status = resp.status();
  let text = resp.text().await.unwrap_or_default();
  if !status.is_success() {
    return Err(extract_api_error(status, &text));
  }
  let val: Value = serde_json::from_str(&text)
    .map_err(|_| "报名响应解析失败".to_string())?;
  invalidate_lottery_cache().await;
  Ok(LotteryJoinResult {
    round_id: val
      .get("roundId")
      .and_then(|v| v.as_str())
      .unwrap_or("")
      .to_string(),
    joined: val.get("joined").and_then(|v| v.as_bool()).unwrap_or(true),
    already_joined: val
      .get("alreadyJoined")
      .and_then(|v| v.as_bool())
      .unwrap_or(false),
    entry_count: val.get("entryCount").and_then(|v| v.as_i64()).unwrap_or(0),
  })
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct TurnstilePublicConfig {
  pub enabled: bool,
  pub site_key: String,
  pub require_email_code: bool,
  pub require_register: bool,
  pub server_origin: String,
  pub widget_base_url: String,
}

pub async fn fetch_server_turnstile_config(base_url: &str) -> Result<TurnstilePublicConfig, String> {
  let clean_base = is_allowed_server_base(base_url)
    .ok_or_else(|| "服务端地址无效".to_string())?;
  let parsed = Url::parse(&clean_base).map_err(|_| "服务端地址无效".to_string())?;
  let server_origin = parsed.origin().ascii_serialization();
  let widget_base_url = format!("{clean_base}/v1/auth/turnstile");
  let client = shared_http_client()?;
  let url = format!("{clean_base}/health");
  let resp = client
    .get(&url)
    .timeout(Duration::from_secs(8))
    .send()
    .await
    .map_err(|e| format!("读取服务端验证配置失败: {e}"))?;
  if !resp.status().is_success() {
    return Ok(TurnstilePublicConfig {
      server_origin,
      widget_base_url,
      ..Default::default()
    });
  }
  let val: Value = resp.json().await.unwrap_or(Value::Null);
  let ts = val.get("turnstile");
  let enabled = ts
    .and_then(|v| v.get("enabled"))
    .and_then(|v| v.as_bool())
    .unwrap_or(false);
  let site_key = ts
    .and_then(|v| v.get("siteKey"))
    .and_then(|v| v.as_str())
    .unwrap_or("")
    .trim()
    .to_string();
  let active = enabled && !site_key.is_empty();
  let require_email_code = active
    && ts
      .and_then(|v| v.get("requireEmailCode"))
      .and_then(|v| v.as_bool())
      .unwrap_or(false);
  let require_register = active
    && ts
      .and_then(|v| v.get("requireRegister"))
      .and_then(|v| v.as_bool())
      .unwrap_or(false);
  Ok(TurnstilePublicConfig {
    enabled: active,
    site_key,
    require_email_code,
    require_register,
    server_origin,
    widget_base_url,
  })
}

pub async fn send_account_email_code(
  base_url: &str,
  token: &str,
  email: &str,
  turnstile_token: Option<&str>,
) -> Result<String, String> {
  let clean_base = is_allowed_server_base(base_url)
    .ok_or_else(|| "服务端地址无效".to_string())?;
  let clean_email = email.trim();
  if clean_email.is_empty() {
    return Err("请输入邮箱地址".to_string());
  }
  let client = shared_http_client()?;
  let url = format!("{clean_base}/v1/auth/email/send-code");
  let mut payload = json!({ "email": clean_email });
  if let Some(ts) = turnstile_token.map(str::trim).filter(|s| !s.is_empty()) {
    payload["turnstileToken"] = Value::String(ts.to_string());
  }
  let resp = client
    .post(&url)
    .timeout(Duration::from_secs(15))
    .header("Accept-Language", accept_language_header())
    .bearer_auth(token.trim())
    .json(&payload)
    .send()
    .await
    .map_err(|e| format!("发送验证码失败: {e}"))?;
  let status = resp.status();
  let text = resp.text().await.unwrap_or_default();
  if !status.is_success() {
    return Err(extract_api_error(status, &text));
  }
  let msg = serde_json::from_str::<Value>(&text)
    .ok()
    .and_then(|v| v.get("message").and_then(|m| m.as_str()).map(ToString::to_string))
    .unwrap_or_else(|| "验证码已发送到你的邮箱".to_string());
  Ok(msg)
}

pub async fn bind_account_email(
  base_url: &str,
  token: &str,
  email: &str,
  code: &str,
) -> Result<String, String> {
  let clean_base = is_allowed_server_base(base_url)
    .ok_or_else(|| "服务端地址无效".to_string())?;
  let clean_email = email.trim();
  let clean_code = code.trim();
  if clean_email.is_empty() || clean_code.is_empty() {
    return Err("请填写邮箱和验证码".to_string());
  }
  let client = shared_http_client()?;
  let url = format!("{clean_base}/v1/auth/email/bind");
  let resp = client
    .post(&url)
    .timeout(Duration::from_secs(12))
    .bearer_auth(token.trim())
    .json(&json!({ "email": clean_email, "code": clean_code }))
    .send()
    .await
    .map_err(|e| format!("绑定邮箱失败: {e}"))?;
  let status = resp.status();
  let text = resp.text().await.unwrap_or_default();
  if !status.is_success() {
    return Err(extract_api_error(status, &text));
  }
  invalidate_lottery_cache().await;
  Ok("邮箱绑定成功".to_string())
}

#[cfg(test)]
mod tests {
  use super::*;

  fn sample_payload(end_at_ms: i64) -> SponsorsPayload {
    let mut p = SponsorsPayload::disabled();
    p.enabled = true;
    p.version = 5;
    p.items.push(SponsorItem {
      id: "ad1".to_string(),
      name: "Test Ad".to_string(),
      logo_url: String::new(),
      logo_dark_url: String::new(),
      banner_url: String::new(),
      poster_url: String::new(),
      sidebar_image_url: String::new(),
      mobile_banner_url: String::new(),
      mobile_banner_en_url: String::new(),
      desktop_banner_url: String::new(),
      desktop_banner_en_url: String::new(),
      banner_tone: default_banner_tone(),
      category: String::new(),
      tagline: String::new(),
      perks: Vec::new(),
      placements: default_placements(),
      featured: false,
      badge: String::new(),
      badge_tone: default_badge_tone(),
      coupon_code: String::new(),
      coupon_note: String::new(),
      platforms: default_platforms(),
      min_version: String::new(),
      max_version: String::new(),
      cta_text: default_cta_text(),
      link_url: "https://example.com".to_string(),
      weight: 0,
      duration_sec: 0,
      enabled: true,
      visibility: default_public_visibility(),
      start_at_ms: 0,
      end_at_ms,
    });
    p
  }

  #[tokio::test]
  async fn fallback_cached_sponsors_no_cold_start_and_respects_expiry_and_scope() {
    let lock = Mutex::new(None);
    let key = "https://api.diehao.top|anon|zh-CN";
    assert!(!fallback_cached_sponsors(&lock, key, 0).await.enabled);

    let future_end = now_ms_i64() + 60_000;
    *lock.lock().await = Some(SponsorsCacheEntry {
      cache_key: key.to_string(),
      etag: "\"v5\"".to_string(),
      fetched_at: Instant::now(),
      cached_at: Instant::now(),
      has_missing_images: false,
      inlined_images: std::collections::HashMap::new(),
      payload: sample_payload(future_end),
    });
    let hit = fallback_cached_sponsors(&lock, key, 0).await;
    assert!(hit.enabled);
    assert_eq!(hit.items.len(), 1);

    assert!(!fallback_cached_sponsors(&lock, "https://api.diehao.top|tok1|zh-CN", 0).await.enabled);

    let expired_payload = sample_payload(now_ms_i64() - 1000);
    lock.lock().await.as_mut().unwrap().payload = expired_payload;
    let expired = fallback_cached_sponsors(&lock, key, 0).await;
    assert!(!expired.enabled);
    assert!(expired.items.is_empty());

    let mut old_entry = sample_payload(future_end);
    old_entry.enabled = true;
    *lock.lock().await = Some(SponsorsCacheEntry {
      cache_key: key.to_string(),
      etag: "\"v5\"".to_string(),
      fetched_at: Instant::now(),
      cached_at: Instant::now() - SPONSORS_OFFLINE_MAX_AGE - Duration::from_secs(1),
      has_missing_images: false,
      inlined_images: std::collections::HashMap::new(),
      payload: old_entry,
    });
    assert!(!fallback_cached_sponsors(&lock, key, 0).await.enabled);
  }

  #[test]
  fn announcement_item_deserializes_and_sanitizes_url() {
    let raw = serde_json::json!({
      "id": "ann-1",
      "title": "维护通知",
      "level": "warn",
      "displayMode": "modal",
      "actionUrl": "javascript:alert(1)",
      "pinned": true,
      "updatedAtMs": 1234
    });
    let mut item: AnnouncementItem = serde_json::from_value(raw).unwrap();
    if !item.action_url.is_empty() && !is_safe_external_link_url(&item.action_url) {
      item.action_url.clear();
    }
    assert_eq!(item.id, "ann-1");
    assert_eq!(item.display_mode, "modal");
    assert!(item.pinned);
    assert!(item.action_url.is_empty());
  }
}
