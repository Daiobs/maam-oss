use crate::platform::{new_reqwest_client_builder, ImportedCookieSpec};
use crate::protocol_client::{
  build_protocol_http_client, classify_media_kind, extract_markdown_media, ProtocolOutcome,
  ProtocolReply, CHROME_UA,
};
use crate::storage::{GroupMediaAttachment, QuotaDetail};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, ACCEPT, CONTENT_TYPE, COOKIE, SET_COOKIE, USER_AGENT};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const XIAODOU_AID: &str = "1068172";
const XIAODOU_VERSION_CODE: &str = "16000040";
const XIAODOU_DEFAULT_BOT_ID: &str = "7234781073513644036";
const XIAODOU_LOCAL_CONV_ID: &str = "gateway_source_conversation:xiaodou_chat";
const XIAODOU_UA: &str = "com.larus.doubaom/16000040 (Linux; U; Android 14; zh_CN)";
const XIAODOU_API_ORIGIN: &str = "https://api-normal.doubao.com";
const XIAODOU_WEB_ORIGIN: &str = "https://www.doubao.com";
const XIAODOU_ACCOUNTS_ORIGIN: &str = "https://accounts.doubao.com";
const XIAODOU_PASSPORT_APP_KEY: &str = "2094abfcccefaeaffd24c622475fba10";
const XIAODOU_RESOURCE_TENANT_ID: &str = "4";
const XIAODOU_AWS_REGION: &str = "cn-north-1";
const XIAODOU_IMAGEX_DEFAULT_HOST: &str = "imagex.bytedanceapi.com";
const XIAODOU_VOD_DEFAULT_HOST: &str = "vod.bytedanceapi.com";
const XIAODOU_IMAGEX_VERSION: &str = "2018-08-01";
const XIAODOU_VOD_VERSION: &str = "2020-11-19";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum XiaodouUploadKind {
  Image,
  Video,
  File,
}

impl XiaodouUploadKind {
  fn resource_type(self) -> i64 {
    match self {
      Self::File => 1,
      Self::Image => 2,
      Self::Video => 4,
    }
  }

  fn scene_id(self) -> &'static str {
    match self {
      Self::File => "5",
      Self::Image => "7",
      Self::Video => "21",
    }
  }

  fn auth_token_scenes(self) -> &'static [&'static str] {
    match self {
      Self::File => &["upload_file"],
      Self::Image => &["vlm_image", "aigc_image"],
      Self::Video => &["video_upload"],
    }
  }

  fn data_type(self) -> &'static str {
    match self {
      Self::File => "file",
      Self::Image => "image",
      Self::Video => "video",
    }
  }

  fn service_name(self) -> &'static str {
    match self {
      Self::Video => "vod",
      Self::Image | Self::File => "imagex",
    }
  }

  fn default_host(self) -> &'static str {
    match self {
      Self::Video => XIAODOU_VOD_DEFAULT_HOST,
      Self::Image | Self::File => XIAODOU_IMAGEX_DEFAULT_HOST,
    }
  }
}

#[derive(Debug, Clone)]
struct XiaodouUploadAuth {
  access_key: String,
  secret_key: String,
  session_token: String,
  service_id: String,
  upload_host: String,
}

#[derive(Debug, Clone)]
struct XiaodouUploadedAttachment {
  kind: XiaodouUploadKind,
  identifier: String,
  name: String,
  size: u64,
  md5: String,
  uri: String,
  vid: String,
  width: u32,
  height: u32,
  space: String,
}

fn xiaodou_attachment_bytes(
  att: &crate::protocol_client::DirectUploadAttachment,
) -> Result<Vec<u8>, String> {
  let b64_raw = att.data_base64.trim();
  if !b64_raw.is_empty() {
    use base64::Engine;
    let clean_b64 = b64_raw
      .split_once("base64,")
      .map(|(_, rest)| rest.trim())
      .unwrap_or(b64_raw);
    return base64::engine::general_purpose::STANDARD
      .decode(clean_b64)
      .map_err(|e| format!("解析附件 {} 失败: {e}", att.name));
  }
  if let Some(ref path) = att.local_path {
    let trimmed = path.trim();
    if !trimmed.is_empty() {
      return std::fs::read(trimmed).map_err(|e| format!("读取附件 {} 失败: {e}", att.name));
    }
  }
  Err(format!("附件 {} 内容为空", att.name))
}

fn classify_xiaodou_upload_kind(
  att: &crate::protocol_client::DirectUploadAttachment,
) -> XiaodouUploadKind {
  let mime = att.mime_type.trim().to_ascii_lowercase();
  let ext = att
    .name
    .rsplit_once('.')
    .map(|(_, e)| e.trim().to_ascii_lowercase())
    .unwrap_or_default();
  if mime.starts_with("image/")
    || matches!(
      ext.as_str(),
      "png" | "jpg" | "jpeg" | "gif" | "webp" | "bmp" | "heic" | "heif" | "avif"
    )
  {
    XiaodouUploadKind::Image
  } else if mime.starts_with("video/")
    || matches!(
      ext.as_str(),
      "mp4" | "mov" | "webm" | "m4v" | "mkv" | "avi"
    )
  {
    XiaodouUploadKind::Video
  } else {
    XiaodouUploadKind::File
  }
}

fn xiaodou_file_extension(
  att: &crate::protocol_client::DirectUploadAttachment,
  kind: XiaodouUploadKind,
) -> String {
  if let Some((_, ext)) = att.name.rsplit_once('.') {
    let clean: String = ext
      .trim()
      .to_ascii_lowercase()
      .chars()
      .filter(|c| c.is_ascii_alphanumeric())
      .collect();
    if !clean.is_empty() && clean.len() <= 12 {
      return clean;
    }
  }
  let mime = att.mime_type.trim().to_ascii_lowercase();
  match mime.as_str() {
    "image/jpeg" | "image/jpg" => "jpg",
    "image/png" => "png",
    "image/webp" => "webp",
    "image/gif" => "gif",
    "image/bmp" => "bmp",
    "image/heic" => "heic",
    "video/quicktime" => "mov",
    "video/webm" => "webm",
    "video/mp4" => "mp4",
    "application/pdf" => "pdf",
    _ => match kind {
      XiaodouUploadKind::Image => "png",
      XiaodouUploadKind::Video => "mp4",
      XiaodouUploadKind::File => "bin",
    },
  }
  .to_string()
}

fn crc32_hex(bytes: &[u8]) -> String {
  let mut crc = flate2::Crc::new();
  crc.update(bytes);
  format!("{:08x}", crc.sum())
}

fn bytes_to_hex_lower(bytes: &[u8]) -> String {
  let mut out = String::with_capacity(bytes.len() * 2);
  for b in bytes {
    out.push_str(&format!("{b:02x}"));
  }
  out
}

fn md5_hex(data: &[u8]) -> String {
  const S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15,
    21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
  ];
  const K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
  ];
  let mut a0: u32 = 0x67452301;
  let mut b0: u32 = 0xefcdab89;
  let mut c0: u32 = 0x98badcfe;
  let mut d0: u32 = 0x10325476;

  let mut msg = data.to_vec();
  let bit_len = (data.len() as u64).wrapping_mul(8);
  msg.push(0x80);
  while (msg.len() % 64) != 56 {
    msg.push(0);
  }
  msg.extend_from_slice(&bit_len.to_le_bytes());

  for chunk in msg.chunks_exact(64) {
    let mut m = [0u32; 16];
    for (i, word) in m.iter_mut().enumerate() {
      let off = i * 4;
      *word = u32::from_le_bytes([chunk[off], chunk[off + 1], chunk[off + 2], chunk[off + 3]]);
    }
    let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
    for i in 0..64 {
      let (f, g) = match i {
        0..=15 => ((b & c) | ((!b) & d), i),
        16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
        32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
        _ => (c ^ (b | (!d)), (7 * i) % 16),
      };
      let f = f.wrapping_add(a).wrapping_add(K[i]).wrapping_add(m[g]);
      a = d;
      d = c;
      c = b;
      b = b.wrapping_add(f.rotate_left(S[i]));
    }
    a0 = a0.wrapping_add(a);
    b0 = b0.wrapping_add(b);
    c0 = c0.wrapping_add(c);
    d0 = d0.wrapping_add(d);
  }

  let mut digest = [0u8; 16];
  digest[0..4].copy_from_slice(&a0.to_le_bytes());
  digest[4..8].copy_from_slice(&b0.to_le_bytes());
  digest[8..12].copy_from_slice(&c0.to_le_bytes());
  digest[12..16].copy_from_slice(&d0.to_le_bytes());
  bytes_to_hex_lower(&digest)
}

fn probe_image_dimensions(bytes: &[u8]) -> (u32, u32) {
  if bytes.len() >= 24 && bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
    let w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    if w > 0 && h > 0 {
      return (w, h);
    }
  }
  if bytes.len() >= 10 && (bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a")) {
    let w = u16::from_le_bytes([bytes[6], bytes[7]]) as u32;
    let h = u16::from_le_bytes([bytes[8], bytes[9]]) as u32;
    if w > 0 && h > 0 {
      return (w, h);
    }
  }
  if bytes.len() >= 30 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
    match &bytes[12..16] {
      b"VP8X" if bytes.len() >= 30 => {
        let w = (bytes[24] as u32 | ((bytes[25] as u32) << 8) | ((bytes[26] as u32) << 16)) + 1;
        let h = (bytes[27] as u32 | ((bytes[28] as u32) << 8) | ((bytes[29] as u32) << 16)) + 1;
        if w > 0 && h > 0 {
          return (w, h);
        }
      }
      b"VP8L" if bytes.len() >= 25 => {
        let bits = u32::from_le_bytes([bytes[21], bytes[22], bytes[23], bytes[24]]);
        let w = (bits & 0x3fff) + 1;
        let h = ((bits >> 14) & 0x3fff) + 1;
        if w > 0 && h > 0 {
          return (w, h);
        }
      }
      b"VP8 " if bytes.len() >= 30 => {
        let w = (u16::from_le_bytes([bytes[26], bytes[27]]) & 0x3fff) as u32;
        let h = (u16::from_le_bytes([bytes[28], bytes[29]]) & 0x3fff) as u32;
        if w > 0 && h > 0 {
          return (w, h);
        }
      }
      _ => {}
    }
  }
  if bytes.len() >= 4 && bytes[0] == 0xff && bytes[1] == 0xd8 {
    let mut i = 2usize;
    while i + 3 < bytes.len() {
      if bytes[i] != 0xff {
        i += 1;
        continue;
      }
      while i < bytes.len() && bytes[i] == 0xff {
        i += 1;
      }
      if i >= bytes.len() {
        break;
      }
      let marker = bytes[i];
      i += 1;
      if marker == 0xd8 || marker == 0xd9 || (0xd0..=0xd7).contains(&marker) || marker == 0x01 {
        continue;
      }
      if i + 1 >= bytes.len() {
        break;
      }
      let seg_len = u16::from_be_bytes([bytes[i], bytes[i + 1]]) as usize;
      if seg_len < 2 || i + seg_len > bytes.len() {
        break;
      }
      if matches!(
        marker,
        0xc0 | 0xc1 | 0xc2 | 0xc3 | 0xc5 | 0xc6 | 0xc7 | 0xc9 | 0xca | 0xcb | 0xcd | 0xce | 0xcf
      ) && seg_len >= 7
      {
        let h = u16::from_be_bytes([bytes[i + 3], bytes[i + 4]]) as u32;
        let w = u16::from_be_bytes([bytes[i + 5], bytes[i + 6]]) as u32;
        if w > 0 && h > 0 {
          return (w, h);
        }
      }
      i += seg_len;
    }
  }
  (0, 0)
}

fn format_amz_datetime_utc(ts_secs: u64) -> (String, String) {
  let days = (ts_secs / 86_400) as i64;
  let sod = ts_secs % 86_400;
  let hour = sod / 3600;
  let minute = (sod % 3600) / 60;
  let second = sod % 60;

  let z = days + 719_468;
  let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
  let doe = z - era * 146_097;
  let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
  let y = yoe + era * 400;
  let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  let mp = (5 * doy + 2) / 153;
  let d = doy - (153 * mp + 2) / 5 + 1;
  let m = mp + if mp < 10 { 3 } else { -9 };
  let year = y + if m <= 2 { 1 } else { 0 };
  let date_stamp = format!("{year:04}{m:02}{d:02}");
  let amz_date = format!("{date_stamp}T{hour:02}{minute:02}{second:02}Z");
  (amz_date, date_stamp)
}

fn aws4_uri_encode(s: &str) -> String {
  let mut out = String::with_capacity(s.len());
  for b in s.bytes() {
    if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
      out.push(b as char);
    } else {
      out.push_str(&format!("%{b:02X}"));
    }
  }
  out
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
  use hmac::{Hmac, Mac};
  let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac key");
  mac.update(msg);
  mac.finalize().into_bytes().to_vec()
}

fn sha256_hex(data: &[u8]) -> String {
  let mut h = Sha256::new();
  h.update(data);
  bytes_to_hex_lower(&h.finalize())
}

#[allow(clippy::too_many_arguments)]
fn aws4_sign_request(
  method: &str,
  host: &str,
  path: &str,
  query_params: &BTreeMap<String, String>,
  body: &[u8],
  region: &str,
  service: &str,
  access_key: &str,
  secret_key: &str,
  session_token: &str,
  amz_date: &str,
  date_stamp: &str,
) -> HeaderMap {
  let canonical_query = query_params
    .iter()
    .map(|(k, v)| format!("{}={}", aws4_uri_encode(k), aws4_uri_encode(v)))
    .collect::<Vec<_>>()
    .join("&");
  let payload_hash = sha256_hex(body);
  let canonical_headers = format!(
    "host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\nx-amz-security-token:{session_token}\n"
  );
  let signed_headers = "host;x-amz-content-sha256;x-amz-date;x-amz-security-token";
  let canonical_request = format!(
    "{method}\n{path}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
  );
  let credential_scope = format!("{date_stamp}/{region}/{service}/aws4_request");
  let string_to_sign = format!(
    "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
    sha256_hex(canonical_request.as_bytes())
  );
  let k_date = hmac_sha256(format!("AWS4{secret_key}").as_bytes(), date_stamp.as_bytes());
  let k_region = hmac_sha256(&k_date, region.as_bytes());
  let k_service = hmac_sha256(&k_region, service.as_bytes());
  let k_signing = hmac_sha256(&k_service, b"aws4_request");
  let signature = bytes_to_hex_lower(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));
  let auth_header = format!(
    "AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}"
  );

  let mut h = HeaderMap::new();
  if let Ok(v) = HeaderValue::from_str(&auth_header) {
    h.insert(reqwest::header::AUTHORIZATION, v);
  }
  if let Ok(v) = HeaderValue::from_str(amz_date) {
    h.insert(HeaderName::from_static("x-amz-date"), v);
  }
  if let Ok(v) = HeaderValue::from_str(session_token) {
    h.insert(HeaderName::from_static("x-amz-security-token"), v);
  }
  if let Ok(v) = HeaderValue::from_str(&payload_hash) {
    h.insert(HeaderName::from_static("x-amz-content-sha256"), v);
  }
  if let Ok(v) = HeaderValue::from_str(host) {
    h.insert(reqwest::header::HOST, v);
  }
  h
}

fn normalize_upload_host(raw: &str, default_host: &str) -> String {
  let trimmed = raw
    .trim()
    .trim_start_matches("https://")
    .trim_start_matches("http://")
    .trim_end_matches('/');
  let host = trimmed.split('/').next().unwrap_or("").trim();
  if host.is_empty() {
    default_host.to_string()
  } else {
    host.to_string()
  }
}

fn parse_xiaodou_upload_auth(data: &Value, default_host: &str) -> Option<XiaodouUploadAuth> {
  let service_id = data
    .get("service_id")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())?
    .to_string();
  let upload_host = normalize_upload_host(
    data
      .get("upload_host")
      .and_then(|v| v.as_str())
      .unwrap_or(""),
    default_host,
  );
  let tok = data
    .get("upload_auth_token")
    .or_else(|| data.get("auth"))
    .filter(|v| v.is_object())?;
  let access_key = tok
    .get("access_key")
    .or_else(|| tok.get("access_key_id"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())?
    .to_string();
  let secret_key = tok
    .get("secret_key")
    .or_else(|| tok.get("secret_access_key"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())?
    .to_string();
  let session_token = tok
    .get("session_token")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())?
    .to_string();
  Some(XiaodouUploadAuth {
    access_key,
    secret_key,
    session_token,
    service_id,
    upload_host,
  })
}

fn build_query_string(params: &BTreeMap<String, String>) -> String {
  params
    .iter()
    .map(|(k, v)| format!("{}={}", aws4_uri_encode(k), aws4_uri_encode(v)))
    .collect::<Vec<_>>()
    .join("&")
}

async fn fetch_xiaodou_upload_auth(
  client: &reqwest::Client,
  cookie_header: &str,
  kind: XiaodouUploadKind,
) -> Result<XiaodouUploadAuth, ProtocolOutcome<ProtocolReply>> {
  let prepare_url = format!(
    "{XIAODOU_API_ORIGIN}/alice/resource/prepare_upload?aid={XIAODOU_AID}&device_platform=android&version_code={XIAODOU_VERSION_CODE}"
  );
  let prepare_body = json!({
    "tenant_id": XIAODOU_RESOURCE_TENANT_ID,
    "scene_id": kind.scene_id(),
    "resource_type": kind.resource_type(),
  });
  let mut last_err: String;
  match client
    .post(&prepare_url)
    .headers(json_headers(cookie_header, "application/json"))
    .json(&prepare_body)
    .send()
    .await
  {
    Ok(resp) => {
      let status = resp.status().as_u16();
      let text = resp.text().await.unwrap_or_default();
      if status == 401
        || (status == 403 && !crate::protocol_client::is_proxy_or_waf_html_error(status, &text))
        || text.contains("710012001")
      {
        return Err(ProtocolOutcome::NeedsAuth(format!(
          "小豆登录已过期 (HTTP {status})"
        )));
      }
      if status < 400 {
        if let Ok(v) = serde_json::from_str::<Value>(&text) {
          let code = v.get("code").and_then(|c| c.as_i64()).unwrap_or(0);
          if code == 710012001 {
            return Err(ProtocolOutcome::NeedsAuth(
              "小豆登录态已失效 (710012001)".to_string(),
            ));
          }
          if let Some(auth) = v
            .get("data")
            .and_then(|d| parse_xiaodou_upload_auth(d, kind.default_host()))
          {
            return Ok(auth);
          }
          last_err = format!("prepare_upload 返回缺少凭证: {}", text.chars().take(160).collect::<String>());
        } else {
          last_err = format!("prepare_upload 响应非 JSON: {}", text.chars().take(160).collect::<String>());
        }
      } else {
        last_err = format!(
          "prepare_upload HTTP {status}: {}",
          text.chars().take(160).collect::<String>()
        );
      }
    }
    Err(e) => {
      last_err = format!(
        "prepare_upload 请求失败: {}",
        crate::protocol_client::format_reqwest_error(&e)
      );
    }
  }

  let auth_url = format!(
    "{XIAODOU_API_ORIGIN}/alice/upload/auth_token?aid={XIAODOU_AID}&device_platform=android&version_code={XIAODOU_VERSION_CODE}"
  );
  for scene in kind.auth_token_scenes() {
    let body = json!({
      "scene": scene,
      "data_type": kind.data_type(),
    });
    match client
      .post(&auth_url)
      .headers(json_headers(cookie_header, "application/json"))
      .json(&body)
      .send()
      .await
    {
      Ok(resp) => {
        let status = resp.status().as_u16();
        let text = resp.text().await.unwrap_or_default();
        if status == 401
          || (status == 403 && !crate::protocol_client::is_proxy_or_waf_html_error(status, &text))
          || text.contains("710012001")
        {
          return Err(ProtocolOutcome::NeedsAuth(format!(
            "小豆登录已过期 (HTTP {status})"
          )));
        }
        if status < 400 {
          if let Ok(v) = serde_json::from_str::<Value>(&text) {
            if let Some(auth) = v
              .get("data")
              .and_then(|d| parse_xiaodou_upload_auth(d, kind.default_host()))
            {
              return Ok(auth);
            }
            last_err = format!(
              "auth_token({scene}) 返回缺少凭证: {}",
              text.chars().take(160).collect::<String>()
            );
          }
        } else {
          last_err = format!(
            "auth_token({scene}) HTTP {status}: {}",
            text.chars().take(160).collect::<String>()
          );
        }
      }
      Err(e) => {
        last_err = format!(
          "auth_token({scene}) 请求失败: {}",
          crate::protocol_client::format_reqwest_error(&e)
        );
      }
    }
  }

  Err(ProtocolOutcome::FallbackWebView(format!(
    "获取小豆上传凭证失败: {last_err}"
  )))
}

async fn upload_xiaodou_binary(
  client: &reqwest::Client,
  upload_host: &str,
  store_uri: &str,
  store_auth: &str,
  data: &[u8],
) -> Result<(), String> {
  let clean_host = normalize_upload_host(upload_host, upload_host);
  let clean_uri = store_uri.trim_start_matches('/');
  let url = format!("https://{clean_host}/upload/v1/{clean_uri}");
  let crc = crc32_hex(data);

  for method in [reqwest::Method::POST, reqwest::Method::PUT] {
    let mut headers = HeaderMap::new();
    if let Ok(v) = HeaderValue::from_str(store_auth) {
      headers.insert(reqwest::header::AUTHORIZATION, v);
    }
    if let Ok(v) = HeaderValue::from_str(&crc) {
      headers.insert(HeaderName::from_static("content-crc32"), v);
    }
    headers.insert(
      CONTENT_TYPE,
      HeaderValue::from_static("application/octet-stream"),
    );
    let resp = client
      .request(method.clone(), &url)
      .headers(headers)
      .body(data.to_vec())
      .send()
      .await
      .map_err(|e| {
        format!(
          "上传媒体分片失败: {}",
          crate::protocol_client::format_reqwest_error(&e)
        )
      })?;
    let status = resp.status().as_u16();
    if status == 405 && method == reqwest::Method::POST {
      continue;
    }
    let text = resp.text().await.unwrap_or_default();
    if status >= 400 {
      return Err(format!(
        "上传媒体分片异常 (HTTP {status}): {}",
        text.chars().take(180).collect::<String>()
      ));
    }
    if let Ok(v) = serde_json::from_str::<Value>(&text) {
      if let Some(code) = v.get("code").and_then(|c| c.as_i64()) {
        if code != 2000 && code != 0 {
          return Err(format!(
            "上传媒体分片业务失败 (code {code}): {}",
            text.chars().take(180).collect::<String>()
          ));
        }
      }
    }
    return Ok(());
  }
  Err("上传媒体分片失败: 服务端不支持 POST/PUT".to_string())
}

async fn upload_via_imagex(
  client: &reqwest::Client,
  auth: &XiaodouUploadAuth,
  data: &[u8],
  ext: &str,
) -> Result<(String, u32, u32), String> {
  let host = normalize_upload_host(&auth.upload_host, XIAODOU_IMAGEX_DEFAULT_HOST);
  let now_secs = SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_secs())
    .unwrap_or(0);
  let (amz_date, date_stamp) = format_amz_datetime_utc(now_secs);
  let rand_s: String = Uuid::new_v4().simple().to_string().chars().take(11).collect();

  let mut apply_q = BTreeMap::new();
  apply_q.insert("Action".to_string(), "ApplyImageUpload".to_string());
  apply_q.insert("FileExtension".to_string(), format!(".{ext}"));
  apply_q.insert("FileSize".to_string(), data.len().to_string());
  apply_q.insert("ServiceId".to_string(), auth.service_id.clone());
  apply_q.insert("Version".to_string(), XIAODOU_IMAGEX_VERSION.to_string());
  apply_q.insert("s".to_string(), rand_s);

  let apply_headers = aws4_sign_request(
    "GET",
    &host,
    "/",
    &apply_q,
    &[],
    XIAODOU_AWS_REGION,
    "imagex",
    &auth.access_key,
    &auth.secret_key,
    &auth.session_token,
    &amz_date,
    &date_stamp,
  );
  let apply_url = format!("https://{host}/?{}", build_query_string(&apply_q));
  let apply_resp = client
    .get(&apply_url)
    .headers(apply_headers)
    .send()
    .await
    .map_err(|e| format!("ApplyImageUpload 请求失败: {}", crate::protocol_client::format_reqwest_error(&e)))?;
  let apply_status = apply_resp.status().as_u16();
  let apply_text = apply_resp.text().await.unwrap_or_default();
  if apply_status >= 400 {
    return Err(format!(
      "ApplyImageUpload HTTP {apply_status}: {}",
      apply_text.chars().take(180).collect::<String>()
    ));
  }
  let apply_val: Value = serde_json::from_str(&apply_text)
    .map_err(|_| format!("ApplyImageUpload 响应非 JSON: {}", apply_text.chars().take(160).collect::<String>()))?;
  let upload_addr = apply_val
    .get("Result")
    .and_then(|r| r.get("UploadAddress"))
    .ok_or_else(|| format!("ApplyImageUpload 缺少 UploadAddress: {}", apply_text.chars().take(180).collect::<String>()))?;
  let session_key = upload_addr
    .get("SessionKey")
    .and_then(|v| v.as_str())
    .filter(|s| !s.is_empty())
    .ok_or_else(|| "ApplyImageUpload 缺少 SessionKey".to_string())?;
  let upload_node = upload_addr
    .get("UploadHosts")
    .and_then(|v| v.as_array())
    .and_then(|arr| arr.first())
    .and_then(|v| v.as_str())
    .filter(|s| !s.is_empty())
    .ok_or_else(|| "ApplyImageUpload 缺少 UploadHosts".to_string())?;
  let store_info = upload_addr
    .get("StoreInfos")
    .and_then(|v| v.as_array())
    .and_then(|arr| arr.first())
    .ok_or_else(|| "ApplyImageUpload 缺少 StoreInfos".to_string())?;
  let store_uri = store_info
    .get("StoreUri")
    .and_then(|v| v.as_str())
    .filter(|s| !s.is_empty())
    .ok_or_else(|| "ApplyImageUpload 缺少 StoreUri".to_string())?;
  let store_auth = store_info
    .get("Auth")
    .and_then(|v| v.as_str())
    .filter(|s| !s.is_empty())
    .ok_or_else(|| "ApplyImageUpload 缺少 Auth".to_string())?;

  upload_xiaodou_binary(client, upload_node, store_uri, store_auth, data).await?;

  let mut commit_q = BTreeMap::new();
  commit_q.insert("Action".to_string(), "CommitImageUpload".to_string());
  commit_q.insert("ServiceId".to_string(), auth.service_id.clone());
  commit_q.insert("Version".to_string(), XIAODOU_IMAGEX_VERSION.to_string());
  let commit_body = serde_json::to_vec(&json!({ "SessionKey": session_key }))
    .map_err(|e| format!("序列化 CommitImageUpload 失败: {e}"))?;
  let now_secs2 = SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_secs())
    .unwrap_or(now_secs);
  let (amz_date2, date_stamp2) = format_amz_datetime_utc(now_secs2);
  let mut commit_headers = aws4_sign_request(
    "POST",
    &host,
    "/",
    &commit_q,
    &commit_body,
    XIAODOU_AWS_REGION,
    "imagex",
    &auth.access_key,
    &auth.secret_key,
    &auth.session_token,
    &amz_date2,
    &date_stamp2,
  );
  commit_headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
  let commit_url = format!("https://{host}/?{}", build_query_string(&commit_q));
  let commit_resp = client
    .post(&commit_url)
    .headers(commit_headers)
    .body(commit_body)
    .send()
    .await
    .map_err(|e| format!("CommitImageUpload 请求失败: {}", crate::protocol_client::format_reqwest_error(&e)))?;
  let commit_status = commit_resp.status().as_u16();
  let commit_text = commit_resp.text().await.unwrap_or_default();
  if commit_status >= 400 {
    return Err(format!(
      "CommitImageUpload HTTP {commit_status}: {}",
      commit_text.chars().take(180).collect::<String>()
    ));
  }
  let commit_val: Value = serde_json::from_str(&commit_text).unwrap_or(Value::Null);
  let final_uri = commit_val
    .get("Result")
    .and_then(|r| r.get("Results"))
    .and_then(|v| v.as_array())
    .and_then(|arr| arr.first())
    .and_then(|it| it.get("Uri"))
    .and_then(|v| v.as_str())
    .filter(|s| !s.is_empty())
    .unwrap_or(store_uri)
    .to_string();
  let plugin = commit_val
    .get("Result")
    .and_then(|r| r.get("PluginResult"))
    .and_then(|v| v.as_array())
    .and_then(|arr| arr.first());
  let w = plugin
    .and_then(|p| p.get("ImageWidth"))
    .and_then(|v| v.as_u64())
    .unwrap_or(0) as u32;
  let h = plugin
    .and_then(|p| p.get("ImageHeight"))
    .and_then(|v| v.as_u64())
    .unwrap_or(0) as u32;
  Ok((final_uri, w, h))
}

async fn upload_via_vod(
  client: &reqwest::Client,
  auth: &XiaodouUploadAuth,
  data: &[u8],
) -> Result<(String, String), String> {
  let host = normalize_upload_host(&auth.upload_host, XIAODOU_VOD_DEFAULT_HOST);
  let now_secs = SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_secs())
    .unwrap_or(0);
  let (amz_date, date_stamp) = format_amz_datetime_utc(now_secs);
  let rand_s: String = Uuid::new_v4().simple().to_string().chars().take(11).collect();

  let mut apply_q = BTreeMap::new();
  apply_q.insert("Action".to_string(), "ApplyUploadInner".to_string());
  apply_q.insert("FileSize".to_string(), data.len().to_string());
  apply_q.insert("FileType".to_string(), "video".to_string());
  apply_q.insert("IsInner".to_string(), "1".to_string());
  apply_q.insert("SpaceName".to_string(), auth.service_id.clone());
  apply_q.insert("Version".to_string(), XIAODOU_VOD_VERSION.to_string());
  apply_q.insert("s".to_string(), rand_s);

  let apply_headers = aws4_sign_request(
    "GET",
    &host,
    "/",
    &apply_q,
    &[],
    XIAODOU_AWS_REGION,
    "vod",
    &auth.access_key,
    &auth.secret_key,
    &auth.session_token,
    &amz_date,
    &date_stamp,
  );
  let apply_url = format!("https://{host}/?{}", build_query_string(&apply_q));
  let apply_resp = client
    .get(&apply_url)
    .headers(apply_headers)
    .send()
    .await
    .map_err(|e| format!("ApplyUploadInner 请求失败: {}", crate::protocol_client::format_reqwest_error(&e)))?;
  let apply_status = apply_resp.status().as_u16();
  let apply_text = apply_resp.text().await.unwrap_or_default();
  if apply_status >= 400 {
    return Err(format!(
      "ApplyUploadInner HTTP {apply_status}: {}",
      apply_text.chars().take(180).collect::<String>()
    ));
  }
  let apply_val: Value = serde_json::from_str(&apply_text)
    .map_err(|_| format!("ApplyUploadInner 响应非 JSON: {}", apply_text.chars().take(160).collect::<String>()))?;
  let node = apply_val
    .get("Result")
    .and_then(|r| r.get("InnerUploadAddress"))
    .and_then(|a| a.get("UploadNodes"))
    .and_then(|v| v.as_array())
    .and_then(|arr| arr.first())
    .ok_or_else(|| format!("ApplyUploadInner 缺少 UploadNodes: {}", apply_text.chars().take(180).collect::<String>()))?;
  let session_key = node
    .get("SessionKey")
    .and_then(|v| v.as_str())
    .filter(|s| !s.is_empty())
    .ok_or_else(|| "ApplyUploadInner 缺少 SessionKey".to_string())?;
  let upload_node = node
    .get("UploadHost")
    .and_then(|v| v.as_str())
    .filter(|s| !s.is_empty())
    .ok_or_else(|| "ApplyUploadInner 缺少 UploadHost".to_string())?;
  let store_info = node
    .get("StoreInfos")
    .and_then(|v| v.as_array())
    .and_then(|arr| arr.first())
    .ok_or_else(|| "ApplyUploadInner 缺少 StoreInfos".to_string())?;
  let store_uri = store_info
    .get("StoreUri")
    .and_then(|v| v.as_str())
    .filter(|s| !s.is_empty())
    .ok_or_else(|| "ApplyUploadInner 缺少 StoreUri".to_string())?;
  let store_auth = store_info
    .get("Auth")
    .and_then(|v| v.as_str())
    .filter(|s| !s.is_empty())
    .ok_or_else(|| "ApplyUploadInner 缺少 Auth".to_string())?;

  upload_xiaodou_binary(client, upload_node, store_uri, store_auth, data).await?;

  let mut commit_q = BTreeMap::new();
  commit_q.insert("Action".to_string(), "CommitUploadInner".to_string());
  commit_q.insert("SpaceName".to_string(), auth.service_id.clone());
  commit_q.insert("Version".to_string(), XIAODOU_VOD_VERSION.to_string());
  let commit_body = serde_json::to_vec(&json!({
    "SessionKey": session_key,
    "Functions": [],
  }))
  .map_err(|e| format!("序列化 CommitUploadInner 失败: {e}"))?;
  let now_secs2 = SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_secs())
    .unwrap_or(now_secs);
  let (amz_date2, date_stamp2) = format_amz_datetime_utc(now_secs2);
  let mut commit_headers = aws4_sign_request(
    "POST",
    &host,
    "/",
    &commit_q,
    &commit_body,
    XIAODOU_AWS_REGION,
    "vod",
    &auth.access_key,
    &auth.secret_key,
    &auth.session_token,
    &amz_date2,
    &date_stamp2,
  );
  commit_headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
  let commit_url = format!("https://{host}/?{}", build_query_string(&commit_q));
  let commit_resp = client
    .post(&commit_url)
    .headers(commit_headers)
    .body(commit_body)
    .send()
    .await
    .map_err(|e| format!("CommitUploadInner 请求失败: {}", crate::protocol_client::format_reqwest_error(&e)))?;
  let commit_status = commit_resp.status().as_u16();
  let commit_text = commit_resp.text().await.unwrap_or_default();
  if commit_status >= 400 {
    return Err(format!(
      "CommitUploadInner HTTP {commit_status}: {}",
      commit_text.chars().take(180).collect::<String>()
    ));
  }
  let commit_val: Value = serde_json::from_str(&commit_text).unwrap_or(Value::Null);
  let vid = commit_val
    .get("Result")
    .and_then(|r| r.get("Results"))
    .and_then(|v| v.as_array())
    .and_then(|arr| arr.first())
    .and_then(|it| it.get("Vid"))
    .and_then(|v| v.as_str())
    .filter(|s| !s.is_empty())
    .ok_or_else(|| format!("CommitUploadInner 缺少 Vid: {}", commit_text.chars().take(180).collect::<String>()))?
    .to_string();
  Ok((vid, store_uri.to_string()))
}

async fn register_xiaodou_resource(
  client: &reqwest::Client,
  cookie_header: &str,
  item: &XiaodouUploadedAttachment,
) {
  let meta = match item.kind {
    XiaodouUploadKind::Image => json!({
      "image_meta": {
        "data": {
          "uri": item.uri,
          "width": item.width,
          "height": item.height,
        }
      }
    }),
    XiaodouUploadKind::Video => json!({
      "video_meta": {
        "vid": item.vid,
        "space": item.space,
      }
    }),
    XiaodouUploadKind::File => json!({
      "file_meta": {
        "file_name": item.name,
        "identifier": item.identifier,
        "md5": item.md5,
        "size": item.size,
      }
    }),
  };
  let body = json!({
    "tenant_id": XIAODOU_RESOURCE_TENANT_ID,
    "scene_id": item.kind.scene_id(),
    "resource_list": [{
      "resource_type": item.kind.resource_type(),
      "uri": item.uri,
      "meta": meta,
    }],
    "extra": "",
  });
  let url = format!(
    "{XIAODOU_API_ORIGIN}/alice/resource/register?aid={XIAODOU_AID}&device_platform=android&version_code={XIAODOU_VERSION_CODE}"
  );
  let _ = client
    .post(&url)
    .headers(json_headers(cookie_header, "application/json"))
    .json(&body)
    .send()
    .await;
}

async fn upload_xiaodou_attachments(
  client: &reqwest::Client,
  cookie_header: &str,
  attachments: &[crate::protocol_client::DirectUploadAttachment],
) -> Result<Vec<XiaodouUploadedAttachment>, ProtocolOutcome<ProtocolReply>> {
  let mut uploaded = Vec::new();
  let mut attempted = 0usize;
  let mut last_err = String::new();
  let mut cached_auth: HashMap<&'static str, XiaodouUploadAuth> = HashMap::new();

  for att in attachments {
    let kind = classify_xiaodou_upload_kind(att);
    let has_inline_text = att
      .extracted_text
      .as_deref()
      .is_some_and(|s| !s.trim().is_empty());
    if kind == XiaodouUploadKind::File
      && crate::doc_extract::is_document_attachment(att)
      && has_inline_text
    {
      continue;
    }
    let bytes = match xiaodou_attachment_bytes(att) {
      Ok(b) if !b.is_empty() => b,
      Ok(_) => continue,
      Err(e) => {
        if !has_inline_text {
          attempted += 1;
          last_err = e;
        }
        continue;
      }
    };
    attempted += 1;
    let auth_key = kind.scene_id();
    let auth = if let Some(existing) = cached_auth.get(&auth_key) {
      existing.clone()
    } else {
      let fetched = fetch_xiaodou_upload_auth(client, cookie_header, kind).await?;
      cached_auth.insert(auth_key, fetched.clone());
      fetched
    };
    let md5 = md5_hex(&bytes);
    let identifier = Uuid::new_v4().to_string();
    let size = bytes.len() as u64;
    let ext = xiaodou_file_extension(att, kind);

    let uploaded_item = match kind {
      XiaodouUploadKind::Video => match upload_via_vod(client, &auth, &bytes).await {
        Ok((vid, resource_uri)) => XiaodouUploadedAttachment {
          kind,
          identifier,
          name: att.name.clone(),
          size,
          md5,
          uri: resource_uri.clone(),
          vid,
          width: 0,
          height: 0,
          space: auth.service_id.clone(),
        },
        Err(e) => {
          last_err = e;
          continue;
        }
      },
      XiaodouUploadKind::Image | XiaodouUploadKind::File => {
        let (probed_w, probed_h) = if kind == XiaodouUploadKind::Image {
          probe_image_dimensions(&bytes)
        } else {
          (0, 0)
        };
        match upload_via_imagex(client, &auth, &bytes, &ext).await {
          Ok((uri, w, h)) => XiaodouUploadedAttachment {
            kind,
            identifier,
            name: att.name.clone(),
            size,
            md5,
            uri,
            vid: String::new(),
            width: if w > 0 { w } else { probed_w },
            height: if h > 0 { h } else { probed_h },
            space: auth.service_id.clone(),
          },
          Err(e) => {
            last_err = e;
            continue;
          }
        }
      }
    };
    register_xiaodou_resource(client, cookie_header, &uploaded_item).await;
    uploaded.push(uploaded_item);
  }

  if attempted > 0 && uploaded.is_empty() {
    return Err(ProtocolOutcome::FallbackWebView(format!(
      "小豆上传附件失败: {last_err}"
    )));
  }
  Ok(uploaded)
}

fn build_xiaodou_content_blocks(
  prompt: &str,
  text_block_id: &str,
  uploaded: &[XiaodouUploadedAttachment],
) -> Vec<Value> {
  let mut blocks = Vec::new();
  if !uploaded.is_empty() {
    let items: Vec<Value> = uploaded
      .iter()
      .map(|item| match item.kind {
        XiaodouUploadKind::Image => json!({
          "type": 1,
          "identifier": item.identifier,
          "image": {
            "uri": item.uri,
            "image_ori": {
              "url": "",
              "width": item.width,
              "height": item.height
            },
            "md5": item.md5
          },
          "upload_status": 1,
          "parse_state": 1,
          "review_state": 1,
          "progress": 100
        }),
        XiaodouUploadKind::Video => json!({
          "type": 2,
          "identifier": item.identifier,
          "media": {
            "media_type": 2,
            "vid": item.vid,
            "duration": 0.0,
            "size": item.size,
            "name": item.name,
            "md5": item.md5,
            "resource_uri": item.uri
          },
          "upload_status": 1,
          "parse_state": 1,
          "review_state": 1,
          "progress": 100
        }),
        XiaodouUploadKind::File => json!({
          "type": 3,
          "identifier": item.identifier,
          "file": {
            "file_type": 0,
            "name": item.name,
            "uri": item.uri,
            "size": item.size,
            "md5": item.md5
          },
          "upload_status": 1,
          "parse_state": 1,
          "review_state": 1,
          "progress": 100
        }),
      })
      .collect();
    blocks.push(json!({
      "block_type": 10052,
      "content": {
        "attachment_block": {
          "attachments": items
        }
      },
      "block_id": Uuid::new_v4().to_string(),
      "parent_id": "",
      "meta_info": [],
      "append_fields": []
    }));
  }
  blocks.push(json!({
    "block_type": 10000,
    "content": { "text_block": { "text": prompt } },
    "block_id": text_block_id,
    "parent_id": "",
    "meta_info": [],
    "append_fields": []
  }));
  blocks
}

#[derive(Debug, Clone)]
pub struct XiaodouAccountStatus {
  #[allow(dead_code)]
  pub user_id: String,
  pub name: Option<String>,
  pub mobile: Option<String>,
  pub avatar_url: Option<String>,
  #[allow(dead_code)]
  pub bot_id: String,
  pub quota_text: Option<String>,
  pub quota_percent: Option<u8>,
  pub quota_detail: Option<QuotaDetail>,
}

pub fn extract_xiaodou_session(cookie_header: &str) -> Option<String> {
  for key in ["sessionid", "sid_tt", "sessionid_ss"] {
    for part in cookie_header.split(';') {
      let trimmed = part.trim();
      if let Some((k, v)) = trimmed.split_once('=') {
        if k.trim().eq_ignore_ascii_case(key) {
          let val = v.trim().trim_matches('"').trim();
          if !val.is_empty() {
            return Some(val.to_string());
          }
        }
      }
    }
  }
  None
}

fn common_headers(cookie_header: &str, content_type: &str, accept: &str, ua: &str) -> HeaderMap {
  let mut h = HeaderMap::new();
  if let Ok(v) = HeaderValue::from_str(cookie_header) {
    h.insert(COOKIE, v);
  }
  if let Ok(v) = HeaderValue::from_str(content_type) {
    h.insert(CONTENT_TYPE, v);
  }
  if let Ok(v) = HeaderValue::from_str(accept) {
    h.insert(ACCEPT, v);
  }
  if let Ok(v) = HeaderValue::from_str(ua) {
    h.insert(USER_AGENT, v);
  }
  h.insert(
    HeaderName::from_static("agw-js-conv"),
    HeaderValue::from_static("str"),
  );
  h
}

fn im_headers(cookie_header: &str) -> HeaderMap {
  common_headers(
    cookie_header,
    "application/json; encoding=utf-8",
    "application/json",
    XIAODOU_UA,
  )
}

fn json_headers(cookie_header: &str, accept: &str) -> HeaderMap {
  common_headers(cookie_header, "application/json", accept, XIAODOU_UA)
}

fn web_headers(cookie_header: &str) -> HeaderMap {
  common_headers(cookie_header, "application/json", "application/json", CHROME_UA)
}

fn parse_comma_int(raw: Option<&Value>) -> Option<u64> {
  let v = raw?;
  if let Some(n) = v.as_u64() {
    return Some(n);
  }
  let s = v.as_str()?.trim().replace(',', "");
  if s.is_empty() {
    return None;
  }
  s.parse::<u64>().ok()
}

fn format_unix_ms_date(ms: i64) -> Option<String> {
  if ms <= 0 {
    return None;
  }
  let secs = (ms / 1000) + 8 * 3600;
  let days = secs.div_euclid(86_400);
  let z = days + 719_468;
  let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
  let doe = z - era * 146_097;
  let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
  let y = yoe + era * 400;
  let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  let mp = (5 * doy + 2) / 153;
  let d = doy - (153 * mp + 2) / 5 + 1;
  let m = mp + if mp < 10 { 3 } else { -9 };
  let year = y + if m <= 2 { 1 } else { 0 };
  Some(format!("{year:04}-{m:02}-{d:02}"))
}

fn first_window_end_ms(section: Option<&Value>) -> Option<i64> {
  let groups = section?.get("window_limit_groups")?.as_array()?;
  for g in groups {
    if let Some(limits) = g.get("window_limits").and_then(|v| v.as_array()) {
      for lim in limits {
        if let Some(ts) = lim.get("end_time").and_then(|v| v.as_i64()) {
          if ts > 0 {
            return Some(ts);
          }
        }
      }
    }
  }
  None
}

pub fn parse_quota_summary(
  val: &Value,
) -> (Option<String>, Option<u8>, Option<QuotaDetail>) {
  let Some(data) = val.get("data").filter(|v| v.is_object()) else {
    return (None, None, None);
  };

  let plan_name = data
    .get("current_subscription")
    .and_then(|s| s.get("display"))
    .and_then(|d| d.get("short_name").or_else(|| d.get("name")))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .unwrap_or("小豆额度")
    .to_string();

  let remaining_raw = data
    .get("quota_remaining_amount")
    .and_then(|v| {
      v.as_str()
        .map(|s| s.trim().to_string())
        .or_else(|| v.as_u64().map(|n| n.to_string()))
    })
    .filter(|s| !s.is_empty());
  let remaining_num = parse_comma_int(data.get("quota_remaining_amount"));

  let usage_arr = data
    .get("quota_blance_usage")
    .or_else(|| data.get("quota_balance_usage"))
    .and_then(|v| v.as_array());

  let mut primary_item: Option<&Value> = None;
  let mut extra_item: Option<&Value> = None;
  if let Some(arr) = usage_arr {
    for item in arr {
      let title = item.get("title").and_then(|v| v.as_str()).unwrap_or("").trim();
      let cat = item.get("category").and_then(|v| v.as_i64()).unwrap_or(0);
      if primary_item.is_none() && (title == "套餐" || cat == 1) {
        primary_item = Some(item);
      } else if extra_item.is_none() && (title == "赠送" || (cat != 1 && !title.is_empty())) {
        extra_item = Some(item);
      }
    }
    if primary_item.is_none() {
      primary_item = arr.first();
    }
    if extra_item.is_none() && arr.len() > 1 {
      extra_item = arr.iter().find(|it| !std::ptr::eq(*it, primary_item.unwrap()));
    }
  }

  let primary_total_str = primary_item
    .and_then(|i| i.get("total_amount"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty());
  let primary_used_str = primary_item
    .and_then(|i| i.get("used_amount"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty());
  let primary_pct = primary_item
    .and_then(|i| i.get("used_percent"))
    .and_then(|v| v.as_u64())
    .map(|n| n.min(100) as u8);

  let extra_title = extra_item
    .and_then(|i| i.get("title"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(|s| format!("{s}额度"));
  let extra_total_str = extra_item
    .and_then(|i| i.get("total_amount"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty());
  let extra_used_str = extra_item
    .and_then(|i| i.get("used_amount"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty());
  let extra_pct = extra_item
    .and_then(|i| i.get("used_percent"))
    .and_then(|v| v.as_u64())
    .map(|n| n.min(100) as u8);

  let window_exhausted = data
    .get("window_limit_section")
    .and_then(|s| s.get("usage_exhausted"))
    .and_then(|v| v.as_bool())
    .unwrap_or(false);
  let incentive_exhausted = data
    .get("incentive_quota_section")
    .and_then(|s| s.get("usage_exhausted"))
    .and_then(|v| v.as_bool())
    .unwrap_or(false);
  let exhausted = remaining_num == Some(0) && (window_exhausted || incentive_exhausted);

  let end_date = first_window_end_ms(data.get("window_limit_section"))
    .or_else(|| first_window_end_ms(data.get("incentive_quota_section")))
    .and_then(format_unix_ms_date)
    .map(|d| format!("有效期至 {d}"));

  let total_sum: u64 = usage_arr
    .map(|arr| {
      arr
        .iter()
        .filter_map(|i| parse_comma_int(i.get("total_amount")))
        .sum()
    })
    .unwrap_or(0);
  let used_sum: u64 = usage_arr
    .map(|arr| {
      arr
        .iter()
        .filter_map(|i| parse_comma_int(i.get("used_amount")))
        .sum()
    })
    .unwrap_or(0);

  let computed_pct = if exhausted {
    Some(100)
  } else if total_sum > 0 {
    Some(((used_sum.saturating_mul(100)) / total_sum).min(100) as u8)
  } else {
    primary_pct
  };

  let quota_text = if exhausted {
    Some("已限额".to_string())
  } else if let Some(ref rem) = remaining_raw {
    Some(format!("剩余 {rem}"))
  } else {
    computed_pct.map(|p| format!("已用 {p}%"))
  };

  let plan_value = match (primary_used_str, primary_total_str) {
    (Some(u), Some(t)) => format!("已用 {u} / {t}"),
    _ => remaining_raw
      .as_ref()
      .map(|r| format!("剩余 {r}"))
      .unwrap_or_else(|| "正常".to_string()),
  };

  let extra_value = match (extra_used_str, extra_total_str) {
    (Some(u), Some(t)) => Some(format!("已用 {u} / {t}")),
    _ => None,
  };

  let detail = Some(QuotaDetail {
    plan_label: plan_name,
    plan_value,
    plan_subtext: end_date,
    plan_used_percent: primary_pct.or(computed_pct),
    extra_label: if extra_value.is_some() { extra_title } else { None },
    extra_value,
    extra_subtext: None,
    extra_used_percent: extra_pct,
  });

  (quota_text, computed_pct, detail)
}

async fn fetch_launch_bot_id(client: &reqwest::Client, cookie_header: &str) -> String {
  let url = format!("{XIAODOU_API_ORIGIN}/alice/user/launch/core?aid={XIAODOU_AID}");
  let Ok(resp) = client
    .post(url)
    .headers(json_headers(cookie_header, "application/json"))
    .json(&json!({}))
    .send()
    .await
  else {
    return XIAODOU_DEFAULT_BOT_ID.to_string();
  };
  let Ok(val) = resp.json::<Value>().await else {
    return XIAODOU_DEFAULT_BOT_ID.to_string();
  };
  val
    .get("data")
    .and_then(|d| d.get("assistant_bot_id"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .unwrap_or(XIAODOU_DEFAULT_BOT_ID)
    .to_string()
}

pub async fn fetch_account_status(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
) -> ProtocolOutcome<XiaodouAccountStatus> {
  if extract_xiaodou_session(cookie_header).is_none() {
    return ProtocolOutcome::NeedsAuth("缺少小豆（豆包）登录 Cookie".to_string());
  }
  let client = match build_protocol_http_client(proxy_url, 15) {
    Ok(c) => c,
    Err(e) => return ProtocolOutcome::FallbackWebView(e),
  };

  let info_url = format!("{XIAODOU_WEB_ORIGIN}/passport/account/info/v2/?aid={XIAODOU_AID}");
  let resp = match client
    .get(info_url)
    .headers(web_headers(cookie_header))
    .send()
    .await
  {
    Ok(r) => r,
    Err(e) => return ProtocolOutcome::FallbackWebView(format!("小豆身份校验请求失败: {e}")),
  };
  let status = resp.status().as_u16();
  let body_text = resp.text().await.unwrap_or_default();
  if crate::protocol_client::is_proxy_or_waf_html_error(status, &body_text) {
    return ProtocolOutcome::FallbackWebView(format!(
      "代理或网络访问异常 (HTTP {status})，请检查代理节点"
    ));
  }
  if status == 401 || status == 403 {
    return ProtocolOutcome::NeedsAuth(format!("小豆登录态已失效 (HTTP {status})"));
  }
  if !(200..300).contains(&status) {
    return ProtocolOutcome::FallbackWebView(format!(
      "小豆账户接口 HTTP {status}，请检查代理或稍后重试"
    ));
  }
  let info_val: Value = match serde_json::from_str(&body_text) {
    Ok(v) => v,
    Err(e) => return ProtocolOutcome::FallbackWebView(format!("解析小豆账户信息失败: {e}")),
  };

  let msg = info_val
    .get("message")
    .and_then(|v| v.as_str())
    .unwrap_or("");
  let data = info_val.get("data").unwrap_or(&Value::Null);
  let user_id = data
    .get("user_id_str")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .unwrap_or("")
    .to_string();
  if !msg.eq_ignore_ascii_case("success") || user_id.is_empty() {
    return ProtocolOutcome::NeedsAuth("小豆登录态已失效，请重新登录或导入 Cookie".to_string());
  }

  let name = data
    .get("screen_name")
    .or_else(|| data.get("name"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(ToString::to_string);
  let mobile = data
    .get("mobile")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(ToString::to_string);
  let avatar_url = data
    .get("avatar_url")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| s.starts_with("https://") || s.starts_with("http://"))
    .map(ToString::to_string);

  let quota_url =
    format!("{XIAODOU_API_ORIGIN}/alice/commerce/sale/subscription/quota/summary/?aid={XIAODOU_AID}");
  let (bot_res, quota_res) = tokio::join!(
    fetch_launch_bot_id(&client, cookie_header),
    client
      .post(quota_url)
      .headers(json_headers(cookie_header, "application/json"))
      .json(&json!({}))
      .send()
  );

  let mut quota_text = None;
  let mut quota_percent = None;
  let mut quota_detail = None;
  if let Ok(q_resp) = quota_res {
    if q_resp.status().is_success() {
      if let Ok(q_val) = q_resp.json::<Value>().await {
        let code = q_val.get("code").and_then(|v| v.as_i64()).unwrap_or(-1);
        if code == 710012001 {
          return ProtocolOutcome::NeedsAuth("小豆会话已失效 (710012001)".to_string());
        }
        if code == 0 {
          let (qt, qp, qd) = parse_quota_summary(&q_val);
          quota_text = qt;
          quota_percent = qp;
          quota_detail = qd;
        }
      }
    }
  }

  ProtocolOutcome::Ok(XiaodouAccountStatus {
    user_id,
    name,
    mobile,
    avatar_url,
    bot_id: bot_res,
    quota_text,
    quota_percent,
    quota_detail,
  })
}

#[derive(Debug, Clone)]
struct RecentConvSnapshot {
  conversation_id: String,
  section_id: String,
  bot_id: String,
  messages: Vec<Value>,
}

async fn pull_recent_conv(
  client: &reqwest::Client,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  limit: usize,
) -> ProtocolOutcome<RecentConvSnapshot> {
  let url = format!(
    "{XIAODOU_API_ORIGIN}/im/chain/recent_conv?aid={XIAODOU_AID}&device_platform=android&version_code={XIAODOU_VERSION_CODE}"
  );
  let body = json!({
    "cmd": 3200,
    "sequence_id": Uuid::new_v4().to_string(),
    "version": "1",
    "channel": 1,
    "uplink_body": {
      "pull_recent_conv_chain_uplink_body": {
        "limit": limit
      }
    }
  });
  let resp = match client
    .post(&url)
    .headers(im_headers(cookie_header))
    .json(&body)
    .send()
    .await
  {
    Ok(r) => r,
    Err(first_err) if crate::protocol_client::is_retryable_transport_or_tls_error(&first_err) => {
      crate::protocol_client::evict_protocol_http_client(proxy_url);
      match crate::protocol_client::build_fresh_http1_protocol_client(proxy_url, 20) {
        Ok(fresh) => match fresh.post(&url).headers(im_headers(cookie_header)).json(&body).send().await {
          Ok(r) => r,
          Err(e) => {
            return ProtocolOutcome::FallbackWebView(format!(
              "拉取小豆会话失败: {}",
              crate::protocol_client::format_reqwest_error(&e)
            ));
          }
        },
        Err(_) => {
          return ProtocolOutcome::FallbackWebView(format!(
            "拉取小豆会话失败: {}",
            crate::protocol_client::format_reqwest_error(&first_err)
          ));
        }
      }
    }
    Err(e) => {
      return ProtocolOutcome::FallbackWebView(format!(
        "拉取小豆会话失败: {}",
        crate::protocol_client::format_reqwest_error(&e)
      ));
    }
  };
  let status = resp.status().as_u16();
  if status == 401 || status == 403 {
    return ProtocolOutcome::NeedsAuth(format!("小豆会话已失效 (HTTP {status})"));
  }
  let val: Value = match resp.json().await {
    Ok(v) => v,
    Err(e) => return ProtocolOutcome::FallbackWebView(format!("解析小豆会话响应失败: {e}")),
  };

  let status_code = val
    .get("status_code")
    .or_else(|| val.get("code"))
    .and_then(|v| v.as_i64())
    .unwrap_or(0);
  if status_code == 710012001 || status_code == 710012002 {
    return ProtocolOutcome::NeedsAuth(format!("小豆登录态已失效 ({status_code})"));
  }
  if status_code != 0 {
    let msg = val
      .get("status_message")
      .or_else(|| val.get("message"))
      .and_then(|v| v.as_str())
      .unwrap_or("拉取会话失败");
    return ProtocolOutcome::FallbackWebView(format!("小豆会话接口异常 ({status_code}): {msg}"));
  }

  let messages = val
    .get("downlink_body")
    .and_then(|d| d.get("pull_recent_conv_chain_downlink_body"))
    .and_then(|b| b.get("messages"))
    .and_then(|v| v.as_array())
    .cloned()
    .unwrap_or_default();

  let mut conv_id = String::new();
  let mut section_id = String::new();
  let mut bot_id = String::new();

  for msg in &messages {
    if conv_id.is_empty() {
      if let Some(c) = msg
        .get("conversation_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "0")
      {
        conv_id = c.to_string();
      }
    }
    if section_id.is_empty() {
      if let Some(s) = msg
        .get("section_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "0")
      {
        section_id = s.to_string();
      }
    }
    if bot_id.is_empty() && msg.get("user_type").and_then(|v| v.as_i64()) == Some(2) {
      if let Some(b) = msg
        .get("sender_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "0")
      {
        bot_id = b.to_string();
      }
    }
  }

  if bot_id.is_empty() {
    bot_id = fetch_launch_bot_id(client, cookie_header).await;
  }

  ProtocolOutcome::Ok(RecentConvSnapshot {
    conversation_id: conv_id,
    section_id,
    bot_id,
    messages,
  })
}

fn extract_text_from_blocks(blocks: &[Value]) -> String {
  let mut parts = Vec::new();
  for b in blocks {
    let btype = b.get("block_type").and_then(|v| v.as_i64()).unwrap_or(0);
    let content = b.get("content").unwrap_or(&Value::Null);
    if let Some(txt) = content
      .get("text_block")
      .and_then(|t| t.get("text"))
      .and_then(|v| v.as_str())
    {
      if !txt.is_empty() {
        parts.push(txt.to_string());
        continue;
      }
    }
    if let Some(code) = content
      .get("code_block")
      .and_then(|c| c.get("code"))
      .and_then(|v| v.as_str())
    {
      if !code.is_empty() {
        let lang = content
          .get("code_block")
          .and_then(|c| c.get("language"))
          .and_then(|v| v.as_str())
          .unwrap_or("");
        parts.push(format!("\n```{lang}\n{code}\n```\n"));
        continue;
      }
    }
    if btype == 10000 {
      if let Some(txt) = b.get("text").and_then(|v| v.as_str()) {
        if !txt.is_empty() {
          parts.push(txt.to_string());
          continue;
        }
      }
    }
    if let Some(s) = content.as_str() {
      let trimmed = s.trim();
      if trimmed.starts_with('{') {
        if let Ok(inner) = serde_json::from_str::<Value>(trimmed) {
          if let Some(code) = inner.get("code").and_then(|v| v.as_str()).filter(|c| !c.is_empty()) {
            let lang = inner
              .get("language")
              .and_then(|v| v.as_str())
              .unwrap_or("");
            parts.push(format!("\n```{lang}\n{code}\n```\n"));
          } else if let Some(t) = inner.get("text").and_then(|v| v.as_str()) {
            if !t.is_empty() {
              parts.push(t.to_string());
            }
          }
        }
      } else if !s.is_empty() {
        parts.push(s.to_string());
      }
    }
  }
  parts.concat()
}

fn extract_text_from_message_obj(msg: &Value) -> String {
  if let Some(blocks) = msg.get("content_block").and_then(|v| v.as_array()) {
    let txt = extract_text_from_blocks(blocks);
    if !txt.trim().is_empty() {
      return txt;
    }
  }
  if let Some(content_val) = msg.get("content") {
    if let Some(s) = content_val.as_str() {
      let trimmed = s.trim();
      if trimmed.starts_with('{') {
        if let Ok(inner) = serde_json::from_str::<Value>(trimmed) {
          if let Some(code) = inner.get("code").and_then(|v| v.as_str()).filter(|c| !c.is_empty()) {
            let lang = inner
              .get("language")
              .and_then(|v| v.as_str())
              .unwrap_or("");
            return format!("\n```{lang}\n{code}\n```\n");
          }
          if let Some(t) = inner.get("text").and_then(|v| v.as_str()) {
            if !t.is_empty() {
              return t.to_string();
            }
          }
        }
      } else if !trimmed.is_empty() {
        return trimmed.to_string();
      }
    } else if let Some(t) = content_val.get("text").and_then(|v| v.as_str()) {
      if !t.is_empty() {
        return t.to_string();
      }
    }
  }
  String::new()
}

#[derive(Debug, Default, Clone)]
struct XiaodouAccBlock {
  is_code: bool,
  language: String,
  content: String,
}

fn push_unique_xiaodou_media(
  out: &mut Vec<GroupMediaAttachment>,
  url: &str,
  kind: &str,
  mime_type: Option<String>,
  name: Option<String>,
) {
  let clean_url = url.trim();
  let low = clean_url.to_ascii_lowercase();
  let safe_data = low.starts_with("data:image/")
    || low.starts_with("data:video/")
    || low.starts_with("data:audio/")
    || low.starts_with("data:application/pdf");
  if !(low.starts_with("https://") || low.starts_with("http://") || safe_data) {
    return;
  }
  if let Some(existing) = out.iter_mut().find(|m| m.url == clean_url) {
    if existing.name.is_none() && name.is_some() {
      existing.name = name;
    }
    if existing.mime_type.is_none() && mime_type.is_some() {
      existing.mime_type = mime_type;
    }
    if existing.kind == "file" && kind != "file" {
      existing.kind = kind.to_string();
    }
    return;
  }
  if out.len() >= 16 {
    return;
  }
  out.push(GroupMediaAttachment {
    kind: kind.to_string(),
    url: clean_url.to_string(),
    mime_type,
    name,
    local_path: None,
    text_preview: None,
    size_bytes: None,
    sync_blob_sha256: None,
  });
}

fn first_nonempty_str<'a>(map: &'a serde_json::Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
  for k in keys {
    if let Some(s) = map.get(*k).and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) {
      return Some(s);
    }
  }
  None
}

fn decode_possible_base64_http_url(raw: &str) -> Option<String> {
  use base64::Engine as _;
  let trimmed = raw.trim();
  if trimmed.is_empty() {
    return None;
  }
  let low = trimmed.to_ascii_lowercase();
  if low.starts_with("https://") || low.starts_with("http://") || low.starts_with("data:") {
    return Some(trimmed.to_string());
  }
  if trimmed.len() < 12
    || !trimmed
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_' | b'='))
  {
    return None;
  }
  let normalized = trimmed.replace('-', "+").replace('_', "/");
  let pad = (4 - (normalized.len() % 4)) % 4;
  let padded = format!("{normalized}{}", "=".repeat(pad));
  let bytes = base64::engine::general_purpose::STANDARD
    .decode(padded.as_bytes())
    .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(trimmed.as_bytes()))
    .ok()?;
  let decoded = String::from_utf8(bytes).ok()?;
  let dec_trimmed = decoded.trim();
  let dec_low = dec_trimmed.to_ascii_lowercase();
  if (dec_low.starts_with("https://") || dec_low.starts_with("http://"))
    && !dec_trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
  {
    Some(dec_trimmed.to_string())
  } else {
    None
  }
}

fn first_url_from_container(val: &Value) -> Option<String> {
  match val {
    Value::String(s) => decode_possible_base64_http_url(s),
    Value::Array(arr) => arr.iter().find_map(first_url_from_container),
    Value::Object(obj) => {
      for k in [
        "main_url",
        "url",
        "origin_url",
        "raw_url",
        "play_url",
        "video_url",
        "backup_url",
        "backup_url_1",
      ] {
        if let Some(s) = obj.get(k).and_then(|v| v.as_str()) {
          if let Some(u) = decode_possible_base64_http_url(s) {
            return Some(u);
          }
        }
      }
      if let Some(list) = obj.get("url_list").and_then(|v| v.as_array()) {
        for item in list {
          if let Some(s) = item.as_str() {
            if let Some(u) = decode_possible_base64_http_url(s) {
              return Some(u);
            }
          }
        }
      }
      None
    }
    _ => None,
  }
}

pub(crate) fn collect_xiaodou_media_from_value(
  val: &Value,
  out: &mut Vec<GroupMediaAttachment>,
  depth: u8,
) {
  if depth > 24 || out.len() >= 16 {
    return;
  }
  match val {
    Value::String(s) => {
      let t = s.trim();
      if (t.starts_with('{') || t.starts_with('[')) && t.len() <= 500_000 {
        if let Ok(parsed) = serde_json::from_str::<Value>(t) {
          collect_xiaodou_media_from_value(&parsed, out, depth + 1);
        }
      }
    }
    Value::Array(arr) => {
      for item in arr {
        collect_xiaodou_media_from_value(item, out, depth + 1);
      }
    }
    Value::Object(map) => {
      let label = first_nonempty_str(map, &["file_name", "filename", "title", "name"])
        .map(ToString::to_string);
      let mime = first_nonempty_str(map, &["mime_type", "mimeType", "content_type"])
        .map(ToString::to_string);

      let mut picked_video = false;
      for vkey in [
        "main_url",
        "video_url",
        "play_url",
        "main_play_url",
        "mp4_url",
        "hls_url",
        "backup_url",
        "backup_url_1",
        "backup_play_url",
      ] {
        if let Some(raw_u) = map.get(vkey).and_then(|v| v.as_str()) {
          if let Some(u) = decode_possible_base64_http_url(raw_u) {
            push_unique_xiaodou_media(out, &u, "video", mime.clone(), label.clone());
            picked_video = true;
          }
        }
      }
      for subkey in [
        "video_ori_raw",
        "video_ori",
        "video_raw",
        "play_info",
        "play_addr",
        "play_addr_h264",
        "play_addr_bytevc1",
        "download_addr",
        "video_preview",
      ] {
        if let Some(sub_val) = map.get(subkey) {
          if let Some(sub_url) = first_url_from_container(sub_val) {
            push_unique_xiaodou_media(out, &sub_url, "video", mime.clone(), label.clone());
            picked_video = true;
            if subkey != "video_preview" {
              break;
            }
          }
        }
      }

      let mut picked_image_ori = false;
      for ikey in [
        "origin_image_url",
        "origin_url",
        "ori_url",
        "raw_url",
        "image_url",
        "large_url",
        "display_url",
      ] {
        if let Some(u) = map.get(ikey).and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) {
          push_unique_xiaodou_media(out, u, "image", mime.clone(), label.clone());
          picked_image_ori = true;
          break;
        }
      }
      if !picked_image_ori {
        for subkey in ["image_ori_raw", "image_ori", "image_raw", "image_preview"] {
          if let Some(sub_val) = map.get(subkey) {
            if let Some(sub_url) = first_url_from_container(sub_val) {
              push_unique_xiaodou_media(out, &sub_url, "image", mime.clone(), label.clone());
              picked_image_ori = subkey != "image_preview";
              break;
            }
          }
        }
      }

      for fkey in ["download_url", "file_url"] {
        if let Some(u) = map.get(fkey).and_then(|v| v.as_str()) {
          let kind = classify_media_kind(u, mime.as_deref(), label.as_deref());
          push_unique_xiaodou_media(out, u, kind, mime.clone(), label.clone());
        }
      }

      let fallback_url = map
        .get("url")
        .and_then(|v| v.as_str())
        .or_else(|| {
          map
            .get("url_list")
            .and_then(|v| v.as_array())
            .and_then(|a| a.iter().find_map(|x| x.as_str()))
        });
      if let Some(u) = fallback_url {
        let lower_u = u.trim().to_ascii_lowercase();
        let explicit_file_name = first_nonempty_str(map, &["file_name", "filename"]);
        let has_file_meta = explicit_file_name.is_some()
          || mime.is_some()
          || map.contains_key("file_size")
          || map.contains_key("size");
        let kind = classify_media_kind(u, mime.as_deref(), label.as_deref());
        if (has_file_meta || kind != "file")
          && !lower_u.contains("avatar")
          && !lower_u.contains("headimg")
          && !lower_u.contains("/icon")
        {
          push_unique_xiaodou_media(out, u, kind, mime.clone(), label.clone());
        }
      }

      for (k, v) in map {
        let kl = k.to_ascii_lowercase();
        if kl.contains("avatar")
          || kl.contains("icon")
          || kl.contains("logo")
          || (picked_image_ori
            && matches!(
              kl.as_str(),
              "image_preview" | "image_thumb" | "thumb_url" | "preview_url"
            ))
          || (picked_video
            && matches!(
              kl.as_str(),
              "video_preview" | "cover" | "poster" | "first_frame"
            ))
        {
          continue;
        }
        collect_xiaodou_media_from_value(v, out, depth + 1);
      }
    }
    _ => {}
  }
}

fn detect_xiaodou_media_creation_hint(val: &Value, depth: u8) -> (bool, bool) {
  if depth > 8 {
    return (false, false);
  }
  match val {
    Value::String(s) => {
      let t = s.trim();
      if (t.starts_with('{') || t.starts_with('[')) && t.len() <= 200_000 {
        if let Ok(parsed) = serde_json::from_str::<Value>(t) {
          return detect_xiaodou_media_creation_hint(&parsed, depth + 1);
        }
      }
      (false, false)
    }
    Value::Array(arr) => {
      let mut any_m = false;
      let mut any_v = false;
      for item in arr {
        let (m, v) = detect_xiaodou_media_creation_hint(item, depth + 1);
        any_m |= m;
        any_v |= v;
        if any_v {
          break;
        }
      }
      (any_m, any_v)
    }
    Value::Object(map) => {
      let mut any_m = false;
      let mut any_v = false;
      if let Some(bt) = map.get("block_type").and_then(|v| v.as_i64()) {
        if matches!(bt, 2010 | 2014 | 2074 | 2075 | 2080) {
          any_m = true;
          if matches!(bt, 2075 | 2080) {
            any_v = true;
          }
        }
      }
      for key in [
        "creation_block",
        "image_block",
        "video_block",
        "creations",
        "image_ori",
        "image_ori_raw",
        "video_ori",
        "play_info",
        "video_info",
        "video_model",
        "gen_image",
        "gen_video",
      ] {
        if map.contains_key(key) {
          any_m = true;
          if matches!(key, "video_block" | "video_ori" | "play_info" | "video_info" | "video_model" | "gen_video") {
            any_v = true;
          }
        }
      }
      for key in ["patch_op", "patch_value", "message", "content_block", "content"] {
        if let Some(child) = map.get(key) {
          let (m, v) = detect_xiaodou_media_creation_hint(child, depth + 1);
          any_m |= m;
          any_v |= v;
        }
      }
      (any_m, any_v)
    }
    _ => (false, false),
  }
}

#[derive(Debug, Default)]
pub struct XiaodouSseAccumulator {
  pub question_id: Option<String>,
  pub conversation_id: Option<String>,
  block_order: Vec<String>,
  blocks: HashMap<String, XiaodouAccBlock>,
  full_text: String,
  pub media: Vec<GroupMediaAttachment>,
  pub saw_media_creation: bool,
  pub saw_video_creation: bool,
  pub finished: bool,
  pub error_code: Option<i64>,
  pub error_msg: Option<String>,
}

impl XiaodouSseAccumulator {
  pub fn new() -> Self {
    Self::default()
  }

  fn drop_synthetic_fallback_buckets(&mut self, block_id: &str) {
    if block_id != "message" && block_id != "root_blocks" {
      self.blocks.remove("message");
      self.blocks.remove("root_blocks");
      self.block_order.retain(|id| id != "message" && id != "root_blocks");
    }
  }

  fn resolve_fallback_block_id(&self, raw_id: &str) -> String {
    let trimmed = raw_id.trim();
    if !trimmed.is_empty() {
      return trimmed.to_string();
    }
    self
      .block_order
      .iter()
      .rev()
      .find(|id| id.as_str() != "message" && id.as_str() != "root_blocks")
      .cloned()
      .unwrap_or_else(|| "__default__".to_string())
  }

  fn upsert_block_text(
    &mut self,
    block_id: &str,
    text: &str,
    overwrite: bool,
    allow_prefix_replace: bool,
  ) {
    if text.is_empty() {
      return;
    }
    let key = if block_id.trim().is_empty() {
      "__default__".to_string()
    } else {
      block_id.trim().to_string()
    };
    self.drop_synthetic_fallback_buckets(&key);
    if !self.block_order.contains(&key) {
      self.block_order.push(key.clone());
    }
    let entry = self.blocks.entry(key).or_default();
    if overwrite || entry.content.is_empty() {
      entry.content = text.to_string();
    } else if allow_prefix_replace
      && entry.content.chars().count() >= 2
      && text.starts_with(entry.content.as_str())
      && text.len() >= entry.content.len()
    {
      entry.content = text.to_string();
    } else {
      entry.content.push_str(text);
    }
  }

  fn upsert_code_block(
    &mut self,
    block_id: &str,
    lang: &str,
    code: &str,
    overwrite: bool,
    allow_prefix_replace: bool,
  ) {
    if code.is_empty() && lang.trim().is_empty() {
      return;
    }
    let key = if block_id.trim().is_empty() {
      "__default__".to_string()
    } else {
      block_id.trim().to_string()
    };
    self.drop_synthetic_fallback_buckets(&key);
    if !self.block_order.contains(&key) {
      self.block_order.push(key.clone());
    }
    let entry = self.blocks.entry(key).or_default();
    entry.is_code = true;
    if !lang.trim().is_empty() {
      entry.language = lang.trim().to_string();
    }
    if code.is_empty() {
      return;
    }
    if overwrite || entry.content.is_empty() {
      entry.content = code.to_string();
    } else if allow_prefix_replace
      && entry.content.chars().count() >= 2
      && code.starts_with(entry.content.as_str())
      && code.len() >= entry.content.len()
    {
      entry.content = code.to_string();
    } else {
      entry.content.push_str(code);
    }
  }

  fn apply_content_blocks(
    &mut self,
    blocks: &[Value],
    overwrite_if_longer: bool,
    allow_prefix_replace: bool,
  ) {
    for (idx, b) in blocks.iter().enumerate() {
      let bid = b
        .get("block_id")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| format!("block_{idx}"));
      let existing_len = self
        .blocks
        .get(&bid)
        .map(|e| e.content.chars().count())
        .unwrap_or(0);
      let b_content = b.get("content").unwrap_or(&Value::Null);
      if let Some(cb) = b_content.get("code_block").or_else(|| b.get("code_block")) {
        let lang = cb.get("language").and_then(|v| v.as_str()).unwrap_or("");
        let code = cb.get("code").and_then(|v| v.as_str()).unwrap_or("");
        if !overwrite_if_longer || code.chars().count() >= existing_len {
          self.upsert_code_block(&bid, lang, code, overwrite_if_longer, allow_prefix_replace);
        }
      } else if let Some(s) = b_content.as_str().map(str::trim).filter(|s| s.starts_with('{')) {
        if let Ok(j) = serde_json::from_str::<Value>(s) {
          if let Some(code) = j.get("code").and_then(|v| v.as_str()) {
            let lang = j.get("language").and_then(|v| v.as_str()).unwrap_or("");
            if !overwrite_if_longer || code.chars().count() >= existing_len {
              self.upsert_code_block(&bid, lang, code, overwrite_if_longer, allow_prefix_replace);
            }
            continue;
          }
        }
        let btxt = extract_text_from_blocks(std::slice::from_ref(b));
        if !btxt.is_empty() && (!overwrite_if_longer || btxt.chars().count() >= existing_len) {
          self.upsert_block_text(&bid, &btxt, overwrite_if_longer, allow_prefix_replace);
        }
      } else {
        let btxt = extract_text_from_blocks(std::slice::from_ref(b));
        if !btxt.is_empty() && (!overwrite_if_longer || btxt.chars().count() >= existing_len) {
          self.upsert_block_text(&bid, &btxt, overwrite_if_longer, allow_prefix_replace);
        }
      }
    }
  }

  pub fn combined_text(&self) -> String {
    let mut joined = String::new();
    for id in &self.block_order {
      let Some(block) = self.blocks.get(id) else {
        continue;
      };
      if block.content.is_empty() {
        continue;
      }
      if block.is_code {
        joined.push_str(&format!("\n```{}\n{}\n```\n", block.language, block.content));
      } else {
        joined.push_str(&block.content);
      }
    }
    let blocks_trimmed = joined.trim();
    let full_trimmed = self.full_text.trim();
    if blocks_trimmed.chars().count() > full_trimmed.chars().count() {
      blocks_trimmed.to_string()
    } else if !full_trimmed.is_empty() {
      full_trimmed.to_string()
    } else {
      blocks_trimmed.to_string()
    }
  }

  pub fn push_event(&mut self, event_name: &str, raw_data: &str) -> bool {
    let trimmed_ev = event_name.trim();
    if trimmed_ev == "SSE_HEARTBEAT"
      || trimmed_ev == "SSE_LOADING_STATE"
      || trimmed_ev == "STREAM_TIMEOUT_CONTROL"
    {
      return false;
    }
    if trimmed_ev == "SSE_REPLY_END" {
      self.finished = true;
      return false;
    }

    let trimmed_data = raw_data.trim();
    if trimmed_data.is_empty() {
      return false;
    }
    let Ok(val) = serde_json::from_str::<Value>(trimmed_data) else {
      if trimmed_ev == "STREAM_ERROR" || trimmed_ev == "gateway-error" {
        self.error_msg = Some(trimmed_data.to_string());
        self.finished = true;
      }
      return false;
    };

    if trimmed_ev == "SSE_ACK" {
      if let Some(qid) = val
        .get("query_list")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .and_then(|q| q.get("question_id"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
      {
        self.question_id = Some(qid.to_string());
      }
      if let Some(cid) = val
        .get("ack_client_meta")
        .and_then(|m| m.get("conversation_id"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
      {
        self.conversation_id = Some(cid.to_string());
      }
      return false;
    }

    if trimmed_ev == "STREAM_ERROR" || trimmed_ev == "gateway-error" {
      self.error_code = val
        .get("error_code")
        .or_else(|| val.get("code"))
        .and_then(|v| v.as_i64());
      let msg = val
        .get("error_msg")
        .or_else(|| val.get("message"))
        .or_else(|| val.get("error_message"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("小豆流式回复失败")
        .to_string();
      self.error_msg = Some(msg);
      self.finished = true;
      return false;
    }

    let user_type = val
      .get("message")
      .and_then(|m| m.get("user_type"))
      .or_else(|| val.get("user_type"))
      .and_then(|v| v.as_i64());
    if user_type == Some(1) {
      return false;
    }

    let before = self.combined_text();

    if trimmed_ev == "FULL_MSG_NOTIFY" {
      let msg_obj = val.get("message").unwrap_or(&val);
      if msg_obj.get("user_type").and_then(|v| v.as_i64()) == Some(2)
        || user_type.is_none()
      {
        let (hm, hv) = detect_xiaodou_media_creation_hint(msg_obj, 0);
        self.saw_media_creation |= hm;
        self.saw_video_creation |= hv;
        collect_xiaodou_media_from_value(msg_obj, &mut self.media, 0);
        let txt = extract_text_from_message_obj(msg_obj);
        if !txt.trim().is_empty()
          && txt.trim().chars().count() >= self.full_text.trim().chars().count()
        {
          self.full_text = txt;
        }
        if let Some(blocks) = msg_obj.get("content_block").and_then(|v| v.as_array()) {
          self.apply_content_blocks(blocks, true, true);
        }
      }
      return self.combined_text() != before;
    }

    let (hm, hv) = detect_xiaodou_media_creation_hint(&val, 0);
    self.saw_media_creation |= hm;
    self.saw_video_creation |= hv;
    collect_xiaodou_media_from_value(&val, &mut self.media, 0);

    let mut handled_patch = false;
    if let Some(patches) = val.get("patch_op").and_then(|v| v.as_array()) {
      for p in patches {
        handled_patch = true;
        let patch_type = p.get("patch_type").and_then(|v| v.as_i64()).unwrap_or(0);
        let overwrite = false;
        let allow_prefix_replace = patch_type != 1;
        let pv = p.get("patch_value").unwrap_or(&Value::Null);
        let top_block_id = self.resolve_fallback_block_id(
          p.get("patch_object")
            .and_then(|v| v.as_str())
            .unwrap_or(""),
        );

        if let Some(blocks) = pv.get("content_block").and_then(|v| v.as_array()) {
          self.apply_content_blocks(blocks, overwrite, allow_prefix_replace);
        }
        if let Some(txt) = pv
          .get("text_block")
          .and_then(|t| t.get("text"))
          .and_then(|v| v.as_str())
        {
          self.upsert_block_text(&top_block_id, txt, overwrite, allow_prefix_replace);
        }
        if let Some(cb) = pv.get("code_block") {
          let lang = cb.get("language").and_then(|v| v.as_str()).unwrap_or("");
          let code = cb.get("code").and_then(|v| v.as_str()).unwrap_or("");
          self.upsert_code_block(&top_block_id, lang, code, overwrite, allow_prefix_replace);
        }
        if let Some(content_val) = pv.get("content") {
          if let Some(s) = content_val.as_str() {
            if s.trim_start().starts_with('{') {
              if let Ok(j) = serde_json::from_str::<Value>(s) {
                if let Some(code) = j.get("code").and_then(|v| v.as_str()) {
                  let lang = j.get("language").and_then(|v| v.as_str()).unwrap_or("");
                  self.upsert_code_block(&top_block_id, lang, code, overwrite, allow_prefix_replace);
                } else if let Some(t) = j.get("text").and_then(|v| v.as_str()).filter(|t| !t.is_empty()) {
                  self.upsert_block_text(&top_block_id, t, overwrite, allow_prefix_replace);
                }
              }
            } else if !s.is_empty() {
              self.upsert_block_text(&top_block_id, s, overwrite, allow_prefix_replace);
            }
          } else if let Some(cb) = content_val.get("code_block") {
            let lang = cb.get("language").and_then(|v| v.as_str()).unwrap_or("");
            let code = cb.get("code").and_then(|v| v.as_str()).unwrap_or("");
            self.upsert_code_block(&top_block_id, lang, code, overwrite, allow_prefix_replace);
          } else if let Some(t) = content_val
            .get("text_block")
            .and_then(|tb| tb.get("text"))
            .and_then(|v| v.as_str())
          {
            self.upsert_block_text(&top_block_id, t, overwrite, allow_prefix_replace);
          } else if let Some(t) = content_val.get("content").and_then(|v| v.as_str()) {
            self.upsert_block_text(&top_block_id, t, overwrite, allow_prefix_replace);
          }
        }
      }
    }

    if !handled_patch {
      if let Some(msg_obj) = val.get("message") {
        if msg_obj.get("user_type").and_then(|v| v.as_i64()) != Some(1) {
          if let Some(blocks) = msg_obj.get("content_block").and_then(|v| v.as_array()) {
            self.apply_content_blocks(blocks, true, true);
          } else if self.blocks.is_empty() {
            let txt = extract_text_from_message_obj(msg_obj);
            if !txt.trim().is_empty() {
              self.upsert_block_text("message", &txt, false, true);
            }
          }
        }
      }

      if let Some(blocks) = val.get("content_block").and_then(|v| v.as_array()) {
        self.apply_content_blocks(blocks, false, false);
      }
    }

    self.combined_text() != before
  }
}

fn merge_distinct_text_segment(target: &mut String, segment: &str) {
  let clean = segment.trim();
  if clean.is_empty() {
    return;
  }
  if target.is_empty() {
    *target = clean.to_string();
  } else if target.contains(clean) {
    return;
  } else if clean.contains(target.as_str()) {
    *target = clean.to_string();
  } else {
    target.push_str("\n\n");
    target.push_str(clean);
  }
}

fn find_assistant_reply_in_recent(
  messages: &[Value],
  question_id: Option<&str>,
  target_conv_id: Option<&str>,
  started_sec: i64,
) -> Option<(String, Vec<GroupMediaAttachment>)> {
  let mut merged_text = String::new();
  let mut all_media: Vec<GroupMediaAttachment> = Vec::new();
  for msg in messages {
    if msg.get("user_type").and_then(|v| v.as_i64()) != Some(2) {
      continue;
    }
    if let Some(target_cid) = target_conv_id.filter(|s| !s.is_empty()) {
      let msg_cid = msg
        .get("conversation_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
      if !msg_cid.is_empty() && msg_cid != target_cid {
        continue;
      }
    }
    let reply_id = msg.get("reply_id").and_then(|v| v.as_str()).unwrap_or("");
    let create_time = msg.get("create_time").and_then(|v| v.as_i64()).unwrap_or(0);
    let matches_qid = question_id.is_some_and(|q| !q.is_empty() && reply_id == q);
    let matches_time = create_time >= started_sec.saturating_sub(2);
    if matches_qid || matches_time {
      let txt = extract_text_from_message_obj(msg);
      merge_distinct_text_segment(&mut merged_text, &txt);
      collect_xiaodou_media_from_value(msg, &mut all_media, 0);
      for item in extract_markdown_media(&txt) {
        if !all_media.iter().any(|m| m.url == item.url) {
          all_media.push(item);
        }
      }
    }
  }
  if !merged_text.trim().is_empty() || !all_media.is_empty() {
    Some((merged_text.trim().to_string(), all_media))
  } else {
    None
  }
}

pub async fn fetch_latest_reply_for_thread(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  thread_url: Option<&str>,
) -> ProtocolOutcome<ProtocolReply> {
  if extract_xiaodou_session(cookie_header).is_none() {
    return ProtocolOutcome::NeedsAuth("缺少小豆（豆包）登录 Cookie".to_string());
  }
  let client = match build_protocol_http_client(proxy_url, 30) {
    Ok(c) => c,
    Err(e) => return ProtocolOutcome::FallbackWebView(e),
  };
  let snap = match pull_recent_conv(&client, proxy_url, cookie_header, 16).await {
    ProtocolOutcome::Ok(s) => s,
    ProtocolOutcome::NeedsAuth(msg) => return ProtocolOutcome::NeedsAuth(msg),
    ProtocolOutcome::FallbackWebView(err) => return ProtocolOutcome::FallbackWebView(err),
    ProtocolOutcome::NeedsApproval { .. } => {
      return ProtocolOutcome::FallbackWebView("意外的审批状态".to_string());
    }
  };
  let target_cid = thread_url.and_then(parse_xiaodou_conv_id_from_thread_url);
  let candidates: Vec<&Value> = snap
    .messages
    .iter()
    .filter(|m| m.get("user_type").and_then(|v| v.as_i64()) == Some(2))
    .filter(|m| {
      if let Some(ref cid) = target_cid {
        let mc = m
          .get("conversation_id")
          .and_then(|v| v.as_str())
          .map(str::trim)
          .unwrap_or("");
        mc.is_empty() || mc == cid
      } else {
        true
      }
    })
    .collect();
  let Some(newest) = candidates
    .iter()
    .copied()
    .max_by_key(|m| m.get("create_time").and_then(|v| v.as_i64()).unwrap_or(0))
  else {
    return ProtocolOutcome::FallbackWebView("未在小豆会话中找到可同步的回复".to_string());
  };
  let newest_rid = newest
    .get("reply_id")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty());
  let newest_ts = newest
    .get("create_time")
    .and_then(|v| v.as_i64())
    .unwrap_or(0);
  let mut merged_text = String::new();
  let mut all_media: Vec<GroupMediaAttachment> = Vec::new();
  for m in candidates {
    let rid = m.get("reply_id").and_then(|v| v.as_str()).map(str::trim);
    let ts = m.get("create_time").and_then(|v| v.as_i64()).unwrap_or(0);
    let same_turn = match newest_rid {
      Some(nr) => rid == Some(nr) || (newest_ts > 0 && ts >= newest_ts.saturating_sub(15)),
      None => newest_ts == 0 || ts >= newest_ts.saturating_sub(15),
    };
    if !same_turn {
      continue;
    }
    let txt = extract_text_from_message_obj(m);
    merge_distinct_text_segment(&mut merged_text, &txt);
    collect_xiaodou_media_from_value(m, &mut all_media, 0);
    for item in extract_markdown_media(&txt) {
      if !all_media.iter().any(|existing| existing.url == item.url) {
        all_media.push(item);
      }
    }
  }
  if merged_text.trim().is_empty() && all_media.is_empty() {
    return ProtocolOutcome::FallbackWebView("小豆最新回复暂无可同步内容".to_string());
  }
  let conv_id = target_cid
    .or_else(|| {
      newest
        .get("conversation_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
    })
    .unwrap_or(snap.conversation_id);
  let resolved_thread = if conv_id.is_empty() {
    None
  } else {
    Some(format!("{XIAODOU_WEB_ORIGIN}/chat/{conv_id}"))
  };
  ProtocolOutcome::Ok(ProtocolReply {
    text: merged_text.trim().to_string(),
    media: all_media,
    thread_url: resolved_thread,
  })
}

pub fn parse_xiaodou_conv_id_from_thread_url(raw: &str) -> Option<String> {
  let trimmed = raw.trim();
  if trimmed.is_empty() {
    return None;
  }
  if let Ok(parsed) = url::Url::parse(trimmed) {
    if let Some(mut segs) = parsed.path_segments() {
      while let Some(seg) = segs.next() {
        if matches!(seg, "chat" | "c") {
          if let Some(cid) = segs.next().map(str::trim).filter(|s| !s.is_empty() && *s != "0" && *s != "new") {
            return Some(cid.to_string());
          }
        }
      }
    }
    for (k, v) in parsed.query_pairs() {
      if matches!(k.as_ref(), "conversation_id" | "conversationId" | "cid") {
        let cid = v.trim();
        if !cid.is_empty() && cid != "0" {
          return Some(cid.to_string());
        }
      }
    }
    return None;
  }
  if !trimmed.contains('/') && !trimmed.contains(' ') && trimmed != "0" {
    return Some(trimmed.to_string());
  }
  None
}

pub async fn send_and_stream_reply(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  prompt: &str,
  clear_context: bool,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  checkpoint: Option<crate::protocol_client::SubmissionCheckpoint<'_, bool>>,
) -> ProtocolOutcome<ProtocolReply> {
  send_and_stream_reply_with_attachments_in_channel(
    proxy_url,
    cookie_header,
    prompt,
    &[],
    clear_context,
    None,
    false,
    progress_tx,
    checkpoint,
  )
  .await
}

pub async fn send_and_stream_reply_with_attachments(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  prompt: &str,
  attachments: &[crate::protocol_client::DirectUploadAttachment],
  clear_context: bool,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  checkpoint: Option<crate::protocol_client::SubmissionCheckpoint<'_, bool>>,
) -> ProtocolOutcome<ProtocolReply> {
  send_and_stream_reply_with_attachments_in_channel(
    proxy_url,
    cookie_header,
    prompt,
    attachments,
    clear_context,
    None,
    false,
    progress_tx,
    checkpoint,
  )
  .await
}

#[allow(clippy::too_many_arguments, dead_code)]
pub async fn send_and_stream_reply_in_channel(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  prompt: &str,
  clear_context: bool,
  bound_thread_url: Option<&str>,
  create_dedicated_channel: bool,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  checkpoint: Option<crate::protocol_client::SubmissionCheckpoint<'_, bool>>,
) -> ProtocolOutcome<ProtocolReply> {
  send_and_stream_reply_with_attachments_in_channel(
    proxy_url,
    cookie_header,
    prompt,
    &[],
    clear_context,
    bound_thread_url,
    create_dedicated_channel,
    progress_tx,
    checkpoint,
  )
  .await
}

#[allow(clippy::too_many_arguments)]
pub async fn send_and_stream_reply_with_attachments_in_channel(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  prompt: &str,
  attachments: &[crate::protocol_client::DirectUploadAttachment],
  clear_context: bool,
  bound_thread_url: Option<&str>,
  create_dedicated_channel: bool,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
  checkpoint: Option<crate::protocol_client::SubmissionCheckpoint<'_, bool>>,
) -> ProtocolOutcome<ProtocolReply> {
  if extract_xiaodou_session(cookie_header).is_none() {
    return ProtocolOutcome::NeedsAuth("缺少小豆（豆包）登录 Cookie".to_string());
  }
  let mut client = match build_protocol_http_client(proxy_url, 120) {
    Ok(c) => c,
    Err(e) => return ProtocolOutcome::FallbackWebView(e),
  };

  let mut conv = match pull_recent_conv(&client, proxy_url, cookie_header, 10).await {
    ProtocolOutcome::Ok(c) => c,
    ProtocolOutcome::NeedsAuth(msg) => return ProtocolOutcome::NeedsAuth(msg),
    ProtocolOutcome::FallbackWebView(err) => return ProtocolOutcome::FallbackWebView(err),
    ProtocolOutcome::NeedsApproval { .. } => {
      return ProtocolOutcome::FallbackWebView("意外的审批状态".to_string());
    }
  };

  let uploaded_attachments = if attachments.is_empty() {
    Vec::new()
  } else {
    match upload_xiaodou_attachments(&client, cookie_header, attachments).await {
      Ok(items) => items,
      Err(outcome) => return outcome,
    }
  };

  let bound_cid = bound_thread_url.and_then(parse_xiaodou_conv_id_from_thread_url);
  let mut force_clear_context = false;
  if let Some(ref cid) = bound_cid {
    if conv.conversation_id != *cid {
      conv.conversation_id = cid.clone();
      conv.section_id.clear();
    }
  } else if create_dedicated_channel {
    if !conv.conversation_id.is_empty() {
      // Reuse existing conversation_id and start a fresh section via click_clear_context
      // to avoid triggering CreateConversation 712010202 parameter error on Doubao.
      conv.section_id.clear();
      force_clear_context = true;
    } else {
      conv.section_id.clear();
    }
  }
  let effective_clear_context = clear_context || force_clear_context;

  let now_ms = SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_millis() as i64)
    .unwrap_or(0);
  let started_sec = now_ms / 1000;
  let local_msg_id = Uuid::new_v4().to_string().to_uppercase();
  let block_id = Uuid::new_v4().to_string();
  let local_conv_id = XIAODOU_LOCAL_CONV_ID.to_string();

  let mut client_meta = serde_json::Map::new();
  client_meta.insert(
    "local_conversation_id".to_string(),
    json!(local_conv_id),
  );
  client_meta.insert("bot_id".to_string(), json!(conv.bot_id));
  if !conv.conversation_id.is_empty() {
    client_meta.insert("conversation_id".to_string(), json!(conv.conversation_id));
  }
  if !conv.section_id.is_empty() {
    client_meta.insert("last_section_id".to_string(), json!(conv.section_id));
    client_meta.insert("section_id".to_string(), json!(conv.section_id));
  }

  let mut option = serde_json::Map::new();
  option.insert("send_message_scene".to_string(), json!("keyboard"));
  option.insert("create_time_ms".to_string(), json!(now_ms));
  option.insert("is_audio".to_string(), json!(false));
  option.insert("answer_with_suggest".to_string(), json!(false));
  option.insert("agent_mode".to_string(), json!(1));
  option.insert("tts_switch".to_string(), json!(false));
  option.insert("need_deep_think".to_string(), json!(0));
  option.insert("click_clear_context".to_string(), json!(effective_clear_context));
  option.insert("from_suggest".to_string(), json!(false));
  option.insert("is_regen".to_string(), json!(false));
  option.insert("is_replace".to_string(), json!(false));
  option.insert("disable_sse_cache".to_string(), json!(false));
  option.insert("resend_for_regen".to_string(), json!(false));
  option.insert("scene_type".to_string(), json!(0));
  option.insert("unique_key".to_string(), json!(local_msg_id));
  option.insert(
    "need_create_conversation".to_string(),
    json!(conv.conversation_id.is_empty()),
  );
  if !conv.conversation_id.is_empty() {
    option.insert("conversation_init_option".to_string(), json!({}));
  }

  let content_blocks = build_xiaodou_content_blocks(prompt, &block_id, &uploaded_attachments);
  let body = json!({
    "client_meta": Value::Object(client_meta),
    "messages": [{
      "local_message_id": local_msg_id,
      "content_block": content_blocks,
      "message_status": 0
    }],
    "option": Value::Object(option),
    "ext": {
      "client_report_scene": "gui"
    }
  });

  let chat_url = format!(
    "{XIAODOU_API_ORIGIN}/chat/completion?aid={XIAODOU_AID}&device_platform=android&version_code={XIAODOU_VERSION_CODE}"
  );
  if let Some(checkpoint) = checkpoint {
    if let Err(error) = checkpoint(true).await {
      return ProtocolOutcome::FallbackWebView(error);
    }
  }
  let mut resp = match client
    .post(&chat_url)
    .headers(json_headers(cookie_header, "text/event-stream"))
    .json(&body)
    .send()
    .await
  {
    Ok(r) => r,
    Err(first_err) if crate::protocol_client::is_pre_send_connect_or_tls_error(&first_err) => {
      crate::protocol_client::evict_protocol_http_client(proxy_url);
      match crate::protocol_client::build_fresh_http1_protocol_client(proxy_url, 120) {
        Ok(fresh) => match fresh
          .post(&chat_url)
          .headers(json_headers(cookie_header, "text/event-stream"))
          .json(&body)
          .send()
          .await
        {
          Ok(r) => {
            client = fresh;
            r
          }
          Err(e) => {
            return ProtocolOutcome::FallbackWebView(format!(
              "发送小豆消息失败: {}",
              crate::protocol_client::format_reqwest_error(&e)
            ));
          }
        },
        Err(_) => {
          return ProtocolOutcome::FallbackWebView(format!(
            "发送小豆消息失败: {}",
            crate::protocol_client::format_reqwest_error(&first_err)
          ));
        }
      }
    }
    Err(e) => {
      return ProtocolOutcome::FallbackWebView(format!(
        "发送小豆消息失败: {}",
        crate::protocol_client::format_reqwest_error(&e)
      ));
    }
  };

  let status = resp.status().as_u16();
  if matches!(status, 400 | 401 | 403 | 404 | 422 | 429) {
    if let Some(checkpoint) = checkpoint {
      if let Err(error) = checkpoint(false).await {
        return ProtocolOutcome::FallbackWebView(error);
      }
    }
  }
  if status == 401 || status == 403 {
    return ProtocolOutcome::NeedsAuth(format!("小豆登录已过期 (HTTP {status})"));
  }
  if status >= 400 {
    let err_body = resp.text().await.unwrap_or_default();
    if err_body.contains("710012001") {
      return ProtocolOutcome::NeedsAuth("小豆登录态已失效 (710012001)".to_string());
    }
    return ProtocolOutcome::FallbackWebView(format!(
      "小豆对话请求异常 (HTTP {status}): {}",
      err_body.chars().take(180).collect::<String>()
    ));
  }

  let mut acc = XiaodouSseAccumulator::new();
  let mut line_buf = Vec::<u8>::new();
  let mut cur_event = String::new();
  let mut cur_data_lines = Vec::<String>::new();

  let flush_frame = |ev: &mut String,
                     data_lines: &mut Vec<String>,
                     acc: &mut XiaodouSseAccumulator,
                     tx: &Option<tokio::sync::mpsc::UnboundedSender<String>>| {
    if data_lines.is_empty() && ev.is_empty() {
      return;
    }
    let data = data_lines.join("\n");
    let changed = acc.push_event(ev, &data);
    if changed {
      if let Some(sender) = tx {
        let cur = acc.combined_text();
        if !cur.is_empty() {
          let _ = sender.send(cur);
        }
      }
    }
    ev.clear();
    data_lines.clear();
  };

  let mut stream_errored = false;

  loop {
    match resp.chunk().await {
      Ok(Some(bytes)) => {
        for &b in bytes.iter() {
          if b == b'\n' {
            if line_buf.last() == Some(&b'\r') {
              line_buf.pop();
            }
            let line = String::from_utf8_lossy(&line_buf).to_string();
            line_buf.clear();
            if line.is_empty() {
              flush_frame(&mut cur_event, &mut cur_data_lines, &mut acc, &progress_tx);
            } else if let Some(rest) = line.strip_prefix("event:") {
              cur_event = rest.trim().to_string();
            } else if let Some(rest) = line.strip_prefix("data:") {
              cur_data_lines.push(rest.trim_start().to_string());
            }
          } else if line_buf.len() < 4 * 1024 * 1024 {
            line_buf.push(b);
          } else {
            line_buf.clear();
          }
        }
        if acc.finished {
          break;
        }
      }
      Ok(None) => break,
      Err(_e) => {
        stream_errored = true;
        crate::protocol_client::evict_protocol_http_client(proxy_url);
        break;
      }
    }
  }
  if !line_buf.is_empty() {
    let line = String::from_utf8_lossy(&line_buf).to_string();
    if let Some(rest) = line.strip_prefix("data:") {
      cur_data_lines.push(rest.trim_start().to_string());
    }
  }
  flush_frame(&mut cur_event, &mut cur_data_lines, &mut acc, &progress_tx);

  if let Some(code) = acc.error_code {
    if code == 710012001 || code == 710012002 {
      return ProtocolOutcome::NeedsAuth(format!("小豆登录态已失效 ({code})"));
    }
  }
  if let Some(ref err_msg) = acc.error_msg {
    if acc.combined_text().is_empty() && !stream_errored {
      return ProtocolOutcome::FallbackWebView(err_msg.clone());
    }
  }

  let mut final_text = acc.combined_text();
  let mut collected_media = acc.media;
  let effective_target_cid = acc
    .conversation_id
    .as_deref()
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .or_else(|| {
      let c = conv.conversation_id.trim();
      if c.is_empty() { None } else { Some(c) }
    })
    .map(ToString::to_string);
  let text_hints_media = collected_media.is_empty()
    && final_text.chars().count() <= 160
    && (final_text.contains("正在生成")
      || final_text.contains("正在为你生成")
      || final_text.contains("正在为您生成")
      || final_text.contains("绘制中")
      || final_text.contains("生成中"));
  let needs_media_poll =
    collected_media.is_empty() && (acc.saw_media_creation || text_hints_media);
  let is_video_wait = acc.saw_video_creation || final_text.contains("视频");
  if (final_text.is_empty() && collected_media.is_empty())
    || stream_errored
    || !acc.finished
    || needs_media_poll
  {
    if stream_errored {
      if let Ok(fresh) = crate::protocol_client::build_fresh_http1_protocol_client(proxy_url, 120) {
        client = fresh;
      }
    }
    let (max_attempts, poll_ms) = if needs_media_poll && is_video_wait {
      (24usize, 2500u64)
    } else if needs_media_poll {
      (12usize, 2000u64)
    } else {
      (6usize, 1500u64)
    };
    let mut stale_polls = 0usize;
    for _ in 0..max_attempts {
      tokio::time::sleep(Duration::from_millis(poll_ms)).await;
      let prev_text_len = final_text.chars().count();
      let prev_media_len = collected_media.len();
      if let ProtocolOutcome::Ok(snap) =
        pull_recent_conv(&client, proxy_url, cookie_header, 12).await
      {
        if let Some((found_txt, found_media)) = find_assistant_reply_in_recent(
          &snap.messages,
          acc.question_id.as_deref(),
          effective_target_cid.as_deref(),
          started_sec,
        ) {
          if found_txt.chars().count() > final_text.chars().count() {
            final_text = found_txt;
          }
          for item in found_media {
            if !collected_media.iter().any(|m| m.url == item.url) {
              collected_media.push(item);
            }
          }
          let done = if needs_media_poll {
            !collected_media.is_empty()
          } else {
            !final_text.is_empty() || !collected_media.is_empty()
          };
          if done {
            break;
          }
        }
      }
      if final_text.chars().count() == prev_text_len && collected_media.len() == prev_media_len {
        stale_polls += 1;
        if acc.finished && !acc.saw_media_creation && stale_polls >= 4 {
          break;
        }
      } else {
        stale_polls = 0;
      }
    }
  } else if acc.full_text.trim().is_empty() && !final_text.is_empty() && collected_media.is_empty() {
    if let ProtocolOutcome::Ok(snap) = pull_recent_conv(&client, proxy_url, cookie_header, 6).await {
      if let Some((found_txt, found_media)) = find_assistant_reply_in_recent(
        &snap.messages,
        acc.question_id.as_deref(),
        effective_target_cid.as_deref(),
        started_sec,
      ) {
        if found_txt.chars().count() > final_text.chars().count() {
          final_text = found_txt;
        }
        for item in found_media {
          if !collected_media.iter().any(|m| m.url == item.url) {
            collected_media.push(item);
          }
        }
      }
    }
  }

  for item in extract_markdown_media(&final_text) {
    if !collected_media.iter().any(|m| m.url == item.url) {
      collected_media.push(item);
    }
  }

  if final_text.is_empty() && collected_media.is_empty() {
    return ProtocolOutcome::FallbackWebView("小豆未返回有效文本内容".to_string());
  }

  let final_conv_id = acc
    .conversation_id
    .filter(|s| !s.is_empty())
    .unwrap_or(conv.conversation_id);
  let thread_url = if final_conv_id.is_empty() {
    None
  } else {
    Some(format!("{XIAODOU_WEB_ORIGIN}/chat/{final_conv_id}"))
  };

  ProtocolOutcome::Ok(ProtocolReply {
    text: final_text,
    media: collected_media,
    thread_url,
  })
}

#[derive(Debug, Clone)]
pub struct XiaodouQrSession {
  pub token: String,
  pub qr_data_url: String,
  pub expire_time: i64,
}

#[derive(Debug, Clone)]
pub enum XiaodouQrPollOutcome {
  New,
  Scanned,
  Confirmed { cookies: Vec<ImportedCookieSpec> },
  Expired,
  Refused,
  Error(String),
}

fn normalize_qr_data_url(raw: &str) -> String {
  let trimmed = raw.trim();
  if trimmed.starts_with("data:image/") {
    trimmed.to_string()
  } else {
    format!("data:image/png;base64,{trimmed}")
  }
}

fn build_qr_http_client(proxy_url: Option<&url::Url>) -> Result<reqwest::Client, String> {
  let mut builder = new_reqwest_client_builder()
    .connect_timeout(Duration::from_secs(10))
    .timeout(Duration::from_secs(15))
    .redirect(reqwest::redirect::Policy::none());
  if let Some(upstream) = proxy_url {
    let effective = crate::proxy_bridge::resolve_local_http_proxy(upstream)?;
    let proxy = reqwest::Proxy::all(effective.as_str())
      .map_err(|e| format!("构造扫码代理失败: {e}"))?;
    builder = builder.proxy(proxy);
  }
  builder
    .build()
    .map_err(|e| format!("初始化扫码客户端失败: {e}"))
}

fn is_allowed_passport_host(host: &str) -> bool {
  let h = host.to_ascii_lowercase();
  h == "doubao.com"
    || h.ends_with(".doubao.com")
    || h == "bytedance.com"
    || h.ends_with(".bytedance.com")
    || h == "snssdk.com"
    || h.ends_with(".snssdk.com")
}

pub fn parse_set_cookie_header(raw: &str, default_domain: &str) -> Option<ImportedCookieSpec> {
  let mut parts = raw.split(';');
  let first = parts.next()?.trim();
  let (name_raw, val_raw) = first.split_once('=')?;
  let name = name_raw.trim().to_string();
  let value = val_raw.trim().to_string();
  if name.is_empty() {
    return None;
  }

  let mut domain = default_domain.trim().to_ascii_lowercase();
  let mut path = "/".to_string();
  let mut secure = false;
  let mut http_only = false;
  let mut same_site = None;
  let mut max_age_secs = None;
  let mut deleted = false;

  for attr in parts {
    let a = attr.trim();
    if a.is_empty() {
      continue;
    }
    if let Some((k, v)) = a.split_once('=') {
      let key = k.trim().to_ascii_lowercase();
      let val = v.trim();
      match key.as_str() {
        "domain" => {
          let clean = val.trim_start_matches('.').to_ascii_lowercase();
          if !clean.is_empty() {
            domain = if val.starts_with('.') {
              format!(".{clean}")
            } else {
              clean
            };
          }
        }
        "path" => {
          if !val.is_empty() {
            path = val.to_string();
          }
        }
        "max-age" => {
          if let Ok(n) = val.parse::<i64>() {
            if n <= 0 {
              deleted = true;
            } else {
              max_age_secs = Some(n);
            }
          }
        }
        "samesite" => {
          let low = val.to_ascii_lowercase();
          same_site = match low.as_str() {
            "lax" => Some("lax".to_string()),
            "strict" => Some("strict".to_string()),
            "none" => Some("none".to_string()),
            _ => None,
          };
        }
        _ => {}
      }
    } else {
      match a.to_ascii_lowercase().as_str() {
        "secure" => secure = true,
        "httponly" => http_only = true,
        _ => {}
      }
    }
  }

  let bare_domain = domain.trim_start_matches('.');
  if deleted || (value.is_empty() && max_age_secs.is_none()) || !is_allowed_passport_host(bare_domain) {
    return None;
  }

  Some(ImportedCookieSpec {
    name,
    value,
    domain,
    path,
    secure,
    http_only,
    same_site,
    max_age_secs,
  })
}

fn collect_set_cookies(headers: &HeaderMap, default_host: &str, out: &mut BTreeMap<(String, String), ImportedCookieSpec>) {
  for val in headers.get_all(SET_COOKIE) {
    if let Ok(raw) = val.to_str() {
      if let Some(spec) = parse_set_cookie_header(raw, default_host) {
        let key = (spec.name.clone(), spec.domain.clone());
        out.insert(key, spec);
      }
    }
  }
}

pub fn collect_missing_xiaodou_root_cookies(cookies: &[ImportedCookieSpec]) -> Vec<ImportedCookieSpec> {
  use std::collections::HashSet;

  let mut existing_root_names: HashSet<String> = HashSet::new();
  for c in cookies {
    let name = c.name.trim();
    if name.is_empty() {
      continue;
    }
    let dom = c.domain.trim().to_ascii_lowercase();
    if dom == ".doubao.com" || dom == "doubao.com" || dom == "www.doubao.com" {
      existing_root_names.insert(name.to_ascii_lowercase());
    }
  }

  let mut added_names: HashSet<String> = HashSet::new();
  let mut out: Vec<ImportedCookieSpec> = Vec::new();
  for c in cookies {
    let name = c.name.trim();
    if name.is_empty() || c.value.is_empty() {
      continue;
    }
    let bare = c.domain.trim().trim_start_matches('.').to_ascii_lowercase();
    if bare != "doubao.com" && !bare.ends_with(".doubao.com") {
      continue;
    }
    let key = name.to_ascii_lowercase();
    if existing_root_names.contains(&key) || !added_names.insert(key) {
      continue;
    }
    let mut cloned = c.clone();
    cloned.domain = ".doubao.com".to_string();
    cloned.path = "/".to_string();
    out.push(cloned);
  }
  out
}

pub fn normalize_xiaodou_web_cookies(mut cookies: Vec<ImportedCookieSpec>) -> Vec<ImportedCookieSpec> {
  let extra = collect_missing_xiaodou_root_cookies(&cookies);
  cookies.extend(extra);
  cookies
}

fn cookie_map_to_header(map: &BTreeMap<(String, String), ImportedCookieSpec>) -> String {
  let mut by_name = BTreeMap::<String, String>::new();
  for spec in map.values() {
    by_name.insert(spec.name.clone(), spec.value.clone());
  }
  by_name
    .into_iter()
    .map(|(k, v)| format!("{k}={v}"))
    .collect::<Vec<_>>()
    .join("; ")
}

fn map_qr_status(status_val: &Value) -> &'static str {
  if let Some(s) = status_val.as_str() {
    match s.trim().to_ascii_lowercase().as_str() {
      "new" | "1" => "new",
      "scanned" | "2" => "scanned",
      "confirmed" | "3" => "confirmed",
      "refused" | "cancel" | "4" => "refused",
      "expired" | "5" => "expired",
      _ => "unknown",
    }
  } else if let Some(n) = status_val.as_i64() {
    match n {
      1 => "new",
      2 => "scanned",
      3 => "confirmed",
      4 => "refused",
      5 => "expired",
      _ => "unknown",
    }
  } else {
    "unknown"
  }
}

pub async fn create_qr_login(proxy_url: Option<&url::Url>) -> Result<XiaodouQrSession, String> {
  let client = build_qr_http_client(proxy_url)?;
  let endpoints = [
    (
      format!("{XIAODOU_API_ORIGIN}/passport/mobile/get_qrcode/?aid={XIAODOU_AID}&service=https%3A%2F%2Fwww.doubao.com&next=https%3A%2F%2Fwww.doubao.com"),
      XIAODOU_UA,
    ),
    (
      format!("{XIAODOU_WEB_ORIGIN}/passport/web/get_qrcode/?aid=497858&service=https%3A%2F%2Fwww.doubao.com&next=https%3A%2F%2Fwww.doubao.com&account_sdk_source=web"),
      CHROME_UA,
    ),
  ];

  let mut last_err = String::new();
  for (url, ua) in endpoints {
    let resp = match client
      .get(&url)
      .header(USER_AGENT, ua)
      .header(ACCEPT, "application/json")
      .header("Referer", "https://www.doubao.com/")
      .send()
      .await
    {
      Ok(r) => r,
      Err(e) => {
        last_err = format!("请求小豆二维码失败: {e}");
        continue;
      }
    };
    let Ok(val) = resp.json::<Value>().await else {
      last_err = "解析小豆二维码响应失败".to_string();
      continue;
    };
    let data = val.get("data").unwrap_or(&Value::Null);
    let err_code = data.get("error_code").and_then(|v| v.as_i64()).unwrap_or(-1);
    let token = data
      .get("token")
      .and_then(|v| v.as_str())
      .map(str::trim)
      .unwrap_or("")
      .to_string();
    let qrcode = data
      .get("qrcode")
      .and_then(|v| v.as_str())
      .map(str::trim)
      .unwrap_or("");
    let expire_time = data.get("expire_time").and_then(|v| v.as_i64()).unwrap_or(0);
    if err_code == 0 && !token.is_empty() && !qrcode.is_empty() {
      return Ok(XiaodouQrSession {
        token,
        qr_data_url: normalize_qr_data_url(qrcode),
        expire_time,
      });
    }
    let desc = data
      .get("description")
      .and_then(|v| v.as_str())
      .unwrap_or("获取二维码失败");
    last_err = format!("{desc} ({err_code})");
  }
  Err(if last_err.is_empty() {
    "获取小豆登录二维码失败".to_string()
  } else {
    last_err
  })
}

async fn follow_passport_redirects(
  client: &reqwest::Client,
  initial_url: Option<&str>,
  cookie_map: &mut BTreeMap<(String, String), ImportedCookieSpec>,
) {
  let mut next_url_opt = initial_url
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(ToString::to_string);
  for _ in 0..6 {
    let Some(ref raw_next) = next_url_opt else {
      break;
    };
    let Ok(parsed_next) = url::Url::parse(raw_next) else {
      break;
    };
    if parsed_next.scheme() != "https" {
      break;
    }
    let host = parsed_next.host_str().unwrap_or("");
    if !is_allowed_passport_host(host) {
      break;
    }
    let cookie_hdr = cookie_map_to_header(cookie_map);
    let mut req = client
      .get(parsed_next.clone())
      .header(USER_AGENT, CHROME_UA)
      .header("Referer", "https://www.doubao.com/");
    if !cookie_hdr.is_empty() {
      req = req.header(COOKIE, cookie_hdr);
    }
    let Ok(hop_resp) = req.send().await else {
      break;
    };
    collect_set_cookies(hop_resp.headers(), host, cookie_map);
    if hop_resp.status().is_redirection() {
      next_url_opt = hop_resp
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|loc| parsed_next.join(loc).ok())
        .map(|u| u.to_string());
    } else {
      break;
    }
  }
}

pub async fn poll_qr_login(proxy_url: Option<&url::Url>, token: &str) -> XiaodouQrPollOutcome {
  let clean_tok = token.trim();
  if clean_tok.is_empty() {
    return XiaodouQrPollOutcome::Expired;
  }
  let client = match build_qr_http_client(proxy_url) {
    Ok(c) => c,
    Err(e) => return XiaodouQrPollOutcome::Error(e),
  };

  let encoded_tok: String = url::form_urlencoded::byte_serialize(clean_tok.as_bytes()).collect();
  let check_url = format!(
    "{XIAODOU_WEB_ORIGIN}/passport/web/check_qrconnect/?aid=497858&token={encoded_tok}&service=https%3A%2F%2Fwww.doubao.com&next=https%3A%2F%2Fwww.doubao.com&account_sdk_source=web"
  );
  let resp = match client
    .get(&check_url)
    .header(USER_AGENT, CHROME_UA)
    .header(ACCEPT, "application/json")
    .header("Referer", "https://www.doubao.com/")
    .send()
    .await
  {
    Ok(r) => r,
    Err(e) => return XiaodouQrPollOutcome::Error(format!("轮询扫码状态失败: {e}")),
  };

  let mut cookie_map = BTreeMap::<(String, String), ImportedCookieSpec>::new();
  collect_set_cookies(resp.headers(), ".doubao.com", &mut cookie_map);

  let val: Value = match resp.json().await {
    Ok(v) => v,
    Err(e) => return XiaodouQrPollOutcome::Error(format!("解析扫码状态失败: {e}")),
  };
  let data = val.get("data").unwrap_or(&Value::Null);
  let err_code = data.get("error_code").and_then(|v| v.as_i64()).unwrap_or(0);
  if err_code != 0 {
    let desc = data
      .get("description")
      .and_then(|v| v.as_str())
      .unwrap_or("扫码验证失败");
    return XiaodouQrPollOutcome::Error(format!("{desc} ({err_code})"));
  }

  let status = map_qr_status(data.get("status").unwrap_or(&Value::Null));
  match status {
    "new" => XiaodouQrPollOutcome::New,
    "scanned" => XiaodouQrPollOutcome::Scanned,
    "expired" => XiaodouQrPollOutcome::Expired,
    "refused" => XiaodouQrPollOutcome::Refused,
    "confirmed" => {
      let redir = data.get("redirect_url").and_then(|v| v.as_str());
      follow_passport_redirects(&client, redir, &mut cookie_map).await;
      let cookies = normalize_xiaodou_web_cookies(cookie_map.into_values().collect());
      XiaodouQrPollOutcome::Confirmed { cookies }
    }
    _ => XiaodouQrPollOutcome::New,
  }
}

#[derive(Debug, Clone)]
pub struct XiaodouSmsSendResult {
  pub retry_after_secs: u64,
  pub session_cookies: Vec<ImportedCookieSpec>,
}

#[derive(Debug, Clone)]
pub struct XiaodouSmsLoginResult {
  pub cookies: Vec<ImportedCookieSpec>,
}

pub fn xor_mix_encode(raw: &str) -> String {
  let mut out = String::with_capacity(raw.len() * 2);
  for &b in raw.as_bytes() {
    out.push_str(&format!("{:02x}", b ^ 0x05));
  }
  out
}

fn base_passport_web_query() -> BTreeMap<&'static str, String> {
  BTreeMap::from([
    ("account_app_language", "zh-CN".to_string()),
    ("account_sdk_source", "web".to_string()),
    ("aid", "497858".to_string()),
    ("is_from_ttaccountsdk", "1".to_string()),
    ("language", "zh".to_string()),
    ("passport_jssdk_type", "lite".to_string()),
    ("passport_jssdk_version", "5.1.4".to_string()),
  ])
}

fn compute_passport_sign_qs(
  query_params: &BTreeMap<&str, String>,
  body_params: &BTreeMap<&str, String>,
) -> (String, String) {
  let q_keys: Vec<&str> = query_params.keys().copied().take(10).collect();
  let n = q_keys
    .iter()
    .filter_map(|k| query_params.get(k).map(|v| format!("{k}={v}")))
    .collect::<Vec<_>>()
    .join("&");
  let o = body_params
    .iter()
    .map(|(k, v)| format!("{k}={v}"))
    .collect::<Vec<_>>()
    .join("&");
  let raw = format!("{n}&{o}&app_key={XIAODOU_PASSPORT_APP_KEY}");
  let digest = Sha256::digest(raw.as_bytes());
  let mut sign = String::with_capacity(64);
  for byte in digest {
    sign.push_str(&format!("{byte:02x}"));
  }
  let qs = xor_mix_encode(&q_keys.join(","));
  (sign, qs)
}

fn encode_form_map(params: &BTreeMap<&str, String>) -> String {
  let mut ser = url::form_urlencoded::Serializer::new(String::new());
  for (k, v) in params {
    ser.append_pair(k, v);
  }
  ser.finish()
}

fn extract_passport_csrf_token(
  cookie_map: &BTreeMap<(String, String), ImportedCookieSpec>,
) -> Option<String> {
  for key_name in ["passport_csrf_token", "passport_csrf_token_default"] {
    if let Some(val) = cookie_map
      .values()
      .find(|c| c.name.eq_ignore_ascii_case(key_name) && !c.value.trim().is_empty())
      .map(|c| c.value.trim().to_string())
    {
      return Some(val);
    }
  }
  None
}

async fn bootstrap_passport_csrf(
  client: &reqwest::Client,
  cookie_map: &mut BTreeMap<(String, String), ImportedCookieSpec>,
) -> Option<String> {
  if let Some(tok) = extract_passport_csrf_token(cookie_map) {
    return Some(tok);
  }
  let csrf_url =
    format!("{XIAODOU_ACCOUNTS_ORIGIN}/passport/safe/csrf_token/?aid=497858&account_sdk_source=web");
  if let Ok(resp) = client
    .get(&csrf_url)
    .header(USER_AGENT, CHROME_UA)
    .header(ACCEPT, "application/json, text/javascript")
    .header("Referer", format!("{XIAODOU_ACCOUNTS_ORIGIN}/"))
    .send()
    .await
  {
    collect_set_cookies(resp.headers(), ".doubao.com", cookie_map);
    if let Ok(val) = resp.json::<Value>().await {
      if let Some(tok) = val
        .get("data")
        .and_then(|d| d.get("passport_csrf_token"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
      {
        return Some(tok.to_string());
      }
    }
  }
  if let Some(tok) = extract_passport_csrf_token(cookie_map) {
    return Some(tok);
  }
  let bootstrap_url =
    format!("{XIAODOU_ACCOUNTS_ORIGIN}/passport/web/get_qrcode/?aid=497858&account_sdk_source=web");
  if let Ok(resp) = client
    .get(&bootstrap_url)
    .header(USER_AGENT, CHROME_UA)
    .header(ACCEPT, "application/json, text/javascript")
    .header("Referer", format!("{XIAODOU_ACCOUNTS_ORIGIN}/"))
    .send()
    .await
  {
    collect_set_cookies(resp.headers(), ".doubao.com", cookie_map);
  }
  extract_passport_csrf_token(cookie_map)
}

pub fn normalize_sms_mobile(raw: &str) -> Result<String, String> {
  let cleaned: String = raw
    .trim()
    .chars()
    .filter(|c| !matches!(c, ' ' | '-' | '(' | ')' | '\t'))
    .collect();
  if let Some(rest) = cleaned.strip_prefix('+') {
    if !(6..=18).contains(&rest.len()) || !rest.bytes().all(|b| b.is_ascii_digit()) {
      return Err("请输入有效的手机号（11 位大陆手机号或带 +区号）".to_string());
    }
    if let Some(cn) = rest.strip_prefix("86") {
      if cn.len() == 11 {
        return Ok(format!("+86 {cn}"));
      }
    }
    return Ok(format!("+{rest}"));
  }
  if cleaned.len() == 11 && cleaned.starts_with('1') && cleaned.bytes().all(|b| b.is_ascii_digit()) {
    return Ok(format!("+86 {cleaned}"));
  }
  Err("请输入有效的手机号（11 位大陆手机号或带 +区号）".to_string())
}

fn format_passport_sms_error(data: &Value, raw_text: &str, fallback: &str) -> String {
  let err_code = data.get("error_code").and_then(|v| v.as_i64()).unwrap_or(-1);
  let captcha = data
    .get("captcha")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .unwrap_or("");
  if matches!(err_code, 1104 | 1105 | 1402 | 4037 | 4038)
    || !captcha.is_empty()
    || raw_text.contains("verify_decision")
  {
    return "触发了豆包安全校验（风控/图形滑块验证），请切换到「扫码登录」或「Cookie 导入」完成登录"
      .to_string();
  }
  if err_code == 2156 {
    return "豆包短信登录触发零信任安全环境校验 (2156)，请使用「手机号 + 验证码登录」官方安全窗口完成登录"
      .to_string();
  }
  if err_code == 2191 {
    return "当前账号需通过「扫码登录」完成安全验证，请切换到扫码或 Cookie 导入".to_string();
  }
  if err_code == 1454 {
    return "该手机号关联了多个豆包/子账号，暂不支持直接短信选号，请使用「扫码登录」或「Cookie 导入」"
      .to_string();
  }
  let desc = data
    .get("description")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .unwrap_or(fallback);
  if err_code >= 0 {
    format!("{desc} ({err_code})")
  } else {
    desc.to_string()
  }
}

pub async fn send_sms_code(
  proxy_url: Option<&url::Url>,
  raw_mobile: &str,
) -> Result<XiaodouSmsSendResult, String> {
  let mobile = normalize_sms_mobile(raw_mobile)?;
  let client = build_qr_http_client(proxy_url)?;
  let mut cookie_map = BTreeMap::<(String, String), ImportedCookieSpec>::new();
  let csrf_token = bootstrap_passport_csrf(&client, &mut cookie_map).await;

  let mut body_params = BTreeMap::new();
  body_params.insert("fixed_mix_mode", "1".to_string());
  body_params.insert("is6Digits", "1".to_string());
  body_params.insert("mix_mode", "1".to_string());
  body_params.insert("mobile", xor_mix_encode(&mobile));
  body_params.insert("type", xor_mix_encode("24"));

  let mut query_params = base_passport_web_query();
  let (sign, qs) = compute_passport_sign_qs(&query_params, &body_params);
  query_params.insert("qs", qs);
  query_params.insert("sign", sign);

  let url = format!(
    "{XIAODOU_ACCOUNTS_ORIGIN}/passport/web/send_code/?{}",
    encode_form_map(&query_params)
  );
  let body = encode_form_map(&body_params);

  let mut req = client
    .post(&url)
    .header(USER_AGENT, CHROME_UA)
    .header(ACCEPT, "application/json, text/javascript")
    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
    .header("Origin", XIAODOU_ACCOUNTS_ORIGIN)
    .header("Referer", format!("{XIAODOU_ACCOUNTS_ORIGIN}/"));
  let pre_hdr = cookie_map_to_header(&cookie_map);
  if !pre_hdr.is_empty() {
    req = req.header(COOKIE, pre_hdr);
  }
  if let Some(ref csrf) = csrf_token {
    req = req.header("x-tt-passport-csrf-token", csrf);
  }

  let resp = req
    .body(body)
    .send()
    .await
    .map_err(|e| format!("发送验证码请求失败: {e}"))?;

  collect_set_cookies(resp.headers(), ".doubao.com", &mut cookie_map);

  let raw_text = resp
    .text()
    .await
    .map_err(|e| format!("读取验证码响应失败: {e}"))?;
  let val: Value =
    serde_json::from_str(&raw_text).map_err(|e| format!("解析验证码响应失败: {e}"))?;
  let data = val.get("data").unwrap_or(&Value::Null);
  let msg = val.get("message").and_then(|v| v.as_str()).unwrap_or("");
  let err_code = data.get("error_code").and_then(|v| v.as_i64()).unwrap_or(-1);
  if msg.eq_ignore_ascii_case("success") || err_code == 0 {
    let retry_after_secs = data
      .get("retry_time")
      .and_then(|v| v.as_u64())
      .unwrap_or(60)
      .clamp(30, 180);
    return Ok(XiaodouSmsSendResult {
      retry_after_secs,
      session_cookies: cookie_map.into_values().collect(),
    });
  }
  Err(format_passport_sms_error(data, &raw_text, "发送验证码失败"))
}

pub async fn verify_sms_login(
  proxy_url: Option<&url::Url>,
  raw_mobile: &str,
  raw_code: &str,
  pre_cookies: &[ImportedCookieSpec],
) -> Result<XiaodouSmsLoginResult, String> {
  let mobile = normalize_sms_mobile(raw_mobile)?;
  let code: String = raw_code.trim().chars().filter(|c| !c.is_whitespace()).collect();
  if !(4..=8).contains(&code.len()) || !code.bytes().all(|b| b.is_ascii_digit()) {
    return Err("请输入 4-8 位短信验证码".to_string());
  }

  let client = build_qr_http_client(proxy_url)?;
  let mut cookie_map = BTreeMap::<(String, String), ImportedCookieSpec>::new();
  for spec in pre_cookies {
    cookie_map.insert((spec.name.clone(), spec.domain.clone()), spec.clone());
  }
  let csrf_token = bootstrap_passport_csrf(&client, &mut cookie_map).await;

  let mut body_params = BTreeMap::new();
  body_params.insert("code", xor_mix_encode(&code));
  body_params.insert("fixed_mix_mode", "1".to_string());
  body_params.insert("login_only", "false".to_string());
  body_params.insert("mix_mode", "1".to_string());
  body_params.insert("mobile", xor_mix_encode(&mobile));

  let mut query_params = base_passport_web_query();
  let (sign, qs) = compute_passport_sign_qs(&query_params, &body_params);
  query_params.insert("qs", qs);
  query_params.insert("sign", sign);

  let url = format!(
    "{XIAODOU_ACCOUNTS_ORIGIN}/passport/web/sms_login/?{}",
    encode_form_map(&query_params)
  );
  let body = encode_form_map(&body_params);

  let mut req = client
    .post(&url)
    .header(USER_AGENT, CHROME_UA)
    .header(ACCEPT, "application/json, text/javascript")
    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
    .header("Origin", XIAODOU_ACCOUNTS_ORIGIN)
    .header("Referer", format!("{XIAODOU_ACCOUNTS_ORIGIN}/"));
  let pre_hdr = cookie_map_to_header(&cookie_map);
  if !pre_hdr.is_empty() {
    req = req.header(COOKIE, pre_hdr);
  }
  if let Some(ref csrf) = csrf_token {
    req = req.header("x-tt-passport-csrf-token", csrf);
  }

  let resp = req
    .body(body)
    .send()
    .await
    .map_err(|e| format!("验证码登录请求失败: {e}"))?;

  collect_set_cookies(resp.headers(), ".doubao.com", &mut cookie_map);

  let raw_text = resp
    .text()
    .await
    .map_err(|e| format!("读取短信登录响应失败: {e}"))?;
  let val: Value =
    serde_json::from_str(&raw_text).map_err(|e| format!("解析短信登录响应失败: {e}"))?;
  let data = val.get("data").unwrap_or(&Value::Null);
  let msg = val.get("message").and_then(|v| v.as_str()).unwrap_or("");
  let err_code = data.get("error_code").and_then(|v| v.as_i64()).unwrap_or(-1);

  if !(msg.eq_ignore_ascii_case("success") || err_code == 0) {
    return Err(format_passport_sms_error(data, &raw_text, "短信验证码登录失败"));
  }

  let redir = data.get("redirect_url").and_then(|v| v.as_str());
  follow_passport_redirects(&client, redir, &mut cookie_map).await;

  let hdr = cookie_map_to_header(&cookie_map);
  if extract_xiaodou_session(&hdr).is_none() {
    return Err("短信验证通过，但未获取到小豆会话 Cookie，请尝试扫码或 Cookie 导入".to_string());
  }

  Ok(XiaodouSmsLoginResult {
    cookies: normalize_xiaodou_web_cookies(cookie_map.into_values().collect()),
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn extract_session_picks_valid_cookie() {
    assert_eq!(
      extract_xiaodou_session("ttwid=abc; sessionid=sess_123; sid_tt=sid_456"),
      Some("sess_123".to_string())
    );
    assert_eq!(
      extract_xiaodou_session("ttwid=abc; sid_tt=sid_456"),
      Some("sid_456".to_string())
    );
    assert_eq!(extract_xiaodou_session("ttwid=abc; foo=bar"), None);
  }

  #[test]
  fn parse_quota_summary_handles_blance_and_incentive() {
    let sample = json!({
      "code": 0,
      "data": {
        "current_subscription": {
          "sku_key": "doubao_personal_exp_xiaodou",
          "display": { "short_name": "免费体验" }
        },
        "quota_remaining_amount": "12,000",
        "quota_blance_usage": [
          { "category": 1, "title": "套餐", "total_amount": "7,200", "used_amount": "1,800", "used_percent": 25 },
          { "category": 2, "title": "赠送", "total_amount": "4,800", "used_amount": "0", "used_percent": 0 }
        ],
        "window_limit_section": {
          "usage_exhausted": false,
          "window_limit_groups": [{
            "window_limits": [{ "end_time": 1798732800000_i64 }]
          }]
        },
        "incentive_quota_section": { "usage_exhausted": false }
      }
    });
    let (qt, qp, detail) = parse_quota_summary(&sample);
    assert_eq!(qt.as_deref(), Some("剩余 12,000"));
    assert_eq!(qp, Some(15));
    let d = detail.unwrap();
    assert_eq!(d.plan_label, "免费体验");
    assert_eq!(d.plan_value, "已用 1,800 / 7,200");
    assert_eq!(d.plan_used_percent, Some(25));
    assert_eq!(d.extra_label.as_deref(), Some("赠送额度"));
    assert_eq!(d.extra_value.as_deref(), Some("已用 0 / 4,800"));
    assert!(d.plan_subtext.as_deref().unwrap_or("").starts_with("有效期至 "));
  }

  #[test]
  fn parse_quota_summary_marks_exhausted() {
    let sample = json!({
      "code": 0,
      "data": {
        "quota_remaining_amount": "0",
        "window_limit_section": { "usage_exhausted": true }
      }
    });
    let (qt, qp, _) = parse_quota_summary(&sample);
    assert_eq!(qt.as_deref(), Some("已限额"));
    assert_eq!(qp, Some(100));
  }

  #[test]
  fn sse_accumulator_ignores_user_echo_and_merges_assistant_chunks() {
    let mut acc = XiaodouSseAccumulator::new();
    let ack = json!({
      "query_list": [{ "question_id": "q123" }],
      "ack_client_meta": { "conversation_id": "c999" }
    });
    assert!(!acc.push_event("SSE_ACK", &ack.to_string()));
    assert_eq!(acc.question_id.as_deref(), Some("q123"));
    assert_eq!(acc.conversation_id.as_deref(), Some("c999"));

    let user_echo = json!({
      "message": {
        "user_type": 1,
        "content": "{\"text\":\"你好\"}"
      }
    });
    assert!(!acc.push_event("FULL_MSG_NOTIFY", &user_echo.to_string()));
    assert_eq!(acc.combined_text(), "");

    let chunk1 = json!({
      "patch_op": [{
        "patch_type": 1,
        "patch_object": "b1",
        "patch_value": {
          "content_block": [{
            "block_id": "b1",
            "block_type": 10000,
            "content": { "text_block": { "text": "收" } }
          }]
        }
      }]
    });
    assert!(acc.push_event("STREAM_CHUNK", &chunk1.to_string()));
    assert_eq!(acc.combined_text(), "收");

    let chunk2 = json!({
      "patch_op": [{
        "patch_type": 1,
        "patch_object": "b1",
        "patch_value": {
          "content_block": [{
            "block_id": "b1",
            "block_type": 10000,
            "content": { "text_block": { "text": "到" } }
          }]
        }
      }]
    });
    assert!(acc.push_event("CHUNK_DELTA", &chunk2.to_string()));
    assert_eq!(acc.combined_text(), "收到");

    let full_reply = json!({
      "message": {
        "user_type": 2,
        "content_block": [{
          "block_id": "b1",
          "block_type": 10000,
          "content": { "text_block": { "text": "收到！" } }
        }]
      }
    });
    assert!(acc.push_event("FULL_MSG_NOTIFY", &full_reply.to_string()));
    assert_eq!(acc.combined_text(), "收到！");

    assert!(!acc.push_event("SSE_REPLY_END", "{}"));
    assert!(acc.finished);
  }

  #[test]
  fn sse_accumulator_preserves_first_chunk_on_patch_type_2() {
    let mut acc = XiaodouSseAccumulator::new();
    let chunk1 = json!({
      "patch_op": [{
        "patch_type": 1,
        "patch_object": "b1",
        "patch_value": {
          "content_block": [{
            "block_id": "b1",
            "block_type": 10000,
            "content": { "text_block": { "text": "我" } }
          }]
        }
      }]
    });
    assert!(acc.push_event("CHUNK_DELTA", &chunk1.to_string()));
    assert_eq!(acc.combined_text(), "我");

    let chunk2 = json!({
      "patch_op": [{
        "patch_type": 2,
        "patch_object": "b1",
        "patch_value": {
          "content_block": [{
            "block_id": "b1",
            "block_type": 10000,
            "content": { "text_block": { "text": "是豆包，" } }
          }]
        }
      }]
    });
    assert!(acc.push_event("CHUNK_DELTA", &chunk2.to_string()));
    assert_eq!(acc.combined_text(), "我是豆包，");

    let chunk3 = json!({
      "patch_op": [{
        "patch_type": 1,
        "patch_object": "b1",
        "patch_value": {
          "content_block": [{
            "block_id": "b1",
            "block_type": 10000,
            "content": { "text_block": { "text": "你好" } }
          }]
        }
      }]
    });
    assert!(acc.push_event("CHUNK_DELTA", &chunk3.to_string()));
    assert_eq!(acc.combined_text(), "我是豆包，你好");

    let snapshot_chunk = json!({
      "patch_op": [{
        "patch_type": 2,
        "patch_object": "b1",
        "patch_value": {
          "content_block": [{
            "block_id": "b1",
            "block_type": 10000,
            "content": { "text_block": { "text": "我是豆包，你好！" } }
          }]
        }
      }]
    });
    assert!(acc.push_event("CHUNK_DELTA", &snapshot_chunk.to_string()));
    assert_eq!(acc.combined_text(), "我是豆包，你好！");
  }

  #[test]
  fn sse_accumulator_captures_auth_error() {
    let mut acc = XiaodouSseAccumulator::new();
    let err = json!({ "error_code": 710012001, "error_msg": "login invalid" });
    acc.push_event("STREAM_ERROR", &err.to_string());
    assert!(acc.finished);
    assert_eq!(acc.error_code, Some(710012001));
    assert_eq!(acc.error_msg.as_deref(), Some("login invalid"));
  }

  #[test]
  fn sse_accumulator_merges_streamed_code_block_chunks() {
    let mut acc = XiaodouSseAccumulator::new();
    let text_chunk = json!({
      "patch_op": [{
        "patch_type": 1,
        "patch_object": "t1",
        "patch_value": {
          "content_block": [{
            "block_id": "t1",
            "block_type": 10000,
            "content": { "text_block": { "text": "点击添加 IP：" } }
          }]
        }
      }]
    });
    let code_chunk_1 = json!({
      "patch_op": [{
        "patch_type": 1,
        "patch_object": "c1",
        "patch_value": {
          "content_block": [{
            "block_id": "c1",
            "block_type": 10001,
            "content": { "code_block": { "language": "json", "code": "{\"type\":\"click\"," } }
          }]
        }
      }]
    });
    let code_chunk_2 = json!({
      "patch_op": [{
        "patch_type": 1,
        "patch_object": "c1",
        "patch_value": {
          "content_block": [{
            "block_id": "c1",
            "block_type": 10001,
            "content": { "code_block": { "language": "json", "code": "\"elementId\":\"e11\"}" } }
          }]
        }
      }]
    });
    assert!(acc.push_event("CHUNK_DELTA", &text_chunk.to_string()));
    assert!(acc.push_event("CHUNK_DELTA", &code_chunk_1.to_string()));
    assert!(acc.push_event("CHUNK_DELTA", &code_chunk_2.to_string()));
    let combined = acc.combined_text();
    assert_eq!(
      combined,
      "点击添加 IP：\n```json\n{\"type\":\"click\",\"elementId\":\"e11\"}\n```"
    );
    #[cfg(desktop)]
    {
      let parsed = crate::browser_bridge::parse_browser_action(&combined);
      assert!(parsed.is_some());
    }
  }

  #[test]
  fn parse_set_cookie_and_qr_status_mapping() {
    let parsed = parse_set_cookie_header(
      "sessionid=s123; Domain=.doubao.com; Path=/; Max-Age=2592000; HttpOnly; Secure; SameSite=None",
      "www.doubao.com",
    )
    .unwrap();
    assert_eq!(parsed.name, "sessionid");
    assert_eq!(parsed.value, "s123");
    assert_eq!(parsed.domain, ".doubao.com");
    assert!(parsed.http_only);
    assert!(parsed.secure);
    assert_eq!(parsed.max_age_secs, Some(2592000));
    assert_eq!(parsed.same_site.as_deref(), Some("none"));

    assert!(parse_set_cookie_header("sessionid=; Max-Age=0; Domain=.doubao.com", "doubao.com").is_none());
    assert!(parse_set_cookie_header("foo=bar; Domain=.evil.com", "doubao.com").is_none());

    assert_eq!(normalize_qr_data_url("iVBORw0KGgo="), "data:image/png;base64,iVBORw0KGgo=");
    assert_eq!(
      normalize_qr_data_url("data:image/png;base64,ABC"),
      "data:image/png;base64,ABC"
    );
    assert_eq!(map_qr_status(&json!("new")), "new");
    assert_eq!(map_qr_status(&json!("scanned")), "scanned");
    assert_eq!(map_qr_status(&json!("confirmed")), "confirmed");
    assert_eq!(map_qr_status(&json!(5)), "expired");
    assert_eq!(map_qr_status(&json!("refused")), "refused");
  }

  #[test]
  fn xor_mix_and_mobile_normalization() {
    assert_eq!(xor_mix_encode("138"), "34363d");
    assert_eq!(xor_mix_encode("24"), "3731");
    assert_eq!(
      normalize_sms_mobile("138-0013-8000").as_deref(),
      Ok("+86 13800138000")
    );
    assert_eq!(
      normalize_sms_mobile("+86 13800138000").as_deref(),
      Ok("+86 13800138000")
    );
    assert_eq!(
      normalize_sms_mobile("+852 9123 4567").as_deref(),
      Ok("+85291234567")
    );
    assert!(normalize_sms_mobile("12345").is_err());

    let risk = json!({ "error_code": 1104, "captcha": "slide" });
    assert!(format_passport_sms_error(&risk, "", "err").contains("扫码登录"));
    assert!(format_passport_sms_error(&json!({ "error_code": 4038 }), "", "err").contains("扫码登录"));
    assert!(format_passport_sms_error(&json!({ "error_code": 2156 }), "", "err").contains("2156"));
    assert!(format_passport_sms_error(&json!({ "error_code": 2191 }), "", "err").contains("扫码登录"));
    assert!(format_passport_sms_error(&json!({ "error_code": 1454 }), "", "err").contains("多个"));

    let q = base_passport_web_query();
    let mut b = BTreeMap::new();
    b.insert("fixed_mix_mode", "1".to_string());
    b.insert("is6Digits", "1".to_string());
    b.insert("mix_mode", "1".to_string());
    b.insert("mobile", xor_mix_encode("+86 10000000000"));
    b.insert("type", xor_mix_encode("24"));
    let (sign, qs) = compute_passport_sign_qs(&q, &b);
    assert_eq!(sign.len(), 64);
    assert!(sign.bytes().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    let expected_keys = q.keys().copied().collect::<Vec<_>>().join(",");
    assert_eq!(qs, xor_mix_encode(&expected_keys));
  }

  #[test]
  fn xiaodou_extracts_image_video_and_document_blocks() {
    let mut acc = XiaodouSseAccumulator::new();
    let payload = json!({
      "message": {
        "user_type": 2,
        "content_block": [
          {
            "block_id": "b1",
            "content": {
              "image_block": {
                "image_ori": { "url": "https://cdn.doubao.com/gen/img-01.png" }
              }
            }
          },
          {
            "block_id": "b2",
            "content": {
              "video_block": {
                "play_info": { "main_url": "https://cdn.doubao.com/gen/vid-01.mp4" }
              }
            }
          },
          {
            "block_id": "b3",
            "content": {
              "file_block": {
                "file_name": "notes.txt",
                "download_url": "https://cdn.doubao.com/files/notes.txt"
              }
            }
          }
        ]
      }
    });
    acc.push_event("FULL_MSG_NOTIFY", &payload.to_string());
    assert_eq!(acc.media.len(), 3);
    assert_eq!(acc.media[0].kind, "image");
    assert_eq!(acc.media[0].url, "https://cdn.doubao.com/gen/img-01.png");
    assert_eq!(acc.media[1].kind, "video");
    assert_eq!(acc.media[1].url, "https://cdn.doubao.com/gen/vid-01.mp4");
    assert_eq!(acc.media[2].kind, "document");
    assert_eq!(acc.media[2].name.as_deref(), Some("notes.txt"));
  }

  #[test]
  fn xiaodou_root_cookie_normalization_mirrors_subdomains_without_duplicates() {
    let mk = |name: &str, value: &str, domain: &str| ImportedCookieSpec {
      name: name.to_string(),
      value: value.to_string(),
      domain: domain.to_string(),
      path: "/passport".to_string(),
      secure: true,
      http_only: true,
      same_site: Some("lax".to_string()),
      max_age_secs: Some(3600),
    };
    let input = vec![
      mk("sessionid", "s_root", ".doubao.com"),
      mk("sessionid", "s_api", "api-normal.doubao.com"),
      mk("sid_tt", "sid_1", "api-normal.doubao.com"),
      mk("sid_guard", "guard_1", "accounts.doubao.com"),
      mk("sid_tt", "sid_dup", "accounts.doubao.com"),
      mk("other_tok", "x", "bytedance.com"),
    ];
    let missing = collect_missing_xiaodou_root_cookies(&input);
    assert_eq!(missing.len(), 2);
    assert_eq!(missing[0].name, "sid_tt");
    assert_eq!(missing[0].value, "sid_1");
    assert_eq!(missing[0].domain, ".doubao.com");
    assert_eq!(missing[0].path, "/");
    assert_eq!(missing[1].name, "sid_guard");
    assert_eq!(missing[1].domain, ".doubao.com");
    assert_eq!(missing[1].path, "/");

    let normalized = normalize_xiaodou_web_cookies(input);
    assert_eq!(normalized.len(), 8);
  }

  #[test]
  fn parse_xiaodou_conv_id_supports_url_and_raw() {
    assert_eq!(
      parse_xiaodou_conv_id_from_thread_url("https://www.doubao.com/chat/34567890123"),
      Some("34567890123".to_string())
    );
    assert_eq!(
      parse_xiaodou_conv_id_from_thread_url("34567890123"),
      Some("34567890123".to_string())
    );
    assert_eq!(parse_xiaodou_conv_id_from_thread_url("https://www.doubao.com/chat/new"), None);
  }

  #[test]
  fn xiaodou_full_msg_notify_does_not_hide_longer_block_patches() {
    let mut acc = XiaodouSseAccumulator::default();
    let first_full = serde_json::json!({
      "message": {
        "content_block": [{
          "block_type": 10000,
          "block_id": "b1",
          "content": { "text_block": { "text": "前半段内容" } }
        }]
      }
    });
    acc.push_event("FULL_MSG_NOTIFY", &first_full.to_string());
    let patch_delta = serde_json::json!({
      "patch_op": [{
        "patch_object": 1,
        "patch_type": 1,
        "patch_value": {
          "content_block": [{
            "block_type": 10000,
            "block_id": "b1",
            "content": { "text_block": { "text": "，后半段补充结论" } }
          }]
        }
      }]
    });
    acc.push_event("SSE_REPLY", &patch_delta.to_string());
    assert_eq!(acc.combined_text(), "前半段内容，后半段补充结论");
  }

  #[test]
  fn xiaodou_aws4_signature_crc32_and_md5_vectors() {
    assert_eq!(crc32_hex(b"123456789"), "cbf43926");
    assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
    assert_eq!(
      format_amz_datetime_utc(1_700_000_000),
      ("20231114T221320Z".to_string(), "20231114".to_string())
    );

    let mut q = BTreeMap::new();
    q.insert("Action".to_string(), "ApplyImageUpload".to_string());
    q.insert("ServiceId".to_string(), "svc1".to_string());
    let img_h = aws4_sign_request(
      "GET",
      "imagex.bytedanceapi.com",
      "/",
      &q,
      &[],
      "cn-north-1",
      "imagex",
      "AKTEST",
      "SKTEST",
      "TOKTEST",
      "20231114T221320Z",
      "20231114",
    );
    let img_auth = img_h
      .get(reqwest::header::AUTHORIZATION)
      .unwrap()
      .to_str()
      .unwrap();
    assert!(img_auth.contains("Credential=AKTEST/20231114/cn-north-1/imagex/aws4_request"));
    assert!(img_auth.contains("Signature="));

    let vod_h = aws4_sign_request(
      "GET",
      "vod.bytedanceapi.com",
      "/",
      &q,
      &[],
      "cn-north-1",
      "vod",
      "AKTEST",
      "SKTEST",
      "TOKTEST",
      "20231114T221320Z",
      "20231114",
    );
    let vod_auth = vod_h
      .get(reqwest::header::AUTHORIZATION)
      .unwrap()
      .to_str()
      .unwrap();
    assert!(vod_auth.contains("Credential=AKTEST/20231114/cn-north-1/vod/aws4_request"));
  }

  #[test]
  fn xiaodou_probe_image_dimensions_and_build_attachment_blocks() {
    let mut png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR".to_vec();
    png.extend_from_slice(&320u32.to_be_bytes());
    png.extend_from_slice(&240u32.to_be_bytes());
    assert_eq!(probe_image_dimensions(&png), (320, 240));

    let jpeg = vec![
      0xff, 0xd8, 0xff, 0xc0, 0x00, 0x11, 0x08, 0x01, 0xe0, 0x02, 0x80, 0x03, 0x01, 0x22, 0x00,
      0x02, 0x11, 0x01, 0x03, 0x11, 0x01,
    ];
    assert_eq!(probe_image_dimensions(&jpeg), (640, 480));

    let uploaded = vec![
      XiaodouUploadedAttachment {
        kind: XiaodouUploadKind::Image,
        identifier: "id-img".to_string(),
        name: "a.png".to_string(),
        size: 123,
        md5: "m1".to_string(),
        uri: "tos-cn/img1".to_string(),
        vid: String::new(),
        width: 320,
        height: 240,
        space: "s1".to_string(),
      },
      XiaodouUploadedAttachment {
        kind: XiaodouUploadKind::Video,
        identifier: "id-vid".to_string(),
        name: "v.mp4".to_string(),
        size: 456,
        md5: "m2".to_string(),
        uri: "tos-cn/vid1".to_string(),
        vid: "v0200fg1".to_string(),
        width: 0,
        height: 0,
        space: "s2".to_string(),
      },
      XiaodouUploadedAttachment {
        kind: XiaodouUploadKind::File,
        identifier: "id-file".to_string(),
        name: "f.bin".to_string(),
        size: 789,
        md5: "m3".to_string(),
        uri: "tos-cn/file1".to_string(),
        vid: String::new(),
        width: 0,
        height: 0,
        space: "s1".to_string(),
      },
    ];
    let blocks = build_xiaodou_content_blocks("请分析附件", "txt-1", &uploaded);
    assert_eq!(blocks.len(), 2);
    assert_eq!(blocks[0]["block_type"], 10052);
    let atts = blocks[0]["content"]["attachment_block"]["attachments"]
      .as_array()
      .unwrap();
    assert_eq!(atts.len(), 3);
    assert_eq!(atts[0]["type"], 1);
    assert_eq!(atts[0]["image"]["uri"], "tos-cn/img1");
    assert_eq!(atts[0]["image"]["image_ori"]["width"], 320);
    assert_eq!(atts[0]["image"]["image_ori"]["height"], 240);
    assert_eq!(atts[1]["type"], 2);
    assert_eq!(atts[1]["media"]["media_type"], 2);
    assert_eq!(atts[1]["media"]["vid"], "v0200fg1");
    assert_eq!(atts[1]["media"]["resource_uri"], "tos-cn/vid1");
    assert_eq!(atts[2]["type"], 3);
    assert_eq!(atts[2]["file"]["uri"], "tos-cn/file1");
    assert_eq!(blocks[1]["block_type"], 10000);
    assert_eq!(blocks[1]["content"]["text_block"]["text"], "请分析附件");
  }
}
