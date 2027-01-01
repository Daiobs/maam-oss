use crate::storage::{ProxyPool, SubscriptionNode};
use base64::Engine as _;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::time::Duration;
use url::Url;

const SUBSCRIPTION_USER_AGENTS: &[&str] = &[
  "clash.meta/1.19.15",
  "clash-verge/v2.4.7",
  "Shadowrocket/2650 CFNetwork/3826.500.131 Darwin/24.5.0",
  "sing-box 1.12.24",
];

fn stable_node_id(protocol: &str, server: &str, port: u16, name: &str) -> String {
  let mut hasher = Sha256::new();
  hasher.update(protocol.as_bytes());
  hasher.update(b":");
  hasher.update(server.as_bytes());
  hasher.update(b":");
  hasher.update(port.to_string().as_bytes());
  hasher.update(b":");
  hasher.update(name.as_bytes());
  let digest = hasher.finalize();
  format!(
    "sb_{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
    digest[0], digest[1], digest[2], digest[3], digest[4], digest[5]
  )
}

fn decode_base64_flexible(raw: &str) -> Option<String> {
  let cleaned: String = raw
    .trim()
    .chars()
    .filter(|c| !c.is_ascii_whitespace())
    .collect();
  if cleaned.is_empty() {
    return None;
  }
  let std_normalized = cleaned.replace('-', "+").replace('_', "/");
  let pad_len = (4 - (std_normalized.len() % 4)) % 4;
  let padded = format!("{std_normalized}{}", "=".repeat(pad_len));
  let bytes = base64::engine::general_purpose::STANDARD
    .decode(padded.as_bytes())
    .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(std_normalized.as_bytes()))
    .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(cleaned.as_bytes()))
    .ok()?;
  String::from_utf8(bytes).ok()
}

fn percent_decode(raw: &str) -> String {
  percent_decode_bytes(raw.as_bytes())
}

fn percent_decode_bytes(bytes: &[u8]) -> String {
  let mut out = Vec::with_capacity(bytes.len());
  let mut i = 0;
  while i < bytes.len() {
    if bytes[i] == b'%' && i + 2 < bytes.len() {
      let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok();
      if let Some(h) = hex {
        if let Ok(val) = u8::from_str_radix(h, 16) {
          out.push(val);
          i += 3;
          continue;
        }
      }
    }
    out.push(bytes[i]);
    i += 1;
  }
  String::from_utf8_lossy(&out).to_string()
}

fn val_as_str(v: &Value) -> Option<String> {
  match v {
    Value::String(s) => {
      let t = s.trim();
      if t.is_empty() {
        None
      } else {
        Some(t.to_string())
      }
    }
    Value::Number(n) => Some(n.to_string()),
    _ => None,
  }
}

fn val_as_u16(v: &Value) -> Option<u16> {
  match v {
    Value::Number(n) => n.as_u64().and_then(|x| u16::try_from(x).ok()),
    Value::String(s) => {
      let t = s.trim();
      if let Ok(p) = t.parse::<u16>() {
        return Some(p);
      }
      let first = t.split([',', '-', '/']).next()?.trim();
      first.parse::<u16>().ok()
    }
    _ => None,
  }
}

fn val_as_bool(v: &Value) -> Option<bool> {
  match v {
    Value::Bool(b) => Some(*b),
    Value::Number(n) => n.as_i64().map(|x| x != 0),
    Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
      "1" | "true" | "yes" | "tls" => Some(true),
      "0" | "false" | "no" | "none" | "" => Some(false),
      _ => None,
    },
    _ => None,
  }
}

fn build_tls_object(
  enabled: bool,
  server_name: Option<String>,
  insecure: bool,
  alpn: Vec<String>,
  fingerprint: Option<String>,
  reality_pk: Option<String>,
  reality_sid: Option<String>,
) -> Option<Value> {
  if !enabled && reality_pk.is_none() {
    return None;
  }
  let mut tls = serde_json::Map::new();
  tls.insert("enabled".to_string(), json!(true));
  if let Some(sni) = server_name.filter(|s| !s.is_empty()) {
    tls.insert("server_name".to_string(), json!(sni));
  }
  if insecure {
    tls.insert("insecure".to_string(), json!(true));
  }
  if !alpn.is_empty() {
    tls.insert("alpn".to_string(), json!(alpn));
  }
  let reality_pk = reality_pk.filter(|s| !s.is_empty());
  let effective_fp = fingerprint
    .filter(|s| !s.is_empty())
    .or_else(|| reality_pk.as_ref().map(|_| "chrome".to_string()));
  if let Some(fp) = effective_fp {
    tls.insert(
      "utls".to_string(),
      json!({ "enabled": true, "fingerprint": fp }),
    );
  }
  if let Some(pk) = reality_pk {
    let mut reality = serde_json::Map::new();
    reality.insert("enabled".to_string(), json!(true));
    reality.insert("public_key".to_string(), json!(pk));
    if let Some(sid) = reality_sid.filter(|s| !s.is_empty()) {
      reality.insert("short_id".to_string(), json!(sid));
    }
    tls.insert("reality".to_string(), Value::Object(reality));
  }
  Some(Value::Object(tls))
}

fn normalize_vless_flow(raw: &str) -> Option<&'static str> {
  match raw.trim().to_ascii_lowercase().as_str() {
    "xtls-rprx-vision" | "xtls-rprx-vision-udp443" => Some("xtls-rprx-vision"),
    _ => None,
  }
}

fn normalize_vmess_security(raw: &str) -> String {
  let low = raw.trim().to_ascii_lowercase();
  match low.as_str() {
    "auto" | "none" | "zero" | "aes-128-gcm" | "chacha20-poly1305" | "aes-128-cfb" | "legacy" => {
      low
    }
    _ => "auto".to_string(),
  }
}

fn normalize_tuic_congestion_control(raw: &str) -> &'static str {
  match raw.trim().to_ascii_lowercase().as_str() {
    "cubic" => "cubic",
    "new_reno" | "new-reno" | "newreno" => "new_reno",
    _ => "bbr",
  }
}

fn build_hy2_obfs(obfs_type: Option<&str>, obfs_pw: Option<&str>) -> Option<Value> {
  let kind = obfs_type?.trim().to_ascii_lowercase();
  if kind != "salamander" {
    return None;
  }
  let pw = obfs_pw?.trim();
  if pw.is_empty() {
    return None;
  }
  Some(json!({ "type": "salamander", "password": pw }))
}

fn extract_uri_password(parsed: &Url) -> String {
  let user = percent_decode(parsed.username());
  match parsed.password() {
    Some(pass) => {
      let pass_dec = percent_decode(pass);
      if user.is_empty() {
        pass_dec
      } else {
        format!("{user}:{pass_dec}")
      }
    }
    None => user,
  }
}

pub(crate) fn sanitize_singbox_outbound(ob: &mut serde_json::Map<String, Value>) {
  ob.remove("detour");
  ob.remove("bind_interface");
  ob.remove("protect_path");
  ob.remove("routing_mark");

  let kind = ob
    .get("type")
    .and_then(|v| v.as_str())
    .unwrap_or("")
    .to_ascii_lowercase();

  match kind.as_str() {
    "vless" => {
      let fixed_flow = ob
        .get("flow")
        .and_then(|v| v.as_str())
        .and_then(normalize_vless_flow);
      match fixed_flow {
        Some(fl) => {
          ob.insert("flow".to_string(), json!(fl));
        }
        None => {
          ob.remove("flow");
        }
      }
      if let Some(tls) = ob.get_mut("tls").and_then(|v| v.as_object_mut()) {
        let has_reality = tls
          .get("reality")
          .and_then(|r| r.get("enabled"))
          .and_then(|v| v.as_bool())
          .unwrap_or(false);
        if has_reality {
          let has_utls = tls
            .get("utls")
            .and_then(|u| u.get("enabled"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
          if !has_utls {
            tls.insert(
              "utls".to_string(),
              json!({ "enabled": true, "fingerprint": "chrome" }),
            );
          }
        }
      }
    }
    "hysteria2" => {
      let valid_obfs = ob.get("obfs").and_then(|v| v.as_object()).and_then(|o| {
        let t = o.get("type").and_then(|v| v.as_str());
        let p = o.get("password").and_then(|v| v.as_str());
        build_hy2_obfs(t, p)
      });
      match valid_obfs {
        Some(v) => {
          ob.insert("obfs".to_string(), v);
        }
        None => {
          ob.remove("obfs");
        }
      }
    }
    "tuic" => {
      if let Some(cc) = ob.get("congestion_control").and_then(|v| v.as_str()) {
        let norm = normalize_tuic_congestion_control(cc);
        ob.insert("congestion_control".to_string(), json!(norm));
      }
    }
    "vmess" => {
      if let Some(sec) = ob.get("security").and_then(|v| v.as_str()) {
        let norm = normalize_vmess_security(sec);
        ob.insert("security".to_string(), json!(norm));
      }
    }
    "anytls" => {
      let needs_tls = !ob
        .get("tls")
        .and_then(|t| t.get("enabled"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
      if needs_tls {
        let server = ob
          .get("server")
          .and_then(|v| v.as_str())
          .unwrap_or("")
          .to_string();
        let mut tls = ob
          .get("tls")
          .and_then(|t| t.as_object())
          .cloned()
          .unwrap_or_default();
        tls.insert("enabled".to_string(), json!(true));
        if !server.is_empty() && !tls.contains_key("server_name") {
          tls.insert("server_name".to_string(), json!(server));
        }
        ob.insert("tls".to_string(), Value::Object(tls));
      }
    }
    _ => {}
  }
}

fn build_transport_object(
  net: Option<&str>,
  path: Option<String>,
  host: Option<String>,
  service_name: Option<String>,
) -> Option<Value> {
  let kind = net?.trim().to_ascii_lowercase();
  match kind.as_str() {
    "ws" => {
      let mut obj = serde_json::Map::new();
      obj.insert("type".to_string(), json!("ws"));
      if let Some(p) = path.filter(|s| !s.is_empty()) {
        obj.insert("path".to_string(), json!(p));
      }
      if let Some(h) = host.filter(|s| !s.is_empty()) {
        obj.insert("headers".to_string(), json!({ "Host": h }));
      }
      Some(Value::Object(obj))
    }
    "grpc" => {
      let mut obj = serde_json::Map::new();
      obj.insert("type".to_string(), json!("grpc"));
      if let Some(sn) = service_name.or(path).filter(|s| !s.is_empty()) {
        obj.insert("service_name".to_string(), json!(sn));
      }
      Some(Value::Object(obj))
    }
    "h2" | "http" => {
      let mut obj = serde_json::Map::new();
      obj.insert("type".to_string(), json!("http"));
      if let Some(p) = path.filter(|s| !s.is_empty()) {
        obj.insert("path".to_string(), json!(p));
      }
      if let Some(h) = host.filter(|s| !s.is_empty()) {
        let hosts: Vec<String> = h
          .split(',')
          .map(str::trim)
          .filter(|s| !s.is_empty())
          .map(ToString::to_string)
          .collect();
        if !hosts.is_empty() {
          obj.insert("host".to_string(), json!(hosts));
        }
      }
      Some(Value::Object(obj))
    }
    "httpupgrade" => {
      let mut obj = serde_json::Map::new();
      obj.insert("type".to_string(), json!("httpupgrade"));
      if let Some(p) = path.filter(|s| !s.is_empty()) {
        obj.insert("path".to_string(), json!(p));
      }
      if let Some(h) = host
        .and_then(|raw| raw.split(',').next().map(|s| s.trim().to_string()))
        .filter(|s| !s.is_empty())
      {
        obj.insert("host".to_string(), json!(h));
      }
      Some(Value::Object(obj))
    }
    _ => None,
  }
}

fn make_node(protocol: &str, name: String, server: String, port: u16, outbound: Value) -> SubscriptionNode {
  let clean_name = if name.trim().is_empty() {
    format!("{server}:{port}")
  } else {
    name.trim().to_string()
  };
  let id = stable_node_id(protocol, &server, port, &clean_name);
  SubscriptionNode {
    id,
    name: clean_name,
    protocol: protocol.to_string(),
    server,
    port,
    outbound,
    enabled: true,
  }
}

fn normalize_ss_plugin_name(raw: &str) -> Option<String> {
  match raw.trim().to_ascii_lowercase().as_str() {
    "obfs" | "simple-obfs" | "obfs-local" => Some("obfs-local".to_string()),
    "v2ray-plugin" => Some("v2ray-plugin".to_string()),
    _ => None,
  }
}

fn format_clash_ss_plugin_opts(plugin: &str, opts_val: &Value) -> Option<String> {
  if let Some(s) = val_as_str(opts_val) {
    return Some(s);
  }
  let map = opts_val.as_object()?;
  let mut parts: Vec<String> = Vec::new();
  if plugin == "obfs-local" {
    if let Some(mode) = map.get("mode").or_else(|| map.get("obfs")).and_then(val_as_str) {
      parts.push(format!("obfs={mode}"));
    }
    if let Some(host) = map.get("host").or_else(|| map.get("obfs-host")).and_then(val_as_str) {
      parts.push(format!("obfs-host={host}"));
    }
    if let Some(uri) = map
      .get("uri")
      .or_else(|| map.get("path"))
      .or_else(|| map.get("obfs-uri"))
      .and_then(val_as_str)
    {
      parts.push(format!("obfs-uri={uri}"));
    }
  } else if plugin == "v2ray-plugin" {
    if let Some(mode) = map.get("mode").and_then(val_as_str) {
      parts.push(format!("mode={mode}"));
    }
    if map.get("tls").and_then(val_as_bool).unwrap_or(false) {
      parts.push("tls".to_string());
    }
    if let Some(host) = map.get("host").and_then(val_as_str) {
      parts.push(format!("host={host}"));
    }
    if let Some(path) = map.get("path").and_then(val_as_str) {
      parts.push(format!("path={path}"));
    }
    if let Some(mux) = map.get("mux").and_then(val_as_bool) {
      if !mux {
        parts.push("mux=0".to_string());
      }
    }
    if map
      .get("skip-cert-verify")
      .and_then(val_as_bool)
      .unwrap_or(false)
    {
      parts.push("skip-cert-verify".to_string());
    }
  } else {
    for (k, v) in map {
      if let Some(b) = v.as_bool() {
        if b {
          parts.push(k.clone());
        }
      } else if let Some(s) = val_as_str(v) {
        parts.push(format!("{k}={s}"));
      }
    }
  }
  if parts.is_empty() {
    None
  } else {
    Some(parts.join(";"))
  }
}

fn convert_clash_proxy_to_node(obj: &Value) -> Option<SubscriptionNode> {
  let raw_type = obj.get("type").and_then(val_as_str)?.to_ascii_lowercase();
  let server = obj
    .get("server")
    .and_then(val_as_str)?
    .trim_matches(['[', ']'])
    .to_string();
  if server.is_empty() {
    return None;
  }
  let port = obj.get("port").and_then(val_as_u16).filter(|p| *p > 0)?;
  let name = obj
    .get("name")
    .and_then(val_as_str)
    .unwrap_or_else(|| format!("{server}:{port}"));

  let skip_cert = obj
    .get("skip-cert-verify")
    .and_then(val_as_bool)
    .unwrap_or(false);
  let fp = obj
    .get("client-fingerprint")
    .or_else(|| obj.get("fingerprint"))
    .and_then(val_as_str);
  let alpn: Vec<String> = obj
    .get("alpn")
    .and_then(|v| v.as_array())
    .map(|arr| {
      arr
        .iter()
        .filter_map(val_as_str)
        .collect::<Vec<_>>()
    })
    .unwrap_or_default();

  let net = obj.get("network").and_then(val_as_str);
  let ws_opts = obj.get("ws-opts");
  let grpc_opts = obj.get("grpc-opts");
  let h2_opts = obj.get("h2-opts");
  let http_opts = obj.get("http-opts");
  let httpupgrade_opts = obj.get("httpupgrade-opts");

  let transport = match net.as_deref() {
    Some("ws") => {
      let path = ws_opts.and_then(|w| w.get("path")).and_then(val_as_str);
      let host = ws_opts
        .and_then(|w| w.get("headers"))
        .and_then(|h| h.get("Host").or_else(|| h.get("host")))
        .and_then(val_as_str);
      let mut tr = build_transport_object(Some("ws"), path, host, None);
      if let Some(Value::Object(ref mut map)) = tr {
        if let Some(headers) = ws_opts.and_then(|w| w.get("headers")).and_then(|h| h.as_object()) {
          let mut hdr_map = serde_json::Map::new();
          for (k, v) in headers {
            if let Some(vs) = val_as_str(v) {
              hdr_map.insert(k.clone(), json!(vs));
            }
          }
          if !hdr_map.is_empty() {
            map.insert("headers".to_string(), Value::Object(hdr_map));
          }
        }
        if let Some(max_ed) = ws_opts.and_then(|w| w.get("max-early-data")).and_then(|v| v.as_u64()) {
          if max_ed > 0 {
            map.insert("max_early_data".to_string(), json!(max_ed));
          }
        }
        if let Some(ed_hdr) = ws_opts
          .and_then(|w| w.get("early-data-header-name"))
          .and_then(val_as_str)
        {
          map.insert("early_data_header_name".to_string(), json!(ed_hdr));
        }
      }
      tr
    }
    Some("grpc") => {
      let sn = grpc_opts
        .and_then(|g| g.get("grpc-service-name"))
        .and_then(val_as_str);
      build_transport_object(Some("grpc"), None, None, sn)
    }
    Some("h2") | Some("http") => {
      let first_str_or_arr = |v: &Value| -> Option<String> {
        val_as_str(v).or_else(|| v.as_array().and_then(|arr| arr.first()).and_then(val_as_str))
      };
      let path = h2_opts
        .and_then(|h| h.get("path"))
        .and_then(first_str_or_arr)
        .or_else(|| http_opts.and_then(|h| h.get("path")).and_then(first_str_or_arr));
      let host = h2_opts
        .and_then(|h| h.get("host"))
        .and_then(first_str_or_arr)
        .or_else(|| {
          http_opts
            .and_then(|h| h.get("headers"))
            .and_then(|hdr| hdr.get("Host").or_else(|| hdr.get("host")))
            .and_then(first_str_or_arr)
        });
      build_transport_object(Some("http"), path, host, None)
    }
    Some("httpupgrade") => {
      let opts = httpupgrade_opts.or(ws_opts);
      let path = opts.and_then(|o| o.get("path")).and_then(val_as_str);
      let host = opts
        .and_then(|o| {
          o.get("host").or_else(|| {
            o.get("headers")
              .and_then(|h| h.get("Host").or_else(|| h.get("host")))
          })
        })
        .and_then(val_as_str);
      build_transport_object(Some("httpupgrade"), path, host, None)
    }
    _ => None,
  };

  match raw_type.as_str() {
    "ss" | "shadowsocks" => {
      let method = obj.get("cipher").and_then(val_as_str)?;
      let password = obj.get("password").and_then(val_as_str)?;
      let mut out = serde_json::Map::new();
      out.insert("type".to_string(), json!("shadowsocks"));
      out.insert("server".to_string(), json!(server));
      out.insert("server_port".to_string(), json!(port));
      out.insert("method".to_string(), json!(method));
      out.insert("password".to_string(), json!(password));
      if let Some(plugin_name) = obj
        .get("plugin")
        .and_then(val_as_str)
        .and_then(|raw| normalize_ss_plugin_name(&raw))
      {
        if let Some(opts_val) = obj.get("plugin-opts").or_else(|| obj.get("plugin_opts")) {
          if let Some(opts_str) = format_clash_ss_plugin_opts(&plugin_name, opts_val) {
            out.insert("plugin_opts".to_string(), json!(opts_str));
          }
        }
        out.insert("plugin".to_string(), json!(plugin_name));
      }
      Some(make_node("ss", name, server, port, Value::Object(out)))
    }
    "vmess" => {
      let uuid = obj.get("uuid").and_then(val_as_str)?;
      let security = obj
        .get("cipher")
        .and_then(val_as_str)
        .map(|s| normalize_vmess_security(&s))
        .unwrap_or_else(|| "auto".to_string());
      let alter_id = obj
        .get("alterId")
        .or_else(|| obj.get("alter_id"))
        .and_then(val_as_u16)
        .unwrap_or(0);
      let tls_enabled = obj.get("tls").and_then(val_as_bool).unwrap_or(false);
      let sni = obj
        .get("servername")
        .or_else(|| obj.get("sni"))
        .and_then(val_as_str);
      let mut out = serde_json::Map::new();
      out.insert("type".to_string(), json!("vmess"));
      out.insert("server".to_string(), json!(server));
      out.insert("server_port".to_string(), json!(port));
      out.insert("uuid".to_string(), json!(uuid));
      out.insert("security".to_string(), json!(security));
      out.insert("alter_id".to_string(), json!(alter_id));
      if let Some(tls) = build_tls_object(tls_enabled, sni, skip_cert, alpn, fp, None, None) {
        out.insert("tls".to_string(), tls);
      }
      if let Some(tr) = transport {
        out.insert("transport".to_string(), tr);
      }
      Some(make_node("vmess", name, server, port, Value::Object(out)))
    }
    "vless" => {
      let uuid = obj.get("uuid").and_then(val_as_str)?;
      let flow = obj
        .get("flow")
        .and_then(val_as_str)
        .and_then(|s| normalize_vless_flow(&s));
      let tls_enabled = obj.get("tls").and_then(val_as_bool).unwrap_or(false);
      let sni = obj
        .get("servername")
        .or_else(|| obj.get("sni"))
        .and_then(val_as_str);
      let reality = obj.get("reality-opts");
      let r_pk = reality.and_then(|r| r.get("public-key")).and_then(val_as_str);
      let r_sid = reality.and_then(|r| r.get("short-id")).and_then(val_as_str);
      let mut out = serde_json::Map::new();
      out.insert("type".to_string(), json!("vless"));
      out.insert("server".to_string(), json!(server));
      out.insert("server_port".to_string(), json!(port));
      out.insert("uuid".to_string(), json!(uuid));
      if let Some(fl) = flow {
        out.insert("flow".to_string(), json!(fl));
      }
      if let Some(tls) = build_tls_object(tls_enabled || r_pk.is_some(), sni, skip_cert, alpn, fp, r_pk, r_sid) {
        out.insert("tls".to_string(), tls);
      }
      if let Some(tr) = transport {
        out.insert("transport".to_string(), tr);
      }
      Some(make_node("vless", name, server, port, Value::Object(out)))
    }
    "trojan" => {
      let password = obj.get("password").and_then(val_as_str)?;
      let sni = obj
        .get("sni")
        .or_else(|| obj.get("servername"))
        .and_then(val_as_str)
        .unwrap_or_else(|| server.clone());
      let mut out = serde_json::Map::new();
      out.insert("type".to_string(), json!("trojan"));
      out.insert("server".to_string(), json!(server));
      out.insert("server_port".to_string(), json!(port));
      out.insert("password".to_string(), json!(password));
      if let Some(tls) = build_tls_object(true, Some(sni), skip_cert, alpn, fp, None, None) {
        out.insert("tls".to_string(), tls);
      }
      if let Some(tr) = transport {
        out.insert("transport".to_string(), tr);
      }
      Some(make_node("trojan", name, server, port, Value::Object(out)))
    }
    "hysteria2" | "hy2" => {
      let password = obj.get("password").and_then(val_as_str)?;
      let sni = obj
        .get("sni")
        .or_else(|| obj.get("servername"))
        .and_then(val_as_str)
        .unwrap_or_else(|| server.clone());
      let mut out = serde_json::Map::new();
      out.insert("type".to_string(), json!("hysteria2"));
      out.insert("server".to_string(), json!(server));
      out.insert("server_port".to_string(), json!(port));
      out.insert("password".to_string(), json!(password));
      let obfs_t = obj.get("obfs").and_then(val_as_str);
      let obfs_p = obj.get("obfs-password").and_then(val_as_str);
      if let Some(obfs_obj) = build_hy2_obfs(obfs_t.as_deref(), obfs_p.as_deref()) {
        out.insert("obfs".to_string(), obfs_obj);
      }
      let parse_mbps = |v: &Value| -> Option<u64> {
        if let Some(n) = v.as_u64() {
          return (n > 0).then_some(n);
        }
        val_as_str(v).and_then(|s| {
          let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
          digits.parse::<u64>().ok().filter(|n| *n > 0)
        })
      };
      if let Some(up) = obj.get("up").and_then(parse_mbps) {
        out.insert("up_mbps".to_string(), json!(up));
      }
      if let Some(down) = obj.get("down").and_then(parse_mbps) {
        out.insert("down_mbps".to_string(), json!(down));
      }
      if let Some(ports_raw) = obj.get("ports").and_then(val_as_str) {
        let server_ports: Vec<String> = ports_raw
          .split([',', '/'])
          .map(str::trim)
          .filter(|s| !s.is_empty())
          .filter_map(|part| {
            if let Some((a, b)) = part.split_once('-').or_else(|| part.split_once(':')) {
              let start = a.trim().parse::<u16>().ok().filter(|p| *p > 0)?;
              let end = b.trim().parse::<u16>().ok().filter(|p| *p >= start)?;
              Some(format!("{start}:{end}"))
            } else {
              let single = part.parse::<u16>().ok().filter(|p| *p > 0)?;
              Some(format!("{single}:{single}"))
            }
          })
          .collect();
        if !server_ports.is_empty() {
          out.remove("server_port");
          out.insert("server_ports".to_string(), json!(server_ports));
        }
      }
      if let Some(tls) = build_tls_object(true, Some(sni), skip_cert, alpn, None, None, None) {
        out.insert("tls".to_string(), tls);
      }
      Some(make_node("hysteria2", name, server, port, Value::Object(out)))
    }
    "anytls" => {
      let password = obj.get("password").and_then(val_as_str)?;
      let sni = obj
        .get("sni")
        .or_else(|| obj.get("servername"))
        .and_then(val_as_str)
        .unwrap_or_else(|| server.clone());
      let mut out = serde_json::Map::new();
      out.insert("type".to_string(), json!("anytls"));
      out.insert("server".to_string(), json!(server));
      out.insert("server_port".to_string(), json!(port));
      out.insert("password".to_string(), json!(password));
      for (yaml_key, sb_key) in [
        ("idle-session-check-interval", "idle_session_check_interval"),
        ("idle-session-timeout", "idle_session_timeout"),
      ] {
        if let Some(v) = obj.get(yaml_key) {
          if let Some(n) = v.as_u64() {
            if n > 0 {
              out.insert(sb_key.to_string(), json!(format!("{n}s")));
            }
          } else if let Some(s) = val_as_str(v) {
            out.insert(sb_key.to_string(), json!(s));
          }
        }
      }
      if let Some(min_idle) = obj.get("min-idle-session").and_then(|v| v.as_u64()) {
        out.insert("min_idle_session".to_string(), json!(min_idle));
      }
      if let Some(tls) = build_tls_object(true, Some(sni), skip_cert, alpn, fp, None, None) {
        out.insert("tls".to_string(), tls);
      }
      Some(make_node("anytls", name, server, port, Value::Object(out)))
    }
    "tuic" => {
      let uuid = obj.get("uuid").and_then(val_as_str)?;
      let password = obj.get("password").and_then(val_as_str).unwrap_or_default();
      let sni = obj
        .get("sni")
        .or_else(|| obj.get("servername"))
        .and_then(val_as_str)
        .unwrap_or_else(|| server.clone());
      let cc = obj
        .get("congestion-controller")
        .or_else(|| obj.get("congestion_control"))
        .and_then(val_as_str)
        .map(|s| normalize_tuic_congestion_control(&s))
        .unwrap_or("bbr");
      let mut out = serde_json::Map::new();
      out.insert("type".to_string(), json!("tuic"));
      out.insert("server".to_string(), json!(server));
      out.insert("server_port".to_string(), json!(port));
      out.insert("uuid".to_string(), json!(uuid));
      if !password.is_empty() {
        out.insert("password".to_string(), json!(password));
      }
      out.insert("congestion_control".to_string(), json!(cc));
      if let Some(tls) = build_tls_object(true, Some(sni), skip_cert, alpn, None, None, None) {
        out.insert("tls".to_string(), tls);
      }
      Some(make_node("tuic", name, server, port, Value::Object(out)))
    }
    "socks5" | "socks" => {
      let mut out = serde_json::Map::new();
      out.insert("type".to_string(), json!("socks"));
      out.insert("server".to_string(), json!(server));
      out.insert("server_port".to_string(), json!(port));
      out.insert("version".to_string(), json!("5"));
      if let Some(u) = obj.get("username").and_then(val_as_str) {
        out.insert("username".to_string(), json!(u));
      }
      if let Some(p) = obj.get("password").and_then(val_as_str) {
        out.insert("password".to_string(), json!(p));
      }
      Some(make_node("socks5", name, server, port, Value::Object(out)))
    }
    "http" => {
      let mut out = serde_json::Map::new();
      out.insert("type".to_string(), json!("http"));
      out.insert("server".to_string(), json!(server));
      out.insert("server_port".to_string(), json!(port));
      if let Some(u) = obj.get("username").and_then(val_as_str) {
        out.insert("username".to_string(), json!(u));
      }
      if let Some(p) = obj.get("password").and_then(val_as_str) {
        out.insert("password".to_string(), json!(p));
      }
      if obj.get("tls").and_then(val_as_bool).unwrap_or(false) {
        let sni = obj.get("sni").and_then(val_as_str);
        if let Some(tls) = build_tls_object(true, sni, skip_cert, alpn, None, None, None) {
          out.insert("tls".to_string(), tls);
        }
      }
      Some(make_node("http", name, server, port, Value::Object(out)))
    }
    _ => None,
  }
}

fn parse_query_map(url: &Url) -> std::collections::HashMap<String, String> {
  url
    .query_pairs()
    .map(|(k, v)| (k.to_ascii_lowercase(), v.to_string()))
    .collect()
}

fn parse_uri_line(raw_line: &str) -> Option<SubscriptionNode> {
  let line = raw_line.trim();
  if line.is_empty() || line.starts_with('#') {
    return None;
  }
  if let Some(rest) = line.strip_prefix("vmess://") {
    let decoded = decode_base64_flexible(rest)?;
    let v: Value = serde_json::from_str(&decoded).ok()?;
    let server = v
      .get("add")
      .and_then(val_as_str)?
      .trim_matches(['[', ']'])
      .to_string();
    if server.is_empty() {
      return None;
    }
    let port = v.get("port").and_then(val_as_u16).filter(|p| *p > 0)?;
    let uuid = v.get("id").and_then(val_as_str)?;
    let name = v
      .get("ps")
      .and_then(val_as_str)
      .unwrap_or_else(|| format!("{server}:{port}"));
    let alter_id = v.get("aid").and_then(val_as_u16).unwrap_or(0);
    let security = v
      .get("scy")
      .and_then(val_as_str)
      .map(|s| normalize_vmess_security(&s))
      .unwrap_or_else(|| "auto".to_string());
    let net = v.get("net").and_then(val_as_str);
    let host = v.get("host").and_then(val_as_str);
    let path = v.get("path").and_then(val_as_str);
    let tls_enabled = v.get("tls").and_then(val_as_bool).unwrap_or(false);
    let sni = v
      .get("sni")
      .and_then(val_as_str)
      .or_else(|| {
        host
          .as_deref()
          .and_then(|h| h.split(',').next())
          .map(str::trim)
          .filter(|s| !s.is_empty())
          .map(ToString::to_string)
      });
    let fp = v.get("fp").and_then(val_as_str);
    let alpn: Vec<String> = v
      .get("alpn")
      .and_then(val_as_str)
      .map(|s| {
        s.split(',')
          .map(str::trim)
          .filter(|a| !a.is_empty())
          .map(ToString::to_string)
          .collect()
      })
      .unwrap_or_default();
    let skip_cert = v
      .get("skip-cert-verify")
      .or_else(|| v.get("allowInsecure"))
      .or_else(|| v.get("insecure"))
      .and_then(val_as_bool)
      .unwrap_or(false);
    let mut out = serde_json::Map::new();
    out.insert("type".to_string(), json!("vmess"));
    out.insert("server".to_string(), json!(server));
    out.insert("server_port".to_string(), json!(port));
    out.insert("uuid".to_string(), json!(uuid));
    out.insert("security".to_string(), json!(security));
    out.insert("alter_id".to_string(), json!(alter_id));
    if let Some(tls) = build_tls_object(tls_enabled, sni, skip_cert, alpn, fp, None, None) {
      out.insert("tls".to_string(), tls);
    }
    if let Some(tr) = build_transport_object(net.as_deref(), path, host.clone(), None) {
      out.insert("transport".to_string(), tr);
    }
    return Some(make_node("vmess", name, server, port, Value::Object(out)));
  }

  if let Some(rest) = line.strip_prefix("ss://") {
    let (main_part, frag) = match rest.split_once('#') {
      Some((a, b)) => (a, Some(percent_decode(b))),
      None => (rest, None),
    };
    let (without_q, query_str) = main_part.split_once('?').unwrap_or((main_part, ""));
    let (creds, host_port) = if let Some((left, right)) = without_q.split_once('@') {
      let decoded = decode_base64_flexible(left).unwrap_or_else(|| percent_decode(left));
      (decoded, right.to_string())
    } else {
      let decoded = decode_base64_flexible(without_q)?;
      let (left, right) = decoded.rsplit_once('@')?;
      (left.to_string(), right.to_string())
    };
    let (method, password) = creds.split_once(':')?;
    let (server, port_str) = host_port.trim_end_matches('/').rsplit_once(':')?;
    let clean_server = server.trim_matches(['[', ']']).to_string();
    let port: u16 = port_str.parse().ok().filter(|p| *p > 0)?;
    let name = frag.unwrap_or_else(|| format!("{clean_server}:{port}"));
    let mut out = serde_json::Map::new();
    out.insert("type".to_string(), json!("shadowsocks"));
    out.insert("server".to_string(), json!(clean_server));
    out.insert("server_port".to_string(), json!(port));
    out.insert("method".to_string(), json!(method));
    out.insert("password".to_string(), json!(password));
    if !query_str.is_empty() {
      for pair in query_str.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
          if k.eq_ignore_ascii_case("plugin") {
            let decoded = percent_decode(v);
            let (raw_name, raw_opts) = decoded.split_once(';').unwrap_or((decoded.as_str(), ""));
            if let Some(plugin_name) = normalize_ss_plugin_name(raw_name) {
              out.insert("plugin".to_string(), json!(plugin_name));
              let opts_trim = raw_opts.trim();
              if !opts_trim.is_empty() {
                out.insert("plugin_opts".to_string(), json!(opts_trim));
              }
            }
            break;
          }
        }
      }
    }
    return Some(make_node("ss", name, clean_server, port, Value::Object(out)));
  }

  let parsed = Url::parse(line).ok()?;
  let scheme = parsed.scheme().to_ascii_lowercase();
  let server = parsed.host_str()?.trim_matches(['[', ']']).to_string();
  let port = parsed
    .port_or_known_default()
    .or_else(|| match scheme.as_str() {
      "anytls" | "trojan" | "hysteria2" | "hy2" | "tuic" => Some(443),
      _ => None,
    })?;
  let name = parsed
    .fragment()
    .map(percent_decode)
    .filter(|s| !s.is_empty())
    .unwrap_or_else(|| format!("{server}:{port}"));
  let q = parse_query_map(&parsed);
  let insecure = q
    .get("insecure")
    .or_else(|| q.get("allowinsecure"))
    .or_else(|| q.get("skip-cert-verify"))
    .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
  let sni = q
    .get("sni")
    .or_else(|| q.get("peer"))
    .or_else(|| q.get("servername"))
    .cloned()
    .filter(|s| !s.is_empty());
  let fp = q
    .get("fp")
    .or_else(|| q.get("fingerprint"))
    .or_else(|| q.get("client-fingerprint"))
    .cloned()
    .filter(|s| !s.is_empty());
  let alpn: Vec<String> = q
    .get("alpn")
    .map(|v| {
      v.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
    })
    .unwrap_or_default();

  match scheme.as_str() {
    "vless" => {
      let uuid = percent_decode(parsed.username());
      if uuid.is_empty() {
        return None;
      }
      let flow = q.get("flow").and_then(|s| normalize_vless_flow(s));
      let sec = q.get("security").map(|s| s.to_ascii_lowercase()).unwrap_or_default();
      let r_pk = q.get("pbk").cloned().filter(|s| !s.is_empty());
      let r_sid = q.get("sid").cloned().filter(|s| !s.is_empty());
      let tls_enabled = sec == "tls" || sec == "reality" || r_pk.is_some();
      let net = q.get("type").map(String::as_str);
      let tr = build_transport_object(
        net,
        q.get("path").cloned(),
        q.get("host").cloned(),
        q.get("servicename").cloned(),
      );
      let mut out = serde_json::Map::new();
      out.insert("type".to_string(), json!("vless"));
      out.insert("server".to_string(), json!(server));
      out.insert("server_port".to_string(), json!(port));
      out.insert("uuid".to_string(), json!(uuid));
      if let Some(fl) = flow {
        out.insert("flow".to_string(), json!(fl));
      }
      if let Some(tls) = build_tls_object(tls_enabled, sni, insecure, alpn, fp, r_pk, r_sid) {
        out.insert("tls".to_string(), tls);
      }
      if let Some(t) = tr {
        out.insert("transport".to_string(), t);
      }
      Some(make_node("vless", name, server, port, Value::Object(out)))
    }
    "trojan" => {
      let password = extract_uri_password(&parsed);
      if password.is_empty() {
        return None;
      }
      let net = q.get("type").map(String::as_str);
      let tr = build_transport_object(
        net,
        q.get("path").cloned(),
        q.get("host").cloned(),
        q.get("servicename").cloned(),
      );
      let mut out = serde_json::Map::new();
      out.insert("type".to_string(), json!("trojan"));
      out.insert("server".to_string(), json!(server));
      out.insert("server_port".to_string(), json!(port));
      out.insert("password".to_string(), json!(password));
      if let Some(tls) = build_tls_object(true, sni.or_else(|| Some(server.clone())), insecure, alpn, fp, None, None) {
        out.insert("tls".to_string(), tls);
      }
      if let Some(t) = tr {
        out.insert("transport".to_string(), t);
      }
      Some(make_node("trojan", name, server, port, Value::Object(out)))
    }
    "hysteria2" | "hy2" => {
      let password = extract_uri_password(&parsed);
      if password.is_empty() {
        return None;
      }
      let mut out = serde_json::Map::new();
      out.insert("type".to_string(), json!("hysteria2"));
      out.insert("server".to_string(), json!(server));
      out.insert("server_port".to_string(), json!(port));
      out.insert("password".to_string(), json!(password));
      if let Some(obfs_obj) = build_hy2_obfs(
        q.get("obfs").map(String::as_str),
        q.get("obfs-password").map(String::as_str),
      ) {
        out.insert("obfs".to_string(), obfs_obj);
      }
      if let Some(tls) = build_tls_object(true, sni.or_else(|| Some(server.clone())), insecure, alpn, None, None, None) {
        out.insert("tls".to_string(), tls);
      }
      Some(make_node("hysteria2", name, server, port, Value::Object(out)))
    }
    "tuic" => {
      let uuid = percent_decode(parsed.username());
      if uuid.is_empty() {
        return None;
      }
      let password = parsed.password().map(percent_decode).unwrap_or_default();
      let cc = q
        .get("congestion_control")
        .or_else(|| q.get("congestion-controller"))
        .map(|s| normalize_tuic_congestion_control(s))
        .unwrap_or("bbr");
      let mut out = serde_json::Map::new();
      out.insert("type".to_string(), json!("tuic"));
      out.insert("server".to_string(), json!(server));
      out.insert("server_port".to_string(), json!(port));
      out.insert("uuid".to_string(), json!(uuid));
      if !password.is_empty() {
        out.insert("password".to_string(), json!(password));
      }
      out.insert("congestion_control".to_string(), json!(cc));
      if let Some(tls) = build_tls_object(true, sni.or_else(|| Some(server.clone())), insecure, alpn, None, None, None) {
        out.insert("tls".to_string(), tls);
      }
      Some(make_node("tuic", name, server, port, Value::Object(out)))
    }
    "anytls" => {
      let password = extract_uri_password(&parsed);
      if password.is_empty() {
        return None;
      }
      let mut out = serde_json::Map::new();
      out.insert("type".to_string(), json!("anytls"));
      out.insert("server".to_string(), json!(server));
      out.insert("server_port".to_string(), json!(port));
      out.insert("password".to_string(), json!(password));
      if let Some(tls) =
        build_tls_object(true, sni.or_else(|| Some(server.clone())), insecure, alpn, fp, None, None)
      {
        out.insert("tls".to_string(), tls);
      }
      Some(make_node("anytls", name, server, port, Value::Object(out)))
    }
    "socks5" | "socks5h" | "socks" => {
      let mut out = serde_json::Map::new();
      out.insert("type".to_string(), json!("socks"));
      out.insert("server".to_string(), json!(server));
      out.insert("server_port".to_string(), json!(port));
      out.insert("version".to_string(), json!("5"));
      let u = percent_decode(parsed.username());
      if !u.is_empty() {
        out.insert("username".to_string(), json!(u));
      }
      if let Some(p) = parsed.password().map(percent_decode).filter(|s| !s.is_empty()) {
        out.insert("password".to_string(), json!(p));
      }
      Some(make_node("socks5", name, server, port, Value::Object(out)))
    }
    "http" | "https" => {
      let mut out = serde_json::Map::new();
      out.insert("type".to_string(), json!("http"));
      out.insert("server".to_string(), json!(server));
      out.insert("server_port".to_string(), json!(port));
      let u = percent_decode(parsed.username());
      if !u.is_empty() {
        out.insert("username".to_string(), json!(u));
      }
      if let Some(p) = parsed.password().map(percent_decode).filter(|s| !s.is_empty()) {
        out.insert("password".to_string(), json!(p));
      }
      if scheme == "https" {
        if let Some(tls) = build_tls_object(true, sni.or_else(|| Some(server.clone())), insecure, vec![], None, None, None) {
          out.insert("tls".to_string(), tls);
        }
      }
      Some(make_node("http", name, server, port, Value::Object(out)))
    }
    _ => None,
  }
}

fn is_subscription_info_placeholder_node(node: &SubscriptionNode) -> bool {
  let server_low = node.server.trim().to_ascii_lowercase();
  if matches!(server_low.as_str(), "127.0.0.1" | "0.0.0.0" | "localhost" | "::1") {
    return true;
  }
  let name = node.name.trim();
  const INFO_PATTERNS: [&str; 12] = [
    "剩余流量",
    "套餐到期",
    "距离下次重置",
    "过期时间",
    "官网地址",
    "最新官网",
    "更新订阅",
    "永久域名",
    "流量重置",
    "联系客服",
    "已用流量",
    "expire:",
  ];
  let name_low = name.to_ascii_lowercase();
  INFO_PATTERNS.iter().any(|p| name.contains(p) || name_low.contains(p))
}

fn push_unique_node(
  nodes: &mut Vec<SubscriptionNode>,
  seen_ids: &mut HashSet<String>,
  n: SubscriptionNode,
) {
  if is_subscription_info_placeholder_node(&n) {
    return;
  }
  if seen_ids.insert(n.id.clone()) {
    nodes.push(n);
  }
}

pub fn parse_subscription_content(raw: &str) -> Result<Vec<SubscriptionNode>, String> {
  let trimmed = raw.trim();
  if trimmed.is_empty() {
    return Err("订阅内容为空".to_string());
  }

  let mut nodes = Vec::new();
  let mut seen_ids = HashSet::new();

  if trimmed.starts_with('{') {
    if let Ok(json_val) = serde_json::from_str::<Value>(trimmed) {
      if let Some(outbounds) = json_val.get("outbounds").and_then(|v| v.as_array()) {
        for ob in outbounds {
          let Some(proto) = ob.get("type").and_then(val_as_str) else {
            continue;
          };
          let lower = proto.to_ascii_lowercase();
          if !matches!(
            lower.as_str(),
            "vmess"
              | "vless"
              | "shadowsocks"
              | "trojan"
              | "hysteria2"
              | "tuic"
              | "anytls"
              | "socks"
              | "http"
          ) {
            continue;
          }
          let Some(server) = ob.get("server").and_then(val_as_str) else {
            continue;
          };
          let Some(port) = ob.get("server_port").and_then(val_as_u16).filter(|p| *p > 0) else {
            continue;
          };
          let name = ob
            .get("tag")
            .and_then(val_as_str)
            .unwrap_or_else(|| format!("{server}:{port}"));
          let proto_label = if lower == "shadowsocks" { "ss" } else { lower.as_str() };
          let mut cleaned = match ob.clone() {
            Value::Object(map) => map,
            _ => continue,
          };
          sanitize_singbox_outbound(&mut cleaned);
          push_unique_node(
            &mut nodes,
            &mut seen_ids,
            make_node(proto_label, name, server, port, Value::Object(cleaned)),
          );
        }
        if !nodes.is_empty() {
          return Ok(nodes);
        }
      }
    }
  }

  if trimmed.contains("proxies:") {
    let parsed_yaml = serde_yaml::from_str::<Value>(trimmed).ok().or_else(|| {
      let mut section = String::new();
      let mut in_proxies = false;
      for line in trimmed.lines() {
        let stripped = line.trim_start();
        if !in_proxies {
          if stripped.starts_with("proxies:") && !line.starts_with([' ', '\t']) {
            in_proxies = true;
            section.push_str(line);
            section.push('\n');
          }
        } else if !line.is_empty() && !line.starts_with([' ', '\t', '#']) {
          break;
        } else {
          section.push_str(line);
          section.push('\n');
        }
      }
      if section.is_empty() {
        None
      } else {
        serde_yaml::from_str::<Value>(&section).ok()
      }
    });
    if let Some(yaml_val) = parsed_yaml {
      if let Some(proxies) = yaml_val.get("proxies").and_then(|v| v.as_array()) {
        for p in proxies {
          if let Some(node) = convert_clash_proxy_to_node(p) {
            push_unique_node(&mut nodes, &mut seen_ids, node);
          }
        }
        if !nodes.is_empty() {
          return Ok(nodes);
        }
      }
    }
  }

  let candidate_text = if trimmed.contains("://") {
    trimmed.to_string()
  } else {
    decode_base64_flexible(trimmed).unwrap_or_else(|| trimmed.to_string())
  };

  for line in candidate_text.lines() {
    if let Some(node) = parse_uri_line(line) {
      push_unique_node(&mut nodes, &mut seen_ids, node);
    }
  }

  if nodes.is_empty() {
    return Err("未能从订阅内容中解析出支持的节点（支持 Clash YAML / Base64 URI / sing-box JSON）".to_string());
  }
  Ok(nodes)
}

fn format_error_chain(err: &(dyn std::error::Error + 'static)) -> String {
  let mut parts = vec![err.to_string()];
  let mut cur = err.source();
  while let Some(src) = cur {
    let s = src.to_string();
    if !parts.last().is_some_and(|p| p == &s) {
      parts.push(s);
    }
    cur = src.source();
  }
  parts.join(": ")
}

async fn send_subscription_get(
  url: &str,
  accept_invalid_certs: bool,
  no_proxy: bool,
  user_agent: &str,
) -> Result<reqwest::Response, reqwest::Error> {
  let mut builder = if accept_invalid_certs {
    crate::platform::new_reqwest_client_builder_insecure_http1()
      .no_gzip()
      .no_deflate()
  } else {
    crate::platform::new_reqwest_client_builder()
  }
  .connect_timeout(Duration::from_secs(6))
  .timeout(Duration::from_secs(12))
  .user_agent(user_agent);
  if no_proxy {
    builder = builder.no_proxy();
  }
  let client = builder.build()?;
  let mut req = client
    .get(url)
    .header(reqwest::header::ACCEPT, "*/*");
  if accept_invalid_certs {
    req = req
      .header(reqwest::header::ACCEPT_ENCODING, "identity")
      .header(reqwest::header::CONNECTION, "close");
  }
  req.send().await
}

async fn fetch_via_reqwest(
  url: &str,
  accept_invalid_certs: bool,
  no_proxy: bool,
  user_agent: &str,
) -> Result<Vec<SubscriptionNode>, String> {
  let mut resp = send_subscription_get(url, accept_invalid_certs, no_proxy, user_agent)
    .await
    .map_err(|e| format!("拉取订阅失败: {}", format_error_chain(&e)))?;
  let status = resp.status();
  if !status.is_success() {
    let body_hint = resp.text().await.unwrap_or_default();
    let clean_hint = body_hint.trim();
    return Err(
      if !clean_hint.is_empty() && clean_hint.chars().count() <= 80 && !clean_hint.contains('<') {
        format!("订阅服务器返回异常状态 HTTP {} ({clean_hint})", status.as_u16())
      } else {
        format!("订阅服务器返回异常状态 HTTP {}", status.as_u16())
      },
    );
  }
  let mut buf: Vec<u8> = Vec::new();
  let mut read_err: Option<String> = None;
  loop {
    match resp.chunk().await {
      Ok(Some(chunk)) => {
        buf.extend_from_slice(&chunk);
        if buf.len() > 10 * 1024 * 1024 {
          return Err("订阅内容过大（超过 10MB）".to_string());
        }
      }
      Ok(None) => break,
      Err(e) => {
        read_err = Some(format!("读取订阅响应内容失败: {}", format_error_chain(&e)));
        break;
      }
    }
  }
  if buf.is_empty() {
    if let Some(err) = read_err {
      return Err(err);
    }
    return Err("订阅服务器返回空内容".to_string());
  }
  let body = String::from_utf8_lossy(&buf);
  let clean_body = body.strip_prefix('\u{feff}').unwrap_or(&body);
  match parse_subscription_content(clean_body) {
    Ok(nodes) => Ok(nodes),
    Err(parse_err) => Err(read_err.unwrap_or(parse_err)),
  }
}

#[cfg(desktop)]
async fn fetch_via_system_curl(url: &str, user_agent: &str) -> Result<Vec<SubscriptionNode>, String> {
  let target = url.to_string();
  let ua = user_agent.to_string();
  let out = tokio::task::spawn_blocking(move || {
    let mut cmd = std::process::Command::new("curl");
    cmd
      .args([
        "-sSLk",
        "--compressed",
        "--max-time",
        "25",
        "-A",
        &ua,
        "--",
        &target,
      ])
      .stdin(std::process::Stdio::null())
      .stdout(std::process::Stdio::piped())
      .stderr(std::process::Stdio::piped());
    #[cfg(windows)]
    {
      use std::os::windows::process::CommandExt;
      const CREATE_NO_WINDOW: u32 = 0x0800_0000;
      cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.output()
  })
  .await
  .map_err(|e| format!("curl 调用失败: {e}"))?
  .map_err(|e| format!("执行 curl 失败: {e}"))?;

  if !out.status.success() && out.stdout.is_empty() {
    let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
    return Err(if err.is_empty() {
      format!("curl 请求失败 ({})", out.status)
    } else {
      format!("curl 请求失败: {err}")
    });
  }
  let body = String::from_utf8_lossy(&out.stdout);
  let clean_body = body.strip_prefix('\u{feff}').unwrap_or(&body);
  parse_subscription_content(clean_body)
}

async fn race_subscription_fetch(
  url: &str,
  accept_invalid_certs: bool,
  user_agent: &str,
) -> Result<Vec<SubscriptionNode>, String> {
  let f_proxy = fetch_via_reqwest(url, accept_invalid_certs, false, user_agent);
  let f_direct = fetch_via_reqwest(url, accept_invalid_certs, true, user_agent);
  tokio::pin!(f_proxy);
  tokio::pin!(f_direct);
  tokio::select! {
    res_proxy = &mut f_proxy => match res_proxy {
      Ok(nodes) => Ok(nodes),
      Err(err) => match f_direct.await {
        Ok(nodes) => Ok(nodes),
        Err(_) => Err(err),
      },
    },
    res_direct = &mut f_direct => match res_direct {
      Ok(nodes) => Ok(nodes),
      Err(_) => match f_proxy.await {
        Ok(nodes) => Ok(nodes),
        Err(err) => Err(err),
      },
    },
  }
}

pub async fn fetch_subscription_nodes(source: &str) -> Result<Vec<SubscriptionNode>, String> {
  let trimmed = source.trim();
  if trimmed.is_empty() {
    return Err("请输入订阅链接或节点分享内容".to_string());
  }
  if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
    return tokio::time::timeout(Duration::from_secs(45), async {
      let mut first_err: Option<String> = None;
      for ua in SUBSCRIPTION_USER_AGENTS {
        match tokio::time::timeout(
          Duration::from_secs(5),
          race_subscription_fetch(trimmed, false, ua),
        )
        .await
        {
          Ok(Ok(nodes)) => return Ok(nodes),
          Ok(Err(err)) => {
            if first_err.is_none() {
              first_err = Some(err);
            }
          }
          Err(_) => {
            if first_err.is_none() {
              first_err = Some("拉取订阅超时".to_string());
            }
          }
        }
      }
      let fallback_uas = [
        "clash.meta/1.19.15",
        "Shadowrocket/2650 CFNetwork/3826.500.131 Darwin/24.5.0",
      ];
      for ua in fallback_uas {
        if let Ok(Ok(nodes)) = tokio::time::timeout(
          Duration::from_secs(5),
          race_subscription_fetch(trimmed, true, ua),
        )
        .await
        {
          return Ok(nodes);
        }
      }
      #[cfg(desktop)]
      {
        for ua in fallback_uas {
          if let Ok(Ok(nodes)) = tokio::time::timeout(
            Duration::from_secs(6),
            fetch_via_system_curl(trimmed, ua),
          )
          .await
          {
            return Ok(nodes);
          }
        }
      }
      Err(first_err.unwrap_or_else(|| "拉取订阅失败".to_string()))
    })
    .await
    .unwrap_or_else(|_| Err("拉取订阅超时，请检查网络连接或代理设置".to_string()));
  }
  parse_subscription_content(trimmed)
}

#[cfg(any(desktop, test))]
fn is_virtual_tun_iface(name: &str) -> bool {
  let low = name.trim().to_ascii_lowercase();
  if low.is_empty() {
    return true;
  }
  const PREFIXES: &[&str] = &[
    "utun",
    "tun",
    "tap",
    "ppp",
    "ipsec",
    "feth",
    "bridge",
    "gif",
    "stf",
    "wg",
    "tailscale",
    "zt",
    "lo",
  ];
  if PREFIXES.iter().any(|p| low.starts_with(p)) {
    return true;
  }
  const KEYWORDS: &[&str] = &[
    "wintun",
    "clash",
    "mihomo",
    "sing-box",
    "shadowrocket",
    "wireguard",
    "tailscale",
    "zerotier",
    "vpn",
    "nekoray",
    "v2ray",
    "tap-windows",
    "meta",
    "verge",
    "flclash",
    "virtual",
    "loopback",
  ];
  KEYWORDS.iter().any(|k| low.contains(k))
}

#[cfg(any(all(desktop, target_os = "macos"), test))]
pub fn parse_macos_bypass_interface(netstat_output: &str) -> Option<String> {
  let mut default_routes: Vec<(&str, &str)> = Vec::new();
  let mut has_split_tun_route = false;
  for line in netstat_output.lines() {
    let columns: Vec<&str> = line.split_whitespace().collect();
    let [destination, gateway, flags, iface, ..] = columns.as_slice() else {
      continue;
    };
    if !flags.contains('U') || flags.contains(['R', 'B']) {
      continue;
    }
    if *destination == "default" {
      default_routes.push((*gateway, *iface));
    } else if is_virtual_tun_iface(iface) {
      if destination.starts_with("198.18.") || destination.starts_with("198.18/") {
        has_split_tun_route = true;
      } else if let Some((network, prefix)) = destination.split_once('/') {
        if let Some(first_octet) = network.split('.').next() {
          has_split_tun_route |= matches!(
            (first_octet, prefix),
            ("0" | "128", "1")
              | ("0" | "64" | "128" | "192", "2")
              | ("1", "8")
              | ("2", "7")
              | ("4", "6")
              | ("8", "5")
              | ("16", "4")
              | ("32", "3")
          );
        }
      }
    }
  }
  let (_, primary_if) = *default_routes.first()?;
  if !has_split_tun_route && !is_virtual_tun_iface(primary_if) {
    return None;
  }
  for (gw, iface) in default_routes {
    if is_virtual_tun_iface(iface) {
      continue;
    }
    if let Ok(ip) = gw.split('%').next().unwrap_or(gw).parse::<std::net::IpAddr>() {
      if !ip.is_unspecified() {
        return Some(iface.to_string());
      }
    }
  }
  None
}

#[cfg(any(all(desktop, target_os = "windows"), test))]
pub fn parse_windows_bypass_interface(json_output: &str) -> Option<String> {
  let trimmed = json_output.trim();
  if trimmed.is_empty() {
    return None;
  }
  let val: Value = serde_json::from_str(trimmed).ok()?;
  let items: Vec<&Value> = match &val {
    Value::Array(arr) => arr.iter().collect(),
    Value::Object(_) => vec![&val],
    _ => return None,
  };
  let is_virtual_item = |item: &Value| -> bool {
    let name = item.get("Name").and_then(|v| v.as_str()).unwrap_or("");
    let desc = item.get("Desc").and_then(|v| v.as_str()).unwrap_or("");
    let is_virt = item.get("Virtual").and_then(|v| v.as_bool()).unwrap_or(false);
    is_virt || is_virtual_tun_iface(name) || is_virtual_tun_iface(desc)
  };
  let first = *items.first()?;
  let has_prefix_info = items
    .iter()
    .any(|item| item.get("Prefix").and_then(|v| v.as_str()).is_some_and(|s| !s.trim().is_empty()));
  let has_tun_takeover = if has_prefix_info {
    items.iter().any(|item| {
      let prefix = item.get("Prefix").and_then(|v| v.as_str()).map(str::trim).unwrap_or("");
      is_virtual_item(item) && matches!(prefix, "" | "0.0.0.0/0" | "0.0.0.0/1" | "128.0.0.0/1")
    })
  } else {
    is_virtual_item(first)
  };
  if !has_tun_takeover {
    return None;
  }
  for item in items {
    if is_virtual_item(item) {
      continue;
    }
    let prefix = item.get("Prefix").and_then(|v| v.as_str()).map(str::trim).unwrap_or("");
    if !prefix.is_empty() && prefix != "0.0.0.0/0" {
      continue;
    }
    let name = item.get("Name").and_then(|v| v.as_str()).map(str::trim).unwrap_or("");
    let gw = item.get("Gw").and_then(|v| v.as_str()).map(str::trim).unwrap_or("");
    if name.is_empty() {
      continue;
    }
    if let Ok(ip) = gw.split('%').next().unwrap_or(gw).parse::<std::net::IpAddr>() {
      if !ip.is_unspecified() {
        return Some(name.to_string());
      }
    }
  }
  None
}

#[cfg(any(desktop, mobile, test))]
pub(crate) fn has_ipv4_route() -> bool {
  std::net::UdpSocket::bind("0.0.0.0:0")
    .and_then(|sock| {
      sock
        .connect("223.5.5.5:53")
        .or_else(|_| sock.connect("1.1.1.1:53"))
    })
    .is_ok()
}

#[cfg(any(desktop, mobile, test))]
fn resolve_domain_strategy(enable_ipv6: bool, ipv4_route: bool) -> &'static str {
  if !ipv4_route {
    "ipv6_only"
  } else if enable_ipv6 {
    "prefer_ipv4"
  } else {
    "ipv4_only"
  }
}

#[cfg(any(desktop, mobile, test))]
fn build_dns_block_with_mode(
  detour: &str,
  enable_ipv6: bool,
  ipv4_route: bool,
  allow_local: bool,
) -> Value {
  let strategy = resolve_domain_strategy(enable_ipv6, ipv4_route);
  if ipv4_route {
    if detour == "direct" && allow_local {
      return json!({
        "servers": [
          {
            "type": "local",
            "tag": "direct_dns",
            "detour": "direct"
          }
        ],
        "final": "direct_dns",
        "strategy": strategy
      });
    }
    return json!({
      "servers": [
        {
          "type": "udp",
          "tag": "direct_dns",
          "server": "223.5.5.5",
          "detour": detour
        }
      ],
      "final": "direct_dns",
      "strategy": strategy
    });
  }
  json!({
    "servers": [
      {
        "type": "udp",
        "tag": "direct_dns_v6",
        "server": "2400:3200::1",
        "detour": detour
      }
    ],
    "final": "direct_dns_v6",
    "strategy": strategy
  })
}

#[cfg(any(desktop, mobile, test))]
fn build_dns_block(detour: &str, enable_ipv6: bool, ipv4_route: bool) -> Value {
  build_dns_block_with_mode(detour, enable_ipv6, ipv4_route, !cfg!(mobile))
}

#[cfg(any(desktop, mobile, test))]
fn build_bypass_dns_block(enable_ipv6: bool, ipv4_route: bool) -> Value {
  build_dns_block("direct_bypass", enable_ipv6, ipv4_route)
}

#[cfg(any(desktop, mobile, test))]
fn build_direct_dns_block(enable_ipv6: bool, ipv4_route: bool) -> Value {
  build_dns_block("direct", enable_ipv6, ipv4_route)
}

#[derive(Debug, Clone)]
#[cfg_attr(not(desktop), allow(dead_code))]
pub struct RelayOutboundSpec {
  pub outbound: Value,
  pub bypass_tun: bool,
  pub label: String,
}

#[derive(Debug, Clone)]
#[cfg_attr(not(desktop), allow(dead_code))]
pub struct ChainedAccountSpec {
  pub account_uuid: String,
  pub landing_url: String,
  pub relay_override: Option<RelayOutboundSpec>,
}

pub fn parse_manual_relay_outbound(raw: &str, tag: &str) -> Result<(Value, String), String> {
  let trimmed = raw.trim();
  if trimmed.is_empty() {
    return Err("前置线路代理地址不能为空".to_string());
  }
  if let Some(node) = parse_uri_line(trimmed) {
    let mut ob = match node.outbound {
      Value::Object(map) => map,
      _ => return Err("前置线路节点配置无效".to_string()),
    };
    sanitize_singbox_outbound(&mut ob);
    ob.insert("tag".to_string(), json!(tag));
    return Ok((Value::Object(ob), node.name));
  }
  let ob = build_manual_proxy_outbound(trimmed, tag, None, None)?;
  Ok((ob, trimmed.to_string()))
}

pub fn normalize_manual_relay_input(raw: &str) -> Result<String, String> {
  let trimmed = raw.trim();
  if trimmed.is_empty() {
    return Err("前置线路代理地址不能为空".to_string());
  }
  if parse_uri_line(trimmed).is_some() {
    return Ok(trimmed.to_string());
  }
  let parsed = crate::platform::parse_account_proxy(trimmed)?
    .ok_or_else(|| "前置线路代理地址无效".to_string())?;
  Ok(crate::platform::format_account_proxy(&parsed))
}

pub fn build_manual_proxy_outbound(
  raw_url: &str,
  tag: &str,
  detour: Option<&str>,
  bind_interface: Option<&str>,
) -> Result<Value, String> {
  let parsed = crate::platform::parse_account_proxy(raw_url)?
    .ok_or_else(|| "代理地址不能为空".to_string())?;
  let server = parsed
    .host_str()
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .ok_or_else(|| "代理地址缺少主机名".to_string())?
    .trim_matches(['[', ']'])
    .to_string();
  let port = parsed
    .port_or_known_default()
    .ok_or_else(|| "代理地址缺少端口".to_string())?;

  let mut out = serde_json::Map::new();
  out.insert("tag".to_string(), json!(tag));
  out.insert("server".to_string(), json!(server));
  out.insert("server_port".to_string(), json!(port));

  match parsed.scheme().to_ascii_lowercase().as_str() {
    "http" => {
      out.insert("type".to_string(), json!("http"));
    }
    "https" => {
      out.insert("type".to_string(), json!("http"));
      out.insert("tls".to_string(), json!({ "enabled": true }));
    }
    "socks" | "socks5" | "socks5h" => {
      out.insert("type".to_string(), json!("socks"));
      out.insert("version".to_string(), json!("5"));
    }
    other => return Err(format!("不支持的链式代理协议: {other}")),
  }

  let user = percent_decode(parsed.username());
  if !user.is_empty() {
    out.insert("username".to_string(), json!(user));
  }
  if let Some(pass_raw) = parsed.password() {
    let pass = percent_decode(pass_raw);
    if !pass.is_empty() {
      out.insert("password".to_string(), json!(pass));
    }
  }

  if let Some(d) = detour.map(str::trim).filter(|s| !s.is_empty()) {
    out.insert("detour".to_string(), json!(d));
  } else if let Some(iface) = bind_interface.map(str::trim).filter(|s| !s.is_empty()) {
    out.insert("bind_interface".to_string(), json!(iface));
  }

  Ok(Value::Object(out))
}

pub fn resolve_relay_outbound(
  relay: &crate::storage::RelayProxyConfig,
  pools: &[ProxyPool],
) -> Option<RelayOutboundSpec> {
  if !relay.enabled {
    return None;
  }
  if let Some(pid) = relay.pool_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
    let pool = pools.iter().find(|p| p.id == pid)?;
    let bypass = relay.bypass_tun && pool.bypass_tun;
    let pref = relay.node_id.as_deref().map(str::trim).filter(|s| !s.is_empty());

    if let Some(pref_id) = pref {
      if let Some(node) = pool.subscription_nodes.iter().find(|n| n.enabled && n.id == pref_id) {
        return Some(RelayOutboundSpec {
          outbound: node.outbound.clone(),
          bypass_tun: bypass,
          label: format!("{} / {}", pool.name, node.name),
        });
      }
      if let Some(manual_raw) = pref_id.strip_prefix("manual:") {
        if let Ok((ob, _)) = parse_manual_relay_outbound(manual_raw, "out_relay") {
          return Some(RelayOutboundSpec {
            outbound: ob,
            bypass_tun: bypass,
            label: format!("{} / {}", pool.name, manual_raw),
          });
        }
      }
    }

    if let Some(node) = pool.subscription_nodes.iter().find(|n| n.enabled) {
      return Some(RelayOutboundSpec {
        outbound: node.outbound.clone(),
        bypass_tun: bypass,
        label: format!("{} / {}", pool.name, node.name),
      });
    }
    if let Some(first_proxy) = pool.proxies.first() {
      if let Ok((ob, label)) = parse_manual_relay_outbound(first_proxy, "out_relay") {
        return Some(RelayOutboundSpec {
          outbound: ob,
          bypass_tun: bypass,
          label: format!("{} / {}", pool.name, label),
        });
      }
    }
    return None;
  }

  let manual = relay
    .manual_url
    .as_deref()
    .map(str::trim)
    .filter(|s| !s.is_empty())?;
  let (ob, label) = parse_manual_relay_outbound(manual, "out_relay").ok()?;
  Some(RelayOutboundSpec {
    outbound: ob,
    bypass_tun: relay.bypass_tun,
    label,
  })
}

#[cfg(any(desktop, test))]
#[allow(dead_code)]
pub fn build_singbox_config(
  entries: &[(u16, &SubscriptionNode, bool)],
  bypass_iface: Option<&str>,
) -> Value {
  build_singbox_config_full(entries, None, None, &[], bypass_iface, false)
}

#[cfg(any(desktop, mobile, test))]
fn apply_outbound_domain_resolver(
  ob: &mut serde_json::Map<String, Value>,
  dns_tag: &str,
  strategy: &str,
) {
  ob.remove("domain_strategy");
  ob.entry("domain_resolver".to_string())
    .or_insert_with(|| json!({ "server": dns_tag, "strategy": strategy }));
}

#[cfg(any(desktop, mobile, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SingboxBypassTarget<'a> {
  Interface(&'a str),
  ProtectPath(&'a str),
}

#[cfg(any(desktop, mobile, test))]
fn apply_bypass_target_to_outbound(
  ob: &mut serde_json::Map<String, Value>,
  target: SingboxBypassTarget<'_>,
) {
  match target {
    SingboxBypassTarget::Interface(iface) => {
      ob.insert("bind_interface".to_string(), json!(iface));
    }
    SingboxBypassTarget::ProtectPath(path) => {
      ob.insert("protect_path".to_string(), json!(path));
    }
  }
}

#[cfg(any(desktop, mobile, test))]
pub fn build_singbox_config_full(
  entries: &[(u16, &SubscriptionNode, bool)],
  relay: Option<&RelayOutboundSpec>,
  relay_port: Option<u16>,
  chained: &[(u16, &ChainedAccountSpec)],
  bypass_iface: Option<&str>,
  enable_ipv6: bool,
) -> Value {
  build_singbox_config_with_bypass(
    entries,
    relay,
    relay_port,
    chained,
    bypass_iface.map(SingboxBypassTarget::Interface),
    enable_ipv6,
  )
}

#[cfg(any(desktop, mobile, test))]
pub fn build_singbox_config_with_bypass(
  entries: &[(u16, &SubscriptionNode, bool)],
  relay: Option<&RelayOutboundSpec>,
  relay_port: Option<u16>,
  chained: &[(u16, &ChainedAccountSpec)],
  bypass_target: Option<SingboxBypassTarget<'_>>,
  enable_ipv6: bool,
) -> Value {
  let ipv4_route = has_ipv4_route();
  let domain_strategy = resolve_domain_strategy(enable_ipv6, ipv4_route);
  let dns_tag = if ipv4_route { "direct_dns" } else { "direct_dns_v6" };
  let mut inbounds = Vec::with_capacity(entries.len() + chained.len() + 1);
  let mut outbounds = Vec::with_capacity(entries.len() + chained.len() + 3);
  let mut rules = Vec::with_capacity(entries.len() + chained.len() + 1);
  let mut any_bypass = false;

  for (idx, (port, node, bypass_tun)) in entries.iter().enumerate() {
    let in_tag = format!("in_{idx}");
    let out_tag = format!("out_{idx}");
    inbounds.push(json!({
      "type": "mixed",
      "tag": in_tag,
      "listen": "127.0.0.1",
      "listen_port": port,
    }));
    let mut ob = match node.outbound.clone() {
      Value::Object(map) => map,
      _ => serde_json::Map::new(),
    };
    sanitize_singbox_outbound(&mut ob);
    ob.insert("tag".to_string(), json!(out_tag));
    apply_outbound_domain_resolver(&mut ob, dns_tag, domain_strategy);
    if *bypass_tun {
      if let Some(target) = bypass_target {
        apply_bypass_target_to_outbound(&mut ob, target);
        any_bypass = true;
      }
    }
    outbounds.push(Value::Object(ob));
    rules.push(json!({
      "inbound": [in_tag],
      "outbound": out_tag,
    }));
  }

  if let Some(relay_spec) = relay {
    let mut ob = match relay_spec.outbound.clone() {
      Value::Object(map) => map,
      _ => serde_json::Map::new(),
    };
    sanitize_singbox_outbound(&mut ob);
    ob.insert("tag".to_string(), json!("out_relay"));
    apply_outbound_domain_resolver(&mut ob, dns_tag, domain_strategy);
    if relay_spec.bypass_tun {
      if let Some(target) = bypass_target {
        apply_bypass_target_to_outbound(&mut ob, target);
        any_bypass = true;
      }
    }
    outbounds.push(Value::Object(ob));

    if let Some(rp) = relay_port {
      inbounds.push(json!({
        "type": "mixed",
        "tag": "in_relay",
        "listen": "127.0.0.1",
        "listen_port": rp,
      }));
      rules.push(json!({
        "inbound": ["in_relay"],
        "outbound": "out_relay",
      }));
    }
  }

  for (idx, (port, spec)) in chained.iter().enumerate() {
    let detour_tag = if let Some(ref override_spec) = spec.relay_override {
      let relay_tag = format!("out_relay_chain_{idx}");
      let mut r_ob = match override_spec.outbound.clone() {
        Value::Object(map) => map,
        _ => serde_json::Map::new(),
      };
      sanitize_singbox_outbound(&mut r_ob);
      r_ob.insert("tag".to_string(), json!(relay_tag));
      apply_outbound_domain_resolver(&mut r_ob, dns_tag, domain_strategy);
      if override_spec.bypass_tun {
        if let Some(target) = bypass_target {
          apply_bypass_target_to_outbound(&mut r_ob, target);
          any_bypass = true;
        }
      }
      outbounds.push(Value::Object(r_ob));
      relay_tag
    } else if relay.is_some() {
      "out_relay".to_string()
    } else {
      continue;
    };
    let in_tag = format!("in_chain_{idx}");
    let out_tag = format!("out_chain_{idx}");
    if let Ok(mut ob_val) =
      build_manual_proxy_outbound(&spec.landing_url, &out_tag, Some(&detour_tag), None)
    {
      if let Some(map) = ob_val.as_object_mut() {
        apply_outbound_domain_resolver(map, dns_tag, domain_strategy);
      }
      inbounds.push(json!({
        "type": "mixed",
        "tag": in_tag,
        "listen": "127.0.0.1",
        "listen_port": port,
      }));
      outbounds.push(ob_val);
      rules.push(json!({
        "inbound": [in_tag],
        "outbound": out_tag,
      }));
    }
  }

  let default_resolver = json!({ "server": dns_tag, "strategy": domain_strategy });
  outbounds.push(json!({
    "type": "direct",
    "tag": "direct",
    "domain_resolver": default_resolver,
  }));
  if any_bypass {
    if let Some(target) = bypass_target {
      let mut bypass_direct = serde_json::Map::new();
      bypass_direct.insert("type".to_string(), json!("direct"));
      bypass_direct.insert("tag".to_string(), json!("direct_bypass"));
      apply_bypass_target_to_outbound(&mut bypass_direct, target);
      bypass_direct.insert("domain_resolver".to_string(), default_resolver.clone());
      outbounds.push(Value::Object(bypass_direct));
    }
  }

  let mut root = json!({
    "log": { "level": "error" },
    "inbounds": inbounds,
    "outbounds": outbounds,
    "route": {
      "default_domain_resolver": default_resolver,
      "rules": rules,
      "final": "direct",
    }
  });
  if let Some(obj) = root.as_object_mut() {
    if any_bypass && bypass_target.is_some() {
      obj.insert("dns".to_string(), build_bypass_dns_block(enable_ipv6, ipv4_route));
    } else {
      obj.insert("dns".to_string(), build_direct_dns_block(enable_ipv6, ipv4_route));
    }
  }
  root
}

#[cfg(any(desktop, test))]
pub fn build_singbox_test_config(
  nodes: &[&SubscriptionNode],
  clash_api_port: u16,
  bypass_iface: Option<&str>,
  enable_ipv6: bool,
) -> Value {
  let ipv4_route = has_ipv4_route();
  let domain_strategy = resolve_domain_strategy(enable_ipv6, ipv4_route);
  let dns_tag = if ipv4_route { "direct_dns" } else { "direct_dns_v6" };
  let default_resolver = json!({ "server": dns_tag, "strategy": domain_strategy });
  let mut outbounds = Vec::with_capacity(nodes.len() + 2);
  for (idx, node) in nodes.iter().enumerate() {
    let out_tag = format!("out_{idx}");
    let mut ob = match node.outbound.clone() {
      Value::Object(map) => map,
      _ => serde_json::Map::new(),
    };
    sanitize_singbox_outbound(&mut ob);
    ob.insert("tag".to_string(), json!(out_tag));
    apply_outbound_domain_resolver(&mut ob, dns_tag, domain_strategy);
    if let Some(iface) = bypass_iface {
      ob.insert("bind_interface".to_string(), json!(iface));
    }
    outbounds.push(Value::Object(ob));
  }
  outbounds.push(json!({
    "type": "direct",
    "tag": "direct",
    "domain_resolver": default_resolver,
  }));
  if let Some(iface) = bypass_iface {
    outbounds.push(json!({
      "type": "direct",
      "tag": "direct_bypass",
      "bind_interface": iface,
      "domain_resolver": default_resolver,
    }));
  }

  let route = match bypass_iface {
    Some(iface) => json!({
      "default_interface": iface,
      "default_domain_resolver": default_resolver,
      "final": "direct",
    }),
    None => json!({
      "default_domain_resolver": default_resolver,
      "final": "direct",
    }),
  };

  let mut root = json!({
    "log": { "level": "error" },
    "inbounds": [],
    "outbounds": outbounds,
    "route": route,
    "experimental": {
      "clash_api": {
        "external_controller": format!("127.0.0.1:{clash_api_port}"),
      }
    }
  });
  if let Some(obj) = root.as_object_mut() {
    if bypass_iface.is_some() {
      obj.insert("dns".to_string(), build_bypass_dns_block(enable_ipv6, ipv4_route));
    } else {
      obj.insert("dns".to_string(), build_direct_dns_block(enable_ipv6, ipv4_route));
    }
  }
  root
}

pub fn parse_manual_singbox_node(raw_line: &str) -> Option<SubscriptionNode> {
  let trimmed = raw_line.trim();
  let low = trimmed.to_ascii_lowercase();
  if low.starts_with("http://")
    || low.starts_with("https://")
    || low.starts_with("socks://")
    || low.starts_with("socks5://")
    || low.starts_with("socks5h://")
  {
    return None;
  }
  let mut node = parse_uri_line(trimmed)?;
  node.id = format!("manual:{trimmed}");
  node.enabled = true;
  Some(node)
}

pub fn collect_active_pool_nodes_for_accounts<'a>(
  pool: &'a ProxyPool,
  accounts: &[crate::storage::AccountRecord],
) -> Vec<&'a SubscriptionNode> {
  #[cfg(desktop)]
  const MAX_ACTIVE_NODES_PER_POOL: usize = 160;
  #[cfg(not(desktop))]
  const MAX_ACTIVE_NODES_PER_POOL: usize = 24;

  let pinned_ids: std::collections::HashSet<&str> = accounts
    .iter()
    .filter(|a| a.proxy_pool_id.as_deref() == Some(pool.id.as_str()))
    .filter_map(|a| a.proxy_pool_node_id.as_deref())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .collect();

  let mut selected: Vec<&'a SubscriptionNode> = Vec::new();
  for node in &pool.subscription_nodes {
    if node.enabled && pinned_ids.contains(node.id.as_str()) {
      selected.push(node);
    }
  }
  for node in &pool.subscription_nodes {
    if selected.len() >= MAX_ACTIVE_NODES_PER_POOL {
      break;
    }
    if node.enabled && !pinned_ids.contains(node.id.as_str()) {
      selected.push(node);
    }
  }
  selected
}

pub fn collect_active_pool_nodes_owned(
  pool: &ProxyPool,
  accounts: &[crate::storage::AccountRecord],
) -> Vec<SubscriptionNode> {
  #[cfg(desktop)]
  const MAX_ACTIVE_NODES_PER_POOL: usize = 160;
  #[cfg(not(desktop))]
  const MAX_ACTIVE_NODES_PER_POOL: usize = 24;

  let pinned_ids: std::collections::HashSet<&str> = accounts
    .iter()
    .filter(|a| a.proxy_pool_id.as_deref() == Some(pool.id.as_str()))
    .filter_map(|a| a.proxy_pool_node_id.as_deref())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .collect();

  let manual_nodes: Vec<SubscriptionNode> = pool
    .proxies
    .iter()
    .filter_map(|p| parse_manual_singbox_node(p))
    .collect();

  let mut selected: Vec<SubscriptionNode> = Vec::new();
  for node in &manual_nodes {
    if pinned_ids.contains(node.id.as_str()) {
      selected.push(node.clone());
    }
  }
  for node in &pool.subscription_nodes {
    if node.enabled && pinned_ids.contains(node.id.as_str()) {
      selected.push(node.clone());
    }
  }
  for node in manual_nodes {
    if selected.len() >= MAX_ACTIVE_NODES_PER_POOL {
      break;
    }
    if !pinned_ids.contains(node.id.as_str()) {
      selected.push(node);
    }
  }
  for node in &pool.subscription_nodes {
    if selected.len() >= MAX_ACTIVE_NODES_PER_POOL {
      break;
    }
    if node.enabled && !pinned_ids.contains(node.id.as_str()) {
      selected.push(node.clone());
    }
  }
  selected
}

pub(crate) fn apply_probe_route_info(
  mut result: crate::platform::ProxyTestResult,
  route_tag: &str,
  exit_info: Option<(String, Option<String>)>,
) -> crate::platform::ProxyTestResult {
  result.route_label = Some(route_tag.to_string());
  if let Some((ip, loc)) = exit_info {
    let loc_part = loc
      .as_ref()
      .map(|l| format!(" ({l})"))
      .unwrap_or_default();
    result.exit_ip = Some(ip.clone());
    result.exit_location = loc;
    result.message = format!("{route_tag} · {} · 出口 IP {ip}{loc_part}", result.message);
  } else if result.ok {
    result.message = format!("{route_tag} · {} · 出口 IP 获取超时", result.message);
  } else {
    result.message = format!("{route_tag} · {}", result.message);
  }
  result
}

#[derive(Debug, Clone)]
pub struct PoolLocalNode {
  pub node_id: String,
  pub name: String,
  pub url: Url,
}

#[cfg(desktop)]
mod desktop_runtime {
  use super::*;
  use std::collections::HashMap;
  use std::path::PathBuf;
  use std::process::{Child, Command, Stdio};
  use std::sync::atomic::{AtomicU64, Ordering};
  use std::sync::{Mutex, OnceLock};
  use tauri::{AppHandle, Manager};

  struct ManagedChild {
    config_hash: String,
    config_path: PathBuf,
    bin_path: PathBuf,
    ports: Vec<u16>,
    child: Child,
  }

  static SYNC_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
  static CONFIG_SEQ: AtomicU64 = AtomicU64::new(1);
  static SHUTDOWN_REQUESTED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
  static ACTIVE_BYPASS_REQUIRED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
  static LAST_ROUTE_SYNC_FAIL_MS: AtomicU64 = AtomicU64::new(0);
  static LAST_ROUTE_FINGERPRINT: OnceLock<
    Mutex<Option<(Option<std::net::IpAddr>, Option<std::net::IpAddr>, Option<std::net::IpAddr>)>>,
  > = OnceLock::new();
  static WATCHDOG_STARTED: OnceLock<()> = OnceLock::new();
  static CHILD_STATE: OnceLock<Mutex<Option<ManagedChild>>> = OnceLock::new();
  static POOL_LOCAL_URLS: OnceLock<std::sync::RwLock<HashMap<String, Vec<PoolLocalNode>>>> =
    OnceLock::new();
  static POOL_SKIPPED_NODES: OnceLock<std::sync::RwLock<HashMap<(String, String), String>>> =
    OnceLock::new();
  static CHAINED_ACCOUNT_URLS: OnceLock<std::sync::RwLock<HashMap<String, Url>>> =
    OnceLock::new();
  static RELAY_LOCAL_URL: OnceLock<std::sync::RwLock<Option<Url>>> = OnceLock::new();
  static RUNTIME_STDERR_LINES: OnceLock<Mutex<std::collections::VecDeque<(std::time::Instant, String)>>> =
    OnceLock::new();

  fn sanitize_singbox_stderr_line(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
      return None;
    }
    let cleaned = trimmed
      .strip_prefix("ERROR[")
      .or_else(|| trimmed.strip_prefix("WARN["))
      .or_else(|| trimmed.strip_prefix("FATAL["))
      .and_then(|rest| rest.split_once(']').map(|(_, after)| after.trim()))
      .unwrap_or(trimmed);
    if cleaned.is_empty() {
      return None;
    }
    Some(cleaned.chars().take(160).collect())
  }

  fn spawn_stderr_drainer(
    child: &mut Child,
    capture_ring: bool,
  ) -> Option<(Option<std::sync::Arc<Mutex<Vec<String>>>>, std::thread::JoinHandle<()>)> {
    let stderr = child.stderr.take()?;
    let local_buf = if capture_ring {
      None
    } else {
      Some(std::sync::Arc::new(Mutex::new(Vec::<String>::new())))
    };
    let local_buf_clone = local_buf.clone();
    let handle = std::thread::spawn(move || {
      use std::io::{BufRead, BufReader};
      let reader = BufReader::new(stderr);
      for line in reader.lines().map_while(Result::ok) {
        let Some(cleaned) = sanitize_singbox_stderr_line(&line) else {
          continue;
        };
        if capture_ring {
          let ring = RUNTIME_STDERR_LINES.get_or_init(|| Mutex::new(std::collections::VecDeque::new()));
          if let Ok(mut guard) = ring.lock() {
            while guard.len() >= 16 {
              guard.pop_front();
            }
            guard.push_back((std::time::Instant::now(), cleaned));
          }
        } else if let Some(ref buf) = local_buf_clone {
          if let Ok(mut guard) = buf.lock() {
            if guard.len() >= 16 {
              guard.remove(0);
            }
            guard.push(cleaned);
          }
        }
      }
    });
    Some((local_buf, handle))
  }

  pub fn recent_runtime_stderr_hint() -> Option<String> {
    let ring = RUNTIME_STDERR_LINES.get()?;
    let guard = ring.lock().ok()?;
    let now = std::time::Instant::now();
    guard
      .iter()
      .rev()
      .find(|(ts, _)| now.duration_since(*ts) <= Duration::from_secs(12))
      .map(|(_, line)| line.clone())
  }

  pub fn is_runtime_alive() -> bool {
    let Some(lock) = CHILD_STATE.get() else {
      return false;
    };
    let Ok(mut guard) = lock.lock() else {
      return false;
    };
    let Some(ref mut managed) = *guard else {
      return false;
    };
    matches!(managed.child.try_wait(), Ok(None))
  }

  pub fn is_managed_local_port(port: u16) -> bool {
    if port == 0 {
      return false;
    }
    if let Some(lock) = CHILD_STATE.get() {
      if let Ok(guard) = lock.lock() {
        if let Some(ref managed) = *guard {
          if managed.ports.contains(&port) {
            return true;
          }
        }
      }
    }
    if let Some(lock) = POOL_LOCAL_URLS.get() {
      if let Ok(guard) = lock.read() {
        if guard
          .values()
          .any(|nodes| nodes.iter().any(|n| n.url.port() == Some(port)))
        {
          return true;
        }
      }
    }
    false
  }

  pub fn resolve_singbox_binary() -> Result<PathBuf, String> {
    #[cfg(windows)]
    let exe_name = "sing-box.exe";
    #[cfg(not(windows))]
    let exe_name = "sing-box";

    if let Ok(cur_exe) = std::env::current_exe() {
      if let Some(dir) = cur_exe.parent() {
        let bundled = dir.join(exe_name);
        if bundled.is_file() {
          return Ok(bundled);
        }
      }
    }

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let target_triple = if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
      "aarch64-apple-darwin"
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
      "x86_64-apple-darwin"
    } else if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
      "x86_64-pc-windows-msvc"
    } else if cfg!(all(target_os = "windows", target_arch = "aarch64")) {
      "aarch64-pc-windows-msvc"
    } else {
      ""
    };
    if !target_triple.is_empty() {
      let dev_name = if cfg!(windows) {
        format!("sing-box-{target_triple}.exe")
      } else {
        format!("sing-box-{target_triple}")
      };
      let dev_path = manifest_dir.join("binaries").join(&dev_name);
      if dev_path.is_file() {
        return Ok(dev_path);
      }
    }

    if which_in_path(exe_name).is_some() {
      return Ok(PathBuf::from(exe_name));
    }

    Err("未找到内置 sing-box 核心可执行文件，请检查安装完整性或运行 scripts/fetch-sing-box.mjs".to_string())
  }

  fn which_in_path(bin: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
      let cand = dir.join(bin);
      if cand.is_file() {
        return Some(cand);
      }
    }
    None
  }

  fn allocate_free_ports(count: usize) -> Result<Vec<u16>, String> {
    let mut held = Vec::with_capacity(count);
    let mut ports = Vec::with_capacity(count);
    for _ in 0..count {
      let l = std::net::TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("分配本地代理端口失败: {e}"))?;
      let port = l
        .local_addr()
        .map_err(|e| format!("读取本地代理端口失败: {e}"))?
        .port();
      ports.push(port);
      held.push(l);
    }
    drop(held);
    Ok(ports)
  }

  fn spawn_singbox_process(bin: &PathBuf, config_path: &PathBuf) -> Result<Child, String> {
    let mut cmd = Command::new(bin);
    cmd
      .arg("run")
      .arg("-c")
      .arg(config_path)
      .stdin(Stdio::null())
      .stdout(Stdio::null())
      .stderr(Stdio::piped());
    #[cfg(windows)]
    {
      use std::os::windows::process::CommandExt;
      const CREATE_NO_WINDOW: u32 = 0x0800_0000;
      cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let child = cmd
      .spawn()
      .map_err(|e| format!("启动 sing-box 内核失败: {e}"))?;
    #[cfg(windows)]
    crate::platform::assign_child_to_kill_on_close_job(&child);
    Ok(child)
  }

  async fn wait_ports_ready(ports: &[u16], child: &mut Child) -> Result<(), String> {
    let mut check_ports: Vec<u16> = Vec::new();
    if let Some(&first) = ports.first() {
      check_ports.push(first);
    }
    if let Some(&last) = ports.last() {
      if !check_ports.contains(&last) {
        check_ports.push(last);
      }
    }
    if check_ports.is_empty() {
      return Ok(());
    }
    for _ in 0..25 {
      if let Ok(Some(status)) = child.try_wait() {
        let mut stderr_msg = String::new();
        if let Some(mut err) = child.stderr.take() {
          use std::io::Read;
          let _ = err.read_to_string(&mut stderr_msg);
        }
        let detail = stderr_msg.trim();
        return Err(if detail.is_empty() {
          format!("sing-box 启动后异常退出 ({status})")
        } else {
          format!("sing-box 启动失败: {}", detail.chars().take(240).collect::<String>())
        });
      }
      let mut all_ready = true;
      for port in &check_ports {
        let addr = format!("127.0.0.1:{port}");
        if tokio::net::TcpStream::connect(&addr).await.is_err() {
          all_ready = false;
          break;
        }
      }
      if all_ready {
        return Ok(());
      }
      tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err("等待 sing-box 本地端口就绪超时".to_string())
  }

  fn ensure_watchdog_started() {
    WATCHDOG_STARTED.get_or_init(|| {
      tokio::spawn(async {
        let mut backoff_secs: u64 = 15;
        let mut consecutive_failures: u8 = 0;
        let mut last_healthy = std::time::Instant::now();
        loop {
          tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
          if SHUTDOWN_REQUESTED.load(Ordering::Relaxed) {
            backoff_secs = 15;
            consecutive_failures = 0;
            continue;
          }
          if consecutive_failures >= 5 {
            continue;
          }
          let exited_info = CHILD_STATE.get().and_then(|lock| {
            lock.lock().ok().and_then(|mut guard| {
              let managed = guard.as_mut()?;
              if matches!(managed.child.try_wait(), Ok(Some(_))) && managed.config_path.is_file() {
                Some((
                  managed.config_hash.clone(),
                  managed.bin_path.clone(),
                  managed.config_path.clone(),
                  managed.ports.clone(),
                ))
              } else {
                if last_healthy.elapsed() >= Duration::from_secs(60) {
                  backoff_secs = 15;
                  consecutive_failures = 0;
                }
                None
              }
            })
          });
          let Some((expected_hash, bin_path, config_path, ports)) = exited_info else {
            continue;
          };
          match spawn_singbox_process(&bin_path, &config_path) {
            Ok(mut new_child) => {
              if wait_ports_ready(&ports, &mut new_child).await.is_ok() {
                let _ = spawn_stderr_drainer(&mut new_child, true);
                let mut swapped = false;
                if let Some(lock) = CHILD_STATE.get() {
                  if let Ok(mut guard) = lock.lock() {
                    if let Some(ref mut managed) = *guard {
                      if managed.config_hash == expected_hash {
                        managed.child = new_child;
                        swapped = true;
                      } else {
                        let _ = new_child.kill();
                        let _ = new_child.wait();
                      }
                    } else {
                      let _ = new_child.kill();
                      let _ = new_child.wait();
                    }
                  }
                }
                if swapped {
                  eprintln!("[sing-box] 检测到核心进程退出，已自动拉起恢复监听");
                  backoff_secs = 15;
                  consecutive_failures = 0;
                  last_healthy = std::time::Instant::now();
                  continue;
                }
              } else {
                let _ = new_child.kill();
                let _ = new_child.wait();
              }
            }
            Err(_) => {}
          }
          consecutive_failures = consecutive_failures.saturating_add(1);
          backoff_secs = (backoff_secs.saturating_mul(2)).min(300);
        }
      });
    });
  }

  pub fn shutdown_all() {
    SHUTDOWN_REQUESTED.store(true, Ordering::Relaxed);
    ACTIVE_BYPASS_REQUIRED.store(false, Ordering::Relaxed);
    LAST_ROUTE_SYNC_FAIL_MS.store(0, Ordering::Relaxed);
    if let Some(lock) = LAST_ROUTE_FINGERPRINT.get() {
      if let Ok(mut guard) = lock.lock() {
        *guard = None;
      }
    }
    if let Some(lock) = CHILD_STATE.get() {
      if let Ok(mut guard) = lock.lock() {
        if let Some(mut managed) = guard.take() {
          let _ = managed.child.kill();
          let _ = managed.child.wait();
          let _ = std::fs::remove_file(&managed.config_path);
        }
      }
    }
    if let Some(map) = POOL_LOCAL_URLS.get() {
      if let Ok(mut w) = map.write() {
        w.clear();
      }
    }
    if let Some(map) = POOL_SKIPPED_NODES.get() {
      if let Ok(mut w) = map.write() {
        w.clear();
      }
    }
    if let Some(map) = CHAINED_ACCOUNT_URLS.get() {
      if let Ok(mut w) = map.write() {
        w.clear();
      }
    }
    if let Some(lock) = RELAY_LOCAL_URL.get() {
      if let Ok(mut w) = lock.write() {
        *w = None;
      }
    }
  }

  fn check_singbox_config(bin: &PathBuf, config_path: &PathBuf) -> Result<(), String> {
    let mut cmd = Command::new(bin);
    cmd
      .arg("check")
      .arg("-c")
      .arg(config_path)
      .stdin(Stdio::null())
      .stdout(Stdio::null())
      .stderr(Stdio::piped());
    #[cfg(windows)]
    {
      use std::os::windows::process::CommandExt;
      const CREATE_NO_WINDOW: u32 = 0x0800_0000;
      cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let output = cmd
      .output()
      .map_err(|e| format!("校验 sing-box 配置失败: {e}"))?;
    if output.status.success() {
      Ok(())
    } else {
      let stderr = String::from_utf8_lossy(&output.stderr);
      let detail = stderr.trim();
      Err(if detail.is_empty() {
        format!("sing-box 配置校验失败 ({})", output.status)
      } else {
        detail.chars().take(240).collect()
      })
    }
  }

  fn check_nodes_subset(
    dir: &PathBuf,
    bin: &PathBuf,
    nodes: &[&SubscriptionNode],
    bypass_iface: Option<&str>,
    enable_ipv6: bool,
  ) -> Result<(), String> {
    let entries: Vec<(u16, &SubscriptionNode, bool)> = nodes
      .iter()
      .map(|n| (0, *n, bypass_iface.is_some()))
      .collect();
    let mut cfg = build_singbox_config_full(&entries, None, None, &[], bypass_iface, enable_ipv6);
    cfg["inbounds"] = json!([]);
    cfg["route"]["rules"] = json!([]);
    let seq = CONFIG_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = dir.join(format!("sing-box-check-{seq}.json"));
    let bytes = serde_json::to_vec(&cfg).map_err(|e| format!("序列化校验配置失败: {e}"))?;
    std::fs::write(&tmp_path, bytes).map_err(|e| format!("写入校验配置失败: {e}"))?;
    let res = check_singbox_config(bin, &tmp_path);
    let _ = std::fs::remove_file(&tmp_path);
    res
  }

  fn partition_valid_nodes_recursive(
    dir: &PathBuf,
    bin: &PathBuf,
    nodes: &[&SubscriptionNode],
    indices: &[usize],
    bypass_iface: Option<&str>,
    enable_ipv6: bool,
    valid: &mut Vec<usize>,
    invalid: &mut Vec<(usize, String)>,
  ) {
    if indices.is_empty() {
      return;
    }
    let subset: Vec<&SubscriptionNode> = indices.iter().map(|&i| nodes[i]).collect();
    match check_nodes_subset(dir, bin, &subset, bypass_iface, enable_ipv6) {
      Ok(()) => {
        valid.extend_from_slice(indices);
      }
      Err(err) => {
        if indices.len() == 1 {
          invalid.push((indices[0], err));
        } else {
          let mid = indices.len() / 2;
          partition_valid_nodes_recursive(
            dir,
            bin,
            nodes,
            &indices[..mid],
            bypass_iface,
            enable_ipv6,
            valid,
            invalid,
          );
          partition_valid_nodes_recursive(
            dir,
            bin,
            nodes,
            &indices[mid..],
            bypass_iface,
            enable_ipv6,
            valid,
            invalid,
          );
        }
      }
    }
  }

  fn partition_valid_nodes_desktop(
    dir: &PathBuf,
    bin: &PathBuf,
    nodes: &[&SubscriptionNode],
    bypass_iface: Option<&str>,
    enable_ipv6: bool,
  ) -> (Vec<usize>, Vec<(usize, String)>) {
    let all: Vec<usize> = (0..nodes.len()).collect();
    let mut valid = Vec::with_capacity(nodes.len());
    let mut invalid = Vec::new();
    partition_valid_nodes_recursive(
      dir,
      bin,
      nodes,
      &all,
      bypass_iface,
      enable_ipv6,
      &mut valid,
      &mut invalid,
    );
    (valid, invalid)
  }

  pub fn get_pool_local_nodes(pool_id: &str) -> Vec<PoolLocalNode> {
    POOL_LOCAL_URLS
      .get()
      .and_then(|m| m.read().ok())
      .and_then(|r| r.get(pool_id).cloned())
      .unwrap_or_default()
  }

  pub fn get_skipped_pool_node_reason(pool_id: &str, node_id: &str) -> Option<String> {
    POOL_SKIPPED_NODES
      .get()
      .and_then(|m| m.read().ok())
      .and_then(|r| r.get(&(pool_id.to_string(), node_id.to_string())).cloned())
  }

  pub fn get_pool_local_proxies(pool_id: &str) -> Vec<Url> {
    get_pool_local_nodes(pool_id)
      .into_iter()
      .map(|n| n.url)
      .collect()
  }

  pub fn get_chained_account_proxy(account_uuid: &str) -> Option<Url> {
    CHAINED_ACCOUNT_URLS
      .get()
      .and_then(|m| m.read().ok())
      .and_then(|r| r.get(account_uuid).cloned())
  }

  #[allow(dead_code)]
  pub fn get_relay_local_proxy() -> Option<Url> {
    RELAY_LOCAL_URL
      .get()
      .and_then(|m| m.read().ok())
      .and_then(|r| r.clone())
  }

  fn runtime_dir(app: &AppHandle) -> Result<PathBuf, String> {
    let dir = app
      .path()
      .app_data_dir()
      .map_err(|e| format!("获取应用数据目录失败: {e}"))?;
    std::fs::create_dir_all(&dir).map_err(|e| format!("创建数据目录失败: {e}"))?;
    Ok(dir)
  }

  fn probe_default_route_fingerprint(
  ) -> (Option<std::net::IpAddr>, Option<std::net::IpAddr>, Option<std::net::IpAddr>) {
    let probe = |bind: &str, target: &str| -> Option<std::net::IpAddr> {
      let sock = std::net::UdpSocket::bind(bind).ok()?;
      sock.connect(target).ok()?;
      sock.local_addr().ok().map(|a| a.ip())
    };
    (
      probe("0.0.0.0:0", "1.1.1.1:53"),
      probe("0.0.0.0:0", "223.5.5.5:53"),
      probe("[::]:0", "[2606:4700:4700::1111]:53"),
    )
  }

  pub fn has_bypass_route_changed() -> bool {
    if SHUTDOWN_REQUESTED.load(Ordering::Relaxed)
      || !ACTIVE_BYPASS_REQUIRED.load(Ordering::Relaxed)
    {
      return false;
    }
    let last_fail = LAST_ROUTE_SYNC_FAIL_MS.load(Ordering::Relaxed);
    if last_fail > 0 && crate::storage::now_ms().saturating_sub(last_fail) < 30_000 {
      return false;
    }
    let alive = CHILD_STATE
      .get()
      .and_then(|lock| {
        lock.lock().ok().map(|mut guard| {
          guard
            .as_mut()
            .is_some_and(|m| matches!(m.child.try_wait(), Ok(None)))
        })
      })
      .unwrap_or(false);
    if !alive {
      return false;
    }
    let current = probe_default_route_fingerprint();
    let prev = LAST_ROUTE_FINGERPRINT
      .get()
      .and_then(|lock| lock.lock().ok().and_then(|g| *g));
    prev.is_some_and(|p| p != current)
  }

  fn detect_physical_bypass_interface() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
      for family in ["inet", "inet6"] {
        let Ok(out) = Command::new("netstat")
          .args(["-rn", "-f", family])
          .stdin(Stdio::null())
          .output()
        else {
          continue;
        };
        if out.status.success() {
          let stdout = String::from_utf8_lossy(&out.stdout);
          if let Some(iface) = parse_macos_bypass_interface(&stdout) {
            return Some(iface);
          }
        }
      }
      return None;
    }
    #[cfg(target_os = "windows")]
    {
      use std::os::windows::process::CommandExt;
      const CREATE_NO_WINDOW: u32 = 0x0800_0000;
      let script = r#"
        [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
        $OutputEncoding = [System.Text.Encoding]::UTF8
        $routes = Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.DestinationPrefix -in @('0.0.0.0/0', '0.0.0.0/1', '128.0.0.0/1') } | Sort-Object { $_.RouteMetric + $_.InterfaceMetric }
        $adapters = @{}
        Get-NetAdapter -ErrorAction SilentlyContinue | ForEach-Object { $adapters[$_.ifIndex] = $_ }
        $items = @()
        foreach ($r in $routes) {
          $a = $adapters[$r.InterfaceIndex]
          if ($null -ne $a) {
            $items += [PSCustomObject]@{
              Name = [string]$a.Name
              Desc = [string]$a.InterfaceDescription
              Virtual = [bool]$a.Virtual
              Gw = [string]$r.NextHop
              Prefix = [string]$r.DestinationPrefix
            }
          }
        }
        $items | ConvertTo-Json -Compress
      "#;
      let out = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .output()
        .ok()?;
      if !out.status.success() {
        return None;
      }
      let stdout = String::from_utf8_lossy(&out.stdout);
      return parse_windows_bypass_interface(&stdout);
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
      None
    }
  }

  #[allow(dead_code)]
  pub async fn sync_pools(app: &AppHandle, pools: &[ProxyPool]) -> Result<(), String> {
    sync_runtime(
      app,
      pools,
      &crate::storage::RelayProxyConfig::default(),
      &[],
    )
    .await
  }

  pub async fn sync_runtime(
    app: &AppHandle,
    pools: &[ProxyPool],
    relay: &crate::storage::RelayProxyConfig,
    accounts: &[crate::storage::AccountRecord],
  ) -> Result<(), String> {
    let res = sync_runtime_inner(app, pools, relay, accounts).await;
    if res.is_ok() {
      LAST_ROUTE_SYNC_FAIL_MS.store(0, Ordering::Relaxed);
    } else {
      LAST_ROUTE_SYNC_FAIL_MS.store(crate::storage::now_ms(), Ordering::Relaxed);
    }
    res
  }

  async fn sync_runtime_inner(
    app: &AppHandle,
    pools: &[ProxyPool],
    relay: &crate::storage::RelayProxyConfig,
    accounts: &[crate::storage::AccountRecord],
  ) -> Result<(), String> {
    let _sync_guard = SYNC_LOCK.lock().await;
    SHUTDOWN_REQUESTED.store(false, Ordering::Relaxed);

    let owned_pool_nodes: Vec<(String, Vec<SubscriptionNode>, bool)> = pools
      .iter()
      .map(|pool| {
        (
          pool.id.clone(),
          collect_active_pool_nodes_owned(pool, accounts),
          pool.bypass_tun,
        )
      })
      .collect();
    let mut flat_items: Vec<(String, &SubscriptionNode, bool)> = Vec::new();
    for (pool_id, nodes, bypass_tun) in &owned_pool_nodes {
      for node in nodes {
        flat_items.push((pool_id.clone(), node, *bypass_tun));
      }
    }

    let relay_spec = resolve_relay_outbound(relay, pools);
    let chained_specs: Vec<ChainedAccountSpec> = accounts
      .iter()
      .filter(|a| a.proxy_pool_id.is_none() && a.proxy_via_relay)
      .filter_map(|a| {
        let raw = a.proxy_url.as_deref()?.trim();
        if raw.is_empty() {
          return None;
        }
        let resolved = crate::platform::resolve_proxy_url_template_with_session(
          raw,
          a.provider_id.as_str(),
          &a.uuid,
          Some(&a.alias),
          a.proxy_session_nonce.as_deref(),
          false,
        );
        if build_manual_proxy_outbound(&resolved, "check", Some("out_relay"), None).is_err() {
          return None;
        }
        let relay_override = match a
          .proxy_relay_url
          .as_deref()
          .map(str::trim)
          .filter(|s| !s.is_empty())
        {
          Some(custom_relay) => {
            let (ob, label) = parse_manual_relay_outbound(custom_relay, "out_relay").ok()?;
            Some(RelayOutboundSpec {
              outbound: ob,
              bypass_tun: relay.bypass_tun,
              label,
            })
          }
          None => {
            if relay_spec.is_none() {
              return None;
            }
            None
          }
        };
        Some(ChainedAccountSpec {
          account_uuid: a.uuid.clone(),
          landing_url: resolved,
          relay_override,
        })
      })
      .collect();

    if flat_items.is_empty() && relay_spec.is_none() && chained_specs.is_empty() {
      shutdown_all();
      return Ok(());
    }

    let any_bypass = flat_items.iter().any(|(_, _, bypass)| *bypass)
      || relay_spec.as_ref().is_some_and(|r| r.bypass_tun)
      || chained_specs
        .iter()
        .any(|cs| cs.relay_override.as_ref().is_some_and(|r| r.bypass_tun));
    let route_fp = if any_bypass {
      Some(probe_default_route_fingerprint())
    } else {
      None
    };
    let bypass_iface = if any_bypass {
      tokio::task::spawn_blocking(detect_physical_bypass_interface)
        .await
        .ok()
        .flatten()
    } else {
      None
    };

    let mut hasher = Sha256::new();
    hasher.update(if relay.enable_ipv6 { b"v6:1\n" } else { b"v6:0\n" });
    hasher.update(if has_ipv4_route() { b"v4:1\n" } else { b"v4:0\n" });
    hasher.update(bypass_iface.as_deref().unwrap_or("").as_bytes());
    hasher.update(b"\n");
    for (pid, node, bypass) in &flat_items {
      hasher.update(pid.as_bytes());
      hasher.update(b"|");
      hasher.update(node.id.as_bytes());
      hasher.update(b"|");
      hasher.update(if *bypass { b"1" } else { b"0" });
      hasher.update(b"|");
      hasher.update(node.outbound.to_string().as_bytes());
      hasher.update(b"\n");
    }
    if let Some(ref rs) = relay_spec {
      hasher.update(b"RELAY|");
      hasher.update(if rs.bypass_tun { b"1" } else { b"0" });
      hasher.update(b"|");
      hasher.update(rs.outbound.to_string().as_bytes());
      hasher.update(b"\n");
    }
    for cs in &chained_specs {
      hasher.update(b"CHAIN|");
      hasher.update(cs.account_uuid.as_bytes());
      hasher.update(b"|");
      hasher.update(cs.landing_url.as_bytes());
      if let Some(ref ov) = cs.relay_override {
        hasher.update(b"|OV|");
        hasher.update(if ov.bypass_tun { b"1" } else { b"0" });
        hasher.update(b"|");
        hasher.update(ov.outbound.to_string().as_bytes());
      }
      hasher.update(b"\n");
    }
    let next_hash = format!("{:x}", hasher.finalize());

    {
      let lock = CHILD_STATE.get_or_init(|| Mutex::new(None));
      if let Ok(mut guard) = lock.lock() {
        if let Some(ref mut existing) = *guard {
          if existing.config_hash == next_hash && matches!(existing.child.try_wait(), Ok(None)) {
            ACTIVE_BYPASS_REQUIRED.store(any_bypass, Ordering::Relaxed);
            let fp_lock = LAST_ROUTE_FINGERPRINT.get_or_init(|| Mutex::new(None));
            if let Ok(mut fp_guard) = fp_lock.lock() {
              *fp_guard = route_fp;
            }
            return Ok(());
          }
        }
      }
    }

    let bin = resolve_singbox_binary()?;
    let rt_dir = runtime_dir(app)?;

    let mut active_items = flat_items;
    let mut next_skipped: HashMap<(String, String), String> = HashMap::new();
    if !active_items.is_empty() {
      let node_refs: Vec<&SubscriptionNode> = active_items.iter().map(|(_, n, _)| *n).collect();
      if check_nodes_subset(&rt_dir, &bin, &node_refs, bypass_iface.as_deref(), relay.enable_ipv6)
        .is_err()
      {
        let (valid_indices, invalid_indices) = partition_valid_nodes_desktop(
          &rt_dir,
          &bin,
          &node_refs,
          bypass_iface.as_deref(),
          relay.enable_ipv6,
        );
        for (idx, reason) in &invalid_indices {
          let (pid, n, _) = &active_items[*idx];
          eprintln!("[sing-box] skipped invalid node {} ({}): {}", n.name, n.protocol, reason);
          next_skipped.insert((pid.clone(), n.id.clone()), reason.clone());
        }
        active_items = valid_indices
          .into_iter()
          .map(|i| active_items[i].clone())
          .collect();
        if active_items.is_empty() && relay_spec.is_none() && chained_specs.is_empty() {
          shutdown_all();
          let skipped_lock =
            POOL_SKIPPED_NODES.get_or_init(|| std::sync::RwLock::new(HashMap::new()));
          if let Ok(mut w) = skipped_lock.write() {
            *w = next_skipped;
          }
          let first_reason = invalid_indices
            .first()
            .map(|(_, r)| r.as_str())
            .unwrap_or("节点配置无效");
          return Err(format!("订阅节点均未通过 sing-box 校验: {first_reason}"));
        }
        let skipped_lock =
          POOL_SKIPPED_NODES.get_or_init(|| std::sync::RwLock::new(HashMap::new()));
        if let Ok(mut w) = skipped_lock.write() {
          *w = next_skipped.clone();
        }
      }
    }
    let skipped_lock = POOL_SKIPPED_NODES.get_or_init(|| std::sync::RwLock::new(HashMap::new()));
    if let Ok(mut w) = skipped_lock.write() {
      *w = next_skipped;
    }

    let total_ports = active_items.len()
      + if relay_spec.is_some() { 1 } else { 0 }
      + chained_specs.len();

    let mut last_start_err: Option<String> = None;
    let mut started_tuple: Option<(Vec<u16>, Option<u16>, Vec<u16>, PathBuf, Child)> = None;
    for attempt in 0..3 {
      let ports = allocate_free_ports(total_ports)?;
      let pool_ports = ports[..active_items.len()].to_vec();
      let mut cursor = active_items.len();
      let relay_port = if relay_spec.is_some() {
        let p = ports[cursor];
        cursor += 1;
        Some(p)
      } else {
        None
      };
      let chain_ports = ports[cursor..].to_vec();

      let cfg_entries: Vec<(u16, &SubscriptionNode, bool)> = pool_ports
        .iter()
        .zip(active_items.iter())
        .map(|(p, (_, n, bypass))| (*p, *n, *bypass))
        .collect();
      let chained_entries: Vec<(u16, &ChainedAccountSpec)> = chain_ports
        .iter()
        .zip(chained_specs.iter())
        .map(|(p, s)| (*p, s))
        .collect();
      let cfg_json = build_singbox_config_full(
        &cfg_entries,
        relay_spec.as_ref(),
        relay_port,
        &chained_entries,
        bypass_iface.as_deref(),
        relay.enable_ipv6,
      );
      let seq = CONFIG_SEQ.fetch_add(1, Ordering::Relaxed);
      let cfg_path = rt_dir.join(format!("sing-box-runtime-{seq}.json"));
      let cfg_bytes =
        serde_json::to_vec_pretty(&cfg_json).map_err(|e| format!("序列化 sing-box 配置失败: {e}"))?;
      std::fs::write(&cfg_path, cfg_bytes)
        .map_err(|e| format!("写入 sing-box 配置失败: {e}"))?;

      let mut child = match spawn_singbox_process(&bin, &cfg_path) {
        Ok(c) => c,
        Err(err) => {
          let _ = std::fs::remove_file(&cfg_path);
          last_start_err = Some(err);
          continue;
        }
      };
      if let Err(err) = wait_ports_ready(&ports, &mut child).await {
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_file(&cfg_path);
        last_start_err = Some(err);
        if attempt < 2 {
          tokio::time::sleep(Duration::from_millis(80)).await;
        }
        continue;
      }
      started_tuple = Some((pool_ports, relay_port, chain_ports, cfg_path, child));
      break;
    }

    let Some((pool_ports, relay_port, chain_ports, cfg_path, mut child)) = started_tuple else {
      return Err(last_start_err.unwrap_or_else(|| "启动 sing-box 内核失败".to_string()));
    };
    let _ = spawn_stderr_drainer(&mut child, true);

    let mut next_map: HashMap<String, Vec<PoolLocalNode>> = HashMap::new();
    for ((pid, node, _), port) in active_items.iter().zip(pool_ports.iter()) {
      if let Ok(u) = Url::parse(&format!("http://127.0.0.1:{port}")) {
        next_map.entry(pid.clone()).or_default().push(PoolLocalNode {
          node_id: node.id.clone(),
          name: node.name.clone(),
          url: u,
        });
      }
    }

    let next_relay_url = relay_port.and_then(|p| Url::parse(&format!("http://127.0.0.1:{p}")).ok());
    let mut next_chained_map: HashMap<String, Url> = HashMap::new();
    for (spec, port) in chained_specs.iter().zip(chain_ports.iter()) {
      if let Ok(u) = Url::parse(&format!("http://127.0.0.1:{port}")) {
        next_chained_map.insert(spec.account_uuid.clone(), u);
      }
    }

    let url_lock = POOL_LOCAL_URLS.get_or_init(|| std::sync::RwLock::new(HashMap::new()));
    if let Ok(mut w) = url_lock.write() {
      *w = next_map;
    }
    let relay_lock = RELAY_LOCAL_URL.get_or_init(|| std::sync::RwLock::new(None));
    if let Ok(mut w) = relay_lock.write() {
      *w = next_relay_url;
    }
    let chain_lock = CHAINED_ACCOUNT_URLS.get_or_init(|| std::sync::RwLock::new(HashMap::new()));
    if let Ok(mut w) = chain_lock.write() {
      *w = next_chained_map;
    }

    let mut all_ports: Vec<u16> = Vec::with_capacity(
      pool_ports.len() + usize::from(relay_port.is_some()) + chain_ports.len(),
    );
    all_ports.extend_from_slice(&pool_ports);
    if let Some(rp) = relay_port {
      all_ports.push(rp);
    }
    all_ports.extend_from_slice(&chain_ports);

    let prev_child = {
      let child_lock = CHILD_STATE.get_or_init(|| Mutex::new(None));
      child_lock.lock().ok().and_then(|mut guard| {
        guard.replace(ManagedChild {
          config_hash: next_hash,
          config_path: cfg_path,
          bin_path: bin,
          ports: all_ports,
          child,
        })
      })
    };
    if let Some(mut old) = prev_child {
      let _ = old.child.kill();
      let _ = old.child.wait();
      let _ = std::fs::remove_file(&old.config_path);
    }
    {
      let active_bypass = active_items.iter().any(|(_, _, bypass)| *bypass)
        || relay_spec.as_ref().is_some_and(|r| r.bypass_tun)
        || chained_specs
          .iter()
          .any(|cs| cs.relay_override.as_ref().is_some_and(|r| r.bypass_tun));
      ACTIVE_BYPASS_REQUIRED.store(active_bypass, Ordering::Relaxed);
      let fp_lock = LAST_ROUTE_FINGERPRINT.get_or_init(|| Mutex::new(None));
      if let Ok(mut fp_guard) = fp_lock.lock() {
        *fp_guard = if active_bypass { route_fp } else { None };
      }
    }
    ensure_watchdog_started();

    Ok(())
  }

  pub async fn probe_chained_proxy_temp(
    app: &AppHandle,
    relay_spec: &RelayOutboundSpec,
    landing_url: &str,
    entry_url: &str,
    enable_ipv6: bool,
  ) -> Result<crate::platform::ProxyTestResult, String> {
    let _ = build_manual_proxy_outbound(landing_url, "out_chain_0", Some("out_relay"), None)?;
    let bin = resolve_singbox_binary()?;
    let port = *allocate_free_ports(1)?
      .first()
      .ok_or_else(|| "分配本地链式测速端口失败".to_string())?;
    let bypass_iface = if relay_spec.bypass_tun {
      detect_physical_bypass_interface()
    } else {
      None
    };
    let chain_spec = ChainedAccountSpec {
      account_uuid: "probe".to_string(),
      landing_url: landing_url.to_string(),
      relay_override: None,
    };
    let chained = [(port, &chain_spec)];
    let cfg_json = build_singbox_config_full(
      &[],
      Some(relay_spec),
      None,
      &chained,
      bypass_iface.as_deref(),
      enable_ipv6,
    );
    let seq = CONFIG_SEQ.fetch_add(1, Ordering::Relaxed);
    let cfg_path = runtime_dir(app)?.join(format!("sing-box-chain-test-{seq}.json"));
    let cfg_bytes =
      serde_json::to_vec_pretty(&cfg_json).map_err(|e| format!("序列化链式测速配置失败: {e}"))?;
    std::fs::write(&cfg_path, cfg_bytes)
      .map_err(|e| format!("写入链式测速配置失败: {e}"))?;

    let mut child = match spawn_singbox_process(&bin, &cfg_path) {
      Ok(c) => c,
      Err(err) => {
        let _ = std::fs::remove_file(&cfg_path);
        return Err(err);
      }
    };
    if let Err(err) = wait_ports_ready(&[port], &mut child).await {
      let _ = child.kill();
      let _ = child.wait();
      let _ = std::fs::remove_file(&cfg_path);
      return Err(err);
    }
    let drainer = spawn_stderr_drainer(&mut child, false);

    let local_proxy = format!("http://127.0.0.1:{port}");
    let mut result = crate::platform::test_account_proxy(entry_url, &local_proxy).await?;
    let exit_info = if result.ok {
      crate::platform::probe_proxy_exit_ip(&local_proxy).await
    } else {
      None
    };

    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_file(&cfg_path);
    let stderr_buf = if let Some((buf, handle)) = drainer {
      let _ = handle.join();
      buf
    } else {
      None
    };

    if !result.ok {
      if let Some(hint) = stderr_buf
        .as_ref()
        .and_then(|b| b.lock().ok())
        .and_then(|lines| lines.last().cloned())
      {
        if !result.message.contains(&hint) {
          result.message = format!("{} · 内核日志: {hint}", result.message);
        }
      }
    }
    let landing_target = Url::parse(landing_url)
      .ok()
      .and_then(|u| u.host_str().map(|h| match u.port() {
        Some(p) => format!("{h}:{p}"),
        None => h.to_string(),
      }))
      .unwrap_or_else(|| "落地代理".to_string());
    let route_tag = format!("中转({}) → 落地({landing_target})", relay_spec.label);
    Ok(apply_probe_route_info(result, &route_tag, exit_info))
  }

  pub async fn probe_subscription_node_temp(
    app: &AppHandle,
    node: &SubscriptionNode,
    entry_url: &str,
    bypass_tun: bool,
    enable_ipv6: bool,
    route_tag: &str,
  ) -> Result<crate::platform::ProxyTestResult, String> {
    let bin = resolve_singbox_binary()?;
    let rt_dir = runtime_dir(app)?;
    let bypass_iface = if bypass_tun {
      detect_physical_bypass_interface()
    } else {
      None
    };
    if let Err(err) = check_nodes_subset(&rt_dir, &bin, &[node], bypass_iface.as_deref(), enable_ipv6) {
      return Err(format!("节点「{}」未通过 sing-box 校验：{err}", node.name));
    }

    let port = *allocate_free_ports(1)?
      .first()
      .ok_or_else(|| "分配本地测速端口失败".to_string())?;
    let cfg_json = build_singbox_config_full(
      &[(port, node, bypass_tun)],
      None,
      None,
      &[],
      bypass_iface.as_deref(),
      enable_ipv6,
    );
    let seq = CONFIG_SEQ.fetch_add(1, Ordering::Relaxed);
    let cfg_path = rt_dir.join(format!("sing-box-node-test-{seq}.json"));
    let cfg_bytes =
      serde_json::to_vec_pretty(&cfg_json).map_err(|e| format!("序列化节点测速配置失败: {e}"))?;
    std::fs::write(&cfg_path, cfg_bytes)
      .map_err(|e| format!("写入节点测速配置失败: {e}"))?;

    let mut child = match spawn_singbox_process(&bin, &cfg_path) {
      Ok(c) => c,
      Err(err) => {
        let _ = std::fs::remove_file(&cfg_path);
        return Err(err);
      }
    };
    if let Err(err) = wait_ports_ready(&[port], &mut child).await {
      let _ = child.kill();
      let _ = child.wait();
      let _ = std::fs::remove_file(&cfg_path);
      return Err(err);
    }
    let drainer = spawn_stderr_drainer(&mut child, false);

    let local_proxy = format!("http://127.0.0.1:{port}");
    let mut result = crate::platform::test_account_proxy(entry_url, &local_proxy).await?;
    let exit_info = if result.ok {
      crate::platform::probe_proxy_exit_ip(&local_proxy).await
    } else {
      None
    };

    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_file(&cfg_path);
    let stderr_buf = if let Some((buf, handle)) = drainer {
      let _ = handle.join();
      buf
    } else {
      None
    };

    if !result.ok {
      if let Some(hint) = stderr_buf
        .as_ref()
        .and_then(|b| b.lock().ok())
        .and_then(|lines| lines.last().cloned())
      {
        if !result.message.contains(&hint) {
          result.message = format!("{} · 内核日志: {hint}", result.message);
        }
      }
    }
    Ok(apply_probe_route_info(result, route_tag, exit_info))
  }

  async fn run_singbox_test_batch(
    app: &AppHandle,
    bin: &PathBuf,
    active: &[&SubscriptionNode],
    bypass_iface: Option<&str>,
    enable_ipv6: bool,
  ) -> Result<Vec<(String, String, Result<(u64, String), String>)>, String> {
    const PROBE_URLS: [&str; 3] = [
      "http%3A%2F%2Fwww.gstatic.com%2Fgenerate_204",
      "http%3A%2F%2Fcp.cloudflare.com%2Fgenerate_204",
      "http%3A%2F%2Fconnectivitycheck.gstatic.com%2Fgenerate_204",
    ];

    let rt_dir = runtime_dir(app)?;
    let mut invalid_results: Vec<(String, String, Result<(u64, String), String>)> = Vec::new();
    let valid_nodes: Vec<&SubscriptionNode> = if check_nodes_subset(
      &rt_dir,
      bin,
      active,
      bypass_iface,
      enable_ipv6,
    )
    .is_ok()
    {
      active.to_vec()
    } else {
      let (valid_idx, invalid_idx) =
        partition_valid_nodes_desktop(&rt_dir, bin, active, bypass_iface, enable_ipv6);
      for (i, reason) in invalid_idx {
        let node = active[i];
        let label = format!("[{}] {}", node.protocol.to_ascii_uppercase(), node.name);
        invalid_results.push((node.id.clone(), label, Err(format!("节点配置无效: {reason}"))));
      }
      valid_idx.into_iter().map(|i| active[i]).collect()
    };

    if valid_nodes.is_empty() {
      return Ok(invalid_results);
    }

    let clash_api_port = *allocate_free_ports(1)?
      .first()
      .ok_or_else(|| "分配本地测速端口失败".to_string())?;
    let cfg_json = build_singbox_test_config(&valid_nodes, clash_api_port, bypass_iface, enable_ipv6);
    let seq = CONFIG_SEQ.fetch_add(1, Ordering::Relaxed);
    let cfg_path = rt_dir.join(format!("sing-box-test-{seq}.json"));
    let cfg_bytes =
      serde_json::to_vec_pretty(&cfg_json).map_err(|e| format!("序列化测速配置失败: {e}"))?;
    std::fs::write(&cfg_path, cfg_bytes)
      .map_err(|e| format!("写入测速配置失败: {e}"))?;

    let mut child = match spawn_singbox_process(bin, &cfg_path) {
      Ok(c) => c,
      Err(err) => {
        let _ = std::fs::remove_file(&cfg_path);
        return Err(err);
      }
    };
    if let Err(err) = wait_ports_ready(&[clash_api_port], &mut child).await {
      let _ = child.kill();
      let _ = child.wait();
      let _ = std::fs::remove_file(&cfg_path);
      return Err(err);
    }
    let _batch_drainer = spawn_stderr_drainer(&mut child, false);

    let client = crate::platform::new_reqwest_client_builder_with_alpn(true)
      .http1_only()
      .no_proxy()
      .connect_timeout(Duration::from_secs(2))
      .timeout(Duration::from_secs(9))
      .build()
      .map_err(|e| format!("初始化测速客户端失败: {e}"))?;

    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(8));
    let mut tasks = Vec::with_capacity(valid_nodes.len());
    let bypass_tag = if bypass_iface.is_some() {
      "（已绕过 TUN）"
    } else {
      ""
    };
    for (idx, node) in valid_nodes.iter().enumerate() {
      let node_id = node.id.clone();
      let label = format!("[{}] {}", node.protocol.to_ascii_uppercase(), node.name);
      let cli = client.clone();
      let permit_sem = std::sync::Arc::clone(&sem);
      let suffix = bypass_tag.to_string();
      tasks.push(tokio::spawn(async move {
        let _permit = permit_sem.acquire_owned().await;
        let mut final_res: Result<(u64, String), String> = Err("节点连接超时".to_string());
        for probe_encoded in PROBE_URLS {
          let api_url = format!(
            "http://127.0.0.1:{clash_api_port}/proxies/out_{idx}/delay?url={probe_encoded}&timeout=6000"
          );
          match cli.get(&api_url).send().await {
            Ok(resp) => {
              let status = resp.status();
              let body: Value = resp.json().await.unwrap_or(Value::Null);
              if status.is_success() {
                if let Some(delay) = body.get("delay").and_then(|v| v.as_u64()).filter(|d| *d > 0) {
                  final_res = Ok((delay, format!("节点连通 · 延迟 {delay}ms{suffix}")));
                  break;
                }
                final_res = Err("测速未返回有效延迟".to_string());
              } else {
                let msg = body
                  .get("message")
                  .and_then(|v| v.as_str())
                  .unwrap_or("");
                final_res = if status.as_u16() == 504 || msg.eq_ignore_ascii_case("Timeout") {
                  Err("节点连接超时".to_string())
                } else if !msg.is_empty() {
                  Err(format!("节点不可用: {msg}"))
                } else {
                  Err(format!("节点不可用 (HTTP {})", status.as_u16()))
                };
              }
            }
            Err(err) => {
              let is_connect = err.is_connect();
              final_res = if err.is_timeout() {
                Err("本地测速响应超时".to_string())
              } else if is_connect {
                Err("本地测速进程连接失败".to_string())
              } else {
                Err(format!("测速请求失败: {}", err.without_url()))
              };
              if is_connect {
                break;
              }
            }
          }
        }
        (node_id, label, final_res)
      }));
    }

    let mut results = Vec::with_capacity(tasks.len() + invalid_results.len());
    for t in tasks {
      if let Ok(item) = t.await {
        results.push(item);
      }
    }
    results.extend(invalid_results);

    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_file(&cfg_path);
    Ok(results)
  }

  async fn run_singbox_target_test_batch(
    app: &AppHandle,
    bin: &PathBuf,
    active: &[&SubscriptionNode],
    bypass_iface: Option<&str>,
    enable_ipv6: bool,
    target_url: &str,
  ) -> Result<Vec<(String, String, Result<(u64, String), String>)>, String> {
    let rt_dir = runtime_dir(app)?;
    let mut invalid_results: Vec<(String, String, Result<(u64, String), String>)> = Vec::new();
    let valid_nodes: Vec<&SubscriptionNode> = if check_nodes_subset(
      &rt_dir,
      bin,
      active,
      bypass_iface,
      enable_ipv6,
    )
    .is_ok()
    {
      active.to_vec()
    } else {
      let (valid_idx, invalid_idx) =
        partition_valid_nodes_desktop(&rt_dir, bin, active, bypass_iface, enable_ipv6);
      for (i, reason) in invalid_idx {
        let node = active[i];
        let label = format!("[{}] {}", node.protocol.to_ascii_uppercase(), node.name);
        invalid_results.push((node.id.clone(), label, Err(format!("节点配置无效: {reason}"))));
      }
      valid_idx.into_iter().map(|i| active[i]).collect()
    };

    if valid_nodes.is_empty() {
      return Ok(invalid_results);
    }

    let bypass_tag = if bypass_iface.is_some() {
      "（已绕过 TUN）"
    } else {
      ""
    };
    let mut results = Vec::with_capacity(valid_nodes.len() + invalid_results.len());
    results.extend(invalid_results);

    for batch in valid_nodes.chunks(20) {
      let ports = allocate_free_ports(batch.len())?;
      let entries: Vec<(u16, &SubscriptionNode, bool)> = batch
        .iter()
        .copied()
        .zip(ports.iter().copied())
        .map(|(node, port)| (port, node, bypass_iface.is_some()))
        .collect();
      let cfg_json =
        build_singbox_config_full(&entries, None, None, &[], bypass_iface, enable_ipv6);
      let seq = CONFIG_SEQ.fetch_add(1, Ordering::Relaxed);
      let cfg_path = rt_dir.join(format!("sing-box-target-test-{seq}.json"));
      let cfg_bytes =
        serde_json::to_vec_pretty(&cfg_json).map_err(|e| format!("序列化目标站测速配置失败: {e}"))?;
      std::fs::write(&cfg_path, cfg_bytes)
        .map_err(|e| format!("写入目标站测速配置失败: {e}"))?;

      let mut child = match spawn_singbox_process(bin, &cfg_path) {
        Ok(c) => c,
        Err(err) => {
          let _ = std::fs::remove_file(&cfg_path);
          return Err(err);
        }
      };
      if let Err(err) = wait_ports_ready(&ports, &mut child).await {
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_file(&cfg_path);
        return Err(err);
      }
      let _drainer = spawn_stderr_drainer(&mut child, false);

      let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(8));
      let mut tasks = Vec::with_capacity(batch.len());
      for (node, port) in batch.iter().zip(ports.iter().copied()) {
        let node_id = node.id.clone();
        let label = format!("[{}] {}", node.protocol.to_ascii_uppercase(), node.name);
        let url_owned = target_url.to_string();
        let permit_sem = std::sync::Arc::clone(&sem);
        let suffix = bypass_tag.to_string();
        tasks.push(tokio::spawn(async move {
          let _permit = permit_sem.acquire_owned().await;
          let local_proxy = format!("http://127.0.0.1:{port}");
          let outcome = crate::platform::test_proxy_node_for_target(&local_proxy, Some(&url_owned))
            .await
            .and_then(|res| {
              if res.ok {
                Ok((res.latency_ms, format!("{}{}", res.message, suffix)))
              } else {
                Err(res.message)
              }
            });
          (node_id, label, outcome)
        }));
      }
      for t in tasks {
        if let Ok(item) = t.await {
          results.push(item);
        }
      }
      let _ = child.kill();
      let _ = child.wait();
      let _ = std::fs::remove_file(&cfg_path);
    }

    Ok(results)
  }

  pub async fn test_subscription_nodes_temp(
    app: &AppHandle,
    nodes: &[SubscriptionNode],
    bypass_tun: bool,
    enable_ipv6: bool,
    target_url: Option<&str>,
  ) -> Result<Vec<(String, String, Result<(u64, String), String>)>, String> {
    let active: Vec<&SubscriptionNode> = nodes
      .iter()
      .filter(|n| n.enabled)
      .collect();
    if active.is_empty() {
      return Ok(Vec::new());
    }

    let bin = resolve_singbox_binary()?;
    let bypass_iface = if bypass_tun {
      detect_physical_bypass_interface()
    } else {
      None
    };
    let clean_target = target_url.map(str::trim).filter(|s| !s.is_empty());
    let mut results = if let Some(url) = clean_target {
      run_singbox_target_test_batch(app, &bin, &active, bypass_iface.as_deref(), enable_ipv6, url)
        .await?
    } else {
      run_singbox_test_batch(app, &bin, &active, bypass_iface.as_deref(), enable_ipv6).await?
    };
    if bypass_iface.is_some() {
      let failed_ids: HashSet<String> = results
        .iter()
        .filter(|(_, _, r)| r.is_err())
        .map(|(id, _, _)| id.clone())
        .collect();
      if !failed_ids.is_empty() {
        let retry_nodes: Vec<&SubscriptionNode> = active
          .iter()
          .copied()
          .filter(|n| failed_ids.contains(&n.id))
          .collect();
        let fallback_res = if let Some(url) = clean_target {
          run_singbox_target_test_batch(app, &bin, &retry_nodes, None, enable_ipv6, url).await
        } else {
          run_singbox_test_batch(app, &bin, &retry_nodes, None, enable_ipv6).await
        };
        if let Ok(fallback_results) = fallback_res {
          let fallback_ok: HashMap<String, (String, (u64, String))> = fallback_results
            .into_iter()
            .filter_map(|(id, label, r)| r.ok().map(|ok_val| (id, (label, ok_val))))
            .collect();
          if !fallback_ok.is_empty() {
            for (id, label, res) in &mut results {
              if res.is_err() {
                if let Some((fb_label, ok_val)) = fallback_ok.get(id) {
                  *label = fb_label.clone();
                  *res = Ok(ok_val.clone());
                }
              }
            }
          }
        }
      }
    }
    Ok(results)
  }
}

#[cfg(desktop)]
#[allow(unused_imports)]
pub use desktop_runtime::{
  get_chained_account_proxy, get_pool_local_nodes, get_pool_local_proxies, get_relay_local_proxy,
  get_skipped_pool_node_reason, has_bypass_route_changed, is_managed_local_port, is_runtime_alive,
  probe_chained_proxy_temp, probe_subscription_node_temp, recent_runtime_stderr_hint, shutdown_all,
  sync_pools, sync_runtime, test_subscription_nodes_temp,
};

#[cfg(not(desktop))]
pub fn is_runtime_alive() -> bool {
  true
}

#[cfg(not(desktop))]
pub fn is_managed_local_port(_port: u16) -> bool {
  false
}

#[cfg(not(desktop))]
pub fn recent_runtime_stderr_hint() -> Option<String> {
  None
}

#[cfg(desktop)]
#[allow(dead_code)]
pub fn last_sync_error() -> Option<String> {
  None
}

#[cfg(mobile)]
#[path = "singbox_mobile.rs"]
mod mobile_runtime;

#[cfg(mobile)]
#[allow(unused_imports)]
pub use mobile_runtime::{
  get_chained_account_proxy, get_pool_local_nodes, get_pool_local_proxies, get_relay_local_proxy,
  get_skipped_pool_node_reason, last_sync_error, probe_chained_proxy_temp,
  probe_subscription_node_temp, shutdown_all, sync_runtime, test_subscription_nodes_temp,
  update_android_bypass_network, validate_subscription_nodes,
};

#[cfg(not(any(desktop, mobile)))]
pub fn get_chained_account_proxy(_account_uuid: &str) -> Option<Url> {
  None
}

#[cfg(not(any(desktop, mobile)))]
#[allow(dead_code)]
pub fn get_relay_local_proxy() -> Option<Url> {
  None
}

#[cfg(not(any(desktop, mobile)))]
pub async fn probe_chained_proxy_temp(
  _app: &tauri::AppHandle,
  _relay_spec: &RelayOutboundSpec,
  _landing_url: &str,
  _entry_url: &str,
  _enable_ipv6: bool,
) -> Result<crate::platform::ProxyTestResult, String> {
  Err("当前平台不支持内置 sing-box 二级链式代理测试".to_string())
}

#[cfg(not(any(desktop, mobile)))]
pub fn get_skipped_pool_node_reason(_pool_id: &str, _node_id: &str) -> Option<String> {
  None
}

#[cfg(not(any(desktop, mobile)))]
pub async fn probe_subscription_node_temp(
  _app: &tauri::AppHandle,
  _node: &SubscriptionNode,
  _entry_url: &str,
  _bypass_tun: bool,
  _enable_ipv6: bool,
  _route_tag: &str,
) -> Result<crate::platform::ProxyTestResult, String> {
  Err("当前平台不支持内置 sing-box 节点测速".to_string())
}

#[cfg(all(test, desktop))]
mod tests {
  use super::*;

  #[test]
  fn parse_clash_yaml_supports_all_major_protocols() {
    let yaml = r#"
proxies:
  - name: "美国-VLESS"
    type: vless
    server: us.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    servername: sni.example.com
    client-fingerprint: chrome
    reality-opts:
      public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
      short-id: abcd
  - name: "日本-VMess"
    type: vmess
    server: jp.example.com
    port: 8443
    uuid: 22222222-2222-3333-4444-555555555555
    alterId: 0
    cipher: auto
    tls: true
    network: ws
    ws-opts:
      path: /ws
      headers:
        Host: jp.example.com
  - name: "香港-SS"
    type: ss
    server: hk.example.com
    port: 8388
    cipher: aes-256-gcm
    password: secret
  - name: "新加坡-Trojan"
    type: trojan
    server: sg.example.com
    port: 443
    password: tpass
    sni: sg.example.com
  - name: "美西-HY2"
    type: hysteria2
    server: hy.example.com
    port: 443
    password: hpass
    sni: hy.example.com
  - name: "韩国-TUIC"
    type: tuic
    server: kr.example.com
    port: 443
    uuid: 33333333-2222-3333-4444-555555555555
    password: kpass
    sni: kr.example.com
  - name: "台湾-AnyTLS"
    type: anytls
    server: tw.example.com
    port: 443
    password: apass
    sni: tw.example.com
    skip-cert-verify: true
    client-fingerprint: chrome
"#;
    let nodes = parse_subscription_content(yaml).unwrap();
    assert_eq!(nodes.len(), 7);
    assert_eq!(nodes[0].protocol, "vless");
    assert_eq!(nodes[1].protocol, "vmess");
    assert_eq!(nodes[2].protocol, "ss");
    assert_eq!(nodes[3].protocol, "trojan");
    assert_eq!(nodes[4].protocol, "hysteria2");
    assert_eq!(nodes[5].protocol, "tuic");
    assert_eq!(nodes[6].protocol, "anytls");

    let cfg = build_singbox_config(
      &nodes
        .iter()
        .enumerate()
        .map(|(i, n)| (18000 + i as u16, n, true))
        .collect::<Vec<_>>(),
      None,
    );
    assert_eq!(cfg["inbounds"].as_array().unwrap().len(), 7);
    assert_eq!(cfg["outbounds"].as_array().unwrap().len(), 8);
    assert_eq!(cfg["route"]["rules"].as_array().unwrap().len(), 7);

    if let Ok(bin) = desktop_runtime::resolve_singbox_binary() {
      let tmp = std::env::temp_dir().join(format!("singbox-test-{}.json", uuid::Uuid::new_v4()));
      std::fs::write(&tmp, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
      let status = std::process::Command::new(&bin)
        .arg("check")
        .arg("-c")
        .arg(&tmp)
        .status()
        .unwrap();
      let _ = std::fs::remove_file(&tmp);
      assert!(status.success(), "sing-box check failed for generated config");
    }
  }

  #[test]
  fn parse_base64_uri_list_supports_ss_vless_vmess_hy2() {
    let vmess_json = json!({
      "v": "2",
      "ps": "日本WS",
      "add": "jp.vmess.com",
      "port": "443",
      "id": "11111111-1111-1111-1111-111111111111",
      "aid": "0",
      "net": "ws",
      "host": "jp.vmess.com",
      "path": "/chat",
      "tls": "tls"
    })
    .to_string();
    let vmess_b64 = base64::engine::general_purpose::STANDARD.encode(vmess_json.as_bytes());
    let ss_creds = base64::engine::general_purpose::STANDARD.encode(b"aes-128-gcm:pass123");
    let raw_uris = format!(
      "vmess://{vmess_b64}\nss://{ss_creds}@hk.ss.com:8388#%E9%A6%99%E6%B8%AFSS\nvless://11111111-2222-3333-4444-555555555555@us.vless.com:443?security=reality&pbk=pk1&sid=s1&sni=example.com&fp=chrome#US-Reality\nhy2://mypass@sg.hy2.com:443?sni=sg.hy2.com#SG-HY2\nanytls://apass@hk.anytls.com:443?sni=hk.anytls.com&insecure=1&fp=chrome#HK-AnyTLS"
    );
    let encoded_sub = base64::engine::general_purpose::STANDARD.encode(raw_uris.as_bytes());
    let nodes = parse_subscription_content(&encoded_sub).unwrap();
    assert_eq!(nodes.len(), 5);
    assert_eq!(nodes[0].name, "日本WS");
    assert_eq!(nodes[1].name, "香港SS");
    assert_eq!(nodes[2].name, "US-Reality");
    assert_eq!(nodes[3].protocol, "hysteria2");
    assert_eq!(nodes[4].protocol, "anytls");
    assert_eq!(nodes[4].name, "HK-AnyTLS");
  }

  #[test]
  fn parse_macos_bypass_interface_detects_physical_after_tun() {
    let with_tun = "\
Routing tables
Internet:
Destination        Gateway            Flags               Netif Expire
default            link#27            UCSg                utun7
default            link#22            UCSIg               utun4
default            10.92.9.1          UGScIg                en7
";
    assert_eq!(
      parse_macos_bypass_interface(with_tun),
      Some("en7".to_string())
    );

    let without_tun = "\
Internet:
Destination        Gateway            Flags               Netif Expire
default            192.168.1.1        UGScIg                en0
";
    assert_eq!(parse_macos_bypass_interface(without_tun), None);

    let with_ipv6_zone = "\
Internet6:
Destination                             Gateway                         Flags         Netif Expire
default                                 fe80::1%utun4                   UGcIg         utun4
default                                 fe80::1%en0                     UGcIg           en0
";
    assert_eq!(
      parse_macos_bypass_interface(with_ipv6_zone),
      Some("en0".to_string())
    );

    let with_fakeip_route = "\
Internet:
Destination        Gateway            Flags               Netif Expire
default            192.168.1.1        UGScIg                en0
198.18/15          link#24            UCS                 utun6
";
    assert_eq!(
      parse_macos_bypass_interface(with_fakeip_route),
      Some("en0".to_string())
    );
  }

  #[test]
  fn parse_windows_bypass_interface_detects_physical_after_wintun() {
    let with_wintun = r#"[
      {"Name":"Shadowrocket","Desc":"Wintun Userspace Tunnel","Virtual":true,"Gw":"0.0.0.0"},
      {"Name":"Ethernet","Desc":"Realtek PCIe GbE","Virtual":false,"Gw":"192.168.1.1"}
    ]"#;
    assert_eq!(
      parse_windows_bypass_interface(with_wintun),
      Some("Ethernet".to_string())
    );

    let clash_verge_split = r#"[
      {"Name":"WLAN","Desc":"Intel Wi-Fi 6E","Virtual":false,"Gw":"192.168.1.1","Prefix":"0.0.0.0/0"},
      {"Name":"Meta","Desc":"Meta Virtual Adapter","Virtual":false,"Gw":"0.0.0.0","Prefix":"0.0.0.0/1"},
      {"Name":"Meta","Desc":"Meta Virtual Adapter","Virtual":false,"Gw":"0.0.0.0","Prefix":"128.0.0.0/1"}
    ]"#;
    assert_eq!(
      parse_windows_bypass_interface(clash_verge_split),
      Some("WLAN".to_string())
    );

    let direct_only = r#"{"Name":"WLAN","Desc":"Intel Wi-Fi","Virtual":false,"Gw":"192.168.1.1"}"#;
    assert_eq!(parse_windows_bypass_interface(direct_only), None);
  }

  #[test]
  fn build_singbox_config_with_protect_path_applies_only_to_bypass_outbounds() {
    let mut nodes = parse_subscription_content(
      "ss://YWVzLTEyOC1nY206cGFzcw@hk.example.com:8388#HK",
    )
    .unwrap();
    nodes[0]
      .outbound
      .as_object_mut()
      .unwrap()
      .insert("protect_path".to_string(), json!("/untrusted.sock"));
    let entries = vec![(19881u16, &nodes[0], true), (19882u16, &nodes[0], false)];
    let cfg = build_singbox_config_with_bypass(
      &entries,
      None,
      None,
      &[],
      Some(SingboxBypassTarget::ProtectPath("/tmp/p.sock")),
      false,
    );
    assert_eq!(cfg["outbounds"][0]["protect_path"], json!("/tmp/p.sock"));
    assert!(cfg["outbounds"][1].get("protect_path").is_none());
    assert_eq!(cfg["outbounds"][3]["tag"], json!("direct_bypass"));
    assert_eq!(cfg["outbounds"][3]["protect_path"], json!("/tmp/p.sock"));
    assert_eq!(cfg["dns"]["servers"][0]["detour"], json!("direct_bypass"));
  }

  #[test]
  fn build_singbox_test_config_injects_bypass_interface_dns_and_clash_api() {
    let nodes = parse_subscription_content("ss://YWVzLTEyOC1nY206cGFzcw@hk.example.com:8388#HK").unwrap();
    let refs: Vec<&SubscriptionNode> = nodes.iter().collect();
    let cfg = build_singbox_test_config(&refs, 19879, Some("en7"), false);
    assert_eq!(cfg["route"]["default_interface"], json!("en7"));
    assert_eq!(cfg["dns"]["final"], json!("direct_dns"));
    assert_eq!(cfg["dns"]["strategy"], json!("ipv4_only"));
    assert_eq!(cfg["outbounds"][0]["bind_interface"], json!("en7"));
    assert_eq!(cfg["outbounds"][0]["domain_resolver"]["strategy"], json!("ipv4_only"));
    assert_eq!(cfg["outbounds"][2]["tag"], json!("direct_bypass"));
    assert_eq!(
      cfg["experimental"]["clash_api"]["external_controller"],
      json!("127.0.0.1:19879")
    );
    if let Ok(bin) = desktop_runtime::resolve_singbox_binary() {
      let tmp = std::env::temp_dir().join(format!("singbox-bypass-{}.json", uuid::Uuid::new_v4()));
      std::fs::write(&tmp, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
      let status = std::process::Command::new(&bin)
        .arg("check")
        .arg("-c")
        .arg(&tmp)
        .status()
        .unwrap();
      let _ = std::fs::remove_file(&tmp);
      assert!(status.success(), "sing-box check failed for test bypass config");
    }

    let cfg_v6 = build_singbox_test_config(&refs, 19880, Some("en7"), true);
    let expected_v6_strategy = if has_ipv4_route() { "prefer_ipv4" } else { "ipv6_only" };
    assert_eq!(cfg_v6["dns"]["strategy"], json!(expected_v6_strategy));
    assert_eq!(cfg_v6["outbounds"][0]["domain_resolver"]["strategy"], json!(expected_v6_strategy));

    let dns_v6_only = build_direct_dns_block(false, false);
    assert_eq!(dns_v6_only["final"], json!("direct_dns_v6"));
    assert_eq!(dns_v6_only["strategy"], json!("ipv6_only"));
    assert_eq!(dns_v6_only["servers"][0]["type"], json!("udp"));
    assert_eq!(dns_v6_only["servers"][0]["server"], json!("2400:3200::1"));

    let mobile_direct_v4 = build_dns_block_with_mode("direct", false, true, false);
    assert_eq!(mobile_direct_v4["final"], json!("direct_dns"));
    assert_eq!(mobile_direct_v4["servers"][0]["type"], json!("udp"));
    assert_eq!(mobile_direct_v4["servers"][0]["server"], json!("223.5.5.5"));
    assert_eq!(mobile_direct_v4["servers"][0]["detour"], json!("direct"));

    let cfg_direct_v6 = build_singbox_test_config(&refs, 19881, None, true);
    assert_eq!(cfg_direct_v6["dns"]["strategy"], json!(expected_v6_strategy));
    assert_eq!(cfg_direct_v6["dns"]["servers"][0]["detour"], json!("direct"));
    if let Ok(bin) = desktop_runtime::resolve_singbox_binary() {
      let tmp = std::env::temp_dir().join(format!("singbox-direct-v6-{}.json", uuid::Uuid::new_v4()));
      std::fs::write(&tmp, serde_json::to_vec_pretty(&cfg_direct_v6).unwrap()).unwrap();
      let status = std::process::Command::new(&bin)
        .arg("check")
        .arg("-c")
        .arg(&tmp)
        .status()
        .unwrap();
      let _ = std::fs::remove_file(&tmp);
      assert!(status.success(), "sing-box check failed for direct ipv6 config");
    }

    let cfg_direct_v4 = build_singbox_test_config(&refs, 19882, None, false);
    assert!(cfg_direct_v4.get("dns").is_some(), "direct test config should include dns");
    if let Ok(bin) = desktop_runtime::resolve_singbox_binary() {
      let tmp = std::env::temp_dir().join(format!("singbox-direct-v4-{}.json", uuid::Uuid::new_v4()));
      std::fs::write(&tmp, serde_json::to_vec_pretty(&cfg_direct_v4).unwrap()).unwrap();
      let status = std::process::Command::new(&bin)
        .arg("check")
        .arg("-c")
        .arg(&tmp)
        .status()
        .unwrap();
      let _ = std::fs::remove_file(&tmp);
      assert!(status.success(), "sing-box check failed for direct ipv4 config");
    }
  }

  #[test]
  fn build_singbox_config_supports_two_hop_detour_chain() {
    let nodes = parse_subscription_content(
      "vless://11111111-2222-3333-4444-555555555555@relay.example.com:443?security=tls&sni=relay.example.com#Relay",
    )
    .unwrap();
    let pool = ProxyPool {
      id: "pool_relay".to_string(),
      name: "机场".to_string(),
      proxies: Vec::new(),
      timezone: None,
      subscription_url: None,
      node_filter: None,
      subscription_nodes: nodes.clone(),
      subscription_updated_at_ms: None,
      bypass_tun: true,
      dynamic_rotating: false,
      updated_at_ms: 0,
    };
    let relay_cfg = crate::storage::RelayProxyConfig {
      enabled: true,
      pool_id: Some("pool_relay".to_string()),
      node_id: Some(nodes[0].id.clone()),
      manual_url: None,
      bypass_tun: true,
      enable_ipv6: false,
    };
    let relay_spec = resolve_relay_outbound(&relay_cfg, &[pool]).expect("relay spec");
    let chain = ChainedAccountSpec {
      account_uuid: "11111111-1111-4111-8111-111111111111".to_string(),
      landing_url: "socks5://user1:pass1@1.2.3.4:1080".to_string(),
      relay_override: None,
    };
    let cfg = build_singbox_config_full(
      &[],
      Some(&relay_spec),
      Some(28100),
      &[(28101, &chain)],
      Some("en0"),
      false,
    );
    assert_eq!(cfg["outbounds"][0]["tag"], json!("out_relay"));
    assert_eq!(cfg["outbounds"][0]["bind_interface"], json!("en0"));
    assert_eq!(cfg["outbounds"][1]["tag"], json!("out_chain_0"));
    assert_eq!(cfg["outbounds"][1]["detour"], json!("out_relay"));
    assert!(cfg["outbounds"][1].get("bind_interface").is_none());
    assert_eq!(cfg["inbounds"].as_array().unwrap().len(), 2);

    if let Ok(bin) = desktop_runtime::resolve_singbox_binary() {
      let tmp = std::env::temp_dir().join(format!("singbox-chain-{}.json", uuid::Uuid::new_v4()));
      std::fs::write(&tmp, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
      let status = std::process::Command::new(&bin)
        .arg("check")
        .arg("-c")
        .arg(&tmp)
        .status()
        .unwrap();
      let _ = std::fs::remove_file(&tmp);
      assert!(status.success(), "sing-box check failed for 2-hop chain config");
    }
  }

  #[test]
  fn collect_active_pool_nodes_for_accounts_prioritizes_pinned_beyond_limit() {
    let nodes: Vec<SubscriptionNode> = (0..50)
      .map(|i| SubscriptionNode {
        id: format!("node_{i}"),
        name: format!("Node {i}"),
        protocol: "anytls".to_string(),
        server: format!("1.2.3.{}", i + 1),
        port: 443,
        outbound: json!({"type":"anytls","server":"1.2.3.4","server_port":443,"password":"p"}),
        enabled: true,
      })
      .collect();
    let pool = ProxyPool {
      id: "pool_1".to_string(),
      name: "P1".to_string(),
      proxies: Vec::new(),
      subscription_url: None,
      node_filter: None,
      subscription_nodes: nodes,
      subscription_updated_at_ms: None,
      timezone: None,
      bypass_tun: false,
      dynamic_rotating: false,
      updated_at_ms: 0,
    };
    let acc = crate::storage::AccountRecord {
      provider_id: crate::providers::ProviderId::muse(),
      uuid: "u_45".to_string(),
      alias: "A45".to_string(),
      account_email: None,
      group_name: None,
      created_at_ms: 0,
      auto_alias: false,
      proxy_url: None,
      proxy_via_relay: false,
      proxy_relay_url: None,
      proxy_skip_system_proxy: false,
      proxy_pool_id: Some("pool_1".to_string()),
      proxy_pool_node_id: Some("node_45".to_string()),
      proxy_session_nonce: None,
      timezone: None,
      avatar_url: None,
      quota_text: None,
      quota_percent: None,
      quota_detail: None,
      auth_state: crate::storage::AuthState::Unknown,
      auth_updated_at_ms: 0,
      credential_updated_at_ms: None,
      cookie_expires_at_ms: None,
      cookie_session_only: false,
      lightweight_chat: false,
      cue_agents: Vec::new(),
      active_cue_agent_uid: None,
      video_quota_cooldown_until_ms: None,
      video_quota_cooldown_cleared_at_ms: None,
    };
    let picked = super::collect_active_pool_nodes_for_accounts(&pool, &[acc]);
    assert_eq!(picked.len(), 50);
    assert!(picked.iter().any(|n| n.id == "node_45"));
    assert_eq!(picked[0].id, "node_45");
  }

  #[test]
  fn parse_manual_singbox_node_uses_manual_id_prefix() {
    let uri = "vless://11111111-1111-4111-8111-111111111111@1.2.3.4:443?encryption=none&security=tls#US-Test";
    let node = super::parse_manual_singbox_node(uri).expect("should parse vless uri");
    assert_eq!(node.id, format!("manual:{uri}"));
    assert!(node.enabled);
    assert_eq!(node.protocol, "vless");
    assert!(super::parse_manual_singbox_node("http://127.0.0.1:7890").is_none());
    assert!(super::parse_manual_singbox_node("socks5://127.0.0.1:1080").is_none());
  }
}
