use crate::browser_bridge::{constant_time_eq, generate_bridge_token};
use crate::desktop_tools::{classify_tool_risk, desktop_tool_schemas, DesktopToolRisk};
use crate::session_manager::SessionManager;
use crate::storage::{
  default_local_mcp_port, AccountRecord, AuthState, ComputerUseApprovalMode, GroupReplyStatus,
  LocalMcpServerConfig, LocalMcpStatus, McpDiscoveredToolInfo, McpServerConfig, McpTransportKind,
  ProxyPool,
};
use base64::Engine as _;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Manager};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

const MCP_DISCOVER_TIMEOUT: Duration = Duration::from_secs(25);
#[cfg(desktop)]
const MCP_HTTP_DISCOVER_TIMEOUT: Duration = Duration::from_secs(20);
#[cfg(desktop)]
const MCP_CALL_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
pub struct DiscoveredMcpBinding {
  pub server: McpServerConfig,
  pub remote_name: String,
}

pub fn sanitize_mcp_input_schema(raw: Value) -> Value {
  let mut obj = match raw {
    Value::Object(map) => map,
    _ => serde_json::Map::new(),
  };
  obj.remove("$schema");
  if !obj.get("type").and_then(|v| v.as_str()).is_some_and(|s| !s.trim().is_empty()) {
    obj.insert("type".to_string(), json!("object"));
  }
  if !obj.get("properties").is_some_and(|v| v.is_object()) {
    obj.insert("properties".to_string(), json!({}));
  }
  Value::Object(obj)
}

fn sanitize_ident_segment(raw: &str) -> String {
  let mut out = String::with_capacity(raw.len());
  for ch in raw.chars() {
    if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
      out.push(ch);
    } else {
      out.push('_');
    }
  }
  let trimmed = out.trim_matches('_');
  if trimmed.is_empty() {
    "item".to_string()
  } else {
    trimmed.to_string()
  }
}

pub fn build_namespaced_tool_name(
  server_id: &str,
  tool_name: &str,
  used: &mut HashMap<String, DiscoveredMcpBinding>,
) -> String {
  let sid: String = sanitize_ident_segment(server_id).chars().take(18).collect();
  let tname: String = sanitize_ident_segment(tool_name).chars().take(34).collect();
  let base = format!("mcp__{sid}__{tname}");
  if !used.contains_key(&base) {
    return base;
  }
  for idx in 2..=99 {
    let cand = format!("{base}_{idx}");
    if cand.len() <= 64 && !used.contains_key(&cand) {
      return cand;
    }
  }
  format!("mcp_{}", used.len() + 1)
}

fn parse_sse_or_json_rpc(raw_body: &str, expected_id: u64) -> Result<Value, String> {
  let trimmed = raw_body.trim();
  if trimmed.is_empty() {
    return Err("MCP HTTP 响应为空".to_string());
  }
  if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
    return Ok(val);
  }
  let mut candidate: Option<Value> = None;
  for line in trimmed.lines() {
    let l = line.trim();
    if let Some(data) = l.strip_prefix("data:") {
      let json_str = data.trim();
      if json_str.is_empty() || json_str == "[DONE]" {
        continue;
      }
      if let Ok(val) = serde_json::from_str::<Value>(json_str) {
        if val.get("id").and_then(|v| v.as_u64()) == Some(expected_id) {
          return Ok(val);
        }
        candidate = Some(val);
      }
    }
  }
  candidate.ok_or_else(|| "无法解析 MCP HTTP 响应 JSON".to_string())
}

fn extract_jsonrpc_result(resp: Value) -> Result<Value, String> {
  if let Some(err) = resp.get("error") {
    let msg = err
      .get("message")
      .and_then(|v| v.as_str())
      .unwrap_or("MCP server error");
    let code = err.get("code").and_then(|v| v.as_i64()).unwrap_or(-1);
    return Err(format!("MCP 错误 ({code}): {msg}"));
  }
  Ok(resp.get("result").cloned().unwrap_or(Value::Null))
}

fn format_mcp_call_result_text(result: &Value) -> String {
  if let Some(arr) = result.get("content").and_then(|v| v.as_array()) {
    let parts: Vec<String> = arr
      .iter()
      .filter_map(|item| {
        let kind = item.get("type").and_then(|v| v.as_str()).unwrap_or("text");
        if kind == "text" {
          item.get("text").and_then(|v| v.as_str()).map(ToString::to_string)
        } else {
          Some(item.to_string())
        }
      })
      .collect();
    if !parts.is_empty() {
      let joined = parts.join("\n");
      if result.get("isError").and_then(|v| v.as_bool()) == Some(true) {
        return format!("ERROR: {joined}");
      }
      return joined;
    }
  }
  serde_json::to_string_pretty(result).unwrap_or_else(|_| result.to_string())
}

struct StdioMcpSession {
  child: std::process::Child,
  stdin: Option<std::process::ChildStdin>,
  line_rx: std::sync::mpsc::Receiver<Result<String, String>>,
  next_id: u64,
  cancelled: Arc<AtomicBool>,
}

impl StdioMcpSession {
  fn write_msg(stdin: &mut std::process::ChildStdin, val: &Value) -> Result<(), String> {
    let s = serde_json::to_string(val).map_err(|e| e.to_string())?;
    stdin.write_all(s.as_bytes()).map_err(|e| e.to_string())?;
    stdin.write_all(b"\n").map_err(|e| e.to_string())?;
    stdin.flush().map_err(|e| e.to_string())
  }

  fn wait_for_id(
    line_rx: &std::sync::mpsc::Receiver<Result<String, String>>,
    cancelled: &AtomicBool,
    target_id: u64,
    method: &str,
    timeout: Duration,
  ) -> Result<Value, String> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
      if cancelled.load(Ordering::Relaxed) {
        return Err("MCP 操作已取消".to_string());
      }
      let now = std::time::Instant::now();
      if now >= deadline {
        return Err(format!("等待 MCP 响应超时（method={method}）"));
      }
      let slice = deadline
        .saturating_duration_since(now)
        .min(Duration::from_millis(200));
      match line_rx.recv_timeout(slice) {
        Ok(Ok(line)) => {
          let t = line.trim();
          if t.is_empty() {
            continue;
          }
          if let Ok(val) = serde_json::from_str::<Value>(t) {
            if val.get("id").and_then(|v| v.as_u64()) == Some(target_id) {
              return Ok(val);
            }
          }
        }
        Ok(Err(e)) => return Err(format!("读取 MCP 输出失败: {e}")),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
          return Err(format!("MCP 进程已退出（method={method}）"));
        }
      }
    }
  }

  fn open(
    cfg: &McpServerConfig,
    timeout: Duration,
    cancelled: Arc<AtomicBool>,
  ) -> Result<Self, String> {
    let cmd = cfg.command.trim();
    if cmd.is_empty() {
      return Err("Stdio MCP 命令不能为空".to_string());
    }
    let mut command = Command::new(cmd);
    command
      .args(&cfg.args)
      .stdin(Stdio::piped())
      .stdout(Stdio::piped())
      .stderr(Stdio::null());
    #[cfg(windows)]
    {
      use std::os::windows::process::CommandExt;
      command.creation_flags(0x08000000);
    }
    let mut child = command
      .spawn()
      .map_err(|e| format!("启动 MCP 进程「{cmd}」失败: {e}"))?;

    let mut stdin = child
      .stdin
      .take()
      .ok_or_else(|| "无法打开 MCP 标准输入".to_string())?;
    let stdout = child
      .stdout
      .take()
      .ok_or_else(|| "无法打开 MCP 标准输出".to_string())?;

    let (line_tx, line_rx) = std::sync::mpsc::channel::<Result<String, String>>();
    std::thread::spawn(move || {
      let mut reader = BufReader::new(stdout);
      let mut line = String::new();
      loop {
        line.clear();
        match reader.read_line(&mut line) {
          Ok(0) => break,
          Ok(_) => {
            if line_tx.send(Ok(line.clone())).is_err() {
              break;
            }
          }
          Err(e) => {
            let _ = line_tx.send(Err(e.to_string()));
            break;
          }
        }
      }
    });

    let init_req = json!({
      "jsonrpc": "2.0",
      "id": 1,
      "method": "initialize",
      "params": {
        "protocolVersion": "2024-11-05",
        "capabilities": {},
        "clientInfo": { "name": "diehao", "version": env!("CARGO_PKG_VERSION") }
      }
    });
    let notify_init = json!({
      "jsonrpc": "2.0",
      "method": "notifications/initialized"
    });

    let init_res = (|| {
      Self::write_msg(&mut stdin, &init_req)
        .map_err(|e| format!("写入 MCP initialize 失败: {e}"))?;
      let init_resp = Self::wait_for_id(&line_rx, &cancelled, 1, "initialize", timeout)?;
      let _ = extract_jsonrpc_result(init_resp)?;
      Self::write_msg(&mut stdin, &notify_init)
        .map_err(|e| format!("发送 MCP initialized 失败: {e}"))?;
      Ok::<(), String>(())
    })();

    if let Err(err) = init_res {
      drop(stdin);
      let _ = child.kill();
      let _ = child.wait();
      return Err(err);
    }

    Ok(Self {
      child,
      stdin: Some(stdin),
      line_rx,
      next_id: 2,
      cancelled,
    })
  }

  fn request(&mut self, method: &str, params: Value, timeout: Duration) -> Result<Value, String> {
    let req_id = self.next_id;
    self.next_id = self.next_id.saturating_add(1);
    let req = json!({
      "jsonrpc": "2.0",
      "id": req_id,
      "method": method,
      "params": params,
    });
    let stdin = self
      .stdin
      .as_mut()
      .ok_or_else(|| "MCP 标准输入已关闭".to_string())?;
    Self::write_msg(stdin, &req).map_err(|e| format!("发送 MCP {method} 失败: {e}"))?;
    let resp = Self::wait_for_id(&self.line_rx, &self.cancelled, req_id, method, timeout)?;
    extract_jsonrpc_result(resp)
  }
}

impl Drop for StdioMcpSession {
  fn drop(&mut self) {
    self.cancelled.store(true, Ordering::Relaxed);
    drop(self.stdin.take());
    let _ = self.child.kill();
    let _ = self.child.wait();
  }
}

fn stdio_jsonrpc_exchange(
  cfg: &McpServerConfig,
  method: &str,
  params: Value,
  timeout: Duration,
) -> Result<Value, String> {
  let cancelled = Arc::new(AtomicBool::new(false));
  let mut session = StdioMcpSession::open(cfg, timeout, cancelled)?;
  session.request(method, params, timeout)
}

async fn http_initialize_session(
  client: &reqwest::Client,
  cfg: &McpServerConfig,
  url: &str,
) -> Result<Option<String>, String> {
  let build_req = |rpc_body: Value, session_id: Option<&str>| {
    let mut req = client
      .post(url)
      .header(reqwest::header::CONTENT_TYPE, "application/json")
      .header(reqwest::header::ACCEPT, "application/json, text/event-stream");
    if !cfg.bearer_token.trim().is_empty() {
      req = req.bearer_auth(cfg.bearer_token.trim());
    }
    if let Some(sid) = session_id {
      if !sid.is_empty() {
        req = req.header("Mcp-Session-Id", sid);
      }
    }
    req.json(&rpc_body)
  };

  let init_resp = build_req(
    json!({
      "jsonrpc": "2.0",
      "id": 1,
      "method": "initialize",
      "params": {
        "protocolVersion": "2024-11-05",
        "capabilities": {},
        "clientInfo": { "name": "diehao", "version": env!("CARGO_PKG_VERSION") }
      }
    }),
    None,
  )
  .send()
  .await
  .map_err(|e| format!("初始化 MCP HTTP 会话失败: {e}"))?;
  let init_status = init_resp.status();
  let session_id = init_resp
    .headers()
    .get("mcp-session-id")
    .and_then(|v| v.to_str().ok())
    .map(|s| s.trim().to_string())
    .filter(|s| !s.is_empty());
  if !init_status.is_success() {
    let err_body = init_resp.text().await.unwrap_or_default();
    return Err(format!("MCP HTTP initialize {init_status}: {err_body}"));
  }
  let _ = build_req(
    json!({
      "jsonrpc": "2.0",
      "method": "notifications/initialized",
      "params": {}
    }),
    session_id.as_deref(),
  )
  .send()
  .await;
  Ok(session_id)
}

async fn http_send_rpc(
  client: &reqwest::Client,
  cfg: &McpServerConfig,
  url: &str,
  session_id: Option<&str>,
  method: &str,
  params: Value,
) -> Result<Value, (u16, String)> {
  let mut req = client
    .post(url)
    .header(reqwest::header::CONTENT_TYPE, "application/json")
    .header(reqwest::header::ACCEPT, "application/json, text/event-stream");
  if !cfg.bearer_token.trim().is_empty() {
    req = req.bearer_auth(cfg.bearer_token.trim());
  }
  if let Some(sid) = session_id {
    if !sid.is_empty() {
      req = req.header("Mcp-Session-Id", sid);
    }
  }
  let resp = req
    .json(&json!({
      "jsonrpc": "2.0",
      "id": 2,
      "method": method,
      "params": params
    }))
    .send()
    .await
    .map_err(|e| (0u16, format!("请求 MCP HTTP 服务失败: {e}")))?;

  let status = resp.status();
  let text = resp
    .text()
    .await
    .map_err(|e| (0u16, format!("读取 MCP HTTP 响应失败: {e}")))?;
  if !status.is_success() {
    return Err((status.as_u16(), format!("MCP HTTP {status}: {text}")));
  }
  let parsed = parse_sse_or_json_rpc(&text, 2).map_err(|e| (0u16, e))?;
  extract_jsonrpc_result(parsed).map_err(|e| (0u16, e))
}

async fn http_jsonrpc_exchange(
  cfg: &McpServerConfig,
  method: &str,
  params: Value,
  timeout: Duration,
) -> Result<Value, String> {
  let url = cfg.url.trim();
  if url.is_empty() {
    return Err("HTTP MCP URL 不能为空".to_string());
  }
  let client = crate::platform::new_reqwest_client_builder()
    .connect_timeout(Duration::from_secs(8))
    .timeout(timeout)
    .build()
    .map_err(|e| format!("初始化 HTTP MCP 客户端失败: {e}"))?;

  let session_id = http_initialize_session(&client, cfg, url).await?;
  http_send_rpc(&client, cfg, url, session_id.as_deref(), method, params)
    .await
    .map_err(|(_, msg)| msg)
}

async fn mcp_jsonrpc_call(
  cfg: &McpServerConfig,
  method: &str,
  params: Value,
  timeout: Duration,
) -> Result<Value, String> {
  match cfg.transport {
    McpTransportKind::Stdio => {
      let cfg_owned = cfg.clone();
      let m_owned = method.to_string();
      tokio::task::spawn_blocking(move || {
        stdio_jsonrpc_exchange(&cfg_owned, &m_owned, params, timeout)
      })
      .await
      .map_err(|e| format!("Stdio MCP 执行异常: {e}"))?
    }
    McpTransportKind::Http => http_jsonrpc_exchange(cfg, method, params, timeout).await,
  }
}

fn extract_raw_tools(result: &Value) -> Vec<(String, String, Value)> {
  result
    .get("tools")
    .and_then(|v| v.as_array())
    .cloned()
    .unwrap_or_default()
    .into_iter()
    .filter_map(|t| {
      let name = t.get("name").and_then(|v| v.as_str())?.trim().to_string();
      if name.is_empty() {
        return None;
      }
      let desc = t
        .get("description")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
      let schema = sanitize_mcp_input_schema(
        t.get("inputSchema")
          .cloned()
          .unwrap_or_else(|| json!({ "type": "object", "properties": {} })),
      );
      Some((name, desc, schema))
    })
    .collect()
}

pub async fn list_server_tools(cfg: &McpServerConfig) -> Result<Vec<McpDiscoveredToolInfo>, String> {
  let result = mcp_jsonrpc_call(cfg, "tools/list", json!({}), MCP_DISCOVER_TIMEOUT).await?;
  Ok(
    extract_raw_tools(&result)
      .into_iter()
      .map(|(name, description, _)| McpDiscoveredToolInfo { name, description })
      .collect(),
  )
}

#[cfg(desktop)]
pub struct McpClientPool {
  stdio_sessions: tokio::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<StdioMcpSession>>>>,
  stdio_cancel_flags: StdMutex<Vec<Arc<AtomicBool>>>,
  http_sessions: tokio::sync::Mutex<HashMap<String, String>>,
}

#[cfg(desktop)]
impl Drop for McpClientPool {
  fn drop(&mut self) {
    if let Ok(flags) = self.stdio_cancel_flags.lock() {
      for flag in flags.iter() {
        flag.store(true, Ordering::Relaxed);
      }
    }
  }
}

#[cfg(desktop)]
impl McpClientPool {
  pub fn new() -> Self {
    Self {
      stdio_sessions: tokio::sync::Mutex::new(HashMap::new()),
      stdio_cancel_flags: StdMutex::new(Vec::new()),
      http_sessions: tokio::sync::Mutex::new(HashMap::new()),
    }
  }

  fn track_cancel_flag(&self, flag: Arc<AtomicBool>) {
    if let Ok(mut flags) = self.stdio_cancel_flags.lock() {
      flags.push(flag);
    }
  }

  async fn open_and_store_stdio_session(
    &self,
    cfg: &McpServerConfig,
  ) -> Result<Arc<tokio::sync::Mutex<StdioMcpSession>>, String> {
    let cancel_flag = Arc::new(AtomicBool::new(false));
    self.track_cancel_flag(Arc::clone(&cancel_flag));
    let cfg_owned = cfg.clone();
    let session = tokio::task::spawn_blocking(move || {
      StdioMcpSession::open(&cfg_owned, MCP_DISCOVER_TIMEOUT, cancel_flag)
    })
    .await
    .map_err(|e| format!("启动 MCP「{}」异常: {e}", cfg.name))??;
    let arc = Arc::new(tokio::sync::Mutex::new(session));
    self
      .stdio_sessions
      .lock()
      .await
      .insert(cfg.id.clone(), Arc::clone(&arc));
    Ok(arc)
  }

  async fn discover_single_server(
    &self,
    srv: &McpServerConfig,
  ) -> Result<Vec<(String, String, Value)>, String> {
    match srv.transport {
      McpTransportKind::Stdio => {
        let session_arc = self.open_and_store_stdio_session(srv).await?;
        let mut guard = session_arc.lock_owned().await;
        let res = tokio::task::spawn_blocking(move || {
          guard.request("tools/list", json!({}), MCP_DISCOVER_TIMEOUT)
        })
        .await
        .map_err(|e| format!("读取 MCP「{}」工具列表异常: {e}", srv.name))?;
        match res {
          Ok(val) => Ok(extract_raw_tools(&val)),
          Err(err) => {
            self.stdio_sessions.lock().await.remove(&srv.id);
            Err(err)
          }
        }
      }
      McpTransportKind::Http => {
        let url = srv.url.trim();
        if url.is_empty() {
          return Err("HTTP MCP URL 不能为空".to_string());
        }
        let client = crate::platform::new_reqwest_client_builder()
          .connect_timeout(Duration::from_secs(8))
          .timeout(MCP_HTTP_DISCOVER_TIMEOUT)
          .build()
          .map_err(|e| format!("初始化 HTTP MCP 客户端失败: {e}"))?;
        let session_id = http_initialize_session(&client, srv, url).await?;
        if let Some(ref sid) = session_id {
          self.http_sessions.lock().await.insert(srv.id.clone(), sid.clone());
        }
        let val = http_send_rpc(
          &client,
          srv,
          url,
          session_id.as_deref(),
          "tools/list",
          json!({}),
        )
        .await
        .map_err(|(_, msg)| msg)?;
        Ok(extract_raw_tools(&val))
      }
    }
  }

  pub async fn discover_enabled_tools(
    &self,
    servers: &[McpServerConfig],
  ) -> (Vec<Value>, HashMap<String, DiscoveredMcpBinding>, Vec<String>) {
    let enabled: Vec<McpServerConfig> = servers.iter().filter(|s| s.enabled).cloned().collect();
    if enabled.is_empty() {
      return (Vec::new(), HashMap::new(), Vec::new());
    }
    let futs = enabled.into_iter().map(|srv| async move {
      let res = self.discover_single_server(&srv).await;
      (srv, res)
    });
    let results = futures_util::future::join_all(futs).await;
    let mut schemas = Vec::new();
    let mut map: HashMap<String, DiscoveredMcpBinding> = HashMap::new();
    let mut warnings = Vec::new();
    for (srv, res) in results {
      let tools = match res {
        Ok(t) => t,
        Err(err) => {
          warnings.push(format!("{}：{}", srv.name, err));
          continue;
        }
      };
      for (remote_name, description, input_schema) in tools {
        let exposed_name = build_namespaced_tool_name(&srv.id, &remote_name, &mut map);
        let safe_desc = if description.trim().is_empty() {
          format!("[MCP:{}] {}", srv.name, remote_name)
        } else {
          format!("[MCP:{}] {}", srv.name, description.trim())
        };
        let binding = DiscoveredMcpBinding {
          server: srv.clone(),
          remote_name,
        };
        schemas.push(json!({
          "type": "function",
          "function": {
            "name": exposed_name,
            "description": safe_desc,
            "parameters": input_schema,
          }
        }));
        map.insert(exposed_name, binding);
      }
    }
    (schemas, map, warnings)
  }

  pub async fn call_tool(
    &self,
    binding: &DiscoveredMcpBinding,
    arguments: Value,
  ) -> Result<String, String> {
    let params = json!({
      "name": binding.remote_name,
      "arguments": arguments,
    });
    let result = match binding.server.transport {
      McpTransportKind::Stdio => {
        let existing = self
          .stdio_sessions
          .lock()
          .await
          .get(&binding.server.id)
          .cloned();
        let session_arc = match existing {
          Some(s) => s,
          None => self.open_and_store_stdio_session(&binding.server).await?,
        };
        let mut guard = session_arc.lock_owned().await;
        let res = tokio::task::spawn_blocking(move || {
          guard.request("tools/call", params, MCP_CALL_TIMEOUT)
        })
        .await
        .map_err(|e| format!("Stdio MCP 执行异常: {e}"))?;
        if res.is_err() {
          self.stdio_sessions.lock().await.remove(&binding.server.id);
        }
        res?
      }
      McpTransportKind::Http => {
        let url = binding.server.url.trim();
        if url.is_empty() {
          return Err("HTTP MCP URL 不能为空".to_string());
        }
        let client = crate::platform::new_reqwest_client_builder()
          .connect_timeout(Duration::from_secs(8))
          .timeout(MCP_CALL_TIMEOUT)
          .build()
          .map_err(|e| format!("初始化 HTTP MCP 客户端失败: {e}"))?;
        let mut sid = self.http_sessions.lock().await.get(&binding.server.id).cloned();
        if sid.is_none() {
          sid = http_initialize_session(&client, &binding.server, url).await?;
          if let Some(ref s) = sid {
            self
              .http_sessions
              .lock()
              .await
              .insert(binding.server.id.clone(), s.clone());
          }
        }
        match http_send_rpc(
          &client,
          &binding.server,
          url,
          sid.as_deref(),
          "tools/call",
          params.clone(),
        )
        .await
        {
          Ok(val) => val,
          Err((code, msg)) if code == 400 || code == 404 => {
            let new_sid = http_initialize_session(&client, &binding.server, url).await?;
            if let Some(ref s) = new_sid {
              self
                .http_sessions
                .lock()
                .await
                .insert(binding.server.id.clone(), s.clone());
            } else {
              self.http_sessions.lock().await.remove(&binding.server.id);
            }
            http_send_rpc(
              &client,
              &binding.server,
              url,
              new_sid.as_deref(),
              "tools/call",
              params,
            )
            .await
            .map_err(|(_, e)| if e.is_empty() { msg } else { e })?
          }
          Err((_, msg)) => return Err(msg),
        }
      }
    };
    Ok(format_mcp_call_result_text(&result))
  }
}

pub fn build_openai_tool_schemas_with_mcp(
  base_schemas: &[Value],
  mcp_schemas: &[Value],
) -> Vec<Value> {
  let studio_schemas: Vec<Value> = diehao_studio_tools_to_mcp_list()
    .into_iter()
    .map(|t| {
      json!({
        "type": "function",
        "function": {
          "name": t["name"],
          "description": t["description"],
          "parameters": t["inputSchema"],
        }
      })
    })
    .collect();
  let mut combined = Vec::with_capacity(base_schemas.len() + mcp_schemas.len() + studio_schemas.len());
  combined.extend_from_slice(base_schemas);
  combined.extend_from_slice(mcp_schemas);
  combined.extend(studio_schemas);
  combined
}

pub fn desktop_tools_to_mcp_list() -> Vec<Value> {
  desktop_tool_schemas()
    .into_iter()
    .filter_map(|item| {
      let fn_obj = item.get("function")?;
      let name = fn_obj.get("name")?.as_str()?;
      let description = fn_obj.get("description").and_then(|v| v.as_str()).unwrap_or("");
      let input_schema = fn_obj
        .get("parameters")
        .cloned()
        .unwrap_or_else(|| json!({ "type": "object", "properties": {} }));
      Some(json!({
        "name": name,
        "description": description,
        "inputSchema": input_schema,
      }))
    })
    .collect()
}

#[derive(Debug, Clone)]
struct IsolatedSessionTaskState {
  session_id: Option<String>,
  request_node_id: String,
  status: GroupReplyStatus,
  done: bool,
  content: String,
  media: Vec<crate::storage::GroupMediaAttachment>,
  pending_approval: Option<crate::storage::DirectApprovalRequest>,
  error: Option<String>,
  error_kind_override: Option<&'static str>,
  submitted: Option<bool>,
  needs_verify: bool,
}

#[derive(Debug, Clone)]
struct LocalMcpTaskRecord {
  task_id: String,
  kind: String,
  provider_id: String,
  account_uuid: String,
  account_alias: String,
  group_id: String,
  user_msg_id: String,
  assistant_msg_id: String,
  session_id: Option<String>,
  request_node_id: Option<String>,
  isolated_state: Option<Arc<tokio::sync::Mutex<IsolatedSessionTaskState>>>,
  cancel_tx: Option<Arc<StdMutex<Option<oneshot::Sender<()>>>>>,
  created_at_ms: u64,
}

#[cfg(test)]
const MAX_LOCAL_MCP_TASKS: usize = crate::storage::DEFAULT_LOCAL_MCP_MAX_TASKS as usize;

type LocalMcpTaskMap = Arc<tokio::sync::Mutex<HashMap<String, LocalMcpTaskRecord>>>;

pub fn diehao_studio_tools_to_mcp_list() -> Vec<Value> {
  vec![
    json!({
      "name": "diehao_studio_list_projects",
      "description": "列出叠号创意工作台（Studio）的无限画布项目与能力池。",
      "inputSchema": { "type": "object", "properties": {} }
    }),
    json!({
      "name": "diehao_studio_create_workflow",
      "description": "在叠号创意工作台（无限画布）自动创建多节点工作流并自动排版连线，可选自动运行。节点类型支持 text/asset/ai_write/ai_image/pick_image/ai_video/export。",
      "inputSchema": {
        "type": "object",
        "properties": {
          "name": { "type": "string", "description": "工作流项目名称。" },
          "nodes": {
            "type": "array",
            "items": {
              "type": "object",
              "properties": {
                "key": { "type": "string" },
                "kind": { "type": "string" },
                "title": { "type": "string" },
                "prompt": { "type": "string" },
                "image_path": { "type": "string", "description": "可选，本地参考图绝对路径。" },
                "duration_secs": { "type": "number", "description": "可选，视频时长（1~600 秒）。" },
                "aspect_ratio": { "type": "string", "description": "可选，如 16:9 / 9:16 / 1:1。" },
                "candidate_count": { "type": "number" },
                "provider_id": { "type": "string" },
                "account_uuid": { "type": "string" },
                "pool_id": { "type": "string" }
              },
              "required": ["kind"]
            }
          },
          "edges": {
            "type": "array",
            "items": {
              "type": "object",
              "properties": {
                "from": { "type": "string" },
                "to": { "type": "string" },
                "from_port": { "type": "string" },
                "to_port": { "type": "string" }
              },
              "required": ["from", "to"]
            }
          },
          "auto_run": { "type": "boolean", "description": "可选，创建后是否立即启动运行。" }
        },
        "required": ["nodes"]
      }
    }),
    json!({
      "name": "diehao_studio_run_workflow",
      "description": "启动指定的创意工作台画布项目运行。",
      "inputSchema": {
        "type": "object",
        "properties": {
          "project_id": { "type": "string" },
          "target_node_id": { "type": "string" },
          "scope": { "type": "string", "description": "full_canvas / single_node / downstream" }
        },
        "required": ["project_id"]
      }
    }),
    json!({
      "name": "diehao_studio_get_status",
      "description": "查询指定创意工作台画布项目的节点状态与已完成产物的本地文件路径。",
      "inputSchema": {
        "type": "object",
        "properties": {
          "project_id": { "type": "string" }
        },
        "required": ["project_id"]
      }
    }),
  ]
}

pub fn diehao_tools_to_mcp_list() -> Vec<Value> {
  let mut list = vec![
    json!({
      "name": "diehao_list_accounts",
      "description": "查询叠号中已登录的 AI 账号列表、在线状态、剩余额度、分组、脱敏代理池归属与支持能力（严格脱敏，不包含 Cookie、Token 或代理凭证）。",
      "inputSchema": {
        "type": "object",
        "properties": {
          "provider_id": { "type": "string", "description": "可选，按平台筛选（如 muse、hark、cue、xiaodou、dot、external）。" },
          "only_online": { "type": "boolean", "description": "可选，为 true 时仅返回在线（未登出）账号。" },
          "proxy_pool_id": { "type": "string", "description": "可选，按代理池 ID 精确筛选。" },
          "proxy_pool_name": { "type": "string", "description": "可选，按代理池名称大小写不敏感精确筛选。" },
          "group_name": { "type": "string", "description": "可选，按账号分组名称大小写不敏感精确筛选。" },
          "exclude_video_cooldown": { "type": "boolean", "description": "可选，为 true 时排除当前处于视频额度冷却期内的账号。" }
        }
      }
    }),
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
      "name": "diehao_ask_account",
      "description": "调用叠号中的指定 AI 账号（或按平台/代理池/分组自动优选在线、未冷却且剩余额度最高的账号）发送消息并等待回复。支持传入本地附件路径（参考图/文档）。",
      "inputSchema": {
        "type": "object",
        "properties": {
          "prompt": { "type": "string", "description": "要发送给 AI 账号的提示词或任务描述。" },
          "account_uuid": { "type": "string", "description": "可选，精确指定账号 UUID。" },
          "alias": { "type": "string", "description": "可选，按账号别名/昵称匹配。" },
          "provider_id": { "type": "string", "description": "可选，指定平台（如 muse、hark、cue、xiaodou、dot、external）。未指定账号时自动选最优在线账号。" },
          "proxy_pool_id": { "type": "string", "description": "可选，自动选号时限定仅从指定代理池 ID 中优选。" },
          "proxy_pool_name": { "type": "string", "description": "可选，自动选号时限定仅从指定代理池名称（大小写不敏感）中优选。" },
          "group_name": { "type": "string", "description": "可选，自动选号时限定仅从指定账号分组（大小写不敏感）中优选。" },
          "exclude_video_cooldown": { "type": "boolean", "description": "可选，为 true 时自动选号严格排除处于视频冷却期内的账号（默认也会自动优先避开冷却号）。" },
          "attachment_paths": {
            "type": "array",
            "items": { "type": "string" },
            "description": "可选，本地附件文件绝对路径列表（最多 6 个，单文件不超过 50MB）。"
          },
          "new_session": {
            "type": "boolean",
            "description": "可选，设为 true 时本次调用以独立新会话执行（Muse 原生创建 origin=fresh 独立会话，不拼接历史消息、不复用也不覆盖已绑定线程），避免多任务互串上下文；省略时使用本地 MCP 设置中的默认值。不可与 session_id 同时为 true。"
          },
          "session_id": {
            "type": "string",
            "description": "可选，显式指定要续接的远端持久化隔离会话 ID（例如 diehao_create_session 返回值）。传入后走 Headless 隔离会话通道（零桌面窗口污染、不拼本地历史、禁用自动换号），且必须同时指定 account_uuid 或 alias；若会话不存在或跨号不匹配直接返回 error_kind=session_not_found（绝不静默建聊或换号）。"
          },
          "request_node_id": {
            "type": "string",
            "description": "可选，调用方生成的请求关联/防重幂等键（建议 UUID，不超过 128 字符），透传至远端会话 node_id。配合 session_id（或 new_session=true）使用 Headless 隔离会话通道；断流或重启后可凭 (account_uuid, session_id, request_node_id) 调用 diehao_get_session_turn 只读核查原单结果。省略时隔离通道自动生成 UUID 并在回执中返回。"
          },
          "auto_approve": {
            "type": "boolean",
            "description": "可选，仅 Headless 隔离会话通道生效：控制遇到远端审批挂起时是否自动放行非破坏性操作；省略时跟随叠号全局自动审批开关；设为 false 可立即以 status=waiting_approval 及 pending_approval 返回交由调用方处理。"
          },
          "raw_prompt": {
            "type": "boolean",
            "description": "可选，默认 true：跳过叠号全局笔记/桌面控制/画布系统提示词前缀注入与回复后置动作执行，确保提示词原样送达且不触发宿主机副作用；如需复用笔记/桌面控制能力可显式设为 false。"
          },
          "disable_auto_switch": {
            "type": "boolean",
            "description": "可选，禁用 Muse 视频额度耗尽时的内部静默换号。显式指定 account_uuid 或 alias 时默认 true；未指定具体账号时默认 false（跟随全局设置）。"
          },
          "wait_timeout_secs": { "type": "number", "description": "可选，同步等待回复的超时秒数（默认 90，范围 5~600）。" }
        },
        "required": ["prompt"]
      }
    }),
    json!({
      "name": "diehao_start_task",
      "description": "异步提交耗时任务（如生图、图生视频）到叠号指定账号（或按平台/代理池/分组自动优选），立即返回 task_id，后续可用 diehao_get_task / diehao_get_tasks 轮询进度与本地成片路径。",
      "inputSchema": {
        "type": "object",
        "properties": {
          "prompt": { "type": "string", "description": "任务提示词。" },
          "account_uuid": { "type": "string", "description": "可选，精确指定账号 UUID。" },
          "alias": { "type": "string", "description": "可选，按账号别名匹配。" },
          "provider_id": { "type": "string", "description": "可选，指定平台，自动选最优在线账号。" },
          "proxy_pool_id": { "type": "string", "description": "可选，自动选号时限定仅从指定代理池 ID 中优选。" },
          "proxy_pool_name": { "type": "string", "description": "可选，自动选号时限定仅从指定代理池名称（大小写不敏感）中优选。" },
          "group_name": { "type": "string", "description": "可选，自动选号时限定仅从指定账号分组（大小写不敏感）中优选。" },
          "exclude_video_cooldown": { "type": "boolean", "description": "可选，为 true 时自动选号严格排除处于视频冷却期内的账号（默认也会自动优先避开冷却号）。" },
          "attachment_paths": {
            "type": "array",
            "items": { "type": "string" },
            "description": "可选，本地附件文件绝对路径列表（最多 6 个）。"
          },
          "new_session": {
            "type": "boolean",
            "description": "可选，设为 true 时本次异步任务以独立新会话执行（Muse 原生创建 origin=fresh 独立会话，不拼接历史消息、不复用也不覆盖已绑定线程），避免多任务互串上下文；省略时使用本地 MCP 设置中的默认值。不可与 session_id 同时为 true。"
          },
          "session_id": {
            "type": "string",
            "description": "可选，显式指定要续接的远端持久化隔离会话 ID（例如 diehao_create_session 返回值）。传入后走 Headless 隔离会话通道（零桌面窗口污染、不拼本地历史、禁用自动换号），且必须同时指定 account_uuid 或 alias；若会话不存在或跨号不匹配直接返回 error_kind=session_not_found（绝不静默建聊或换号）。"
          },
          "request_node_id": {
            "type": "string",
            "description": "可选，调用方生成的请求关联/防重幂等键（建议 UUID，不超过 128 字符），透传至远端会话 node_id。配合 session_id（或 new_session=true）使用 Headless 隔离会话通道；断流或重启后可凭 (account_uuid, session_id, request_node_id) 调用 diehao_get_session_turn 只读核查原单结果。省略时隔离通道自动生成 UUID 并在回执中返回。"
          },
          "auto_approve": {
            "type": "boolean",
            "description": "可选，仅 Headless 隔离会话通道生效：控制遇到远端审批挂起时是否自动放行非破坏性操作；省略时跟随叠号全局自动审批开关；设为 false 可立即以 status=waiting_approval 及 pending_approval 返回交由调用方处理。"
          },
          "raw_prompt": {
            "type": "boolean",
            "description": "可选，默认 true：跳过叠号全局笔记/桌面控制/画布系统提示词前缀注入与回复后置动作执行，确保提示词原样送达且不触发宿主机副作用；如需复用笔记/桌面控制能力可显式设为 false。"
          },
          "disable_auto_switch": {
            "type": "boolean",
            "description": "可选，禁用 Muse 视频额度耗尽时的内部静默换号。显式指定 account_uuid 或 alias 时默认 true；未指定具体账号时默认 false（跟随全局设置）。"
          }
        },
        "required": ["prompt"]
      }
    }),
    json!({
      "name": "diehao_get_task",
      "description": "根据 task_id 查询通过 diehao_start_task / diehao_ask_account / diehao_send_group 提交的任务状态、文本回复与已缓存媒体的绝对路径。",
      "inputSchema": {
        "type": "object",
        "properties": {
          "task_id": { "type": "string", "description": "任务 ID。" }
        },
        "required": ["task_id"]
      }
    }),
    json!({
      "name": "diehao_get_tasks",
      "description": "按 task_ids 批量查询多个异步任务的最新状态、文本回复与已缓存媒体绝对路径（单次最多 100 个，轻量定向读取）。",
      "inputSchema": {
        "type": "object",
        "properties": {
          "task_ids": {
            "type": "array",
            "items": { "type": "string" },
            "description": "要批量查询的 task_id 列表（1~100 个）。"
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
          "history_limit": { "type": "number", "description": "可选，拉取远端会话历史事件条数上限（默认 60，范围 10~200）。" }
        },
        "required": ["session_id", "request_node_id"]
      }
    }),
    json!({
      "name": "diehao_resolve_session_approval",
      "description": "对 Headless 隔离会话中处于 waiting_approval 状态的远端审批请求提交决策（如 allow_once / allow_always / deny）并继续接收该轮回复（不触碰桌面聊天窗）。",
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
          "wait_timeout_secs": { "type": "number", "description": "可选，同步等待恢复完成的超时秒数（默认 90，范围 0~600；0 表示立即异步返回 task_id）。" }
        },
        "required": ["session_id", "request_node_id", "approval_id", "decision"]
      }
    }),
    json!({
      "name": "diehao_list_groups",
      "description": "列出叠号中的多 Agent 群聊及其脱敏成员信息。",
      "inputSchema": {
        "type": "object",
        "properties": {}
      }
    }),
    json!({
      "name": "diehao_send_group",
      "description": "向叠号多 Agent 群聊发送消息并触发群内成员协作回复。wait_timeout_secs=0 时立即异步返回 task_id。",
      "inputSchema": {
        "type": "object",
        "properties": {
          "content": { "type": "string", "description": "发送给群聊的消息内容。" },
          "group_id": { "type": "string", "description": "可选，群聊 ID。" },
          "group_name": { "type": "string", "description": "可选，按群聊名称匹配。" },
          "attachment_paths": {
            "type": "array",
            "items": { "type": "string" },
            "description": "可选，本地附件文件绝对路径列表（最多 6 个）。"
          },
          "wait_timeout_secs": { "type": "number", "description": "可选，等待群聊回复的超时秒数（默认 90，范围 0~600；0 表示异步返回 task_id）。" }
        },
        "required": ["content"]
      }
    }),
    json!({
      "name": "diehao_list_notes",
      "description": "搜索或列出叠号笔记本中的笔记条目。",
      "inputSchema": {
        "type": "object",
        "properties": {
          "query": { "type": "string", "description": "可选，关键词过滤（匹配标题、内容、标签）。" },
          "limit": { "type": "number", "description": "可选，返回数量上限（默认 20，最大 100）。" }
        }
      }
    }),
    json!({
      "name": "diehao_upsert_note",
      "description": "新建或更新叠号笔记本中的一条笔记（可用于跨 Agent 共享记忆与上下文）。",
      "inputSchema": {
        "type": "object",
        "properties": {
          "id": { "type": "string", "description": "可选，指定要更新的笔记 ID；为空则新建。" },
          "title": { "type": "string", "description": "笔记标题。" },
          "content": { "type": "string", "description": "笔记正文（支持 Markdown）。" },
          "tags": {
            "type": "array",
            "items": { "type": "string" },
            "description": "可选，标签列表。"
          },
          "pinned": { "type": "boolean", "description": "可选，是否置顶。" }
        },
        "required": ["title", "content"]
      }
    }),
  ];
  list.extend(diehao_studio_tools_to_mcp_list());
  list
}

fn now_epoch_ms() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_millis() as u64)
    .unwrap_or(0)
}

fn account_capabilities_for_provider(pid: &str) -> Vec<&'static str> {
  match pid {
    "muse" => vec!["text", "image_gen", "video_gen", "attachment"],
    "hark" => vec!["text", "image_gen", "attachment"],
    "cue" => vec!["text", "attachment"],
    "xiaodou" => vec!["text", "image_gen", "attachment"],
    "dot" => vec!["text", "image_gen", "attachment"],
    "external" => vec!["text", "attachment"],
    _ => vec!["text"],
  }
}

fn supports_direct_chat_provider(pid: &str) -> bool {
  matches!(pid, "muse" | "hark" | "cue" | "xiaodou" | "dot" | "external")
}

fn resolve_proxy_pool_name<'a>(
  proxy_pools: &'a [ProxyPool],
  pool_id: Option<&str>,
) -> Option<&'a str> {
  let id = pool_id?.trim();
  if id.is_empty() {
    return None;
  }
  proxy_pools
    .iter()
    .find(|p| p.id == id)
    .map(|p| p.name.as_str())
}

fn sanitize_account_for_mcp(
  acc: &AccountRecord,
  provider_name: &str,
  proxy_pool_name: Option<&str>,
) -> Value {
  let pid = acc.provider_id.as_str();
  let auth_state = match acc.auth_state {
    AuthState::Authenticated => "logged_in",
    AuthState::LoggedOut => "logged_out",
    AuthState::Unknown => "unknown",
  };
  let quota_summary = acc
    .quota_text
    .clone()
    .unwrap_or_default();
  let quota_detail = acc.quota_detail.as_ref().map(|d| serde_json::to_value(d).unwrap_or(Value::Null));
  let failover_rt = acc
    .proxy_pool_id
    .as_deref()
    .and_then(|pid| crate::proxy_failover::get_account_runtime_state(pid, &acc.uuid));
  let proxy_failover_active = failover_rt.as_ref().is_some_and(|rt| rt.failover_active);
  let active_proxy_node_name = failover_rt
    .as_ref()
    .and_then(|rt| rt.active_node_name.clone());
  json!({
    "provider_id": pid,
    "provider_name": provider_name,
    "account_uuid": acc.uuid,
    "alias": acc.alias,
    "group_name": acc.group_name,
    "auth_state": auth_state,
    "lightweight_chat": acc.lightweight_chat,
    "quota_summary": quota_summary,
    "quota_percent": acc.quota_percent,
    "quota_detail": quota_detail,
    "video_quota_cooldown_until_ms": acc.video_quota_cooldown_until_ms,
    "proxy_pool_id": acc.proxy_pool_id,
    "proxy_pool_name": proxy_pool_name,
    "proxy_failover_active": proxy_failover_active,
    "active_proxy_node_name": active_proxy_node_name,
    "supports_direct_chat": supports_direct_chat_provider(pid),
    "capabilities": account_capabilities_for_provider(pid),
  })
}

#[allow(clippy::too_many_arguments)]
fn list_accounts_for_mcp(
  accounts: &[AccountRecord],
  providers: &[crate::providers::ProviderInfo],
  proxy_pools: &[ProxyPool],
  provider_filter: Option<&str>,
  only_online: bool,
  proxy_pool_id_filter: Option<&str>,
  proxy_pool_name_filter: Option<&str>,
  group_name_filter: Option<&str>,
  exclude_video_cooldown: bool,
  now_ms: u64,
  exclude_key: Option<&crate::storage::AccountKey>,
) -> Vec<Value> {
  let pool_name_filter_lower = proxy_pool_name_filter.map(str::to_lowercase);
  let group_name_filter_lower = group_name_filter.map(str::to_lowercase);
  accounts
    .iter()
    .filter(|a| {
      exclude_key
        .map(|ex| !(ex.provider_id == a.provider_id && ex.uuid == a.uuid))
        .unwrap_or(true)
    })
    .filter(|a| {
      provider_filter
        .map(|p| a.provider_id.as_str().eq_ignore_ascii_case(p))
        .unwrap_or(true)
    })
    .filter(|a| !only_online || a.auth_state != AuthState::LoggedOut)
    .filter(|a| {
      !exclude_video_cooldown
        || !a.video_quota_cooldown_until_ms.is_some_and(|u| u > now_ms)
    })
    .filter(|a| {
      proxy_pool_id_filter
        .map(|pid| a.proxy_pool_id.as_deref() == Some(pid))
        .unwrap_or(true)
    })
    .filter(|a| {
      if let Some(ref target_group) = group_name_filter_lower {
        a.group_name
          .as_deref()
          .is_some_and(|g| g.trim().to_lowercase() == *target_group)
      } else {
        true
      }
    })
    .filter_map(|a| {
      let pool_name = resolve_proxy_pool_name(proxy_pools, a.proxy_pool_id.as_deref());
      if let Some(ref target_lower) = pool_name_filter_lower {
        if !pool_name.is_some_and(|n| n.to_lowercase() == *target_lower) {
          return None;
        }
      }
      let pname = providers
        .iter()
        .find(|p| p.id == a.provider_id)
        .map(|p| p.name.as_str())
        .unwrap_or_else(|| a.provider_id.as_str());
      Some(sanitize_account_for_mcp(a, pname, pool_name))
    })
    .collect()
}

fn list_proxy_pools_for_mcp(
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

#[allow(clippy::too_many_arguments)]
fn resolve_target_account<'a>(
  accounts: &'a [AccountRecord],
  proxy_pools: &[ProxyPool],
  account_uuid: Option<&str>,
  alias: Option<&str>,
  provider_id: Option<&str>,
  proxy_pool_id: Option<&str>,
  proxy_pool_name: Option<&str>,
  group_name: Option<&str>,
  exclude_video_cooldown: bool,
  now_ms: u64,
) -> Result<&'a AccountRecord, String> {
  if let Some(uid) = account_uuid.map(str::trim).filter(|s| !s.is_empty()) {
    return accounts
      .iter()
      .find(|a| a.uuid == uid)
      .ok_or_else(|| format!("未找到 UUID 为「{uid}」的账号"));
  }
  if let Some(name) = alias.map(str::trim).filter(|s| !s.is_empty()) {
    let lower = name.to_lowercase();
    if let Some(acc) = accounts.iter().find(|a| {
      a.alias.to_lowercase() == lower
        && provider_id
          .map(str::trim)
          .filter(|p| !p.is_empty())
          .map(|p| a.provider_id.as_str().eq_ignore_ascii_case(p))
          .unwrap_or(true)
    }) {
      return Ok(acc);
    }
    return accounts
      .iter()
      .find(|a| a.alias.to_lowercase().contains(&lower))
      .ok_or_else(|| format!("未找到别名匹配「{name}」的账号"));
  }
  let pool_id_filter = proxy_pool_id.map(str::trim).filter(|s| !s.is_empty());
  let pool_name_lower = proxy_pool_name
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(str::to_lowercase);
  let group_name_lower = group_name
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(str::to_lowercase);

  let mut candidates: Vec<&AccountRecord> = accounts
    .iter()
    .filter(|a| supports_direct_chat_provider(a.provider_id.as_str()))
    .filter(|a| {
      provider_id
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(|p| a.provider_id.as_str().eq_ignore_ascii_case(p))
        .unwrap_or(true)
    })
    .filter(|a| a.auth_state != AuthState::LoggedOut)
    .filter(|a| {
      !exclude_video_cooldown
        || !a.video_quota_cooldown_until_ms.is_some_and(|u| u > now_ms)
    })
    .filter(|a| {
      pool_id_filter
        .map(|pid| a.proxy_pool_id.as_deref() == Some(pid))
        .unwrap_or(true)
    })
    .filter(|a| {
      if let Some(ref target_pool) = pool_name_lower {
        resolve_proxy_pool_name(proxy_pools, a.proxy_pool_id.as_deref())
          .is_some_and(|n| n.to_lowercase() == *target_pool)
      } else {
        true
      }
    })
    .filter(|a| {
      if let Some(ref target_group) = group_name_lower {
        a.group_name
          .as_deref()
          .is_some_and(|g| g.trim().to_lowercase() == *target_group)
      } else {
        true
      }
    })
    .collect();
  if candidates.is_empty() {
    return Err("未找到符合条件的可用在线账号，请检查账号登录状态或筛选条件".to_string());
  }
  candidates.sort_by_key(|a| {
    let online_rank = if a.auth_state == AuthState::Authenticated { 0u8 } else { 1u8 };
    let cooled_rank = if a.video_quota_cooldown_until_ms.is_some_and(|u| u > now_ms) {
      1u8
    } else {
      0u8
    };
    let remaining_pct = a.quota_percent.unwrap_or(50);
    (
      online_rank,
      cooled_rank,
      std::cmp::Reverse(remaining_pct),
      a.created_at_ms,
    )
  });
  Ok(candidates[0])
}

fn load_local_attachments_for_mcp(
  args: &Value,
) -> Result<Option<Vec<crate::protocol_client::DirectUploadAttachment>>, String> {
  let Some(arr) = args.get("attachment_paths").and_then(|v| v.as_array()) else {
    return Ok(None);
  };
  if arr.is_empty() {
    return Ok(None);
  }
  if arr.len() > 6 {
    return Err("单次最多附加 6 个文件".to_string());
  }
  let mut out = Vec::with_capacity(arr.len());
  for item in arr {
    let raw_path = item
      .as_str()
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .ok_or_else(|| "attachment_paths 中包含空路径".to_string())?;
    let path = std::path::Path::new(raw_path);
    if !path.is_file() {
      return Err(format!("附件文件不存在或不是普通文件: {raw_path}"));
    }
    let meta = std::fs::metadata(path).map_err(|e| format!("读取附件元数据失败: {e}"))?;
    if meta.len() > 50 * 1024 * 1024 {
      return Err(format!("附件超过 50MB 上限: {raw_path}"));
    }
    let bytes = std::fs::read(path).map_err(|e| format!("读取附件失败: {e}"))?;
    let name = path
      .file_name()
      .and_then(|s| s.to_str())
      .unwrap_or("attachment")
      .to_string();
    let mime_type = SessionManager::mime_from_cache_filename(&name).to_string();
    let data_base64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
    out.push(crate::protocol_client::DirectUploadAttachment {
      name,
      mime_type,
      data_base64,
      size: bytes.len(),
      local_path: None,
      extracted_text: None,
    });
  }
  Ok(Some(out))
}

fn is_reply_in_flight(status: GroupReplyStatus) -> bool {
  matches!(
    status,
    GroupReplyStatus::Queued | GroupReplyStatus::Sending | GroupReplyStatus::Streaming
  )
}

fn status_to_str(status: GroupReplyStatus) -> &'static str {
  match status {
    GroupReplyStatus::Queued => "queued",
    GroupReplyStatus::Sending => "sending",
    GroupReplyStatus::Streaming => "streaming",
    GroupReplyStatus::WaitingApproval => "waiting_approval",
    GroupReplyStatus::Done => "done",
    GroupReplyStatus::NeedsAuth => "needs_auth",
    GroupReplyStatus::Error => "error",
  }
}

fn media_items_to_mcp_json(
  app: &AppHandle,
  media: &[crate::storage::GroupMediaAttachment],
) -> Vec<Value> {
  let cache_dir = app
    .path()
    .app_data_dir()
    .ok()
    .map(|d| d.join("media_cache"));
  media
    .iter()
    .map(|m| {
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
        "local_path": local_abs,
        "size_bytes": m.size_bytes,
      })
    })
    .collect()
}

fn approval_to_mcp_json(ap: &crate::storage::DirectApprovalRequest) -> Value {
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
    "message_revision": ap.message_revision,
    "allow_always_scope": ap.allow_always_scope,
    "input_mode": ap.input_mode,
    "input_placeholder": ap.input_placeholder,
    "options": opts,
  })
}

fn normalize_mcp_request_node_id(raw: Option<&str>) -> Result<Option<String>, String> {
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

fn is_high_precision_content_refusal(content: &str) -> bool {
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

fn validate_isolated_session_args(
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
  Ok(has_sid || has_nid)
}

fn classify_mcp_error_kind(
  provider_id: &str,
  status: GroupReplyStatus,
  error: Option<&str>,
  content: &str,
  media: &[crate::storage::GroupMediaAttachment],
) -> Option<&'static str> {
  if provider_id.eq_ignore_ascii_case("muse")
    && !media.iter().any(|m| m.kind == "video")
    && (crate::protocol_muse::detect_muse_video_quota_exhausted(content)
      || error.is_some_and(crate::protocol_muse::detect_muse_video_quota_exhausted))
  {
    return Some("video_quota_exhausted");
  }
  match status {
    GroupReplyStatus::NeedsAuth => return Some("auth_expired"),
    GroupReplyStatus::Done => {
      if media.is_empty() && is_high_precision_content_refusal(content) {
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
  if err_low.contains("proxy")
    || err_low.contains("代理")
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

async fn store_mcp_task(tasks: &LocalMcpTaskMap, rec: LocalMcpTaskRecord, max_tasks: usize) {
  let cap = max_tasks.clamp(
    crate::storage::MIN_LOCAL_MCP_MAX_TASKS as usize,
    crate::storage::MAX_LOCAL_MCP_MAX_TASKS as usize,
  );
  let mut guard = tasks.lock().await;
  guard.insert(rec.task_id.clone(), rec);
  if guard.len() > cap {
    let mut entries: Vec<(String, u64)> = guard
      .iter()
      .map(|(k, v)| (k.clone(), v.created_at_ms))
      .collect();
    entries.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
    let drop_n = entries.len().saturating_sub(cap);
    for (k, _) in entries.into_iter().take(drop_n) {
      guard.remove(&k);
    }
  }
}

async fn find_existing_isolated_session_task(
  tasks: &LocalMcpTaskMap,
  account_uuid: &str,
  session_id: &str,
  request_node_id: &str,
) -> Option<LocalMcpTaskRecord> {
  let candidates: Vec<LocalMcpTaskRecord> = {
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

async fn apply_studio_outcome_to_isolated_state(
  app: &AppHandle,
  mgr: &Arc<SessionManager>,
  account_uuid: &str,
  state_arc: &Arc<tokio::sync::Mutex<IsolatedSessionTaskState>>,
  outcome: crate::protocol_muse::MuseStudioOutcome,
) {
  match outcome {
    crate::protocol_muse::MuseStudioOutcome::Completed {
      session_id,
      request_node_id,
      text,
      media,
    } => {
      let cached = mgr.cache_studio_media_items_for_mcp(media).await;
      if !cached.iter().any(|m| m.kind == "video")
        && crate::protocol_muse::detect_muse_video_quota_exhausted(&text)
      {
        mgr.mark_muse_video_quota_cooldown(app, account_uuid).await;
      }
      let mut st = state_arc.lock().await;
      st.session_id = Some(session_id);
      st.request_node_id = request_node_id;
      st.status = GroupReplyStatus::Done;
      st.done = true;
      st.content = text;
      st.media = cached;
      st.pending_approval = None;
      st.error = None;
      st.error_kind_override = None;
      st.submitted = Some(true);
      st.needs_verify = false;
    }
    crate::protocol_muse::MuseStudioOutcome::NeedsApproval {
      session_id,
      request_node_id,
      approval,
    } => {
      let mut st = state_arc.lock().await;
      st.session_id = Some(session_id);
      st.request_node_id = request_node_id;
      st.status = GroupReplyStatus::WaitingApproval;
      st.done = true;
      st.pending_approval = Some(approval);
      st.error = None;
      st.error_kind_override = None;
      st.submitted = Some(true);
      st.needs_verify = false;
    }
    crate::protocol_muse::MuseStudioOutcome::SessionNotFound(msg) => {
      let mut st = state_arc.lock().await;
      st.status = GroupReplyStatus::Error;
      st.done = true;
      st.error = Some(msg);
      st.error_kind_override = Some("session_not_found");
      st.submitted = Some(false);
      st.needs_verify = false;
    }
    crate::protocol_muse::MuseStudioOutcome::NeedsAuth(msg) => {
      let mut st = state_arc.lock().await;
      st.status = GroupReplyStatus::NeedsAuth;
      st.done = true;
      st.error = Some(msg);
      st.error_kind_override = Some("auth_expired");
      st.submitted = Some(false);
      st.needs_verify = false;
    }
    crate::protocol_muse::MuseStudioOutcome::FailedBeforeSubmit(msg) => {
      let mut st = state_arc.lock().await;
      st.status = GroupReplyStatus::Error;
      st.done = true;
      st.error = Some(msg);
      st.error_kind_override = None;
      st.submitted = Some(false);
      st.needs_verify = false;
    }
    crate::protocol_muse::MuseStudioOutcome::NeedsVerify {
      session_id,
      request_node_id,
      reason,
    } => {
      let mut st = state_arc.lock().await;
      st.session_id = Some(session_id);
      st.request_node_id = request_node_id;
      st.status = GroupReplyStatus::Error;
      st.done = true;
      st.error = Some(reason);
      st.error_kind_override = None;
      st.submitted = None;
      st.needs_verify = true;
    }
  }
}

fn spawn_isolated_progress_forwarder(
  state_arc: Arc<tokio::sync::Mutex<IsolatedSessionTaskState>>,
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
          let mut st = state_arc.lock().await;
          if !st.done {
            st.status = GroupReplyStatus::Streaming;
            st.content = txt;
          }
        }
      }
    }
    if let Some(txt) = latest_text {
      let mut st = state_arc.lock().await;
      if !st.done {
        st.status = GroupReplyStatus::Streaming;
        st.content = txt;
      }
    }
  })
}

fn spawn_isolated_muse_session_task(
  app: AppHandle,
  mgr: Arc<SessionManager>,
  params: crate::protocol_muse::MuseStudioSendParams,
  state_arc: Arc<tokio::sync::Mutex<IsolatedSessionTaskState>>,
  mut cancel_rx: oneshot::Receiver<()>,
) {
  let account_uuid = params.account_uuid.clone();
  tauri::async_runtime::spawn(async move {
    let (prog_tx, prog_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let fwd_handle = spawn_isolated_progress_forwarder(Arc::clone(&state_arc), prog_rx);
    let st_before = Arc::clone(&state_arc);
    let on_before_send = move |resolved_sid: String, resolved_nid: String| async move {
      let mut st = st_before.lock().await;
      st.session_id = Some(resolved_sid);
      st.request_node_id = resolved_nid;
      st.submitted = Some(true);
      Ok(())
    };
    let outcome_opt = tokio::select! {
      _ = &mut cancel_rx => None,
      res = crate::protocol_muse::send_studio_muse_request(
        params,
        Some(prog_tx.clone()),
        on_before_send,
      ) => Some(res),
    };
    drop(prog_tx);
    let Some(outcome) = outcome_opt else {
      fwd_handle.abort();
      let mut st = state_arc.lock().await;
      if !st.done {
        st.status = GroupReplyStatus::Error;
        st.done = true;
        st.error = Some("已手动停止".to_string());
        st.error_kind_override = Some("cancelled");
      }
      return;
    };
    let _ = fwd_handle.await;
    apply_studio_outcome_to_isolated_state(&app, &mgr, &account_uuid, &state_arc, outcome).await;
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
  state_arc: Arc<tokio::sync::Mutex<IsolatedSessionTaskState>>,
  mut cancel_rx: oneshot::Receiver<()>,
) {
  tauri::async_runtime::spawn(async move {
    let (prog_tx, prog_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let fwd_handle = spawn_isolated_progress_forwarder(Arc::clone(&state_arc), prog_rx);
    let outcome_opt = tokio::select! {
      _ = &mut cancel_rx => None,
      res = crate::protocol_muse::resolve_studio_muse_approval_and_resume(
        proxy_url.as_ref(),
        &cookie_header,
        &session_id,
        &request_node_id,
        &approval_id,
        &decision,
        message_revision,
        allow_always_scope.as_deref(),
        480,
        true,
        200 * 1024 * 1024,
        None,
        Some(prog_tx.clone()),
      ) => Some(res),
    };
    drop(prog_tx);
    let Some(outcome) = outcome_opt else {
      fwd_handle.abort();
      let mut st = state_arc.lock().await;
      if !st.done {
        st.status = GroupReplyStatus::Error;
        st.done = true;
        st.error = Some("已手动停止".to_string());
        st.error_kind_override = Some("cancelled");
      }
      return;
    };
    let _ = fwd_handle.await;
    apply_studio_outcome_to_isolated_state(&app, &mgr, &account_uuid, &state_arc, outcome).await;
  });
}

async fn snapshot_task_result(
  app: &AppHandle,
  mgr: &SessionManager,
  rec: &LocalMcpTaskRecord,
) -> Value {
  if rec.kind == "session" {
    if let Some(ref st_arc) = rec.isolated_state {
      let st = st_arc.lock().await;
      let error_kind = st.error_kind_override.or_else(|| {
        classify_mcp_error_kind(
          &rec.provider_id,
          st.status,
          st.error.as_deref(),
          &st.content,
          &st.media,
        )
      });
      return json!({
        "task_id": rec.task_id,
        "kind": "session",
        "done": st.done,
        "status": status_to_str(st.status),
        "session_id": st.session_id.as_deref().or(rec.session_id.as_deref()),
        "request_node_id": st.request_node_id,
        "submitted": st.submitted,
        "needs_verify": st.needs_verify,
        "account": {
          "provider_id": rec.provider_id,
          "account_uuid": rec.account_uuid,
          "alias": rec.account_alias,
        },
        "actual_account_uuid": rec.account_uuid,
        "actual_account_alias": rec.account_alias,
        "switched_from_account_uuid": Value::Null,
        "content": st.content,
        "media": media_items_to_mcp_json(app, &st.media),
        "pending_approval": st.pending_approval.as_ref().map(approval_to_mcp_json),
        "error": st.error,
        "error_kind": error_kind,
      });
    }
  }
  if rec.kind == "direct" {
    if let Some(m) = mgr
      .get_direct_message_for_mcp(&rec.provider_id, &rec.account_uuid, &rec.assistant_msg_id)
      .await
    {
      let done = !is_reply_in_flight(m.status);
      let actual_uuid = m
        .sender
        .as_ref()
        .map(|s| s.uuid.as_str())
        .filter(|u| !u.is_empty())
        .unwrap_or(rec.account_uuid.as_str());
      let switched_from_uuid = (actual_uuid != rec.account_uuid.as_str())
        .then_some(rec.account_uuid.as_str());
      let actual_alias = if switched_from_uuid.is_some() && !m.sender_name.trim().is_empty() {
        m.sender_name.as_str()
      } else {
        rec.account_alias.as_str()
      };
      let error_kind = classify_mcp_error_kind(
        &rec.provider_id,
        m.status,
        m.error.as_deref(),
        &m.content,
        &m.media,
      );
      return json!({
        "task_id": rec.task_id,
        "kind": "direct",
        "done": done,
        "status": status_to_str(m.status),
        "account": {
          "provider_id": rec.provider_id,
          "account_uuid": rec.account_uuid,
          "alias": rec.account_alias,
        },
        "actual_account_uuid": actual_uuid,
        "actual_account_alias": actual_alias,
        "switched_from_account_uuid": switched_from_uuid,
        "content": m.content,
        "media": media_items_to_mcp_json(app, &m.media),
        "pending_approval": m.pending_approval.as_ref().map(approval_to_mcp_json),
        "error": m.error,
        "error_kind": error_kind,
      });
    }
    return json!({
      "task_id": rec.task_id,
      "kind": "direct",
      "done": false,
      "status": "pending",
      "account": {
        "provider_id": rec.provider_id,
        "account_uuid": rec.account_uuid,
        "alias": rec.account_alias,
      },
      "actual_account_uuid": rec.account_uuid,
      "actual_account_alias": rec.account_alias,
      "switched_from_account_uuid": Value::Null,
      "content": "",
      "media": [],
      "pending_approval": Value::Null,
      "error": Value::Null,
      "error_kind": Value::Null,
    });
  }

  if let Some((group_name, replies)) = mgr
    .get_group_replies_for_mcp(&rec.group_id, &rec.user_msg_id)
    .await
  {
    let any_running = replies.is_empty() || replies.iter().any(|m| is_reply_in_flight(m.status));
    let items: Vec<Value> = replies
      .iter()
      .map(|m| {
        let pid = m.sender.as_ref().map(|s| s.provider_id.as_str()).unwrap_or("");
        let error_kind = classify_mcp_error_kind(
          pid,
          m.status,
          m.error.as_deref(),
          &m.content,
          &m.media,
        );
        json!({
          "message_id": m.id,
          "sender_name": m.sender_name,
          "provider_id": m.sender.as_ref().map(|s| s.provider_id.as_str()),
          "account_uuid": m.sender.as_ref().map(|s| s.uuid.as_str()),
          "status": status_to_str(m.status),
          "content": m.content,
          "media": media_items_to_mcp_json(app, &m.media),
          "error": m.error,
          "error_kind": error_kind,
        })
      })
      .collect();
    return json!({
      "task_id": rec.task_id,
      "kind": "group",
      "group_id": rec.group_id,
      "group_name": group_name,
      "done": !any_running,
      "replies": items,
    });
  }
  json!({
    "task_id": rec.task_id,
    "kind": "group",
    "done": true,
    "error": "未找到对应群聊",
  })
}

async fn execute_diehao_mcp_tool(
  app: &AppHandle,
  mgr: &Arc<SessionManager>,
  tasks: &LocalMcpTaskMap,
  tool_name: &str,
  args: &Value,
) -> Result<Value, String> {
  execute_diehao_mcp_tool_with_exclude(app, mgr, tasks, tool_name, args, None).await
}

async fn execute_diehao_mcp_tool_with_exclude(
  app: &AppHandle,
  mgr: &Arc<SessionManager>,
  tasks: &LocalMcpTaskMap,
  tool_name: &str,
  args: &Value,
  exclude_key: Option<&crate::storage::AccountKey>,
) -> Result<Value, String> {
  match tool_name {
    "diehao_list_accounts" => {
      let (accounts, providers, proxy_pools, external_agents) =
        mgr.get_accounts_and_pools_for_mcp().await;
      let provider_filter = args
        .get("provider_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
      let only_online = args
        .get("only_online")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
      let proxy_pool_id_filter = args
        .get("proxy_pool_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
      let proxy_pool_name_filter = args
        .get("proxy_pool_name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
      let group_name_filter = args
        .get("group_name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
      let exclude_video_cooldown = args
        .get("exclude_video_cooldown")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
      let now_ms = now_epoch_ms();
      let mut items = list_accounts_for_mcp(
        &accounts,
        &providers,
        &proxy_pools,
        provider_filter,
        only_online,
        proxy_pool_id_filter,
        proxy_pool_name_filter,
        group_name_filter,
        exclude_video_cooldown,
        now_ms,
        exclude_key,
      );
      let include_ext = proxy_pool_id_filter.is_none()
        && proxy_pool_name_filter.is_none()
        && group_name_filter.is_none()
        && provider_filter
          .map(|p| {
            p.eq_ignore_ascii_case("api")
              || p.eq_ignore_ascii_case("cli")
              || p.eq_ignore_ascii_case("external")
          })
          .unwrap_or(true);
      if include_ext {
        for ext in &external_agents {
          let ext_key = ext.account_key();
          if crate::storage::is_local_brain_channel_key(&ext_key) {
            continue;
          }
          if exclude_key.is_some_and(|ex| *ex == ext_key) {
            continue;
          }
          let pid = ext_key.provider_id.as_str();
          if let Some(pf) = provider_filter {
            if !pf.eq_ignore_ascii_case("external") && !pid.eq_ignore_ascii_case(pf) {
              continue;
            }
          }
          let pname = if ext.kind == crate::storage::ExternalAgentKind::OpenaiApi {
            "API"
          } else {
            "CLI"
          };
          items.push(json!({
            "provider_id": pid,
            "provider_name": pname,
            "account_uuid": ext.id,
            "alias": ext.name,
            "group_name": Value::Null,
            "auth_state": "logged_in",
            "lightweight_chat": true,
            "quota_summary": "",
            "quota_percent": Value::Null,
            "quota_detail": Value::Null,
            "video_quota_cooldown_until_ms": Value::Null,
            "proxy_pool_id": Value::Null,
            "proxy_pool_name": Value::Null,
            "proxy_failover_active": false,
            "active_proxy_node_name": Value::Null,
            "supports_direct_chat": true,
            "capabilities": vec!["text", "attachment"],
          }));
        }
      }
      Ok(json!({ "count": items.len(), "accounts": items }))
    }
    "diehao_list_proxy_pools" => {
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
    "diehao_create_session" => {
      let (accounts, _providers, proxy_pools, _external_agents) =
        mgr.get_accounts_and_pools_for_mcp().await;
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
      let acc = resolve_target_account(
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
      )?;
      if !acc.provider_id.is_muse() {
        return Err(format!(
          "平台「{}」暂不支持 diehao_create_session 原生隔离会话（当前支持 muse）",
          acc.provider_id.as_str()
        ));
      }
      if exclude_key
        .is_some_and(|ex| ex.provider_id == acc.provider_id && ex.uuid == acc.uuid)
      {
        return Err("不能递归调用当前正在执行内置大脑的账号".to_string());
      }
      let ctx = mgr
        .resolve_muse_protocol_context_for_mcp(app, &acc.uuid)
        .await?;
      if ctx.account.auth_state == AuthState::LoggedOut || ctx.cookie_header.trim().is_empty() {
        return Err("目标 Muse 账号未登录或缺少登录 Cookie，请先完成登录授权".to_string());
      }
      let sid = crate::protocol_muse::create_isolated_muse_session(
        ctx.proxy_url.as_ref(),
        &ctx.cookie_header,
        title,
      )
      .await?;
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
    "diehao_get_session_turn" => {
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
      let (accounts, _providers, proxy_pools, _external_agents) =
        mgr.get_accounts_and_pools_for_mcp().await;
      let acc = resolve_target_account(
        &accounts,
        &proxy_pools,
        uid_arg,
        alias_arg,
        pid_arg,
        None,
        None,
        None,
        false,
        now_epoch_ms(),
      )?;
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
        ctx.proxy_url.as_ref(),
        &ctx.cookie_header,
        session_id,
        &request_node_id,
        history_limit,
        200 * 1024 * 1024,
      )
      .await;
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
            crate::protocol_muse::MuseStrictTurnStatus::Done => {
              ("done", GroupReplyStatus::Done, true)
            }
          };
          let cached_media = if done && reply_status == GroupReplyStatus::Done {
            mgr.cache_studio_media_items_for_mcp(media).await
          } else {
            Vec::new()
          };
          let error_kind = classify_mcp_error_kind("muse", reply_status, None, &text, &cached_media);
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
            "media": media_items_to_mcp_json(app, &cached_media),
            "pending_approval": pending_approval.as_ref().map(approval_to_mcp_json),
            "error": Value::Null,
            "error_kind": error_kind,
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
          "submitted": false,
          "done": true,
          "status": "not_found",
          "content": "",
          "media": [],
          "pending_approval": Value::Null,
          "error": Value::Null,
          "error_kind": "turn_not_found",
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
          let error_kind = classify_mcp_error_kind("muse", GroupReplyStatus::Error, Some(&msg), "", &[]);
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
    "diehao_resolve_session_approval" => {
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
      let (accounts, _providers, proxy_pools, _external_agents) =
        mgr.get_accounts_and_pools_for_mcp().await;
      let acc = resolve_target_account(
        &accounts,
        &proxy_pools,
        uid_arg,
        alias_arg,
        pid_arg,
        None,
        None,
        None,
        false,
        now_epoch_ms(),
      )?;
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
      let task_id = format!("mcp_{}", uuid::Uuid::new_v4().simple());
      let state_arc = Arc::new(tokio::sync::Mutex::new(IsolatedSessionTaskState {
        session_id: Some(session_id.clone()),
        request_node_id: request_node_id.clone(),
        status: GroupReplyStatus::Sending,
        done: false,
        content: String::new(),
        media: Vec::new(),
        pending_approval: None,
        error: None,
        error_kind_override: None,
        submitted: Some(true),
        needs_verify: false,
      }));
      let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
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
        cancel_tx: Some(Arc::new(StdMutex::new(Some(cancel_tx)))),
        created_at_ms: now_epoch_ms(),
      };
      store_mcp_task(tasks, rec.clone(), max_tasks).await;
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
        state_arc,
        cancel_rx,
      );
      let wait_secs = args
        .get("wait_timeout_secs")
        .and_then(|v| v.as_u64())
        .unwrap_or(90)
        .min(600);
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
      let deadline = tokio::time::Instant::now() + Duration::from_secs(wait_secs);
      loop {
        let cur = snapshot_task_result(app, mgr, &rec).await;
        if cur.get("done").and_then(|v| v.as_bool()).unwrap_or(false)
          || tokio::time::Instant::now() >= deadline
        {
          return Ok(cur);
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
      }
    }
    "diehao_ask_account" | "diehao_start_task" => {
      let prompt = args
        .get("prompt")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "缺少必填参数 prompt".to_string())?;
      let (accounts, _providers, proxy_pools, external_agents) =
        mgr.get_accounts_and_pools_for_mcp().await;
      let uid_arg = args.get("account_uuid").and_then(|v| v.as_str());
      let alias_arg = args.get("alias").and_then(|v| v.as_str());
      let pid_arg = args.get("provider_id").and_then(|v| v.as_str());
      let pool_id_arg = args.get("proxy_pool_id").and_then(|v| v.as_str());
      let pool_name_arg = args.get("proxy_pool_name").and_then(|v| v.as_str());
      let group_name_arg = args.get("group_name").and_then(|v| v.as_str());
      let exclude_video_cooldown = args
        .get("exclude_video_cooldown")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
      let has_pool_or_group_scope = pool_id_arg.is_some_and(|s| !s.trim().is_empty())
        || pool_name_arg.is_some_and(|s| !s.trim().is_empty())
        || group_name_arg.is_some_and(|s| !s.trim().is_empty());
      if uid_arg
        .map(str::trim)
        .is_some_and(|u| u == crate::storage::local_brain_channel_uuid())
      {
        return Err("不能递归调用内置大脑自身".to_string());
      }
      let (pid, target_uuid, target_alias) =
        if !has_pool_or_group_scope {
          if let Some(ext) =
            resolve_external_target_account(&external_agents, uid_arg, alias_arg, pid_arg)
          {
            let ek = ext.account_key();
            (ek.provider_id.as_str().to_string(), ext.id.clone(), ext.name.clone())
          } else {
            let acc = resolve_target_account(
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
            )?;
            let ak = crate::storage::AccountKey {
              provider_id: acc.provider_id.clone(),
              uuid: acc.uuid.clone(),
            };
            if crate::storage::is_local_brain_channel_key(&ak) {
              return Err("不能递归调用内置大脑自身".to_string());
            }
            (acc.provider_id.as_str().to_string(), acc.uuid.clone(), acc.alias.clone())
          }
        } else {
          let acc = resolve_target_account(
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
          )?;
          let ak = crate::storage::AccountKey {
            provider_id: acc.provider_id.clone(),
            uuid: acc.uuid.clone(),
          };
          if crate::storage::is_local_brain_channel_key(&ak) {
            return Err("不能递归调用内置大脑自身".to_string());
          }
          (acc.provider_id.as_str().to_string(), acc.uuid.clone(), acc.alias.clone())
        };
      if exclude_key.is_some_and(|ex| ex.provider_id.as_str() == pid && ex.uuid == target_uuid) {
        return Err("不能递归调用当前正在执行内置大脑的账号".to_string());
      }
      let attachments = load_local_attachments_for_mcp(args)?;
      let (max_tasks, default_new_session) = {
        let locked = mgr.inner.lock().await;
        let lm = &locked.store.settings.local_mcp;
        (
          crate::storage::normalize_local_mcp_max_tasks(lm.max_tasks) as usize,
          lm.default_new_session,
        )
      };
      let explicit_new_session = args.get("new_session").and_then(|v| v.as_bool());
      let new_session = explicit_new_session.unwrap_or(default_new_session);
      let explicit_account = uid_arg.is_some_and(|s| !s.trim().is_empty())
        || alias_arg.is_some_and(|s| !s.trim().is_empty());
      let session_id_arg = args
        .get("session_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
      let request_node_id_arg =
        normalize_mcp_request_node_id(args.get("request_node_id").and_then(|v| v.as_str()))?;
      let use_isolated_muse_lane = validate_isolated_session_args(
        &pid,
        explicit_account,
        session_id_arg.as_deref(),
        request_node_id_arg.as_deref(),
        explicit_new_session,
        new_session,
      )?;
      if use_isolated_muse_lane {
        let ctx = mgr
          .resolve_muse_protocol_context_for_mcp(app, &target_uuid)
          .await?;
        if ctx.account.auth_state == AuthState::LoggedOut || ctx.cookie_header.trim().is_empty() {
          return Err("目标 Muse 账号未登录或缺少登录 Cookie，请先完成登录授权".to_string());
        }
        let effective_session_id = match session_id_arg {
          Some(existing) => existing,
          None => {
            crate::protocol_muse::create_isolated_muse_session(
              ctx.proxy_url.as_ref(),
              &ctx.cookie_header,
              "",
            )
            .await?
          }
        };
        let effective_node_id = request_node_id_arg
          .unwrap_or_else(|| uuid::Uuid::new_v4().hyphenated().to_string());

        if let Some(existing_rec) = find_existing_isolated_session_task(
          tasks,
          &target_uuid,
          &effective_session_id,
          &effective_node_id,
        )
        .await
        {
          if tool_name == "diehao_start_task" {
            return Ok(json!({
              "task_id": existing_rec.task_id,
              "kind": "session",
              "status": "deduplicated",
              "deduplicated": true,
              "session_id": effective_session_id,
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
          let deadline = tokio::time::Instant::now() + Duration::from_secs(wait_secs);
          loop {
            let mut cur = snapshot_task_result(app, mgr, &existing_rec).await;
            if cur.get("done").and_then(|v| v.as_bool()).unwrap_or(false)
              || tokio::time::Instant::now() >= deadline
            {
              if let Some(obj) = cur.as_object_mut() {
                obj.insert("deduplicated".to_string(), Value::Bool(true));
              }
              return Ok(cur);
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
          }
        }

        let auto_approve = args
          .get("auto_approve")
          .and_then(|v| v.as_bool())
          .unwrap_or(ctx.default_auto_approve);
        let task_id = format!("mcp_{}", uuid::Uuid::new_v4().simple());
        let state_arc = Arc::new(tokio::sync::Mutex::new(IsolatedSessionTaskState {
          session_id: Some(effective_session_id.clone()),
          request_node_id: effective_node_id.clone(),
          status: GroupReplyStatus::Sending,
          done: false,
          content: String::new(),
          media: Vec::new(),
          pending_approval: None,
          error: None,
          error_kind_override: None,
          submitted: None,
          needs_verify: false,
        }));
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
          session_id: Some(effective_session_id.clone()),
          request_node_id: Some(effective_node_id.clone()),
          isolated_state: Some(Arc::clone(&state_arc)),
          cancel_tx: Some(Arc::new(StdMutex::new(Some(cancel_tx)))),
          created_at_ms: now_epoch_ms(),
        };
        store_mcp_task(tasks, rec.clone(), max_tasks).await;
        let params = crate::protocol_muse::MuseStudioSendParams {
          account_uuid: target_uuid,
          proxy_url: ctx.proxy_url,
          cookie_header: ctx.cookie_header,
          session_id: Some(effective_session_id.clone()),
          session_title: String::new(),
          request_node_id: effective_node_id.clone(),
          prompt: prompt.to_string(),
          attachments: attachments.unwrap_or_default(),
          hard_timeout_secs: 480,
          allow_thumbnail_fallback: true,
          max_media_bytes: 200 * 1024 * 1024,
          auto_approve,
          expected_media_kind: None,
        };
        spawn_isolated_muse_session_task(
          app.clone(),
          Arc::clone(mgr),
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
            "session_id": effective_session_id,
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
        let deadline = tokio::time::Instant::now() + Duration::from_secs(wait_secs);
        loop {
          let cur = snapshot_task_result(app, mgr, &rec).await;
          if cur.get("done").and_then(|v| v.as_bool()).unwrap_or(false)
            || tokio::time::Instant::now() >= deadline
          {
            return Ok(cur);
          }
          tokio::time::sleep(Duration::from_millis(250)).await;
        }
      }

      let prev_ids = mgr
        .get_direct_chat_message_ids_for_mcp(&pid, &target_uuid)
        .await;
      let raw_prompt = args
        .get("raw_prompt")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
      let disable_auto_switch = args
        .get("disable_auto_switch")
        .and_then(|v| v.as_bool())
        .unwrap_or(explicit_account);
      let send_options = crate::session_manager::DirectSendOptions {
        new_session,
        raw_prompt,
        disable_auto_switch,
      };
      let snap_after = Box::pin(mgr.send_direct_message_with_options(
        app,
        &pid,
        &target_uuid,
        prompt,
        attachments,
        send_options,
      ))
      .await?;
      let assistant_msg_id = snap_after
        .cue_direct_chats
        .iter()
        .find(|c| {
          c.provider_id
            .as_ref()
            .map(|p| p.as_str())
            .unwrap_or("cue")
            == pid
            && c.account_uuid == target_uuid
        })
        .and_then(|c| {
          c.messages
            .iter()
            .rev()
            .find(|m| m.role != "user" && !prev_ids.contains(&m.id))
            .or_else(|| c.messages.iter().rev().find(|m| m.role != "user"))
            .map(|m| m.id.clone())
        })
        .ok_or_else(|| "消息已提交但未找到回复消息记录".to_string())?;
      let task_id = format!("mcp_{}", uuid::Uuid::new_v4().simple());
      let rec = LocalMcpTaskRecord {
        task_id: task_id.clone(),
        kind: "direct".to_string(),
        provider_id: pid,
        account_uuid: target_uuid,
        account_alias: target_alias,
        group_id: String::new(),
        user_msg_id: String::new(),
        assistant_msg_id,
        session_id: None,
        request_node_id: None,
        isolated_state: None,
        cancel_tx: None,
        created_at_ms: now_epoch_ms(),
      };
      store_mcp_task(tasks, rec.clone(), max_tasks).await;

      if tool_name == "diehao_start_task" {
        return Ok(json!({
          "task_id": task_id,
          "status": "submitted",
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
      let deadline = tokio::time::Instant::now() + Duration::from_secs(wait_secs);
      loop {
        let cur = snapshot_task_result(app, mgr, &rec).await;
        if cur.get("done").and_then(|v| v.as_bool()).unwrap_or(false)
          || tokio::time::Instant::now() >= deadline
        {
          return Ok(cur);
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
      }
    }
    "diehao_get_task" => {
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
      Ok(snapshot_task_result(app, mgr, &rec).await)
    }
    "diehao_get_tasks" => {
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
      let mut results: Vec<Value> = Vec::with_capacity(recs.len());
      let mut done_count = 0usize;
      for (tid, rec_opt) in recs {
        if let Some(rec) = rec_opt {
          let item = snapshot_task_result(app, mgr, &rec).await;
          if item.get("done").and_then(|v| v.as_bool()).unwrap_or(false) {
            done_count += 1;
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
      let total = results.len();
      Ok(json!({
        "count": total,
        "done_count": done_count,
        "pending_count": total.saturating_sub(done_count),
        "tasks": results,
      }))
    }
    "diehao_cancel_task" => {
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
      if rec.kind == "session" {
        if let Some(ref cancel_holder) = rec.cancel_tx {
          if let Ok(mut guard) = cancel_holder.lock() {
            if let Some(tx) = guard.take() {
              let _ = tx.send(());
            }
          }
        }
        if let Some(ref st_arc) = rec.isolated_state {
          let mut st = st_arc.lock().await;
          if !st.done {
            st.status = GroupReplyStatus::Error;
            st.done = true;
            st.error = Some("已手动停止".to_string());
            st.error_kind_override = Some("cancelled");
          }
        }
      } else if rec.kind == "direct" {
        let _ = mgr
          .cancel_direct_message(app, &rec.provider_id, &rec.account_uuid, &rec.assistant_msg_id)
          .await?;
      } else {
        let _ = mgr.stop_group_relay(app, rec.group_id.clone()).await?;
      }
      let updated = snapshot_task_result(app, mgr, &rec).await;
      Ok(json!({
        "task_id": task_id,
        "cancelled": true,
        "task": updated,
      }))
    }
    "diehao_list_groups" => {
      let snap = mgr.get_snapshot().await;
      let groups: Vec<Value> = snap
        .group_chats
        .iter()
        .map(|g| {
          let members: Vec<Value> = g
            .members
            .iter()
            .map(|mk| {
              let alias = snap
                .accounts
                .iter()
                .find(|a| a.provider_id == mk.provider_id && a.uuid == mk.uuid)
                .map(|a| a.alias.clone())
                .or_else(|| {
                  snap
                    .external_agents
                    .iter()
                    .find(|e| e.account_key() == *mk)
                    .map(|e| e.name.clone())
                })
                .unwrap_or_else(|| mk.uuid.clone());
              json!({
                "provider_id": mk.provider_id.as_str(),
                "account_uuid": mk.uuid,
                "alias": alias,
              })
            })
            .collect();
          json!({
            "group_id": g.id,
            "name": g.name,
            "member_count": members.len(),
            "members": members,
          })
        })
        .collect();
      Ok(json!({ "count": groups.len(), "groups": groups }))
    }
    "diehao_send_group" => {
      let content = args
        .get("content")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "缺少必填参数 content".to_string())?;
      let snap = mgr.get_snapshot().await;
      let gid_arg = args
        .get("group_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
      let gname_arg = args
        .get("group_name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
      let group = if let Some(gid) = gid_arg {
        snap
          .group_chats
          .iter()
          .find(|g| g.id == gid)
          .ok_or_else(|| format!("未找到群聊 ID「{gid}」"))?
      } else if let Some(gname) = gname_arg {
        let lower = gname.to_lowercase();
        snap
          .group_chats
          .iter()
          .find(|g| g.name.to_lowercase() == lower)
          .or_else(|| snap.group_chats.iter().find(|g| g.name.to_lowercase().contains(&lower)))
          .ok_or_else(|| format!("未找到名称匹配「{gname}」的群聊"))?
      } else {
        return Err("请至少提供 group_id 或 group_name".to_string());
      };
      let group_id = group.id.clone();
      let group_name = group.name.clone();
      let attachments = load_local_attachments_for_mcp(args)?;
      let (_snap_after, user_msg_id) = mgr
        .send_group_message_inner(
          app,
          group_id.clone(),
          content.to_string(),
          None,
          None,
          None,
          attachments,
          None,
          None,
          None,
        )
        .await?;
      let task_id = format!("mcp_{}", uuid::Uuid::new_v4().simple());
      let rec = LocalMcpTaskRecord {
        task_id: task_id.clone(),
        kind: "group".to_string(),
        provider_id: String::new(),
        account_uuid: String::new(),
        account_alias: String::new(),
        group_id: group_id.clone(),
        user_msg_id,
        assistant_msg_id: String::new(),
        session_id: None,
        request_node_id: None,
        isolated_state: None,
        cancel_tx: None,
        created_at_ms: now_epoch_ms(),
      };
      let max_tasks = {
        let locked = mgr.inner.lock().await;
        crate::storage::normalize_local_mcp_max_tasks(locked.store.settings.local_mcp.max_tasks)
          as usize
      };
      store_mcp_task(tasks, rec.clone(), max_tasks).await;

      let wait_secs = args
        .get("wait_timeout_secs")
        .and_then(|v| v.as_u64())
        .unwrap_or(90)
        .min(600);
      if wait_secs == 0 {
        return Ok(json!({
          "task_id": task_id,
          "status": "submitted",
          "group_id": group_id,
          "group_name": group_name,
        }));
      }
      let deadline = tokio::time::Instant::now() + Duration::from_secs(wait_secs);
      loop {
        let cur = snapshot_task_result(app, mgr, &rec).await;
        if cur.get("done").and_then(|v| v.as_bool()).unwrap_or(false)
          || tokio::time::Instant::now() >= deadline
        {
          return Ok(cur);
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
      }
    }
    "diehao_list_notes" => {
      let snap = mgr.get_snapshot().await;
      let q = args
        .get("query")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty());
      let limit = args
        .get("limit")
        .and_then(|v| v.as_u64())
        .unwrap_or(20)
        .clamp(1, 100) as usize;
      let items: Vec<Value> = snap
        .notes
        .iter()
        .filter(|n| {
          if let Some(ref kw) = q {
            n.title.to_lowercase().contains(kw)
              || n.content.to_lowercase().contains(kw)
              || n.tags.iter().any(|t| t.to_lowercase().contains(kw))
          } else {
            true
          }
        })
        .take(limit)
        .map(|n| {
          json!({
            "id": n.id,
            "title": n.title,
            "content": n.content,
            "tags": n.tags,
            "pinned": n.pinned,
            "source_label": n.source_label,
            "updated_at_ms": n.updated_at_ms,
          })
        })
        .collect();
      Ok(json!({ "count": items.len(), "notes": items }))
    }
    "diehao_upsert_note" => {
      let id = args.get("id").and_then(|v| v.as_str());
      let title = args
        .get("title")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
      let content = args
        .get("content")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
      let tags = args
        .get("tags")
        .and_then(|v| v.as_array())
        .map(|arr| {
          arr
            .iter()
            .filter_map(|x| x.as_str().map(ToString::to_string))
            .collect()
        })
        .unwrap_or_default();
      let pinned = args.get("pinned").and_then(|v| v.as_bool()).unwrap_or(false);
      let snap = mgr
        .upsert_note(app, id, &title, &content, tags, pinned, Some("本地 MCP"))
        .await?;
      let latest = snap.notes.first().map(|n| {
        json!({
          "id": n.id,
          "title": n.title,
          "updated_at_ms": n.updated_at_ms,
        })
      });
      Ok(json!({ "ok": true, "note": latest }))
    }
    "diehao_studio_list_projects"
    | "diehao_studio_create_workflow"
    | "diehao_studio_run_workflow"
    | "diehao_studio_get_status" => {
      crate::extensions::execute_studio_mcp_tool(app, mgr, tool_name, args).await
    }
    other => Err(format!("未知的叠号 MCP 工具: {other}")),
  }
}

fn resolve_external_target_account<'a>(
  externals: &'a [crate::storage::ExternalAgentRecord],
  account_uuid: Option<&str>,
  alias: Option<&str>,
  provider_id: Option<&str>,
) -> Option<&'a crate::storage::ExternalAgentRecord> {
  let pf = provider_id.map(str::trim).filter(|s| !s.is_empty());
  let matches_pf = |ext: &crate::storage::ExternalAgentRecord| -> bool {
    match pf {
      None => true,
      Some(p) => {
        p.eq_ignore_ascii_case("external")
          || ext.account_key().provider_id.as_str().eq_ignore_ascii_case(p)
      }
    }
  };
  let eligible = |ext: &&crate::storage::ExternalAgentRecord| -> bool {
    !crate::storage::is_local_brain_channel_key(&ext.account_key()) && matches_pf(ext)
  };
  if let Some(uid) = account_uuid.map(str::trim).filter(|s| !s.is_empty()) {
    return externals
      .iter()
      .filter(eligible)
      .find(|e| e.id == uid);
  }
  if let Some(name) = alias.map(str::trim).filter(|s| !s.is_empty()) {
    let lower = name.to_lowercase();
    return externals
      .iter()
      .filter(eligible)
      .find(|e| e.name.to_lowercase() == lower)
      .or_else(|| {
        externals
          .iter()
          .filter(eligible)
          .find(|e| e.name.to_lowercase().contains(&lower))
      });
  }
  if let Some(p) = pf {
    if p.eq_ignore_ascii_case("api")
      || p.eq_ignore_ascii_case("cli")
      || p.eq_ignore_ascii_case("external")
    {
      return externals.iter().filter(eligible).next();
    }
  }
  None
}

fn shared_brain_task_map() -> &'static LocalMcpTaskMap {
  static MAP: std::sync::OnceLock<LocalMcpTaskMap> = std::sync::OnceLock::new();
  MAP.get_or_init(|| Arc::new(tokio::sync::Mutex::new(HashMap::new())))
}

pub fn is_brain_orchestration_tool(name: &str) -> bool {
  matches!(
    name,
    "diehao_list_accounts"
      | "diehao_ask_account"
      | "diehao_start_task"
      | "diehao_get_task"
      | "diehao_list_groups"
      | "diehao_send_group"
  )
}

pub fn brain_orchestration_tool_schemas() -> Vec<Value> {
  diehao_tools_to_mcp_list()
    .into_iter()
    .filter_map(|item| {
      let name = item.get("name")?.as_str()?;
      if !is_brain_orchestration_tool(name) {
        return None;
      }
      let description = item
        .get("description")
        .and_then(|v| v.as_str())
        .unwrap_or("");
      let params = sanitize_mcp_input_schema(
        item.get("inputSchema").cloned().unwrap_or(Value::Null),
      );
      Some(json!({
        "type": "function",
        "function": {
          "name": name,
          "description": description,
          "parameters": params,
        }
      }))
    })
    .collect()
}

pub fn summarize_brain_orchestration_tool(name: &str, args: &Value) -> String {
  let clip = |s: &str, n: usize| -> String {
    let flat = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() > n {
      format!("{}…", flat.chars().take(n).collect::<String>())
    } else {
      flat
    }
  };
  let target_hint = || {
    args
      .get("alias")
      .and_then(|v| v.as_str())
      .filter(|s| !s.trim().is_empty())
      .or_else(|| {
        args
          .get("provider_id")
          .and_then(|v| v.as_str())
          .filter(|s| !s.trim().is_empty())
      })
      .or_else(|| {
        args
          .get("account_uuid")
          .and_then(|v| v.as_str())
          .filter(|s| !s.trim().is_empty())
      })
      .unwrap_or("自动优选账号")
  };
  match name {
    "diehao_list_accounts" => "查看可用 AI 账号列表".to_string(),
    "diehao_ask_account" => {
      let p = args.get("prompt").and_then(|v| v.as_str()).unwrap_or("");
      format!("调用「{}」：{}", target_hint(), clip(p, 40))
    }
    "diehao_start_task" => {
      let p = args.get("prompt").and_then(|v| v.as_str()).unwrap_or("");
      format!("异步派发给「{}」：{}", target_hint(), clip(p, 40))
    }
    "diehao_get_task" => {
      let tid = args.get("task_id").and_then(|v| v.as_str()).unwrap_or("");
      format!("查询任务进度：{}", clip(tid, 24))
    }
    "diehao_list_groups" => "查看群聊列表".to_string(),
    "diehao_send_group" => {
      let g = args
        .get("group_name")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .or_else(|| args.get("group_id").and_then(|v| v.as_str()))
        .unwrap_or("群聊");
      let c = args.get("content").and_then(|v| v.as_str()).unwrap_or("");
      format!("向群聊「{}」发送：{}", clip(g, 20), clip(c, 36))
    }
    _ => format!("调度工具：{name}"),
  }
}

pub async fn execute_brain_orchestration_tool(
  app: &AppHandle,
  mgr: &Arc<SessionManager>,
  tool_name: &str,
  args: &Value,
  exclude_key: Option<&crate::storage::AccountKey>,
) -> Result<String, String> {
  if !is_brain_orchestration_tool(tool_name) {
    return Err(format!("不允许的内置大脑调度工具: {tool_name}"));
  }
  let val = execute_diehao_mcp_tool_with_exclude(
    app,
    mgr,
    shared_brain_task_map(),
    tool_name,
    args,
    exclude_key,
  )
  .await?;
  let text = serde_json::to_string(&val).unwrap_or_else(|_| val.to_string());
  if text.chars().count() > 24_000 {
    let clipped: String = text.chars().take(24_000).collect();
    Ok(format!("{clipped}\n...(内容过长已截断)"))
  } else {
    Ok(text)
  }
}

fn push_brain_dispatch_value(val: &Value, out: &mut Vec<(String, Value)>) {
  if out.len() >= 4 {
    return;
  }
  let Some(obj) = val.as_object() else {
    return;
  };
  let name = obj
    .get("tool")
    .or_else(|| obj.get("name"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .unwrap_or("");
  if !is_brain_orchestration_tool(name) {
    return;
  }
  let args = obj
    .get("args")
    .or_else(|| obj.get("arguments"))
    .cloned()
    .filter(|v| v.is_object())
    .unwrap_or_else(|| json!({}));
  out.push((name.to_string(), args));
}

pub fn parse_brain_dispatch_blocks(text: &str) -> Vec<(String, Value)> {
  let mut out = Vec::new();
  let mut in_block = false;
  let mut buf = String::new();
  for line in text.lines() {
    let trimmed = line.trim();
    if !in_block {
      if let Some(rest) = trimmed.strip_prefix("```") {
        if rest.trim().eq_ignore_ascii_case("brain_dispatch") {
          in_block = true;
          buf.clear();
        }
      }
      continue;
    }
    if trimmed.starts_with("```") {
      in_block = false;
      if let Ok(parsed) = serde_json::from_str::<Value>(buf.trim()) {
        if let Some(arr) = parsed.as_array() {
          for item in arr {
            push_brain_dispatch_value(item, &mut out);
            if out.len() >= 4 {
              return out;
            }
          }
        } else {
          push_brain_dispatch_value(&parsed, &mut out);
        }
      }
      buf.clear();
      if out.len() >= 4 {
        return out;
      }
      continue;
    }
    buf.push_str(line);
    buf.push('\n');
  }
  out
}

pub fn strip_brain_dispatch_blocks_for_display(text: &str) -> String {
  let mut kept: Vec<&str> = Vec::new();
  let mut in_block = false;
  for line in text.lines() {
    let trimmed = line.trim();
    if !in_block {
      if let Some(rest) = trimmed.strip_prefix("```") {
        if rest.trim().eq_ignore_ascii_case("brain_dispatch") {
          in_block = true;
          continue;
        }
      }
      kept.push(line);
    } else if trimmed.starts_with("```") {
      in_block = false;
    }
  }
  let joined = kept.join("\n");
  let mut collapsed = String::with_capacity(joined.len());
  let mut blank_run = 0u32;
  for line in joined.lines() {
    if line.trim().is_empty() {
      blank_run += 1;
      if blank_run <= 1 {
        collapsed.push('\n');
      }
    } else {
      blank_run = 0;
      collapsed.push_str(line);
      collapsed.push('\n');
    }
  }
  collapsed.trim().to_string()
}

pub struct LocalMcpServerRuntime {
  config: StdMutex<LocalMcpServerConfig>,
  running: AtomicBool,
  last_error: StdMutex<Option<String>>,
  server_stop: StdMutex<Option<oneshot::Sender<()>>>,
  server_handle: tokio::sync::Mutex<Option<tauri::async_runtime::JoinHandle<()>>>,
  lifecycle_lock: tokio::sync::Mutex<()>,
  mcp_tasks: LocalMcpTaskMap,
}

impl LocalMcpServerRuntime {
  pub fn new(mut initial_cfg: LocalMcpServerConfig) -> Arc<Self> {
    if initial_cfg.port < 1024 {
      initial_cfg.port = default_local_mcp_port();
    }
    initial_cfg.max_tasks = crate::storage::normalize_local_mcp_max_tasks(initial_cfg.max_tasks);
    if initial_cfg.token.trim().is_empty() {
      initial_cfg.token = generate_bridge_token();
    }
    Arc::new(Self {
      config: StdMutex::new(initial_cfg),
      running: AtomicBool::new(false),
      last_error: StdMutex::new(None),
      server_stop: StdMutex::new(None),
      server_handle: tokio::sync::Mutex::new(None),
      lifecycle_lock: tokio::sync::Mutex::new(()),
      mcp_tasks: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
    })
  }

  pub fn status(&self) -> LocalMcpStatus {
    let cfg = self.config.lock().map(|g| g.clone()).unwrap_or_default();
    let port = if cfg.port >= 1024 { cfg.port } else { default_local_mcp_port() };
    let max_tasks = crate::storage::normalize_local_mcp_max_tasks(cfg.max_tasks);
    let last_error = self.last_error.lock().ok().and_then(|g| g.clone());
    LocalMcpStatus {
      supported: true,
      enabled: cfg.enabled,
      running: self.running.load(Ordering::SeqCst),
      port,
      token: cfg.token,
      endpoint: format!("http://127.0.0.1:{port}/mcp"),
      max_tasks,
      default_new_session: cfg.default_new_session,
      last_error,
    }
  }

  pub fn stop(&self) {
    if let Ok(mut stop_guard) = self.server_stop.lock() {
      if let Some(tx) = stop_guard.take() {
        let _ = tx.send(());
      }
    }
    self.running.store(false, Ordering::SeqCst);
  }

  pub async fn sync_with_config(
    self: &Arc<Self>,
    app: tauri::AppHandle,
    mgr: Arc<SessionManager>,
    mut next_cfg: LocalMcpServerConfig,
  ) {
    let _guard = self.lifecycle_lock.lock().await;
    self.stop();
    if let Some(prev) = self.server_handle.lock().await.take() {
      let _ = tokio::time::timeout(Duration::from_millis(600), prev).await;
    }
    if next_cfg.port < 1024 {
      next_cfg.port = default_local_mcp_port();
    }
    next_cfg.max_tasks = crate::storage::normalize_local_mcp_max_tasks(next_cfg.max_tasks);
    if next_cfg.token.trim().is_empty() {
      next_cfg.token = generate_bridge_token();
    }
    if let Ok(mut g) = self.config.lock() {
      *g = next_cfg.clone();
    }
    if let Ok(mut err_g) = self.last_error.lock() {
      *err_g = None;
    }
    if !next_cfg.enabled {
      return;
    }
    let bind_addr = format!("127.0.0.1:{}", next_cfg.port);
    let listener = match TcpListener::bind(&bind_addr).await {
      Ok(l) => l,
      Err(err) => {
        if let Ok(mut err_g) = self.last_error.lock() {
          *err_g = Some(format!("绑定本地 MCP 端口 {bind_addr} 失败: {err}"));
        }
        return;
      }
    };

    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    if let Ok(mut sg) = self.server_stop.lock() {
      *sg = Some(stop_tx);
    }
    self.running.store(true, Ordering::SeqCst);
    let rt = Arc::clone(self);
    let expected_token = next_cfg.token.clone();
    let tasks_ref = Arc::clone(&self.mcp_tasks);
    let handle = tauri::async_runtime::spawn(async move {
      loop {
        tokio::select! {
          _ = &mut stop_rx => break,
          accepted = listener.accept() => {
            match accepted {
              Ok((stream, _)) => {
                let app_conn = app.clone();
                let mgr_conn = Arc::clone(&mgr);
                let tok = expected_token.clone();
                let tasks_conn = Arc::clone(&tasks_ref);
                tauri::async_runtime::spawn(async move {
                  let _ = handle_local_mcp_http(stream, app_conn, mgr_conn, &tok, tasks_conn).await;
                });
              }
              Err(err) => {
                if let Ok(mut err_g) = rt.last_error.lock() {
                  *err_g = Some(format!("MCP 服务接收连接失败: {err}"));
                }
                break;
              }
            }
          }
        }
      }
      rt.running.store(false, Ordering::SeqCst);
    });
    *self.server_handle.lock().await = Some(handle);
  }
}

async fn write_http_response(
  stream: &mut TcpStream,
  status: &str,
  body: &str,
) -> Result<(), std::io::Error> {
  let bytes = body.as_bytes();
  let header = format!(
    "HTTP/1.1 {status}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
    bytes.len()
  );
  stream.write_all(header.as_bytes()).await?;
  stream.write_all(bytes).await?;
  stream.flush().await
}

async fn read_http_request(stream: &mut TcpStream) -> Result<(String, HashMap<String, String>, Vec<u8>), String> {
  let mut buf = Vec::with_capacity(4096);
  let mut tmp = [0u8; 2048];
  let header_end = loop {
    if buf.len() > 262_144 {
      return Err("HTTP 请求头过大".to_string());
    }
    let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut tmp))
      .await
      .map_err(|_| "读取 HTTP 请求超时".to_string())?
      .map_err(|e| e.to_string())?;
    if n == 0 {
      return Err("连接已关闭".to_string());
    }
    buf.extend_from_slice(&tmp[..n]);
    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
      break pos;
    }
  };

  let head_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
  let mut lines = head_str.lines();
  let req_line = lines.next().unwrap_or("").to_string();
  let mut headers = HashMap::new();
  for line in lines {
    if let Some((k, v)) = line.split_once(':') {
      headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
    }
  }
  let is_chunked = headers
    .get("transfer-encoding")
    .map(|v| {
      v.split(',')
        .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
    })
    .unwrap_or(false);

  if is_chunked {
    let mut raw = buf[header_end + 4..].to_vec();
    let mut decoded = Vec::new();
    let mut pos = 0usize;
    loop {
      while raw[pos..].windows(2).position(|w| w == b"\r\n").is_none() {
        if raw.len() > 2 * 1024 * 1024 + 65_536 {
          return Err("请求体过大".to_string());
        }
        let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut tmp))
          .await
          .map_err(|_| "读取 HTTP 请求体超时".to_string())?
          .map_err(|e| e.to_string())?;
        if n == 0 {
          return Err("分块请求体未完整结束".to_string());
        }
        raw.extend_from_slice(&tmp[..n]);
      }
      let line_rel = raw[pos..].windows(2).position(|w| w == b"\r\n").unwrap();
      let size_line = String::from_utf8_lossy(&raw[pos..pos + line_rel]);
      let size_hex = size_line.split(';').next().unwrap_or("").trim();
      let chunk_len = usize::from_str_radix(size_hex, 16)
        .map_err(|_| "无效的 chunked 长度".to_string())?;
      pos += line_rel + 2;
      if chunk_len == 0 {
        break;
      }
      if decoded.len().saturating_add(chunk_len) > 2 * 1024 * 1024 {
        return Err("请求体过大".to_string());
      }
      while raw.len() < pos + chunk_len + 2 {
        let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut tmp))
          .await
          .map_err(|_| "读取 HTTP 请求体超时".to_string())?
          .map_err(|e| e.to_string())?;
        if n == 0 {
          return Err("分块请求体被提前关闭".to_string());
        }
        raw.extend_from_slice(&tmp[..n]);
      }
      decoded.extend_from_slice(&raw[pos..pos + chunk_len]);
      pos += chunk_len + 2;
    }
    return Ok((req_line, headers, decoded));
  }

  let content_len: usize = headers
    .get("content-length")
    .and_then(|v| v.parse().ok())
    .unwrap_or(0);
  if content_len > 2 * 1024 * 1024 {
    return Err("请求体过大".to_string());
  }
  let mut body = buf[header_end + 4..].to_vec();
  while body.len() < content_len {
    let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut tmp))
      .await
      .map_err(|_| "读取 HTTP 请求体超时".to_string())?
      .map_err(|e| e.to_string())?;
    if n == 0 {
      break;
    }
    body.extend_from_slice(&tmp[..n]);
  }
  body.truncate(content_len);
  Ok((req_line, headers, body))
}

async fn handle_local_mcp_http(
  mut stream: TcpStream,
  app: tauri::AppHandle,
  mgr: Arc<SessionManager>,
  expected_token: &str,
  tasks: LocalMcpTaskMap,
) -> Result<(), String> {
  let (req_line, headers, body) = read_http_request(&mut stream).await?;
  let auth_header = headers.get("authorization").map(String::as_str).unwrap_or("");
  let presented_token = auth_header
    .strip_prefix("Bearer ")
    .or_else(|| auth_header.strip_prefix("bearer "))
    .map(str::trim)
    .unwrap_or("");
  if expected_token.is_empty() || !constant_time_eq(presented_token, expected_token) {
    let _ = write_http_response(&mut stream, "401 Unauthorized", r#"{"error":"unauthorized"}"#).await;
    return Ok(());
  }
  if req_line.starts_with("GET ") {
    let _ = write_http_response(
      &mut stream,
      "200 OK",
      &json!({ "ok": true, "server": "diehao-desktop", "protocol": "mcp-jsonrpc-2.0" }).to_string(),
    )
    .await;
    return Ok(());
  }
  let req: Value = match serde_json::from_slice(&body) {
    Ok(v) => v,
    Err(err) => {
      let _ = write_http_response(
        &mut stream,
        "400 Bad Request",
        &json!({ "jsonrpc": "2.0", "id": Value::Null, "error": { "code": -32700, "message": err.to_string() } }).to_string(),
      )
      .await;
      return Ok(());
    }
  };

  let id = req.get("id").cloned().unwrap_or(Value::Null);
  let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
  let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

  if method == "notifications/initialized" || id.is_null() {
    let _ = write_http_response(&mut stream, "202 Accepted", "{}").await;
    return Ok(());
  }

  let reply = match method {
    "initialize" => json!({
      "jsonrpc": "2.0",
      "id": id,
      "result": {
        "protocolVersion": "2024-11-05",
        "capabilities": { "tools": {} },
        "serverInfo": { "name": "diehao-desktop", "version": env!("CARGO_PKG_VERSION") }
      }
    }),
    "tools/list" => {
      let mut all_tools = diehao_tools_to_mcp_list();
      all_tools.extend(desktop_tools_to_mcp_list());
      json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": { "tools": all_tools }
      })
    }
    "tools/call" => {
      let tool_name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
      let tool_args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
      if tool_name.starts_with("diehao_") {
        match execute_diehao_mcp_tool(&app, &mgr, &tasks, tool_name, &tool_args).await {
          Ok(val) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
              "content": [{ "type": "text", "text": serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string()) }],
              "isError": false
            }
          }),
          Err(err) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
              "content": [{ "type": "text", "text": err }],
              "isError": true
            }
          }),
        }
      } else {
        let cu_settings = mgr.get_computer_use_settings().await;
        if !cu_settings.enabled {
          json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
              "content": [{ "type": "text", "text": "叠号中尚未开启「允许 AI 助手控制当前电脑」开关。" }],
              "isError": true
            }
          })
        } else if let Some(policy_err) = match (classify_tool_risk(tool_name, &tool_args), cu_settings.approval_mode) {
          (DesktopToolRisk::ReadOnly, _) => None,
          (_, ComputerUseApprovalMode::AlwaysAsk) => Some("本地 MCP 通道处于「每次询问」安全模式，仅允许只读工具，请在叠号设置中调整权限策略后再调用。"),
          (DesktopToolRisk::HighRisk, ComputerUseApprovalMode::AutoGuiAskShell) => Some("本地 MCP 通道当前仅允许只读与常规桌面操作，高危操作（Shell/写文件）需要开启「完全自动」模式。"),
          _ => None,
        } {
          json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
              "content": [{ "type": "text", "text": policy_err }],
              "isError": true
            }
          })
        } else {
          match crate::desktop_tools::execute_desktop_tool_with_caller(
            tool_name,
            &tool_args,
            &cu_settings,
            Some("本地 MCP"),
          )
          .await
          {
            Ok(out) => {
              let mut contents = vec![json!({ "type": "text", "text": out.text })];
              if let Some(b64) = out.screenshot_jpeg_b64 {
                contents.push(json!({
                  "type": "image",
                  "data": b64,
                  "mimeType": "image/jpeg"
                }));
              }
              json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "content": contents, "isError": false }
              })
            }
            Err(err) => json!({
              "jsonrpc": "2.0",
              "id": id,
              "result": {
                "content": [{ "type": "text", "text": err }],
                "isError": true
              }
            }),
          }
        }
      }
    }
    other => json!({
      "jsonrpc": "2.0",
      "id": id,
      "error": { "code": -32601, "message": format!("Method not found: {other}") }
    }),
  };

  let _ = write_http_response(&mut stream, "200 OK", &reply.to_string()).await;
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn mcp_tool_namespacing_sanitizes_and_deduplicates() {
    let mut used = HashMap::new();
    let cfg = McpServerConfig {
      id: "playwright.local".to_string(),
      name: "Playwright".to_string(),
      enabled: true,
      transport: McpTransportKind::Stdio,
      command: "npx".to_string(),
      args: vec![],
      url: String::new(),
      bearer_token: String::new(),
    };
    let n1 = build_namespaced_tool_name(&cfg.id, "browser:navigate", &mut used);
    assert_eq!(n1, "mcp__playwright_local__browser_navigate");
    used.insert(
      n1.clone(),
      DiscoveredMcpBinding {
        server: cfg.clone(),
        remote_name: "browser:navigate".to_string(),
      },
    );
    let n2 = build_namespaced_tool_name(&cfg.id, "browser:navigate", &mut used);
    assert_eq!(n2, "mcp__playwright_local__browser_navigate_2");
  }

  #[test]
  fn parse_sse_or_json_rpc_handles_both_formats() {
    let direct = parse_sse_or_json_rpc(r#"{"jsonrpc":"2.0","id":2,"result":{"ok":true}}"#, 2)
      .expect("direct json should parse");
    assert_eq!(direct["result"]["ok"], true);

    let sse = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"tools\":[{\"name\":\"ping\"}]}}\n\n";
    let parsed_sse = parse_sse_or_json_rpc(sse, 2).expect("sse json should parse");
    assert_eq!(parsed_sse["result"]["tools"][0]["name"], "ping");
  }

  #[test]
  fn desktop_tools_convert_to_mcp_schema_cleanly() {
    let list = desktop_tools_to_mcp_list();
    assert!(list.iter().any(|t| t["name"] == "desktop_browser"));
    assert!(list.iter().any(|t| t["inputSchema"]["type"] == "object"));
  }

  #[test]
  fn diehao_mcp_tools_list_and_account_sanitization() {
    let tools = diehao_tools_to_mcp_list();
    assert_eq!(tools.len(), 18);
    for expected in [
      "diehao_list_accounts",
      "diehao_list_proxy_pools",
      "diehao_ask_account",
      "diehao_start_task",
      "diehao_get_task",
      "diehao_get_tasks",
      "diehao_cancel_task",
      "diehao_create_session",
      "diehao_get_session_turn",
      "diehao_resolve_session_approval",
      "diehao_list_groups",
      "diehao_send_group",
      "diehao_list_notes",
      "diehao_upsert_note",
      "diehao_studio_list_projects",
      "diehao_studio_create_workflow",
      "diehao_studio_run_workflow",
      "diehao_studio_get_status",
    ] {
      assert!(tools.iter().any(|t| t["name"] == expected), "missing {expected}");
    }
    let list_acc_tool = tools
      .iter()
      .find(|t| t["name"] == "diehao_list_accounts")
      .expect("diehao_list_accounts schema");
    assert!(list_acc_tool["inputSchema"]["properties"].get("proxy_pool_id").is_some());
    assert!(list_acc_tool["inputSchema"]["properties"].get("proxy_pool_name").is_some());
    assert!(list_acc_tool["inputSchema"]["properties"].get("group_name").is_some());
    assert!(list_acc_tool["inputSchema"]["properties"].get("exclude_video_cooldown").is_some());

    for direct_name in ["diehao_ask_account", "diehao_start_task"] {
      let t = tools
        .iter()
        .find(|t| t["name"] == direct_name)
        .unwrap_or_else(|| panic!("missing {direct_name}"));
      assert!(t["inputSchema"]["properties"].get("proxy_pool_id").is_some());
      assert!(t["inputSchema"]["properties"].get("proxy_pool_name").is_some());
      assert!(t["inputSchema"]["properties"].get("group_name").is_some());
      assert!(t["inputSchema"]["properties"].get("exclude_video_cooldown").is_some());
    }

    let list_pool_tool = tools
      .iter()
      .find(|t| t["name"] == "diehao_list_proxy_pools")
      .expect("diehao_list_proxy_pools schema");
    assert!(list_pool_tool["inputSchema"]["properties"].get("provider_id").is_some());

    let base_acc = AccountRecord {
      provider_id: crate::providers::ProviderId::muse(),
      uuid: "u-123".to_string(),
      alias: "测试号".to_string(),
      account_email: None,
      group_name: None,
      created_at_ms: 0,
      auto_alias: false,
      proxy_url: Some("http://user:pass@127.0.0.1:7890".to_string()),
      proxy_via_relay: true,
      proxy_relay_url: Some("socks5://relay:pwd@10.0.0.1:1080".to_string()),
      proxy_skip_system_proxy: false,
      proxy_pool_id: None,
      proxy_pool_node_id: Some("node-secret-1".to_string()),
      proxy_session_nonce: Some("secret-nonce".to_string()),
      timezone: None,
      avatar_url: None,
      quota_text: Some("80%".to_string()),
      quota_percent: Some(20),
      quota_detail: None,
      auth_state: AuthState::Authenticated,
      auth_updated_at_ms: 0,
      cookie_expires_at_ms: Some(123456),
      cookie_session_only: false,
      lightweight_chat: false,
      cue_agents: vec![],
      active_cue_agent_uid: None,
      video_quota_cooldown_until_ms: None,
    };

    let clean_unbound = sanitize_account_for_mcp(&base_acc, "Muse", None);
    let raw_unbound = clean_unbound.to_string().to_lowercase();
    for forbidden in [
      "user:pass",
      "127.0.0.1:7890",
      "proxy_url",
      "proxy_relay_url",
      "relay:pwd",
      "node-secret-1",
      "secret-nonce",
      "cookie",
      "token",
    ] {
      assert!(!raw_unbound.contains(forbidden), "unbound leaked {forbidden}");
    }
    assert_eq!(clean_unbound["account_uuid"], "u-123");
    assert_eq!(clean_unbound["auth_state"], "logged_in");
    assert!(clean_unbound["proxy_pool_id"].is_null());
    assert!(clean_unbound["proxy_pool_name"].is_null());

    let mut bound_acc = base_acc;
    bound_acc.proxy_pool_id = Some("pool-alpha-id".to_string());
    let clean_bound = sanitize_account_for_mcp(&bound_acc, "Muse", Some("Pool Alpha"));
    let raw_bound = clean_bound.to_string().to_lowercase();
    for forbidden in [
      "user:pass",
      "127.0.0.1:7890",
      "proxy_url",
      "proxy_relay_url",
      "relay:pwd",
      "node-secret-1",
      "secret-nonce",
      "cookie",
      "token",
    ] {
      assert!(!raw_bound.contains(forbidden), "bound leaked {forbidden}");
    }
    assert_eq!(clean_bound["proxy_pool_id"], "pool-alpha-id");
    assert_eq!(clean_bound["proxy_pool_name"], "Pool Alpha");
  }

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
      cookie_expires_at_ms: None,
      cookie_session_only: false,
      lightweight_chat: false,
      cue_agents: vec![],
      active_cue_agent_uid: None,
      video_quota_cooldown_until_ms: None,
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

    // 1. Default listing preserves backward compatibility and exposes pool metadata & lightweight_chat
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

    // 2. Filter by proxy_pool_id + only_online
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

    // 3. Filter by proxy_pool_name (case-insensitive exact match)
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

    // 4. diehao_list_proxy_pools counts and strict sanitization (all providers)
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

    // 5. diehao_list_proxy_pools filtered by provider_id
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
      cookie_expires_at_ms: None,
      cookie_session_only: false,
      lightweight_chat: true,
      cue_agents: vec![],
      active_cue_agent_uid: None,
      video_quota_cooldown_until_ms: cooldown_until,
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

    // 1. Auto-select picks highest remaining quota (95%) and avoids cooled 100% & empty 0%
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

    // 2. Scoped by proxy_pool_name="pool one" picks u-mid (60%, not cooled) over u-cooled-full (100% cooled) and u-empty (0%)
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

    // 3. Scoped by group_name="grpb" picks u-high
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

    // 4. list_accounts_for_mcp filters by group_name and exclude_video_cooldown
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

    // 5. exclude_video_cooldown=true returns error when only cooled account matches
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
  async fn store_mcp_task_keeps_over_100_and_evicts_oldest_above_500() {
    let tasks: LocalMcpTaskMap = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let make_rec = |idx: u64| LocalMcpTaskRecord {
      task_id: format!("mcp_{idx:04}"),
      kind: "direct".to_string(),
      provider_id: "muse".to_string(),
      account_uuid: "u-1".to_string(),
      account_alias: "a1".to_string(),
      group_id: String::new(),
      user_msg_id: String::new(),
      assistant_msg_id: format!("msg_{idx}"),
      session_id: None,
      request_node_id: None,
      isolated_state: None,
      cancel_tx: None,
      created_at_ms: idx,
    };

    for idx in 1..=150u64 {
      store_mcp_task(&tasks, make_rec(idx), MAX_LOCAL_MCP_TASKS).await;
    }
    assert_eq!(tasks.lock().await.len(), 150);

    for idx in 151..=525u64 {
      store_mcp_task(&tasks, make_rec(idx), MAX_LOCAL_MCP_TASKS).await;
    }
    let guard = tasks.lock().await;
    assert_eq!(guard.len(), MAX_LOCAL_MCP_TASKS);
    for idx in 1..=25u64 {
      assert!(!guard.contains_key(&format!("mcp_{idx:04}")), "expected oldest task {idx} evicted");
    }
    for idx in 26..=525u64 {
      assert!(guard.contains_key(&format!("mcp_{idx:04}")), "expected recent task {idx} retained");
    }
    drop(guard);

    // Custom smaller cap (clamped to >= 100) evicts down to configured limit
    store_mcp_task(&tasks, make_rec(526), 120).await;
    let guard2 = tasks.lock().await;
    assert_eq!(guard2.len(), 120);
    assert!(!guard2.contains_key("mcp_0406"));
    assert!(guard2.contains_key("mcp_0407"));
    assert!(guard2.contains_key("mcp_0526"));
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
    // Legacy path (no session_id, no request_node_id) -> false
    assert_eq!(
      validate_isolated_session_args("muse", false, None, None, None, false),
      Ok(false)
    );
    assert_eq!(
      validate_isolated_session_args("muse", false, None, None, Some(true), true),
      Ok(false)
    );
    // Explicit session_id + explicit account -> true
    assert_eq!(
      validate_isolated_session_args("muse", true, Some("sid-1"), Some("nid-1"), None, false),
      Ok(true)
    );
    // Explicit session_id + new_session=true -> conflict error
    assert!(
      validate_isolated_session_args("muse", true, Some("sid-1"), None, Some(true), true).is_err()
    );
    // Explicit session_id without explicit account -> error (prevent cross-account misuse)
    assert!(
      validate_isolated_session_args("muse", false, Some("sid-1"), None, None, false).is_err()
    );
    // request_node_id with new_session=true (no session_id yet) -> true (auto-create isolated session)
    assert_eq!(
      validate_isolated_session_args("muse", true, None, Some("nid-1"), Some(true), true),
      Ok(true)
    );
    // request_node_id without session_id and without new_session=true -> Fail-Closed error
    assert!(
      validate_isolated_session_args("muse", true, None, Some("nid-1"), Some(false), false).is_err()
    );
    // Non-muse provider with session_id -> unsupported error
    assert!(
      validate_isolated_session_args("hark", true, Some("sid-1"), None, None, false).is_err()
    );

    assert_eq!(normalize_mcp_request_node_id(Some("  req-123  ")).unwrap().as_deref(), Some("req-123"));
    assert_eq!(normalize_mcp_request_node_id(Some("   ")).unwrap(), None);
    assert!(normalize_mcp_request_node_id(Some("bad\nline")).is_err());
    let too_long = "a".repeat(129);
    assert!(normalize_mcp_request_node_id(Some(&too_long)).is_err());
  }

  #[tokio::test]
  async fn find_existing_isolated_session_task_deduplicates_inflight_submitted_and_needs_verify() {
    let tasks: LocalMcpTaskMap = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let mk = |tid: &str, nid: &str, done: bool, submitted: Option<bool>, needs_verify: bool| {
      let st = Arc::new(tokio::sync::Mutex::new(IsolatedSessionTaskState {
        session_id: Some("sid-a".to_string()),
        request_node_id: nid.to_string(),
        status: if done { GroupReplyStatus::Done } else { GroupReplyStatus::Streaming },
        done,
        content: String::new(),
        media: Vec::new(),
        pending_approval: None,
        error: None,
        error_kind_override: None,
        submitted,
        needs_verify,
      }));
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
        isolated_state: Some(st),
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
    // Failed BEFORE submit (submitted=Some(false)) allows fresh retry
    assert!(
      find_existing_isolated_session_task(&tasks, "acc-1", "sid-a", "nid-pre")
        .await
        .is_none()
    );
    // Different account must NOT match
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

    // Normal done reply -> None
    assert_eq!(
      classify_mcp_error_kind("muse", GroupReplyStatus::Done, None, "Here is your image.", &empty_media),
      None
    );
    // Muse weekly video quota exhausted inside Done text reply (no video media) -> video_quota_exhausted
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
    // If video media IS attached, do not false-positive as quota exhausted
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
    // NeedsAuth -> auth_expired
    assert_eq!(
      classify_mcp_error_kind("muse", GroupReplyStatus::NeedsAuth, Some("请重新登录"), "", &empty_media),
      Some("auth_expired")
    );
    // Proxy 502 / tunnel -> proxy_error
    assert_eq!(
      classify_mcp_error_kind("muse", GroupReplyStatus::Error, Some("HTTP 502 Bad Gateway via proxy tunnel"), "", &empty_media),
      Some("proxy_error")
    );
    // Rate limit 429 -> rate_limited
    assert_eq!(
      classify_mcp_error_kind("muse", GroupReplyStatus::Error, Some("HTTP 429 Too Many Requests"), "", &empty_media),
      Some("rate_limited")
    );
    // Cancelled -> cancelled
    assert_eq!(
      classify_mcp_error_kind("muse", GroupReplyStatus::Error, Some("已手动停止接力"), "", &empty_media),
      Some("cancelled")
    );
    // Timeout -> timeout
    assert_eq!(
      classify_mcp_error_kind("muse", GroupReplyStatus::Error, Some("request timed out after 60s"), "", &empty_media),
      Some("timeout")
    );
    // Content policy -> content_refused (both Error and high-precision Done refusal)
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
    // Normal long technical discussion mentioning policy must NOT false-positive
    let long_prose = format!("{} safety guidelines {}", "Architecture overview. ".repeat(40), "details.");
    assert_eq!(
      classify_mcp_error_kind("muse", GroupReplyStatus::Done, None, &long_prose, &empty_media),
      None
    );
    // Session not found -> session_not_found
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
    // Approval JSON serialization
    let ap_json = approval_to_mcp_json(&crate::storage::DirectApprovalRequest {
      provider: "muse".to_string(),
      approval_id: "ap-1".to_string(),
      conversation_id: Some("sid-1".to_string()),
      dispatch_id: None,
      display_hint: Some("允许执行命令".to_string()),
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
    assert_eq!(ap_json["options"][0]["decision"], "allow_once");
  }

  #[test]
  fn sanitize_mcp_input_schema_strips_dollar_schema_and_ensures_object() {
    let raw = json!({
      "$schema": "https://json-schema.org/draft/2020-12/schema",
      "properties": { "url": { "type": "string" } },
      "required": ["url"]
    });
    let clean = sanitize_mcp_input_schema(raw);
    assert!(clean.get("$schema").is_none());
    assert_eq!(clean["type"], "object");
    assert_eq!(clean["properties"]["url"]["type"], "string");

    let empty = sanitize_mcp_input_schema(Value::Null);
    assert_eq!(empty["type"], "object");
    assert!(empty["properties"].is_object());
  }

  #[cfg(all(desktop, unix))]
  #[tokio::test]
  async fn stdio_mcp_session_persists_state_across_multiple_tool_calls() {
    let script = r#"
count=0
while IFS= read -r line; do
  case "$line" in
    *'"method":"notifications/initialized"'*) continue ;;
  esac
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2024-11-05","capabilities":{}}}\n' "$id"
      ;;
    *'"method":"tools/list"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"bump","description":"Increment counter","inputSchema":{"$schema":"http://json-schema.org/draft-07/schema#","type":"object","properties":{}}}]}}\n' "$id"
      ;;
    *'"method":"tools/call"'*)
      count=$((count + 1))
      printf '{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"count=%s"}]}}\n' "$id" "$count"
      ;;
  esac
done
"#;
    let cfg = McpServerConfig {
      id: "counter".to_string(),
      name: "Counter".to_string(),
      enabled: true,
      transport: McpTransportKind::Stdio,
      command: "sh".to_string(),
      args: vec!["-c".to_string(), script.to_string()],
      url: String::new(),
      bearer_token: String::new(),
    };
    let pool = McpClientPool::new();
    let (schemas, bindings, warnings) = pool.discover_enabled_tools(&[cfg]).await;
    assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
    assert_eq!(schemas.len(), 1);
    assert!(schemas[0]["function"]["parameters"].get("$schema").is_none());
    let binding = bindings.get("mcp__counter__bump").expect("bump binding");
    let first = pool.call_tool(binding, json!({})).await.expect("call 1");
    let second = pool.call_tool(binding, json!({})).await.expect("call 2");
    assert_eq!(first, "count=1");
    assert_eq!(second, "count=2");
  }

  #[test]
  fn brain_orchestration_schemas_cover_whitelisted_tools() {
    let schemas = brain_orchestration_tool_schemas();
    let names: Vec<&str> = schemas
      .iter()
      .filter_map(|v| v["function"]["name"].as_str())
      .collect();
    assert_eq!(names.len(), 6);
    for expected in [
      "diehao_list_accounts",
      "diehao_ask_account",
      "diehao_start_task",
      "diehao_get_task",
      "diehao_list_groups",
      "diehao_send_group",
    ] {
      assert!(names.contains(&expected), "missing {expected}");
    }
    for item in &schemas {
      assert_eq!(item["type"], "function");
      assert!(item["function"]["parameters"].is_object());
    }
  }

  #[test]
  fn parse_and_strip_brain_dispatch_blocks_filters_and_caps() {
    let sample = r#"我先查一下账号再派发任务：

```brain_dispatch
{"tool":"diehao_list_accounts","args":{"only_online":true}}
```

```brain_dispatch
[
  {"tool":"diehao_upsert_note","args":{"title":"forbidden","content":"x"}},
  {"tool":"diehao_ask_account","args":{"alias":"Muse1","prompt":"hello"}},
  {"tool":"diehao_list_groups"},
  {"tool":"diehao_send_group","args":{"group_name":"dev","content":"go"}},
  {"tool":"diehao_get_task","args":{"task_id":"mcp_1"}}
]
```

稍等片刻。"#;
    let parsed = parse_brain_dispatch_blocks(sample);
    assert_eq!(parsed.len(), 4);
    assert_eq!(parsed[0].0, "diehao_list_accounts");
    assert_eq!(parsed[1].0, "diehao_ask_account");
    assert_eq!(parsed[2].0, "diehao_list_groups");
    assert_eq!(parsed[3].0, "diehao_send_group");

    let stripped = strip_brain_dispatch_blocks_for_display(sample);
    assert!(!stripped.contains("brain_dispatch"));
    assert!(!stripped.contains("diehao_list_accounts"));
    assert!(stripped.contains("我先查一下账号再派发任务："));
    assert!(stripped.contains("稍等片刻。"));
  }
}
