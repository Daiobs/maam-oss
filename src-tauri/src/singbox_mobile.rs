use super::{
  apply_probe_route_info, build_manual_proxy_outbound, build_singbox_config_full,
  build_singbox_config_with_bypass, collect_active_pool_nodes_owned, resolve_relay_outbound,
  ChainedAccountSpec, PoolLocalNode, RelayOutboundSpec, SingboxBypassTarget,
};
use crate::storage::{AccountRecord, ProxyPool, RelayProxyConfig, SubscriptionNode};
use futures_util::{stream, StreamExt};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::ffi::{c_char, CStr, CString};
use std::net::TcpListener;
use std::sync::Mutex;
use tauri::AppHandle;
use url::Url;

type Start = unsafe extern "C" fn(*const c_char, *mut c_char, usize) -> usize;
type Stop = unsafe extern "C" fn(usize);
#[cfg(target_os = "android")]
type SetBypassNetwork = unsafe extern "C" fn(u64);
#[cfg(target_os = "android")]
type EnsureProtectServer = unsafe extern "C" fn(*const c_char, *mut c_char, usize) -> i32;
type NodeProbe = (String, String, Result<(u64, String), String>);

#[cfg(target_os = "ios")]
extern "C" {
  fn DiehaoSingBoxStart(config: *const c_char, error: *mut c_char, capacity: usize) -> usize;
  fn DiehaoSingBoxStop(handle: usize);
}

#[cfg(target_os = "ios")]
fn engine_api() -> Result<(Start, Stop), String> {
  Ok((DiehaoSingBoxStart, DiehaoSingBoxStop))
}

#[cfg(target_os = "ios")]
pub fn update_android_bypass_network(_network_handle: u64) {}

#[cfg(target_os = "android")]
struct AndroidEngineApi {
  _library: libloading::Library,
  start: Start,
  stop: Stop,
  set_bypass_network: Option<SetBypassNetwork>,
  ensure_protect_server: Option<EnsureProtectServer>,
}

#[cfg(target_os = "android")]
fn android_engine_api() -> Result<&'static AndroidEngineApi, String> {
  use libloading::Library;
  use std::sync::OnceLock;
  static API: OnceLock<Result<AndroidEngineApi, String>> = OnceLock::new();
  API.get_or_init(|| unsafe {
    let load_error = |error| format!("加载移动端 sing-box 失败: {error}");
    let library = Library::new("libdiehao_sing_box.so").map_err(load_error)?;
    let start = *library
      .get::<Start>(b"DiehaoSingBoxStart\0")
      .map_err(load_error)?;
    let stop = *library.get::<Stop>(b"DiehaoSingBoxStop\0").map_err(load_error)?;
    let set_bypass_network = library
      .get::<SetBypassNetwork>(b"DiehaoSingBoxSetBypassNetwork\0")
      .ok()
      .map(|s| *s);
    let ensure_protect_server = library
      .get::<EnsureProtectServer>(b"DiehaoSingBoxEnsureProtectServer\0")
      .ok()
      .map(|s| *s);
    Ok(AndroidEngineApi {
      _library: library,
      start,
      stop,
      set_bypass_network,
      ensure_protect_server,
    })
  })
  .as_ref()
  .map_err(Clone::clone)
}

#[cfg(target_os = "android")]
fn engine_api() -> Result<(Start, Stop), String> {
  let api = android_engine_api()?;
  Ok((api.start, api.stop))
}

#[cfg(target_os = "android")]
pub fn update_android_bypass_network(network_handle: u64) {
  if let Ok(api) = android_engine_api() {
    if let Some(f) = api.set_bypass_network {
      unsafe { f(network_handle) };
    }
  }
}

async fn prepare_mobile_bypass_protect_path(app: &AppHandle) -> Option<String> {
  #[cfg(target_os = "android")]
  {
    use tauri::Manager;
    let info = crate::platform::mobile::get_bypass_network(app).await.ok()?;
    if info.network_handle == 0 {
      return None;
    }
    let api = android_engine_api().ok()?;
    let ensure_fn = api.ensure_protect_server?;
    update_android_bypass_network(info.network_handle);
    let cache_dir = app.path().app_cache_dir().ok()?;
    let _ = std::fs::create_dir_all(&cache_dir);
    let sock_path = cache_dir.join("singbox-bypass.sock");
    let sock_str = sock_path.to_str()?.to_string();
    let sock_c = CString::new(sock_str.as_str()).ok()?;
    let mut err_buf = [0 as c_char; 512];
    let ok = unsafe { ensure_fn(sock_c.as_ptr(), err_buf.as_mut_ptr(), err_buf.len()) };
    if ok == 1 {
      Some(sock_str)
    } else {
      let msg = unsafe { CStr::from_ptr(err_buf.as_ptr()) }.to_string_lossy();
      eprintln!("[sing-box-mobile] protect socket failed: {msg}");
      None
    }
  }
  #[cfg(not(target_os = "android"))]
  {
    let _ = app;
    None
  }
}

struct Engine {
  handle: usize,
  stop: Stop,
}

impl Engine {
  fn start(
    entries: &[(u16, &SubscriptionNode, bool)],
    relay: Option<&RelayOutboundSpec>,
    relay_port: Option<u16>,
    chained: &[(u16, &ChainedAccountSpec)],
    bypass_protect_path: Option<&str>,
    enable_ipv6: bool,
  ) -> Result<Self, String> {
    Self::start_config(build_singbox_config_with_bypass(
      entries,
      relay,
      relay_port,
      chained,
      bypass_protect_path.map(SingboxBypassTarget::ProtectPath),
      enable_ipv6,
    ))
  }

  fn start_config(config: Value) -> Result<Self, String> {
    let config = CString::new(config.to_string()).map_err(|err| err.to_string())?;
    let (start, stop) = engine_api()?;
    let mut error = [0 as c_char; 1024];
    let handle = unsafe { start(config.as_ptr(), error.as_mut_ptr(), error.len()) };
    if handle == 0 {
      let error = unsafe { CStr::from_ptr(error.as_ptr()) }.to_string_lossy();
      return Err(format!("启动移动端 sing-box 失败: {error}"));
    }
    Ok(Self { handle, stop })
  }
}

impl Drop for Engine {
  fn drop(&mut self) {
    unsafe { (self.stop)(self.handle) };
  }
}

struct Runtime {
  _engine: Engine,
  signature: [u8; 32],
  pools: HashMap<String, Vec<PoolLocalNode>>,
  chained: HashMap<String, Url>,
  relay_url: Option<Url>,
}

struct RuntimeState {
  current: Option<Runtime>,
  generation: u64,
  closed: bool,
}

impl RuntimeState {
  const fn new() -> Self {
    Self {
      current: None,
      generation: 0,
      closed: false,
    }
  }
}

static RUNTIME: Mutex<RuntimeState> = Mutex::new(RuntimeState::new());
static MOBILE_POOL_SKIPPED_NODES: Mutex<Option<HashMap<(String, String), String>>> =
  Mutex::new(None);
static LAST_SYNC_ERROR: Mutex<Option<String>> = Mutex::new(None);

pub fn last_sync_error() -> Option<String> {
  LAST_SYNC_ERROR.lock().ok().and_then(|g| g.clone())
}

fn set_last_sync_error(err: Option<String>) {
  if let Ok(mut guard) = LAST_SYNC_ERROR.lock() {
    *guard = err;
  }
}

fn is_runtime_listening(runtime: &Runtime) -> bool {
  let probe_url = runtime
    .pools
    .values()
    .flat_map(|nodes| nodes.iter().map(|n| &n.url))
    .chain(runtime.relay_url.as_ref())
    .chain(runtime.chained.values())
    .next();
  let Some(url) = probe_url else {
    return true;
  };
  let Some(port) = url.port() else {
    return false;
  };
  let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
  std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(120)).is_ok()
}

fn allocate_ports(count: usize) -> Result<Vec<u16>, String> {
  let listeners = (0..count)
    .map(|_| TcpListener::bind("127.0.0.1:0"))
    .collect::<std::io::Result<Vec<_>>>();
  listeners
    .and_then(|listeners| {
      listeners
        .iter()
        .map(|listener| listener.local_addr().map(|address| address.port()))
        .collect()
    })
    .map_err(|error| format!("分配订阅节点本地端口失败: {error}"))
}

fn standalone_node(node: &SubscriptionNode) -> SubscriptionNode {
  let mut node = node.clone();
  if let Some(outbound) = node.outbound.as_object_mut() {
    super::sanitize_singbox_outbound(outbound);
  }
  node
}

fn check_nodes_subset_mobile(
  nodes: &[&SubscriptionNode],
  enable_ipv6: bool,
) -> Result<(), String> {
  if nodes.is_empty() {
    return Ok(());
  }
  let entries: Vec<_> = nodes.iter().map(|node| (0, *node, false)).collect();
  let mut config = build_singbox_config_full(&entries, None, None, &[], None, enable_ipv6);
  config["inbounds"] = json!([]);
  config["route"] = json!({ "final": "direct" });
  Engine::start_config(config).map(drop)
}

fn partition_valid_nodes_mobile_recursive(
  nodes: &[&SubscriptionNode],
  indices: &[usize],
  enable_ipv6: bool,
  valid: &mut Vec<usize>,
  invalid: &mut Vec<(usize, String)>,
) {
  if indices.is_empty() {
    return;
  }
  let subset: Vec<&SubscriptionNode> = indices.iter().map(|&i| nodes[i]).collect();
  match check_nodes_subset_mobile(&subset, enable_ipv6) {
    Ok(()) => valid.extend_from_slice(indices),
    Err(err) => {
      if indices.len() == 1 {
        invalid.push((indices[0], err));
      } else {
        let mid = indices.len() / 2;
        partition_valid_nodes_mobile_recursive(
          nodes,
          &indices[..mid],
          enable_ipv6,
          valid,
          invalid,
        );
        partition_valid_nodes_mobile_recursive(
          nodes,
          &indices[mid..],
          enable_ipv6,
          valid,
          invalid,
        );
      }
    }
  }
}

fn partition_valid_nodes_mobile(
  nodes: &[&SubscriptionNode],
  enable_ipv6: bool,
) -> (Vec<usize>, Vec<(usize, String)>) {
  let all: Vec<usize> = (0..nodes.len()).collect();
  let mut valid = Vec::with_capacity(nodes.len());
  let mut invalid = Vec::new();
  partition_valid_nodes_mobile_recursive(nodes, &all, enable_ipv6, &mut valid, &mut invalid);
  (valid, invalid)
}

fn loopback_url(port: u16) -> Url {
  Url::parse(&format!("http://127.0.0.1:{port}")).expect("valid loopback proxy URL")
}

pub fn get_pool_local_nodes(pool_id: &str) -> Vec<PoolLocalNode> {
  RUNTIME
    .lock()
    .ok()
    .and_then(|state| state.current.as_ref()?.pools.get(pool_id).cloned())
    .unwrap_or_default()
}

pub fn get_skipped_pool_node_reason(pool_id: &str, node_id: &str) -> Option<String> {
  MOBILE_POOL_SKIPPED_NODES
    .lock()
    .ok()
    .and_then(|guard| {
      guard
        .as_ref()
        .and_then(|map| map.get(&(pool_id.to_string(), node_id.to_string())).cloned())
    })
}

pub fn get_pool_local_proxies(pool_id: &str) -> Vec<Url> {
  get_pool_local_nodes(pool_id)
    .into_iter()
    .map(|node| node.url)
    .collect()
}

pub fn get_chained_account_proxy(account_uuid: &str) -> Option<Url> {
  RUNTIME
    .lock()
    .ok()
    .and_then(|state| state.current.as_ref()?.chained.get(account_uuid).cloned())
}

#[allow(dead_code)]
pub fn get_relay_local_proxy() -> Option<Url> {
  RUNTIME
    .lock()
    .ok()
    .and_then(|state| state.current.as_ref()?.relay_url.clone())
}

pub fn shutdown_all() {
  let previous = RUNTIME.lock().ok().and_then(|mut state| {
    state.closed = true;
    state.generation = state.generation.wrapping_add(1);
    state.current.take()
  });
  drop(previous);
}

pub async fn validate_subscription_nodes(
  nodes: &[SubscriptionNode],
  enable_ipv6: bool,
) -> Result<(), String> {
  let nodes: Vec<_> = nodes
    .iter()
    .filter(|node| node.enabled)
    .map(standalone_node)
    .collect();
  if nodes.is_empty() {
    return Ok(());
  }
  tokio::task::spawn_blocking(move || {
    let entries: Vec<_> = nodes.iter().map(|node| (0, node, false)).collect();
    let mut config = build_singbox_config_full(&entries, None, None, &[], None, enable_ipv6);
    config["inbounds"] = json!([]);
    config["route"] = json!({ "final": "direct" });
    Engine::start_config(config).map(drop)
  })
  .await
  .map_err(|error| format!("校验订阅节点失败: {error}"))?
}

pub async fn sync_runtime(
  app: &AppHandle,
  pools: &[ProxyPool],
  relay: &RelayProxyConfig,
  accounts: &[AccountRecord],
) -> Result<(), String> {
  let enable_ipv6 = relay.enable_ipv6;
  let owned_pool_nodes: Vec<(&String, Vec<SubscriptionNode>, bool)> = pools
    .iter()
    .map(|pool| {
      (
        &pool.id,
        collect_active_pool_nodes_owned(pool, accounts),
        pool.bypass_tun,
      )
    })
    .collect();
  let entries: Vec<_> = owned_pool_nodes
    .iter()
    .flat_map(|(pool_id, nodes, bypass_tun)| {
      nodes.iter().map(move |node| (*pool_id, node, *bypass_tun))
    })
    .collect();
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
          let (ob, label) = super::parse_manual_relay_outbound(custom_relay, "out_relay").ok()?;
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

  let any_bypass = entries.iter().any(|(_, _, bypass)| *bypass)
    || relay_spec.as_ref().is_some_and(|r| r.bypass_tun)
    || chained_specs
      .iter()
      .any(|cs| cs.relay_override.as_ref().is_some_and(|r| r.bypass_tun));
  let bypass_protect_path = if any_bypass {
    prepare_mobile_bypass_protect_path(app).await
  } else {
    None
  };

  let mut hasher = Sha256::new();
  hasher.update(if enable_ipv6 { b"v6:1" } else { b"v6:0" });
  hasher.update(if super::has_ipv4_route() { b"v4:1" } else { b"v4:0" });
  hasher.update(bypass_protect_path.as_deref().unwrap_or("").as_bytes());
  for (pool_id, node, bypass) in &entries {
    hasher.update(serde_json::to_vec(&(pool_id, node)).map_err(|error| error.to_string())?);
    hasher.update(if *bypass { b"b1" } else { b"b0" });
  }
  if let Some(ref rs) = relay_spec {
    hasher.update(b"RELAY|");
    hasher.update(if rs.bypass_tun { b"1" } else { b"0" });
    hasher.update(rs.outbound.to_string().as_bytes());
  }
  for cs in &chained_specs {
    hasher.update(b"|CHAIN|");
    hasher.update(cs.account_uuid.as_bytes());
    hasher.update(b"|");
    hasher.update(cs.landing_url.as_bytes());
    if let Some(ref ov) = cs.relay_override {
      hasher.update(b"|OV|");
      hasher.update(if ov.bypass_tun { b"1" } else { b"0" });
      hasher.update(ov.outbound.to_string().as_bytes());
    }
  }
  let signature: [u8; 32] = hasher.finalize().into();
  let gen = {
    let mut state = RUNTIME
      .lock()
      .map_err(|_| "移动端 sing-box 状态锁异常".to_string())?;
    if state.closed {
      return Ok(());
    }
    if entries.is_empty() && relay_spec.is_none() && chained_specs.is_empty() && state.current.is_none() {
      return Ok(());
    }
    if state.current.as_ref().map(|runtime| runtime.signature) == Some(signature)
      && state.current.as_ref().is_some_and(is_runtime_listening)
    {
      set_last_sync_error(None);
      return Ok(());
    }
    state.generation = state.generation.wrapping_add(1);
    state.generation
  };
  let entries: Vec<_> = entries
    .into_iter()
    .map(|(pool_id, node, bypass)| (pool_id.clone(), standalone_node(node), bypass))
    .collect();
  tokio::task::spawn_blocking(move || {
    if entries.is_empty() && relay_spec.is_none() && chained_specs.is_empty() {
      let mut state = RUNTIME
        .lock()
        .map_err(|_| "移动端 sing-box 状态锁异常".to_string())?;
      if state.closed || state.generation != gen {
        return Ok(());
      }
      let previous = state.current.take();
      drop(state);
      drop(previous);
      if let Ok(mut guard) = MOBILE_POOL_SKIPPED_NODES.lock() {
        if let Some(ref mut map) = *guard {
          map.clear();
        }
      }
      return Ok(());
    }
    let next = (|| {
      engine_api()?;
      let mut active_entries = entries;
      let mut next_skipped: HashMap<(String, String), String> = HashMap::new();
      if !active_entries.is_empty() {
        let node_refs: Vec<_> = active_entries.iter().map(|(_, node, _)| node).collect();
        if check_nodes_subset_mobile(&node_refs, enable_ipv6).is_err() {
          let (valid_idx, invalid_idx) = partition_valid_nodes_mobile(&node_refs, enable_ipv6);
          for (idx, reason) in &invalid_idx {
            let (pid, n, _) = &active_entries[*idx];
            eprintln!(
              "[sing-box-mobile] skipped invalid node {} ({}): {}",
              n.name, n.protocol, reason
            );
            next_skipped.insert((pid.clone(), n.id.clone()), reason.clone());
          }
          active_entries = valid_idx
            .into_iter()
            .map(|i| active_entries[i].clone())
            .collect();
          if let Ok(mut guard) = MOBILE_POOL_SKIPPED_NODES.lock() {
            *guard = Some(next_skipped.clone());
          }
          if active_entries.is_empty() && relay_spec.is_none() && chained_specs.is_empty() {
            let first_reason = invalid_idx
              .first()
              .map(|(_, r)| r.as_str())
              .unwrap_or("节点配置无效");
            return Err(format!("订阅节点均未通过移动端 sing-box 校验: {first_reason}"));
          }
        }
      }
      if let Ok(mut guard) = MOBILE_POOL_SKIPPED_NODES.lock() {
        *guard = Some(next_skipped);
      }
      let total_ports = active_entries.len()
        + if relay_spec.is_some() { 1 } else { 0 }
        + chained_specs.len();
      let mut last_err = None;
      let mut started = None;
      for _ in 0..3 {
        let ports = allocate_ports(total_ports)?;
        let pool_ports = ports[..active_entries.len()].to_vec();
        let mut cursor = active_entries.len();
        let relay_port = if relay_spec.is_some() {
          let p = ports[cursor];
          cursor += 1;
          Some(p)
        } else {
          None
        };
        let chain_ports = ports[cursor..].to_vec();
        let start_entries: Vec<(u16, &SubscriptionNode, bool)> = pool_ports
          .iter()
          .zip(active_entries.iter())
          .map(|(&p, (_, n, bypass))| (p, n, *bypass))
          .collect();
        let chained_entries: Vec<(u16, &ChainedAccountSpec)> = chain_ports
          .iter()
          .zip(chained_specs.iter())
          .map(|(p, s)| (*p, s))
          .collect();
        match Engine::start(
          &start_entries,
          relay_spec.as_ref(),
          relay_port,
          &chained_entries,
          bypass_protect_path.as_deref(),
          enable_ipv6,
        ) {
          Ok(engine) => {
            started = Some((pool_ports, relay_port, chain_ports, engine));
            break;
          }
          Err(err) => {
            last_err = Some(err);
          }
        }
      }
      let (pool_ports, relay_port, chain_ports, engine) = match started {
        Some(quad) => quad,
        None => return Err(last_err.unwrap_or_else(|| "启动移动端 sing-box 失败".to_string())),
      };
      let mut pools = HashMap::<String, Vec<PoolLocalNode>>::new();
      for ((pool_id, node, _), port) in active_entries.into_iter().zip(pool_ports) {
        pools.entry(pool_id).or_default().push(PoolLocalNode {
          node_id: node.id,
          name: node.name,
          url: loopback_url(port),
        });
      }
      let relay_url = relay_port.map(loopback_url);
      let mut chained = HashMap::<String, Url>::new();
      for (spec, port) in chained_specs.into_iter().zip(chain_ports) {
        chained.insert(spec.account_uuid, loopback_url(port));
      }
      Ok(Runtime {
        _engine: engine,
        signature,
        pools,
        chained,
        relay_url,
      })
    })();
    match next {
      Ok(next) => {
        let mut state = RUNTIME
          .lock()
          .map_err(|_| "移动端 sing-box 状态锁异常".to_string())?;
        if state.closed || state.generation != gen {
          drop(state);
          drop(next);
          return Ok(());
        }
        let previous = state.current.replace(next);
        drop(state);
        drop(previous);
        set_last_sync_error(None);
        Ok(())
      }
      Err(error) => {
        set_last_sync_error(Some(error.clone()));
        Err(error)
      }
    }
  })
  .await
  .map_err(|error| {
    let msg = format!("移动端 sing-box 任务失败: {error}");
    set_last_sync_error(Some(msg.clone()));
    msg
  })?
}

pub async fn test_subscription_nodes_temp(
  app: &AppHandle,
  nodes: &[SubscriptionNode],
  bypass_tun: bool,
  enable_ipv6: bool,
  target_url: Option<&str>,
) -> Result<Vec<NodeProbe>, String> {
  static PROBE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
  let _guard = PROBE_LOCK.lock().await;
  let bypass_protect_path = if bypass_tun {
    prepare_mobile_bypass_protect_path(app).await
  } else {
    None
  };
  let nodes: Vec<_> = nodes
    .iter()
    .filter(|node| node.enabled)
    .map(standalone_node)
    .collect();
  #[cfg(target_os = "ios")]
  const MOBILE_TEST_BATCH_SIZE: usize = 12;
  #[cfg(not(target_os = "ios"))]
  const MOBILE_TEST_BATCH_SIZE: usize = 20;
  #[cfg(target_os = "ios")]
  const MOBILE_TEST_CONCURRENCY: usize = 4;
  #[cfg(not(target_os = "ios"))]
  const MOBILE_TEST_CONCURRENCY: usize = 6;
  let mut results = Vec::new();
  for batch in nodes.chunks(MOBILE_TEST_BATCH_SIZE) {
    let batch = batch.to_vec();
    let protect_owned = bypass_protect_path.clone();
    let (engine_opt, endpoints, invalid_probes) = tokio::task::spawn_blocking(move || {
      let node_refs: Vec<_> = batch.iter().collect();
      let mut invalid_probes: Vec<NodeProbe> = Vec::new();
      let valid_batch: Vec<SubscriptionNode> =
        if check_nodes_subset_mobile(&node_refs, enable_ipv6).is_ok() {
          batch
        } else {
          let (valid_idx, invalid_idx) = partition_valid_nodes_mobile(&node_refs, enable_ipv6);
          for (idx, reason) in invalid_idx {
            let n = &batch[idx];
            invalid_probes.push((
              n.id.clone(),
              n.name.clone(),
              Err(format!("节点配置无效: {reason}")),
            ));
          }
          valid_idx.into_iter().map(|i| batch[i].clone()).collect()
        };
      if valid_batch.is_empty() {
        return Ok::<_, String>((None, Vec::new(), invalid_probes));
      }
      let ports = allocate_ports(valid_batch.len())?;
      let use_bypass = protect_owned.is_some();
      let start_entries: Vec<(u16, &SubscriptionNode, bool)> = ports
        .iter()
        .zip(valid_batch.iter())
        .map(|(&p, n)| (p, n, use_bypass))
        .collect();
      let engine = Engine::start(
        &start_entries,
        None,
        None,
        &[],
        protect_owned.as_deref(),
        enable_ipv6,
      )?;
      let endpoints: Vec<_> = valid_batch.into_iter().zip(ports).collect();
      Ok::<_, String>((Some(engine), endpoints, invalid_probes))
    })
    .await
    .map_err(|error| format!("订阅节点测速任务失败: {error}"))??;
    results.extend(invalid_probes);
    if !endpoints.is_empty() {
      let target_owned = target_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
      results.extend(
        stream::iter(endpoints)
          .map(|(node, port)| {
            let target_ref = target_owned.clone();
            async move {
              let outcome = crate::platform::test_proxy_node_for_target(
                loopback_url(port).as_str(),
                target_ref.as_deref(),
              )
              .await
              .and_then(|result| {
                if result.ok {
                  Ok((result.latency_ms, result.message))
                } else {
                  Err(result.message)
                }
              });
              (node.id, node.name, outcome)
            }
          })
          .buffer_unordered(MOBILE_TEST_CONCURRENCY)
          .collect::<Vec<_>>()
          .await,
      );
    }
    if let Some(engine) = engine_opt {
      let _ = tokio::task::spawn_blocking(move || drop(engine)).await;
    }
  }
  Ok(results)
}

pub async fn probe_chained_proxy_temp(
  app: &AppHandle,
  relay_spec: &RelayOutboundSpec,
  landing_url: &str,
  entry_url: &str,
  enable_ipv6: bool,
) -> Result<crate::platform::ProxyTestResult, String> {
  let _ = build_manual_proxy_outbound(landing_url, "out_chain_0", Some("out_relay"), None)?;
  let bypass_protect_path = if relay_spec.bypass_tun {
    prepare_mobile_bypass_protect_path(app).await
  } else {
    None
  };
  let relay_cloned = relay_spec.clone();
  let landing_owned = landing_url.to_string();
  let (port, engine) = tokio::task::spawn_blocking(move || {
    engine_api()?;
    let port = *allocate_ports(1)?
      .first()
      .ok_or_else(|| "分配本地链式测速端口失败".to_string())?;
    let chain_spec = ChainedAccountSpec {
      account_uuid: "probe".to_string(),
      landing_url: landing_owned,
      relay_override: None,
    };
    let chained = [(port, &chain_spec)];
    let cfg = build_singbox_config_with_bypass(
      &[],
      Some(&relay_cloned),
      None,
      &chained,
      bypass_protect_path.as_deref().map(SingboxBypassTarget::ProtectPath),
      enable_ipv6,
    );
    let engine = Engine::start_config(cfg)?;
    Ok::<_, String>((port, engine))
  })
  .await
  .map_err(|e| format!("链式代理测速任务失败: {e}"))??;

  let local_proxy = loopback_url(port).to_string();
  let (res, exit_info) = tokio::join!(
    crate::platform::test_account_proxy(entry_url, &local_proxy),
    crate::platform::probe_proxy_exit_ip(&local_proxy)
  );
  let _ = tokio::task::spawn_blocking(move || drop(engine)).await;

  let result = res?;
  let route_tag = format!("中转({}) → 落地代理", relay_spec.label);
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
  let bypass_protect_path = if bypass_tun {
    prepare_mobile_bypass_protect_path(app).await
  } else {
    None
  };
  let node_owned = standalone_node(node);
  let (port, engine) = tokio::task::spawn_blocking(move || {
    engine_api()?;
    let port = *allocate_ports(1)?
      .first()
      .ok_or_else(|| "分配本地测速端口失败".to_string())?;
    let use_bypass = bypass_protect_path.is_some();
    let cfg = build_singbox_config_with_bypass(
      &[(port, &node_owned, use_bypass)],
      None,
      None,
      &[],
      bypass_protect_path.as_deref().map(SingboxBypassTarget::ProtectPath),
      enable_ipv6,
    );
    let engine = Engine::start_config(cfg)?;
    Ok::<_, String>((port, engine))
  })
  .await
  .map_err(|e| format!("节点测速任务失败: {e}"))??;

  let local_proxy = loopback_url(port).to_string();
  let (res, exit_info) = tokio::join!(
    crate::platform::test_account_proxy(entry_url, &local_proxy),
    crate::platform::probe_proxy_exit_ip(&local_proxy)
  );
  let _ = tokio::task::spawn_blocking(move || drop(engine)).await;

  let result = res?;
  Ok(apply_probe_route_info(result, route_tag, exit_info))
}
