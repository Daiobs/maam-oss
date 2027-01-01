use super::*;
#[cfg(desktop)]
use sha2::{Digest, Sha256};

pub(crate) struct MuseProtocolContext {
  pub account: AccountRecord,
  pub proxy_url: Option<Url>,
  pub cookie_header: String,
  pub default_auto_approve: bool,
}

#[cfg(desktop)]
pub(crate) const MAX_MCP_CACHED_MEDIA_ITEMS_PER_TURN: usize = 24;
#[cfg(desktop)]
pub(crate) const MAX_MCP_TURN_ARTIFACT_SNAPSHOTS: usize = 2000;

#[cfg(desktop)]
#[derive(Debug, Clone)]
pub(crate) struct CachedMcpMediaItem {
  pub attachment: GroupMediaAttachment,
  pub remote_path: Option<String>,
  pub source_variant: Option<String>,
  pub download_error: Option<String>,
  pub sha256: Option<String>,
  pub captured_at_ms: Option<u64>,
  pub discovery_source: Option<String>,
}

#[cfg(desktop)]
#[derive(Debug, Clone, Default)]
pub(crate) struct CachedMcpMediaBatch {
  pub items: Vec<CachedMcpMediaItem>,
  pub total_count: usize,
  pub truncated: bool,
}

#[cfg(desktop)]
#[derive(Debug, Clone)]
pub(crate) struct CachedWorkspaceFile {
  pub local_path: String,
  pub mime_type: Option<String>,
  pub size_bytes: u64,
  pub text_preview: Option<String>,
  pub sha256: String,
  pub captured_at_ms: u64,
}

#[cfg(desktop)]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct McpTurnArtifactItem {
  pub kind: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub name: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub mime_type: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub remote_url: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub remote_path: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub local_cache_name: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub size_bytes: Option<u64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub sha256: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub captured_at_ms: Option<u64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub source_variant: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub discovery_source: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub text_preview: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub download_error: Option<String>,
}

#[cfg(desktop)]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct McpTurnArtifactSnapshot {
  pub account_uuid: String,
  pub session_id: String,
  pub request_node_id: String,
  pub captured_at_ms: u64,
  pub total_count: usize,
  pub truncated: bool,
  pub items: Vec<McpTurnArtifactItem>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub widgets: Vec<serde_json::Value>,
}

#[cfg(desktop)]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(super) struct McpTurnArtifactStore {
  #[serde(default)]
  pub entries: HashMap<String, McpTurnArtifactSnapshot>,
}

#[cfg(desktop)]
pub(super) struct McpTurnArtifactState {
  store: std::sync::Mutex<Option<McpTurnArtifactStore>>,
  dirty: std::sync::atomic::AtomicBool,
  flushing: std::sync::atomic::AtomicBool,
  disk_lock: std::sync::Mutex<()>,
}

#[cfg(desktop)]
impl McpTurnArtifactState {
  pub(super) fn new() -> Self {
    Self {
      store: std::sync::Mutex::new(None),
      dirty: std::sync::atomic::AtomicBool::new(false),
      flushing: std::sync::atomic::AtomicBool::new(false),
      disk_lock: std::sync::Mutex::new(()),
    }
  }

  fn schedule_coalesced_flush(self: &Arc<Self>, app_data_dir: PathBuf) {
    use std::sync::atomic::Ordering;
    self.dirty.store(true, Ordering::Release);
    if self
      .flushing
      .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
      .is_err()
    {
      return;
    }
    let state = Arc::clone(self);
    let _ = tokio::task::spawn_blocking(move || {
      loop {
        let _disk_guard = state.disk_lock.lock().unwrap_or_else(|e| e.into_inner());
        while state.dirty.swap(false, Ordering::AcqRel) {
          let compact_opt = {
            let guard = state.store.lock().unwrap_or_else(|e| e.into_inner());
            guard.as_ref().map(McpTurnArtifactStore::compact_disk_clone)
          };
          if let Some(compact) = compact_opt {
            if let Err(err) = compact.save_to_dir(&app_data_dir) {
              eprintln!("[mcp-turn-artifacts] persist failed: {err}");
            }
          }
        }
        drop(_disk_guard);
        state.flushing.store(false, Ordering::Release);
        if !state.dirty.load(Ordering::Acquire) {
          break;
        }
        if state
          .flushing
          .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
          .is_err()
        {
          break;
        }
      }
    });
  }
}

#[cfg(desktop)]
pub(crate) fn is_safe_single_cache_filename(name: &str) -> bool {
  let trimmed = name.trim();
  if trimmed.is_empty()
    || trimmed.len() > 255
    || trimmed.contains('/')
    || trimmed.contains('\\')
    || trimmed.contains(':')
    || trimmed.contains('\0')
  {
    return false;
  }
  let mut comps = Path::new(trimmed).components();
  matches!(comps.next(), Some(std::path::Component::Normal(_))) && comps.next().is_none()
}

#[cfg(desktop)]
fn turn_artifact_store_key(account_uuid: &str, session_id: &str, request_node_id: &str) -> String {
  format!(
    "{}|{}|{}",
    account_uuid.trim(),
    session_id.trim(),
    request_node_id.trim()
  )
}

#[cfg(desktop)]
pub(crate) fn compute_sha256_hex(bytes: &[u8]) -> String {
  let digest = Sha256::digest(bytes);
  let mut out = String::with_capacity(64);
  for b in digest {
    use std::fmt::Write as _;
    let _ = write!(&mut out, "{b:02x}");
  }
  out
}

#[cfg(any(desktop, test))]
pub(crate) fn canonical_workspace_remote_path(raw: &str) -> Option<String> {
  let trimmed = raw.trim();
  if trimmed.is_empty()
    || trimmed.starts_with('/')
    || trimmed.starts_with('~')
    || trimmed.contains('\\')
    || trimmed.contains('\0')
  {
    return None;
  }
  let low = trimmed.to_ascii_lowercase();
  if low.starts_with("http://") || low.starts_with("https://") || low.starts_with("data:") {
    return None;
  }
  if trimmed
    .split('/')
    .any(|seg| seg.is_empty() || seg == "." || seg == "..")
  {
    return None;
  }
  if trimmed.starts_with("workspace/") && trimmed.len() > "workspace/".len() {
    Some(trimmed.to_string())
  } else if !trimmed.contains('/') && !trimmed.starts_with('.') && !trimmed.contains(':') {
    Some(format!("workspace/{trimmed}"))
  } else {
    None
  }
}

#[cfg(any(desktop, test))]
const MAX_PERSISTED_WIDGETS_JSON_BYTES: usize = 24 * 1024;

#[cfg(any(desktop, test))]
fn bound_persisted_widgets(widgets: &[serde_json::Value]) -> Vec<serde_json::Value> {
  let mut out = Vec::with_capacity(widgets.len().min(32));
  let mut used_bytes = 2usize; // "[]"
  for w in widgets.iter().take(32) {
    let encoded_len = serde_json::to_vec(w).map(|b| b.len()).unwrap_or(usize::MAX);
    if used_bytes.saturating_add(encoded_len).saturating_add(1) <= MAX_PERSISTED_WIDGETS_JSON_BYTES {
      used_bytes = used_bytes.saturating_add(encoded_len).saturating_add(1);
      out.push(w.clone());
    } else if let Some(obj) = w.as_object() {
      // Fall back to a compact identifier stub if an individual widget exceeds the disk cap.
      let mut stub = serde_json::Map::new();
      if let Some(wid) = obj.get("widget_id").and_then(serde_json::Value::as_str) {
        stub.insert(
          "widget_id".to_string(),
          serde_json::Value::String(wid.chars().take(128).collect()),
        );
      }
      if let Some(kind) = obj.get("kind").and_then(serde_json::Value::as_str) {
        stub.insert(
          "kind".to_string(),
          serde_json::Value::String(kind.chars().take(64).collect()),
        );
      }
      if !stub.is_empty() {
        let stub_val = serde_json::Value::Object(stub);
        let stub_len = serde_json::to_vec(&stub_val)
          .map(|b| b.len())
          .unwrap_or(usize::MAX);
        if used_bytes.saturating_add(stub_len).saturating_add(1) <= MAX_PERSISTED_WIDGETS_JSON_BYTES {
          used_bytes = used_bytes.saturating_add(stub_len).saturating_add(1);
          out.push(stub_val);
        }
      }
    }
  }
  out
}

#[cfg(desktop)]
impl McpTurnArtifactStore {
  fn load_from_dir(app_data_dir: &Path) -> Self {
    let path = app_data_dir.join("mcp_turn_artifacts.json");
    let Ok(bytes) = std::fs::read(&path) else {
      return Self::default();
    };
    serde_json::from_slice(&bytes).unwrap_or_default()
  }

  fn compact_disk_clone(&self) -> Self {
    let mut entries = HashMap::with_capacity(self.entries.len());
    for (k, snap) in &self.entries {
      let mut s = snap.clone();
      for it in &mut s.items {
        // Raw bytes are already stored on disk in media_cache/<local_cache_name>;
        // omit bulky text previews from the JSON index and regenerate on demand.
        if it.local_cache_name.is_some() {
          it.text_preview = None;
        }
      }
      s.widgets = bound_persisted_widgets(&s.widgets);
      entries.insert(k.clone(), s);
    }
    Self { entries }
  }

  fn save_to_dir(&self, app_data_dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(app_data_dir)?;
    let path = app_data_dir.join("mcp_turn_artifacts.json");
    let tmp = app_data_dir.join(format!(".mcp_turn_artifacts.{}.tmp", Uuid::new_v4().simple()));
    let bytes = serde_json::to_vec(self).map_err(std::io::Error::other)?;
    if let Err(err) = std::fs::write(&tmp, bytes) {
      let _ = std::fs::remove_file(&tmp);
      return Err(err);
    }
    let mut last_err: Option<std::io::Error> = None;
    for attempt in 0..3 {
      match std::fs::rename(&tmp, &path) {
        Ok(()) => return Ok(()),
        Err(err) => {
          last_err = Some(err);
          if attempt < 2 {
            std::thread::sleep(std::time::Duration::from_millis(15));
          }
        }
      }
    }
    let _ = std::fs::remove_file(&tmp);
    Err(last_err.unwrap_or_else(|| std::io::Error::other("rename failed")))
  }

  fn upsert(&mut self, snapshot: McpTurnArtifactSnapshot) {
    let key = turn_artifact_store_key(
      &snapshot.account_uuid,
      &snapshot.session_id,
      &snapshot.request_node_id,
    );
    self.entries.insert(key, snapshot);
    if self.entries.len() > MAX_MCP_TURN_ARTIFACT_SNAPSHOTS {
      let overflow = self.entries.len() - MAX_MCP_TURN_ARTIFACT_SNAPSHOTS;
      let mut oldest: Vec<(String, u64)> = self
        .entries
        .iter()
        .map(|(k, v)| (k.clone(), v.captured_at_ms))
        .collect();
      oldest.sort_by_key(|(_, ts)| *ts);
      for (k, _) in oldest.into_iter().take(overflow) {
        self.entries.remove(&k);
      }
    }
  }

  /// Checks whether another `(session_id, request_node_id)` on the same account owns a snapshot
  /// for `remote_path` that conflicts with retroactively attributing live VM bytes to this turn.
  fn has_conflicting_workspace_owner(
    &self,
    account_uuid: &str,
    session_id: &str,
    request_node_id: &str,
    remote_path: &str,
    live_sha256: Option<&str>,
    turn_completed_at_ms: Option<u64>,
  ) -> bool {
    let acc = account_uuid.trim();
    let sid = session_id.trim();
    let req = request_node_id.trim();
    let Some(rp) = canonical_workspace_remote_path(remote_path) else {
      return false;
    };
    if acc.is_empty() {
      return false;
    }
    self.entries.values().any(|snap| {
      if snap.account_uuid != acc {
        return false;
      }
      if snap.session_id == sid && snap.request_node_id == req {
        return false;
      }
      snap.items.iter().any(|it| {
        if it
          .remote_path
          .as_deref()
          .and_then(canonical_workspace_remote_path)
          .as_deref()
          != Some(rp.as_str())
        {
          return false;
        }
        // 1. Cryptographic proof: another turn on this account captured these exact live bytes.
        if let (Some(live), Some(other_sha)) = (live_sha256, it.sha256.as_deref()) {
          if !live.is_empty() && other_sha == live {
            return true;
          }
        }
        // 2. Temporal conflict (or unknown turn timestamp): another turn wrote this path at or
        //    after this turn completed (5s clock-skew margin), so live VM bytes cannot be trusted.
        match turn_completed_at_ms {
          Some(t_ms) => snap.captured_at_ms.saturating_add(5_000) >= t_ms,
          None => true,
        }
      })
    })
  }
}

#[cfg(any(desktop, test))]
fn resolve_cache_mime_and_ext(
  bytes: &[u8],
  initial_mime: Option<String>,
  name: Option<&str>,
  url_or_path: &str,
) -> (Option<String>, &'static str) {
  let mut mime = initial_mime;
  let magic_mime = SessionManager::detect_media_mime_from_magic(bytes);
  let mut ext_name_hint = name;
  let mut ext_url_hint = url_or_path;
  if let Some(actual_mime) = magic_mime {
    let mime_disagrees = mime
      .as_deref()
      .is_none_or(|m| !m.trim().eq_ignore_ascii_case(actual_mime));
    if mime_disagrees {
      mime = Some(actual_mime.to_string());
    }
    let hint_conflicts = |raw: &str| {
      let clean = raw.split(['?', '#']).next().unwrap_or(raw).trim();
      let guessed = SessionManager::mime_from_cache_filename(clean);
      let guessed_clean = guessed.split(';').next().unwrap_or(guessed).trim();
      guessed_clean != "application/octet-stream"
        && !guessed_clean.eq_ignore_ascii_case(actual_mime)
    };
    if ext_name_hint.is_some_and(hint_conflicts) {
      ext_name_hint = None;
    }
    if hint_conflicts(ext_url_hint) {
      ext_url_hint = "";
    }
  } else if mime
    .as_deref()
    .map(str::trim)
    .is_none_or(|m| m.is_empty() || m.eq_ignore_ascii_case("application/octet-stream"))
  {
    if let Some(n) = name {
      let guessed = SessionManager::mime_from_cache_filename(n);
      if guessed != "application/octet-stream" {
        mime = Some(guessed.split(';').next().unwrap_or(guessed).trim().to_string());
      }
    }
  }
  let ext = SessionManager::safe_media_cache_ext(mime.as_deref(), ext_name_hint, ext_url_hint);
  (mime, ext)
}

static LAST_MCP_MEDIA_PRUNE_MS: AtomicU64 = AtomicU64::new(0);
const MCP_MEDIA_PRUNE_INTERVAL_MS: u64 = 30_000;

impl SessionManager {
  pub async fn get_accounts_and_pools_for_mcp(
    &self,
  ) -> (
    Vec<AccountRecord>,
    Vec<crate::providers::ProviderInfo>,
    Vec<ProxyPool>,
    Vec<ExternalAgentRecord>,
  ) {
    let locked = self.inner.lock().await;
    (
      locked.store.accounts.clone(),
      all_provider_infos(),
      locked.store.proxy_pools.clone(),
      locked.store.external_agents.clone(),
    )
  }

  pub async fn get_account_by_uuid_for_mcp(&self, account_uuid: &str) -> Option<AccountRecord> {
    let clean = account_uuid.trim();
    if clean.is_empty() {
      return None;
    }
    let locked = self.inner.lock().await;
    locked
      .store
      .accounts
      .iter()
      .find(|a| a.uuid == clean)
      .cloned()
  }

  pub async fn get_direct_chat_message_ids_for_mcp(
    &self,
    provider_id: &str,
    account_uuid: &str,
  ) -> HashSet<String> {
    let locked = self.inner.lock().await;
    locked
      .store
      .cue_direct_chats
      .iter()
      .find(|c| {
        c.provider_id.as_ref().map(|p| p.as_str()).unwrap_or("cue") == provider_id
          && c.account_uuid == account_uuid
      })
      .map(|c| c.messages.iter().map(|m| m.id.clone()).collect())
      .unwrap_or_default()
  }

  pub async fn get_direct_message_for_mcp(
    &self,
    provider_id: &str,
    account_uuid: &str,
    assistant_msg_id: &str,
  ) -> Option<GroupChatMessage> {
    let locked = self.inner.lock().await;
    let chat = locked.store.cue_direct_chats.iter().find(|c| {
      c.provider_id.as_ref().map(|p| p.as_str()).unwrap_or("cue") == provider_id
        && c.account_uuid == account_uuid
    })?;
    chat
      .messages
      .iter()
      .find(|m| m.id == assistant_msg_id)
      .or_else(|| {
        chat
          .archived_topics
          .iter()
          .find_map(|t| t.messages.iter().find(|m| m.id == assistant_msg_id))
      })
      .cloned()
  }

  pub async fn get_group_replies_for_mcp(
    &self,
    group_id: &str,
    user_msg_id: &str,
  ) -> Option<(String, Vec<GroupChatMessage>)> {
    let locked = self.inner.lock().await;
    let g = locked.store.group_chats.iter().find(|g| g.id == group_id)?;
    let replies = g
      .messages
      .iter()
      .filter(|m| {
        m.role != "user"
          && (m.reply_to_id.as_deref() == Some(user_msg_id)
            || m
              .task
              .as_ref()
              .is_some_and(|t| t.user_msg_id == user_msg_id))
      })
      .cloned()
      .collect();
    Some((g.name.clone(), replies))
  }

  pub(crate) async fn resolve_muse_protocol_context_for_mcp(
    &self,
    app: &AppHandle,
    account_uuid: &str,
  ) -> Result<MuseProtocolContext, String> {
    let clean_uuid = account_uuid.trim();
    if clean_uuid.is_empty() {
      return Err("缺少目标账号 UUID".to_string());
    }
    let (account, proxy_url, default_auto_approve) = {
      let locked = self.inner.lock().await;
      let acc = locked
        .store
        .accounts
        .iter()
        .find(|a| a.provider_id.is_muse() && a.uuid == clean_uuid)
        .ok_or_else(|| format!("未找到 UUID 为「{clean_uuid}」的 Muse 账号"))?
        .clone();
      let proxy_url = Self::resolve_account_effective_proxy(&locked.store, &acc)?;
      (acc, proxy_url, self.auto_approve.load(Ordering::SeqCst))
    };
    let key = AccountKey {
      provider_id: account.provider_id.clone(),
      uuid: account.uuid.clone(),
    };
    let cookie_header = self
      .read_protocol_cookie_header_for_key(app, &key)
      .await
      .unwrap_or_default();
    Ok(MuseProtocolContext {
      account,
      proxy_url,
      cookie_header,
      default_auto_approve,
    })
  }

  #[cfg(desktop)]
  pub(crate) async fn cache_studio_media_items_for_mcp(
    &self,
    items: Vec<crate::protocol_muse::MuseStudioMediaItem>,
  ) -> CachedMcpMediaBatch {
    let total_count = items.len();
    if total_count == 0 {
      return CachedMcpMediaBatch::default();
    }
    let truncated = total_count > MAX_MCP_CACHED_MEDIA_ITEMS_PER_TURN;
    let cache_dir = self.app_data_dir.join("media_cache");
    let cache_dir_for_write = cache_dir.clone();
    let captured_at_ms = now_ms();
    let (out, wrote_file) = tokio::task::spawn_blocking(move || {
      let _ = std::fs::create_dir_all(&cache_dir_for_write);
      let mut out = Vec::with_capacity(items.len().min(MAX_MCP_CACHED_MEDIA_ITEMS_PER_TURN));
      let mut wrote_file = false;
      for item in items.into_iter().take(MAX_MCP_CACHED_MEDIA_ITEMS_PER_TURN) {
        let remote_path = item.remote_path.clone();
        let url_or_path = item
          .remote_url
          .as_deref()
          .or(item.remote_path.as_deref())
          .unwrap_or("");
        let mut mime = item.mime_type.clone();
        let name = item.name.clone();
        let source_variant = item.source_variant.clone();
        let discovery_source = item.discovery_source.clone();
        let mut download_error = item.download_error.clone();
        let mut local_path: Option<String> = None;
        let mut size_bytes: Option<u64> = None;
        let mut text_preview: Option<String> = None;
        let mut sha256: Option<String> = None;
        let mut item_captured_at_ms: Option<u64> = None;
        if let Some(bytes) = item.bytes.filter(|b| !b.is_empty()) {
          let (resolved_mime, ext) =
            resolve_cache_mime_and_ext(&bytes, mime, name.as_deref(), url_or_path);
          mime = resolved_mime;
          let cache_name = format!("{}.{}", Uuid::new_v4().simple(), ext);
          let cache_path = cache_dir_for_write.join(&cache_name);
          let digest_hex = compute_sha256_hex(&bytes);
          match Self::write_media_bytes_atomic(&cache_dir_for_write, &cache_path, &bytes) {
            Ok(()) => {
              wrote_file = true;
              size_bytes = Some(bytes.len() as u64);
              text_preview = Self::extract_utf8_text_preview(
                &bytes,
                mime.as_deref(),
                name.as_deref(),
                url_or_path,
              );
              local_path = Some(cache_name);
              sha256 = Some(digest_hex);
              item_captured_at_ms = Some(captured_at_ms);
            }
            Err(err) => {
              if download_error.is_none() {
                download_error = Some(format!("写入本地媒体缓存失败: {err}"));
              }
            }
          }
        }
        let refined_kind =
          crate::protocol_client::classify_media_kind(url_or_path, mime.as_deref(), name.as_deref());
        let kind = if item.kind == "file" || refined_kind != "file" {
          refined_kind.to_string()
        } else {
          item.kind
        };
        out.push(CachedMcpMediaItem {
          attachment: GroupMediaAttachment {
            kind,
            url: item.remote_url.unwrap_or_default(),
            mime_type: mime,
            name,
            local_path,
            text_preview,
            size_bytes,
            sync_blob_sha256: None,
          },
          remote_path,
          source_variant,
          download_error,
          sha256,
          captured_at_ms: item_captured_at_ms,
          discovery_source,
        });
      }
      (out, wrote_file)
    })
    .await
    .unwrap_or_else(|_| (Vec::new(), false));
    if wrote_file {
      let now = now_ms();
      let prev = LAST_MCP_MEDIA_PRUNE_MS.load(Ordering::Relaxed);
      if now.saturating_sub(prev) >= MCP_MEDIA_PRUNE_INTERVAL_MS
        && LAST_MCP_MEDIA_PRUNE_MS
          .compare_exchange(prev, now, Ordering::SeqCst, Ordering::Relaxed)
          .is_ok()
      {
        let dir_clone = cache_dir.clone();
        let _ = tokio::task::spawn_blocking(move || {
          SessionManager::prune_media_cache_dir(&dir_clone);
        });
      }
    }
    CachedMcpMediaBatch {
      items: out,
      total_count,
      truncated,
    }
  }

  #[cfg(desktop)]
  pub(crate) fn record_mcp_turn_artifact_snapshot(
    &self,
    account_uuid: &str,
    session_id: &str,
    request_node_id: &str,
    batch: &CachedMcpMediaBatch,
    widgets: &[serde_json::Value],
  ) {
    self.record_mcp_turn_artifact_snapshot_with_policy(
      account_uuid,
      session_id,
      request_node_id,
      batch,
      widgets,
      true,
      None,
    );
  }

  #[cfg(desktop)]
  pub(crate) fn refresh_mcp_turn_artifact_snapshot_preserving_timestamp(
    &self,
    account_uuid: &str,
    session_id: &str,
    request_node_id: &str,
    batch: &CachedMcpMediaBatch,
    widgets: &[serde_json::Value],
    original_captured_at_ms: u64,
  ) {
    self.record_mcp_turn_artifact_snapshot_with_policy(
      account_uuid,
      session_id,
      request_node_id,
      batch,
      widgets,
      true,
      Some(original_captured_at_ms),
    );
  }

  #[cfg(desktop)]
  #[allow(clippy::too_many_arguments)]
  pub(crate) fn record_mcp_turn_artifact_snapshot_with_policy(
    &self,
    account_uuid: &str,
    session_id: &str,
    request_node_id: &str,
    batch: &CachedMcpMediaBatch,
    widgets: &[serde_json::Value],
    allow_overwrite_existing: bool,
    captured_at_ms_override: Option<u64>,
  ) {
    let acc = account_uuid.trim();
    let sid = session_id.trim();
    let req = request_node_id.trim();
    if acc.is_empty() || sid.is_empty() || req.is_empty() || (batch.items.is_empty() && widgets.is_empty()) {
      return;
    }
    let key = turn_artifact_store_key(acc, sid, req);
    let captured_at_ms = captured_at_ms_override.unwrap_or_else(|| {
      batch
        .items
        .iter()
        .filter_map(|i| i.captured_at_ms)
        .max()
        .unwrap_or_else(now_ms)
    });
    let snapshot = McpTurnArtifactSnapshot {
      account_uuid: acc.to_string(),
      session_id: sid.to_string(),
      request_node_id: req.to_string(),
      captured_at_ms,
      total_count: batch.total_count,
      truncated: batch.truncated,
      items: batch
        .items
        .iter()
        .map(|item| McpTurnArtifactItem {
          kind: item.attachment.kind.clone(),
          name: item.attachment.name.clone(),
          mime_type: item.attachment.mime_type.clone(),
          remote_url: if item.attachment.url.trim().is_empty() {
            None
          } else {
            Some(item.attachment.url.clone())
          },
          remote_path: item.remote_path.clone(),
          local_cache_name: item.attachment.local_path.clone(),
          size_bytes: item.attachment.size_bytes,
          sha256: item.sha256.clone(),
          captured_at_ms: item.captured_at_ms,
          source_variant: item.source_variant.clone(),
          discovery_source: item.discovery_source.clone(),
          text_preview: item.attachment.text_preview.clone(),
          download_error: item.download_error.clone(),
        })
        .collect(),
      widgets: bound_persisted_widgets(widgets),
    };
    let updated = {
      let mut guard = self
        .mcp_turn_artifacts
        .store
        .lock()
        .unwrap_or_else(|e| e.into_inner());
      let store = guard.get_or_insert_with(|| McpTurnArtifactStore::load_from_dir(&self.app_data_dir));
      if !allow_overwrite_existing && store.entries.contains_key(&key) {
        false
      } else {
        store.upsert(snapshot);
        true
      }
    };
    if updated {
      self
        .mcp_turn_artifacts
        .schedule_coalesced_flush(self.app_data_dir.clone());
    }
  }

  #[cfg(desktop)]
  pub(crate) fn has_conflicting_workspace_snapshot_owner(
    &self,
    account_uuid: &str,
    session_id: &str,
    request_node_id: &str,
    remote_path: &str,
    live_sha256: Option<&str>,
    turn_completed_at_ms: Option<u64>,
  ) -> bool {
    let mut guard = self
      .mcp_turn_artifacts
      .store
      .lock()
      .unwrap_or_else(|e| e.into_inner());
    let store =
      guard.get_or_insert_with(|| McpTurnArtifactStore::load_from_dir(&self.app_data_dir));
    store.has_conflicting_workspace_owner(
      account_uuid,
      session_id,
      request_node_id,
      remote_path,
      live_sha256,
      turn_completed_at_ms,
    )
  }

  #[cfg(desktop)]
  pub(crate) fn is_turn_snapshot_media_usable(
    &self,
    snap: &McpTurnArtifactSnapshot,
    allow_thumbnail_fallback: bool,
  ) -> bool {
    !snap.items.is_empty()
      && snap.items.iter().all(|it| {
        if it.download_error.is_some() {
          return false;
        }
        if !allow_thumbnail_fallback && it.source_variant.as_deref() == Some("thumbnail") {
          return false;
        }
        match it.local_cache_name.as_deref() {
          Some(name) => self.resolve_existing_mcp_media_cache_file(name).is_some(),
          None => it.remote_url.as_deref().is_some_and(|u| u.starts_with("http")),
        }
      })
  }

  #[cfg(desktop)]
  pub(crate) fn snapshot_to_cached_media_batch(
    &self,
    snap: &McpTurnArtifactSnapshot,
  ) -> CachedMcpMediaBatch {
    let items = snap
      .items
      .iter()
      .map(|it| {
        let valid_local = it
          .local_cache_name
          .as_deref()
          .filter(|name| self.resolve_existing_mcp_media_cache_file(name).is_some())
          .map(ToString::to_string);
        CachedMcpMediaItem {
          attachment: GroupMediaAttachment {
            kind: it.kind.clone(),
            url: it.remote_url.clone().unwrap_or_default(),
            mime_type: it.mime_type.clone(),
            name: it.name.clone(),
            local_path: valid_local,
            text_preview: it.text_preview.clone(),
            size_bytes: it.size_bytes,
            sync_blob_sha256: None,
          },
          remote_path: it.remote_path.clone(),
          sha256: it.sha256.clone(),
          captured_at_ms: it.captured_at_ms,
          source_variant: it.source_variant.clone(),
          discovery_source: it.discovery_source.clone(),
          download_error: it.download_error.clone(),
        }
      })
      .collect();
    CachedMcpMediaBatch {
      items,
      total_count: snap.total_count,
      truncated: snap.truncated,
    }
  }

  #[cfg(desktop)]
  pub(crate) fn lookup_mcp_turn_artifact_snapshot(
    &self,
    account_uuid: &str,
    session_id: &str,
    request_node_id: &str,
  ) -> Option<McpTurnArtifactSnapshot> {
    let acc = account_uuid.trim();
    let sid = session_id.trim();
    let req = request_node_id.trim();
    if acc.is_empty() || sid.is_empty() || req.is_empty() {
      return None;
    }
    let key = turn_artifact_store_key(acc, sid, req);
    let mut snap = {
      let mut guard = self
        .mcp_turn_artifacts
        .store
        .lock()
        .unwrap_or_else(|e| e.into_inner());
      let store =
        guard.get_or_insert_with(|| McpTurnArtifactStore::load_from_dir(&self.app_data_dir));
      store.entries.get(&key).cloned()?
    };
    // Lazily reconstruct text_preview from cached file if stripped for compact disk storage.
    for it in &mut snap.items {
      if it.text_preview.is_none() && it.download_error.is_none() {
        if let Some(ref cache_name) = it.local_cache_name {
          if let Some(p) = self.resolve_existing_mcp_media_cache_file(cache_name) {
            if let Ok(mut f) = std::fs::File::open(&p) {
              use std::io::Read as _;
              let mut buf = Vec::new();
              let _ = f.by_ref().take(65_536).read_to_end(&mut buf);
              if !buf.is_empty() {
                it.text_preview = Self::extract_utf8_text_preview(
                  &buf,
                  it.mime_type.as_deref(),
                  it.name.as_deref(),
                  it.remote_path.as_deref().unwrap_or(""),
                );
              }
            }
          }
        }
      }
    }
    Some(snap)
  }

  #[cfg(desktop)]
  pub(crate) fn resolve_mcp_media_cache_path(&self, local_cache_name: &str) -> Option<PathBuf> {
    let trimmed = local_cache_name.trim();
    if !is_safe_single_cache_filename(trimmed) {
      return None;
    }
    Some(self.app_data_dir.join("media_cache").join(trimmed))
  }

  #[cfg(desktop)]
  pub(crate) fn resolve_existing_mcp_media_cache_file(&self, local_cache_name: &str) -> Option<PathBuf> {
    let path = self.resolve_mcp_media_cache_path(local_cache_name)?;
    let meta = std::fs::symlink_metadata(&path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() == 0 {
      return None;
    }
    Some(path)
  }

  #[cfg(desktop)]
  pub(crate) async fn cache_single_workspace_file_for_mcp(
    &self,
    remote_path: String,
    name: String,
    mime_type: Option<String>,
    bytes: Vec<u8>,
  ) -> Result<CachedWorkspaceFile, String> {
    let cache_dir = self.app_data_dir.join("media_cache");
    let cache_dir_for_write = cache_dir.clone();
    let captured_at_ms = now_ms();
    let res = tokio::task::spawn_blocking(move || {
      std::fs::create_dir_all(&cache_dir_for_write)
        .map_err(|e| format!("创建媒体缓存目录失败: {e}"))?;
      let (resolved_mime, ext) =
        resolve_cache_mime_and_ext(&bytes, mime_type, Some(&name), &remote_path);
      let cache_name = format!("{}.{}", Uuid::new_v4().simple(), ext);
      let cache_path = cache_dir_for_write.join(&cache_name);
      let sha256 = compute_sha256_hex(&bytes);
      Self::write_media_bytes_atomic(&cache_dir_for_write, &cache_path, &bytes)
        .map_err(|e| format!("写入本地缓存失败: {e}"))?;
      let size_bytes = bytes.len() as u64;
      let text_preview = Self::extract_utf8_text_preview(
        &bytes,
        resolved_mime.as_deref(),
        Some(&name),
        &remote_path,
      );
      Ok::<CachedWorkspaceFile, String>(CachedWorkspaceFile {
        local_path: cache_path.to_string_lossy().into_owned(),
        mime_type: resolved_mime,
        size_bytes,
        text_preview,
        sha256,
        captured_at_ms,
      })
    })
    .await
    .map_err(|e| format!("写入本地缓存任务异常: {e}"))??;
    let now = now_ms();
    let prev = LAST_MCP_MEDIA_PRUNE_MS.load(Ordering::Relaxed);
    if now.saturating_sub(prev) >= MCP_MEDIA_PRUNE_INTERVAL_MS
      && LAST_MCP_MEDIA_PRUNE_MS
        .compare_exchange(prev, now, Ordering::SeqCst, Ordering::Relaxed)
        .is_ok()
    {
      let dir_clone = cache_dir.clone();
      let _ = tokio::task::spawn_blocking(move || {
        SessionManager::prune_media_cache_dir(&dir_clone);
      });
    }
    Ok(res)
  }
}

#[cfg(test)]
mod tests {
  use super::resolve_cache_mime_and_ext;

  #[test]
  fn resolve_cache_mime_and_ext_prevents_extension_spoofing_and_preserves_unnamed_docs() {
    // JPEG bytes masquerading behind .mp4 URL + extensionless name must be saved as .jpg (never .mp4).
    let (mime1, ext1) = resolve_cache_mime_and_ext(
      b"\xFF\xD8\xFF\xE0\x00\x10JFIF",
      Some("video/mp4".to_string()),
      Some("preview"),
      "workspace/clip.mp4",
    );
    assert_eq!(mime1.as_deref(), Some("image/jpeg"));
    assert_eq!(ext1, "jpg");

    // JPEG thumbnail of rain.png must be saved as .jpg (never .png).
    let (mime2, ext2) = resolve_cache_mime_and_ext(
      b"\xFF\xD8\xFF\xE0\x00\x10JFIF",
      Some("image/png".to_string()),
      Some("rain.png"),
      "workspace/rain.png",
    );
    assert_eq!(mime2.as_deref(), Some("image/jpeg"));
    assert_eq!(ext2, "jpg");

    // Unnamed non-magic document (CSV) must still infer .csv from url_or_path (no .bin regression).
    let (_, ext3) = resolve_cache_mime_and_ext(
      b"col1,col2\n1,2\n",
      None,
      None,
      "workspace/report.csv",
    );
    assert_eq!(ext3, "csv");

    // HEIC ftyp brand must NOT be misclassified as video/mp4.
    let (mime4, _) = resolve_cache_mime_and_ext(
      b"\x00\x00\x00\x18ftypheic\x00\x00",
      None,
      Some("photo.heic"),
      "workspace/photo.heic",
    );
    assert_eq!(mime4.as_deref(), Some("image/heic"));

    // Arbitrary UTF-8 extensions (.jsonl, .customext, Makefile) must preview cleanly while binary magic is rejected.
    let preview_jsonl = super::SessionManager::extract_utf8_text_preview(
      b"{\"step\":1,\"ok\":true}\n{\"step\":2,\"ok\":true}\n",
      Some("application/octet-stream"),
      Some("trace.jsonl"),
      "workspace/sub/trace.jsonl",
    );
    assert!(preview_jsonl.as_deref().is_some_and(|s| s.contains("\"step\":1")));
    let preview_custom = super::SessionManager::extract_utf8_text_preview(
      "native utf8 你好世界".as_bytes(),
      None,
      Some("notes.customext"),
      "workspace/sub/notes.customext",
    );
    assert_eq!(preview_custom.as_deref(), Some("native utf8 你好世界"));
    assert!(
      super::SessionManager::extract_utf8_text_preview(
        b"\x89PNG\r\n\x1a\nhello",
        None,
        Some("notes.customext"),
        "workspace/notes.customext",
      )
      .is_none(),
      "PNG magic bytes must never preview as text"
    );
    assert!(
      super::SessionManager::extract_utf8_text_preview(
        b"abc\x00def",
        None,
        Some("raw.customext"),
        "workspace/raw.customext",
      )
      .is_none(),
      "NUL-bearing binary payloads must never preview as text"
    );
  }

  #[cfg(desktop)]
  #[test]
  fn turn_artifact_store_persists_immutable_turn_snapshots_with_sha256() {
    let tmp = std::env::temp_dir().join(format!("maam-turn-snap-{}", super::Uuid::new_v4().simple()));
    let _ = std::fs::remove_dir_all(&tmp);
    let mut store = super::McpTurnArtifactStore::default();
    let sha_v1 = super::compute_sha256_hex(b"{\"ver\":1}");
    let sha_v2 = super::compute_sha256_hex(b"{\"ver\":2}");
    assert_ne!(sha_v1, sha_v2);

    store.upsert(super::McpTurnArtifactSnapshot {
      account_uuid: "acc-1".to_string(),
      session_id: "sess-1".to_string(),
      request_node_id: "node-1".to_string(),
      captured_at_ms: 1_000,
      total_count: 1,
      truncated: false,
      items: vec![super::McpTurnArtifactItem {
        kind: "document".to_string(),
        name: Some("shared.json".to_string()),
        mime_type: Some("application/json".to_string()),
        remote_url: None,
        remote_path: Some("workspace/shared.json".to_string()),
        local_cache_name: Some("turn1_file.json".to_string()),
        size_bytes: Some(9),
        sha256: Some(sha_v1.clone()),
        captured_at_ms: Some(1_000),
        source_variant: Some("original".to_string()),
        discovery_source: Some("workspace_diff".to_string()),
        text_preview: Some("{\"ver\":1}".to_string()),
        download_error: None,
      }],
      widgets: vec![serde_json::json!({
        "widget_id": "w-turn1",
        "kind": "options",
        "data": { "options": ["A", "B"] }
      })],
    });
    store.upsert(super::McpTurnArtifactSnapshot {
      account_uuid: "acc-1".to_string(),
      session_id: "sess-2".to_string(),
      request_node_id: "node-2".to_string(),
      captured_at_ms: 2_000,
      total_count: 1,
      truncated: false,
      items: vec![super::McpTurnArtifactItem {
        kind: "document".to_string(),
        name: Some("shared.json".to_string()),
        mime_type: Some("application/json".to_string()),
        remote_url: None,
        remote_path: Some("workspace/shared.json".to_string()),
        local_cache_name: Some("turn2_file.json".to_string()),
        size_bytes: Some(9),
        sha256: Some(sha_v2.clone()),
        captured_at_ms: Some(2_000),
        source_variant: Some("original".to_string()),
        discovery_source: None,
        text_preview: Some("{\"ver\":2}".to_string()),
        download_error: None,
      }],
      widgets: Vec::new(),
    });
    store.save_to_dir(&tmp).expect("save turn artifact store");
    let reloaded = super::McpTurnArtifactStore::load_from_dir(&tmp);
    let k1 = super::turn_artifact_store_key("acc-1", "sess-1", "node-1");
    let k2 = super::turn_artifact_store_key("acc-1", "sess-2", "node-2");
    assert_eq!(reloaded.entries[&k1].items[0].sha256.as_deref(), Some(sha_v1.as_str()));
    assert_eq!(reloaded.entries[&k1].items[0].text_preview.as_deref(), Some("{\"ver\":1}"));
    assert_eq!(reloaded.entries[&k1].widgets.len(), 1);
    assert_eq!(reloaded.entries[&k1].widgets[0]["widget_id"], "w-turn1");
    assert_eq!(reloaded.entries[&k2].items[0].sha256.as_deref(), Some(sha_v2.as_str()));

    // Cross-session workspace conflict detection:
    // - sess-1 recovering live sha_v2 (owned by sess-2) MUST flag conflict.
    assert!(reloaded.has_conflicting_workspace_owner(
      "acc-1",
      "sess-1",
      "node-1",
      "workspace/shared.json",
      Some(sha_v2.as_str()),
      Some(1_000),
    ));
    // - sess-1 recovering unknown sha3 when sess-2 wrote at t=2000 >= t=1000 MUST flag conflict.
    assert!(reloaded.has_conflicting_workspace_owner(
      "acc-1",
      "sess-1",
      "node-1",
      "workspace/shared.json",
      Some("deadbeef"),
      Some(1_000),
    ));
    // - A newer turn sess-3 at t=20_000 with brand new sha_v3 must NOT false-positive on older sess-1/sess-2.
    assert!(!reloaded.has_conflicting_workspace_owner(
      "acc-1",
      "sess-3",
      "node-3",
      "workspace/shared.json",
      Some("fresh_sha_v3"),
      Some(20_000),
    ));

    // Bare daemon filenames (without workspace/ prefix) canonicalize and still detect cross-session conflict.
    assert_eq!(
      super::canonical_workspace_remote_path("shared.json").as_deref(),
      Some("workspace/shared.json")
    );
    assert_eq!(
      super::canonical_workspace_remote_path("workspace/sub/a.png").as_deref(),
      Some("workspace/sub/a.png")
    );
    assert!(super::canonical_workspace_remote_path("https://example.com/a.png").is_none());
    assert!(super::canonical_workspace_remote_path("../secret.txt").is_none());
    assert!(reloaded.has_conflicting_workspace_owner(
      "acc-1",
      "sess-1",
      "node-1",
      "shared.json",
      Some(sha_v2.as_str()),
      Some(1_000),
    ));

    // Persisted widgets per turn are strictly capped at 24 KiB serialized JSON.
    let huge_widgets: Vec<serde_json::Value> = (0..10)
      .map(|i| {
        serde_json::json!({
          "widget_id": format!("w-big-{i}"),
          "kind": "chart",
          "data": { "blob": "x".repeat(5_000) }
        })
      })
      .collect();
    let bounded = super::bound_persisted_widgets(&huge_widgets);
    let bounded_bytes = serde_json::to_vec(&bounded).expect("serialize bounded").len();
    assert!(bounded_bytes <= super::MAX_PERSISTED_WIDGETS_JSON_BYTES);
    assert!(!bounded.is_empty());

    // Compact disk clone preserves widgets while stripping bulky text_preview when local_cache_name exists.
    let compact = store.compact_disk_clone();
    assert!(compact.entries[&k1].items[0].text_preview.is_none());
    assert_eq!(compact.entries[&k1].widgets.len(), 1);
    assert!(super::is_safe_single_cache_filename("abc123.json"));
    assert!(!super::is_safe_single_cache_filename("../secret.json"));
    assert!(!super::is_safe_single_cache_filename("/etc/passwd"));
    assert!(!super::is_safe_single_cache_filename("C:\\Windows\\win.ini"));
    assert!(!super::is_safe_single_cache_filename("sub/file.png"));
    let _ = std::fs::remove_dir_all(&tmp);
  }
}
