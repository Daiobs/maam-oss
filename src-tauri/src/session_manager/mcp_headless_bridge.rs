use super::*;

pub(crate) struct MuseProtocolContext {
  pub account: AccountRecord,
  pub proxy_url: Option<Url>,
  pub cookie_header: String,
  pub default_auto_approve: bool,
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

  pub(crate) async fn cache_studio_media_items_for_mcp(
    &self,
    items: Vec<crate::protocol_muse::MuseStudioMediaItem>,
  ) -> Vec<GroupMediaAttachment> {
    if items.is_empty() {
      return Vec::new();
    }
    let app_data_dir = {
      let locked = self.inner.lock().await;
      locked.app_data_dir.clone()
    };
    let cache_dir = app_data_dir.join("media_cache");
    let _ = std::fs::create_dir_all(&cache_dir);
    let mut out = Vec::with_capacity(items.len().min(12));
    let mut wrote_file = false;
    for item in items.into_iter().take(12) {
      let url_or_path = item
        .remote_url
        .as_deref()
        .or(item.remote_path.as_deref())
        .unwrap_or("");
      let mut mime = item.mime_type.clone();
      let name = item.name.clone();
      let mut local_path: Option<String> = None;
      let mut size_bytes: Option<u64> = None;
      let mut text_preview: Option<String> = None;
      if let Some(bytes) = item.bytes.filter(|b| !b.is_empty()) {
        if mime
          .as_deref()
          .map(str::trim)
          .is_none_or(|m| m.is_empty() || m.eq_ignore_ascii_case("application/octet-stream"))
        {
          if let Some(ref n) = name {
            let guessed = Self::mime_from_cache_filename(n);
            if guessed != "application/octet-stream" {
              mime = Some(guessed.split(';').next().unwrap_or(guessed).trim().to_string());
            }
          }
        }
        let ext = Self::safe_media_cache_ext(mime.as_deref(), name.as_deref(), url_or_path);
        let cache_name = format!("{}.{}", Uuid::new_v4().simple(), ext);
        let cache_path = cache_dir.join(&cache_name);
        if Self::write_media_bytes_atomic(&cache_dir, &cache_path, &bytes).is_ok() {
          wrote_file = true;
          size_bytes = Some(bytes.len() as u64);
          text_preview = Self::extract_utf8_text_preview(
            &bytes,
            mime.as_deref(),
            name.as_deref(),
            url_or_path,
          );
          local_path = Some(cache_name);
        }
      }
      let refined_kind =
        crate::protocol_client::classify_media_kind(url_or_path, mime.as_deref(), name.as_deref());
      let kind = if item.kind == "file" || refined_kind != "file" {
        refined_kind.to_string()
      } else {
        item.kind
      };
      out.push(GroupMediaAttachment {
        kind,
        url: item.remote_url.unwrap_or_default(),
        mime_type: mime,
        name,
        local_path,
        text_preview,
        size_bytes,
        sync_blob_sha256: None,
      });
    }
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
    out
  }
}
