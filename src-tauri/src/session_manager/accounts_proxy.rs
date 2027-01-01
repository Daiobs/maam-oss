use super::*;

#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(super) struct DeferredWindowsCookieImport {
  pub clear_hosts: Vec<String>,
  pub specs: Vec<platform::ImportedCookieSpec>,
  pub saved_at_ms: u64,
  #[serde(default)]
  pub merge_only: bool,
}

pub(super) const DEFERRED_WINDOWS_COOKIES_FILE: &str = ".deferred-sync-cookies.json";

impl SessionManager {
  pub async fn select_provider(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
  ) -> Result<ManagerSnapshot, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let next_seq = self.current_seq.fetch_add(1, Ordering::SeqCst) + 1;

    #[cfg(desktop)]
    let warm_restore = {
      let mut locked = self.inner.lock().await;
      let spec = resolve_provider(&provider_id)
        .ok_or_else(|| "未找到对应的服务配置".to_string())?;
      locked.active_group_id = None;
      locked.selected_provider_id = provider_id.clone();
      self.hide_foreground_slot(app, next_seq, &mut locked).await;
      if spec.info.enabled && locked.conflicts.is_empty() {
        locked
          .last_active_per_provider
          .get(&provider_id)
          .cloned()
          .filter(|k| {
            locked
              .warm_pool
              .get(k)
              .map(|e| e.paint_ready)
              .unwrap_or(false)
              && locked
                .store
                .accounts
                .iter()
                .any(|a| a.provider_id == k.provider_id && a.uuid == k.uuid)
          })
      } else {
        None
      }
    };

    #[cfg(desktop)]
    if let Some(restore_key) = warm_restore {
      return self.switch_account_internal(app, restore_key, false).await;
    }

    #[cfg(not(desktop))]
    {
      let mut locked = self.inner.lock().await;
      let _ = resolve_provider(&provider_id)
        .ok_or_else(|| "未找到对应的服务配置".to_string())?;
      locked.active_group_id = None;
      locked.selected_provider_id = provider_id;
      self.hide_foreground_slot(app, next_seq, &mut locked).await;
      return Ok(Self::snapshot_from_locked(&locked));
    }

    #[cfg(desktop)]
    Ok(self.get_snapshot().await)
  }

  #[allow(clippy::too_many_arguments)]
  pub async fn add_account(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
    raw_alias: &str,
    raw_proxy_url: Option<&str>,
    raw_timezone: Option<&str>,
    raw_cookies: Option<&str>,
    raw_proxy_pool_id: Option<&str>,
    raw_proxy_pool_node_id: Option<&str>,
    proxy_via_relay: Option<bool>,
    raw_proxy_relay_url: Option<&str>,
    proxy_skip_system_proxy: Option<bool>,
    raw_group_name: Option<&str>,
  ) -> Result<ManagerSnapshot, String> {
    let (snap_opt, _, _, _) = self
      .add_account_core(
        app,
        raw_provider,
        raw_alias,
        raw_proxy_url,
        raw_timezone,
        raw_cookies,
        raw_proxy_pool_id,
        raw_proxy_pool_node_id,
        proxy_via_relay,
        raw_proxy_relay_url,
        proxy_skip_system_proxy,
        raw_group_name,
        true,
      )
      .await?;
    crate::observability::record_feature("account.create");
    Ok(snap_opt.unwrap_or(self.get_snapshot().await))
  }

  #[allow(clippy::too_many_arguments, dead_code)]
  pub(crate) async fn add_account_inner(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
    raw_alias: &str,
    raw_proxy_url: Option<&str>,
    raw_timezone: Option<&str>,
    raw_cookies: Option<&str>,
    raw_proxy_pool_id: Option<&str>,
    raw_proxy_pool_node_id: Option<&str>,
    proxy_via_relay: Option<bool>,
    switch_and_sync: bool,
  ) -> Result<(Option<ManagerSnapshot>, AccountKey, String, bool), String> {
    self
      .add_account_core(
        app,
        raw_provider,
        raw_alias,
        raw_proxy_url,
        raw_timezone,
        raw_cookies,
        raw_proxy_pool_id,
        raw_proxy_pool_node_id,
        proxy_via_relay,
        None,
        None,
        None,
        switch_and_sync,
      )
      .await
  }

  #[allow(clippy::too_many_arguments)]
  pub(crate) async fn add_account_inner_with_relay(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
    raw_alias: &str,
    raw_proxy_url: Option<&str>,
    raw_timezone: Option<&str>,
    raw_cookies: Option<&str>,
    raw_proxy_pool_id: Option<&str>,
    raw_proxy_pool_node_id: Option<&str>,
    proxy_via_relay: Option<bool>,
    raw_proxy_relay_url: Option<&str>,
    proxy_skip_system_proxy: Option<bool>,
    switch_and_sync: bool,
  ) -> Result<(Option<ManagerSnapshot>, AccountKey, String, bool), String> {
    self
      .add_account_core(
        app,
        raw_provider,
        raw_alias,
        raw_proxy_url,
        raw_timezone,
        raw_cookies,
        raw_proxy_pool_id,
        raw_proxy_pool_node_id,
        proxy_via_relay,
        raw_proxy_relay_url,
        proxy_skip_system_proxy,
        None,
        switch_and_sync,
      )
      .await
  }

  #[allow(clippy::too_many_arguments)]
  async fn add_account_core(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
    raw_alias: &str,
    raw_proxy_url: Option<&str>,
    raw_timezone: Option<&str>,
    raw_cookies: Option<&str>,
    raw_proxy_pool_id: Option<&str>,
    raw_proxy_pool_node_id: Option<&str>,
    proxy_via_relay: Option<bool>,
    raw_proxy_relay_url: Option<&str>,
    proxy_skip_system_proxy: Option<bool>,
    raw_group_name: Option<&str>,
    switch_and_sync: bool,
  ) -> Result<(Option<ManagerSnapshot>, AccountKey, String, bool), String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let spec = resolve_provider(&provider_id)
      .ok_or_else(|| "未找到对应的服务配置".to_string())?;
    if !spec.info.enabled {
      return Err(format!("{} 当前待接入，暂不支持添加内嵌账号", spec.info.name));
    }
    let trimmed = raw_alias.trim();
    let (alias, auto_alias) = if trimmed.is_empty() {
      if provider_id.is_custom() {
        let fallback_name = spec.info.short_name.trim();
        (
          if fallback_name.is_empty() {
            "自定义账号".to_string()
          } else {
            fallback_name.to_string()
          },
          false,
        )
      } else {
        ("待登录账号".to_string(), true)
      }
    } else {
      (trimmed.to_string(), false)
    };
    let clean_pool_id = raw_proxy_pool_id
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .map(ToString::to_string);
    let clean_pool_node_id = if clean_pool_id.is_some() {
      raw_proxy_pool_node_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
    } else {
      None
    };
    let proxy_url = if clean_pool_id.is_some() {
      None
    } else {
      platform::parse_account_proxy(raw_proxy_url.unwrap_or_default())?
        .map(|url| platform::format_account_proxy(&url))
    };
    let effective_via_relay = clean_pool_id.is_none()
      && proxy_url.is_some()
      && proxy_via_relay.unwrap_or(false);
    let proxy_relay_url = if effective_via_relay {
      match raw_proxy_relay_url.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => Some(crate::singbox_sidecar::normalize_manual_relay_input(raw)?),
        None => None,
      }
    } else {
      None
    };
    let effective_skip_system_proxy = clean_pool_id.is_none()
      && proxy_url.is_some()
      && !effective_via_relay
      && proxy_skip_system_proxy.unwrap_or(false);
    let timezone = platform::parse_account_timezone(raw_timezone.unwrap_or_default())?;
    let group_name = raw_group_name.and_then(crate::storage::normalize_account_group_name);
    let mut proxy_raw = proxy_url.clone().unwrap_or_default();

    let cookie_raw_opt = raw_cookies
      .map(|s| s.trim())
      .filter(|s| !s.is_empty());

    let (parsed_cookie_specs, cookie_hint, url_opt, cookie_hosts) = {
      let hosts = spec.cookie_hosts();
      if let Some(raw_ck) = cookie_raw_opt {
        let url = Url::parse(&spec.info.entry_url).map_err(|_| "服务入口地址无效".to_string())?;
        let default_host = url
          .host_str()
          .ok_or_else(|| "服务入口域名无效".to_string())?
          .to_string();
        let specs = platform::parse_imported_cookies(
          raw_ck,
          &default_host,
          &hosts,
          (now_ms() / 1000) as i64,
        )?;
        let hint = platform::extract_identity_hint_from_cookies(&specs);
        (Some(specs), hint, Some(url), hosts)
      } else {
        (None, None, None, hosts)
      }
    };

    let (created_key, profile_dir) = {
      let mut locked = self.inner.lock().await;
      if !locked.conflicts.is_empty() {
        return Err("请先处理 UUID 归属冲突后再新增账号".to_string());
      }

      let uuid = loop {
        let candidate = Uuid::new_v4().hyphenated().to_string();
        let used_in_accounts = locked.store.accounts.iter().any(|a| a.uuid == candidate);
        let used_in_cleanup = locked.store.pending_cleanup.iter().any(|k| k.uuid == candidate);
        if !used_in_accounts && !used_in_cleanup {
          break candidate;
        }
      };

      let initial_auth = if provider_id.is_custom() {
        AuthState::Authenticated
      } else if parsed_cookie_specs.is_some() {
        AuthState::Unknown
      } else {
        AuthState::LoggedOut
      };

      if let Some(ref pid) = clean_pool_id {
        if !locked.store.proxy_pools.iter().any(|p| &p.id == pid) {
          return Err("所选代理池不存在".to_string());
        }
      }

      let new_record = AccountRecord {
        provider_id: provider_id.clone(),
        uuid: uuid.clone(),
        alias,
        account_email: None,
        group_name,
        created_at_ms: now_ms(),
        auto_alias,
        proxy_url,
        proxy_via_relay: effective_via_relay,
        proxy_relay_url,
        proxy_skip_system_proxy: effective_skip_system_proxy,
        proxy_pool_id: clean_pool_id.clone(),
        proxy_pool_node_id: clean_pool_node_id.clone(),
        proxy_session_nonce: None,
        timezone,
        avatar_url: None,
        quota_text: None,
        quota_percent: None,
        quota_detail: None,
        auth_state: initial_auth,
        auth_updated_at_ms: if initial_auth == AuthState::Authenticated {
          now_ms()
        } else {
          0
        },
        credential_updated_at_ms: None,
        cookie_expires_at_ms: None,
        cookie_session_only: false,
        lightweight_chat: provider_id.is_xiaodou() || provider_id.is_dot(),
        cue_agents: Vec::new(),
        active_cue_agent_uid: None,
        video_quota_cooldown_until_ms: None,
        video_quota_cooldown_cleared_at_ms: None,
      };
      if new_record.proxy_pool_id.is_some() {
        if let Ok(Some(eff)) = Self::resolve_account_effective_proxy(&locked.store, &new_record) {
          proxy_raw = eff.to_string();
        }
      }
      locked.store.accounts.push(new_record);
      if let Err(err) = locked.persist_metadata() {
        locked.store.accounts.pop();
        return Err(err);
      }
      self.mark_store_dirty();
      locked.selected_provider_id = provider_id.clone();
      let dir = locked.app_data_dir.join("profiles").join(&uuid);
      (AccountKey { provider_id, uuid }, dir)
    };

    let needs_singbox_sync = effective_via_relay || clean_pool_id.is_some();
    if needs_singbox_sync {
      let _ = self.sync_singbox_runtime(app).await;
      if clean_pool_id.is_some() {
        let locked = self.inner.lock().await;
        if let Some(acc) = locked
          .store
          .accounts
          .iter()
          .find(|a| a.provider_id == created_key.provider_id && a.uuid == created_key.uuid)
        {
          if let Ok(Some(eff)) = Self::resolve_account_effective_proxy(&locked.store, acc) {
            proxy_raw = eff.to_string();
          }
        }
      }
    }

    if let (Some(specs), Some(url)) = (parsed_cookie_specs.as_ref(), url_opt.as_ref()) {
      let write_res = self
        .write_imported_cookies_to_store(
          app,
          &created_key,
          url,
          &proxy_raw,
          &profile_dir,
          specs,
          &cookie_hosts,
        )
        .await;
      let win_cold_summary = match write_res {
        Ok(summary) => summary,
        Err(err) => {
          let mut locked = self.inner.lock().await;
          locked.cookie_identity_hints.remove(&created_key);
          locked
            .store
            .accounts
            .retain(|a| !(a.provider_id == created_key.provider_id && a.uuid == created_key.uuid));
          locked.persist_or_notify(MessageWrites::Unchanged);
          return Err(err);
        }
      };

      if created_key.provider_id.is_muse() {
        crate::protocol_muse::invalidate_account_caches(&created_key.uuid);
      }

      {
        let mut locked = self.inner.lock().await;
        if let Some(hint) = cookie_hint {
          locked.cookie_identity_hints.insert(created_key.clone(), hint);
        }
        if let Some(target) = locked
          .store
          .accounts
          .iter_mut()
          .find(|a| a.provider_id == created_key.provider_id && a.uuid == created_key.uuid)
        {
          target.credential_updated_at_ms = Some(now_ms());
          locked.persist_or_notify(MessageWrites::Unchanged);
        }
      }
      self.mark_store_dirty();

      #[cfg(desktop)]
      if let Some(summary) = win_cold_summary {
        self.apply_cookie_expiry_summary(app, &created_key, summary).await;
      }
      #[cfg(not(desktop))]
      let _ = win_cold_summary;

      if created_key.provider_id.is_cue() {
        let _ = self.refresh_cue_account_status(app, &created_key.uuid).await;
      } else if created_key.provider_id.is_xiaodou() || created_key.provider_id.is_dot() {
        let _ = self
          .refresh_lightweight_account_status(app, created_key.clone(), false)
          .await;
      } else {
        #[cfg(desktop)]
        if win_cold_summary.is_none() {
          self
            .refresh_account_cookie_expiry(app, created_key.clone(), true)
            .await;
        }
      }

      let resolved_alias = {
        let locked = self.inner.lock().await;
        locked
          .store
          .accounts
          .iter()
          .find(|a| a.provider_id == created_key.provider_id && a.uuid == created_key.uuid)
          .map(|a| a.alias.clone())
          .unwrap_or_else(|| "待登录账号".to_string())
      };

      if switch_and_sync {
        self.schedule_auth_cloud_push(app);
        let _ = self.switch_account_internal(app, created_key.clone(), false).await?;
        let snap = {
          let mut locked = self.inner.lock().await;
          locked.notice = Some("已通过 Cookie 添加一个账号".to_string());
          Self::snapshot_from_locked(&locked)
        };
        self.emit_snapshot(app, &snap);
        return Ok((Some(snap), created_key, resolved_alias, needs_singbox_sync));
      }

      return Ok((None, created_key, resolved_alias, needs_singbox_sync));
    }

    let resolved_alias = {
      let locked = self.inner.lock().await;
      locked
        .store
        .accounts
        .iter()
        .find(|a| a.provider_id == created_key.provider_id && a.uuid == created_key.uuid)
        .map(|a| a.alias.clone())
        .unwrap_or_else(|| "待登录账号".to_string())
    };
    if switch_and_sync {
      let snap = self.switch_account_internal(app, created_key.clone(), false).await?;
      Ok((Some(snap), created_key, resolved_alias, needs_singbox_sync))
    } else {
      Ok((None, created_key, resolved_alias, needs_singbox_sync))
    }
  }

  #[allow(clippy::too_many_arguments)]
  pub async fn test_account_proxy(
    &self,
    app: &AppHandle,
    raw_provider: &str,
    raw_proxy_url: &str,
    account_uuid: Option<&str>,
    proxy_pool_id: Option<&str>,
    proxy_pool_node_id: Option<&str>,
    proxy_via_relay: Option<bool>,
    raw_proxy_relay_url: Option<&str>,
    proxy_skip_system_proxy: Option<bool>,
  ) -> Result<ProxyTestResult, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let entry_url = resolve_provider(&provider_id)
      .ok_or_else(|| "未找到对应的服务配置".to_string())?
      .info
      .entry_url;

    let clean_pool_id = proxy_pool_id.map(str::trim).filter(|s| !s.is_empty());
    let clean_pref_node_id = proxy_pool_node_id.map(str::trim).filter(|s| !s.is_empty());
    let pool_probe = if let Some(pool_id) = clean_pool_id {
      let probe_uuid = account_uuid
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("probe000");

      enum PoolProbeResolution {
        Candidate((String, String, bool, Url)),
        TempSubNode {
          pool_name: String,
          node: SubscriptionNode,
          bypass_tun: bool,
          enable_ipv6: bool,
        },
        NeedsRuntimeSync,
      }

      let resolve_candidate = |store: &AccountsStoreFile| -> Result<Option<(String, String, bool, Url)>, String> {
        let acc = store
          .accounts
          .iter()
          .find(|a| a.provider_id == provider_id && a.uuid == probe_uuid);
        let resolved = Self::resolve_account_pool_route_candidates(
          store,
          pool_id,
          probe_uuid,
          provider_id.as_str(),
          acc.map(|a| a.alias.as_str()),
          acc.and_then(|a| a.proxy_session_nonce.as_deref()),
          clean_pref_node_id,
          true,
        )?;
        Ok(resolved.map(|(pool_name, candidates, active_idx, pinned, _)| {
          let (_, node_name, candidate_url) = candidates[active_idx].clone();
          (pool_name, node_name, pinned, candidate_url)
        }))
      };

      let first_try = {
        let locked = self.inner.lock().await;
        if let Some(item) = resolve_candidate(&locked.store)? {
          PoolProbeResolution::Candidate(item)
        } else {
          let pool = locked
            .store
            .proxy_pools
            .iter()
            .find(|p| p.id == pool_id)
            .ok_or_else(|| "所选代理池不存在".to_string())?;
          if let Some(pref_id) = clean_pref_node_id {
            if let Some(reason) = crate::singbox_sidecar::get_skipped_pool_node_reason(pool_id, pref_id) {
              return Err(format!("所选节点未通过 sing-box 校验：{reason}"));
            }
            if let Some(sub_node) = pool.subscription_nodes.iter().find(|n| n.id == pref_id) {
              if !sub_node.enabled {
                return Err("所选节点当前未启用，请先在代理池中勾选并保存".to_string());
              }
              PoolProbeResolution::TempSubNode {
                pool_name: pool.name.clone(),
                node: sub_node.clone(),
                bypass_tun: pool.bypass_tun,
                enable_ipv6: locked.store.settings.relay_proxy.enable_ipv6,
              }
            } else {
              return Err("所选指定节点不在当前代理池中，请重新选择或保存代理池".to_string());
            }
          } else if pool.subscription_nodes.iter().any(|n| n.enabled) {
            PoolProbeResolution::NeedsRuntimeSync
          } else {
            return Err("所选代理池内没有可用节点（如已勾选订阅节点请先保存代理池）".to_string());
          }
        }
      };

      match first_try {
        PoolProbeResolution::Candidate(item) => Some(item),
        PoolProbeResolution::TempSubNode {
          pool_name,
          node,
          bypass_tun,
          enable_ipv6,
        } => {
          let route_tag = format!("池「{}」· {} (固定)", pool_name, node.name);
          return crate::singbox_sidecar::probe_subscription_node_temp(
            app,
            &node,
            &entry_url,
            bypass_tun,
            enable_ipv6,
            &route_tag,
          )
          .await;
        }
        PoolProbeResolution::NeedsRuntimeSync => {
          self.sync_singbox_runtime(app).await?;
          let locked = self.inner.lock().await;
          let Some(item) = resolve_candidate(&locked.store)? else {
            return Err("所选代理池内没有可用节点（如已勾选订阅节点请先保存代理池）".to_string());
          };
          Some(item)
        }
      }
    } else {
      None
    };

    if let Some((mut pool_name, mut node_name, mut pinned, mut candidate_url)) = pool_probe {
      let local_host = candidate_url
        .host_str()
        .map(|h| h.trim_matches(['[', ']']).to_string());
      let is_local_candidate = local_host
        .as_deref()
        .is_some_and(|h| h == "127.0.0.1" || h == "::1" || h.eq_ignore_ascii_case("localhost"));
      if is_local_candidate {
        let local_port = candidate_url.port_or_known_default().unwrap_or(0);
        let is_managed_singbox = crate::singbox_sidecar::is_managed_local_port(local_port);
        let connect_host = local_host.as_deref().unwrap_or("127.0.0.1");
        let port_ready = local_port > 0
          && tokio::time::timeout(
            std::time::Duration::from_millis(350),
            tokio::net::TcpStream::connect((connect_host, local_port)),
          )
          .await
          .is_ok_and(|r| r.is_ok());
        if is_managed_singbox && (!port_ready || !crate::singbox_sidecar::is_runtime_alive()) {
          if let Some(pool_id) = clean_pool_id {
            let _ = self.sync_singbox_runtime(app).await;
            let probe_uuid = account_uuid
              .map(str::trim)
              .filter(|s| !s.is_empty())
              .unwrap_or("probe000");
            let locked = self.inner.lock().await;
            let acc = locked
              .store
              .accounts
              .iter()
              .find(|a| a.provider_id == provider_id && a.uuid == probe_uuid);
            if let Ok(Some((p_name, candidates, active_idx, is_pinned, _))) =
              Self::resolve_account_pool_route_candidates(
                &locked.store,
                pool_id,
                probe_uuid,
                provider_id.as_str(),
                acc.map(|a| a.alias.as_str()),
                acc.and_then(|a| a.proxy_session_nonce.as_deref()),
                clean_pref_node_id,
                true,
              )
            {
              let (_, n_name, c_url) = candidates[active_idx].clone();
              pool_name = p_name;
              node_name = n_name;
              pinned = is_pinned;
              candidate_url = c_url;
            }
          }
        }
      }
      let failover_suffix = clean_pool_id
        .zip(account_uuid.map(str::trim).filter(|s| !s.is_empty()))
        .and_then(|(pid, uid)| crate::proxy_failover::get_account_runtime_state(pid, uid))
        .filter(|rt| rt.failover_active)
        .and_then(|rt| rt.active_node_name)
        .map(|active_name| format!(" · 当前运行态由「{active_name}」自动接管"))
        .unwrap_or_default();
      let route_tag = format!(
        "池「{}」· {} ({}){}",
        pool_name,
        node_name,
        if pinned { "固定" } else { "自动" },
        failover_suffix
      );
      let proxy_str = candidate_url.to_string();
      let mut result = platform::test_account_proxy(&entry_url, &proxy_str).await?;
      let exit_info = if result.ok {
        platform::probe_proxy_exit_ip(&proxy_str).await
      } else {
        None
      };
      result.route_label = Some(route_tag.clone());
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
      return Ok(result);
    }

    let (resolved, probe_session_nonce) = {
      let locked = self.inner.lock().await;
      let acc_match = account_uuid
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|uid| {
          locked
            .store
            .accounts
            .iter()
            .find(|a| a.provider_id == provider_id && a.uuid == uid)
        });
      let nonce = acc_match.and_then(|a| a.proxy_session_nonce.clone());
      let resolved = platform::resolve_proxy_url_template_with_session(
        raw_proxy_url,
        provider_id.as_str(),
        acc_match.map(|a| a.uuid.as_str()).unwrap_or("probe000"),
        acc_match.map(|a| a.alias.as_str()).or(Some("probe")),
        nonce.as_deref(),
        true,
      );
      (resolved, nonce)
    };
    let _ = probe_session_nonce;

    let parsed_single = platform::parse_account_proxy(&resolved)?;
    let is_socks5_single = parsed_single
      .as_ref()
      .is_some_and(|u| matches!(u.scheme(), "socks5" | "socks5h"));
    let sys_pre_proxy = parsed_single
      .as_ref()
      .and_then(crate::proxy_bridge::detect_system_proxy_for_socks5);

    if proxy_via_relay.unwrap_or(false) && !resolved.trim().is_empty() {
      let (bypass_tun, enable_ipv6, global_relay_spec) = {
        let locked = self.inner.lock().await;
        (
          locked.store.settings.relay_proxy.bypass_tun,
          locked.store.settings.relay_proxy.enable_ipv6,
          crate::singbox_sidecar::resolve_relay_outbound(
            &locked.store.settings.relay_proxy,
            &locked.store.proxy_pools,
          ),
        )
      };
      let relay_spec = match raw_proxy_relay_url.map(str::trim).filter(|s| !s.is_empty()) {
        Some(custom_relay) => {
          let (ob, label) =
            crate::singbox_sidecar::parse_manual_relay_outbound(custom_relay, "out_relay")?;
          Some(crate::singbox_sidecar::RelayOutboundSpec {
            outbound: ob,
            bypass_tun,
            label,
          })
        }
        None => global_relay_spec,
      };
      if let Some(relay_spec) = relay_spec {
        return crate::singbox_sidecar::probe_chained_proxy_temp(
          app,
          &relay_spec,
          &resolved,
          &entry_url,
          enable_ipv6,
        )
        .await;
      }
      if !is_socks5_single || sys_pre_proxy.is_none() {
        return Err("请填写账号前置线路代理或在「代理池」中启用全局前置线路代理（SOCKS5 模式未配置前置时可关闭此项以默认走系统代理）".to_string());
      }
    }

    let skip_sys = !proxy_via_relay.unwrap_or(false) && proxy_skip_system_proxy.unwrap_or(false);
    let direct_local_opt = if skip_sys {
      match parsed_single.as_ref() {
        Some(upstream) => Some(crate::proxy_bridge::resolve_local_http_proxy_direct(upstream)?),
        None => None,
      }
    } else {
      None
    };
    let test_proxy_str = direct_local_opt
      .as_ref()
      .map(|u| u.as_str())
      .unwrap_or(resolved.as_str());

    let mut result = platform::test_account_proxy(&entry_url, test_proxy_str).await?;
    let exit_info = if result.ok {
      platform::probe_proxy_exit_ip(test_proxy_str).await
    } else {
      None
    };
    let landing_target = parsed_single
      .as_ref()
      .and_then(|u| {
        u.host_str().map(|h| match u.port() {
          Some(p) => format!("{h}:{p}"),
          None => h.to_string(),
        })
      })
      .unwrap_or_else(|| "落地".to_string());
    let socks_route_tag = if skip_sys && parsed_single.is_some() {
      if is_socks5_single {
        Some(format!("直连 → SOCKS5({landing_target})（无前置代理）"))
      } else {
        Some(format!("直连 → {landing_target}（无前置代理）"))
      }
    } else if is_socks5_single {
      if let Some(ref sys) = sys_pre_proxy {
        let sys_host = sys.host_str().unwrap_or("system");
        let sys_port = sys.port_or_known_default().unwrap_or(0);
        if proxy_via_relay.unwrap_or(false) {
          Some(format!(
            "未配全局前置，已走系统代理({sys_host}:{sys_port}) → SOCKS5({landing_target})"
          ))
        } else {
          Some(format!("系统代理({sys_host}:{sys_port}) → SOCKS5({landing_target})"))
        }
      } else {
        Some(format!("直连 → SOCKS5({landing_target})（未检测到系统代理）"))
      }
    } else {
      None
    };
    if let Some(tag) = socks_route_tag {
      result.route_label = Some(tag.clone());
      result.message = format!("{tag} · {}", result.message);
    }
    if let Some((ip, loc)) = exit_info {
      let loc_part = loc
        .as_ref()
        .map(|l| format!(" ({l})"))
        .unwrap_or_default();
      result.exit_ip = Some(ip.clone());
      result.exit_location = loc;
      result.message = format!("{} · 出口 IP {ip}{loc_part}", result.message);
    } else if result.ok {
      result.message = format!("{} · 出口 IP 获取超时", result.message);
    }
    Ok(result)
  }

  #[allow(clippy::too_many_arguments)]
  pub async fn update_account_settings(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
    raw_uuid: &str,
    raw_alias: &str,
    raw_proxy_url: Option<&str>,
    raw_timezone: Option<&str>,
    raw_proxy_pool_id: Option<&str>,
    raw_proxy_pool_node_id: Option<&str>,
    proxy_via_relay: Option<bool>,
    raw_proxy_relay_url: Option<&str>,
    proxy_skip_system_proxy: Option<bool>,
    raw_group_name: Option<&str>,
  ) -> Result<ManagerSnapshot, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    let alias = raw_alias.trim();
    if alias.is_empty()
      && raw_timezone.is_none()
      && raw_proxy_pool_id.is_none()
      && raw_group_name.is_none()
      && (raw_proxy_url.is_none() || !platform::SUPPORTS_ACCOUNT_PROXY)
    {
      return Err("账号别名不能为空".to_string());
    }
    let proxy_update = raw_proxy_url.map(platform::parse_account_proxy).transpose()?;
    let timezone_update = raw_timezone.map(platform::parse_account_timezone).transpose()?;

    let mut locked = self.inner.lock().await;
    let spec = resolve_provider(&provider_id)
      .ok_or_else(|| "未找到对应的服务配置".to_string())?;
    let index = locked
      .store
      .accounts
      .iter()
      .position(|a| a.provider_id == provider_id && a.uuid == uuid)
      .ok_or_else(|| "未找到匹配的账号记录".to_string())?;
    let mut updated = locked.store.accounts[index].clone();
    if !alias.is_empty() {
      if updated.account_email.is_none() {
        updated.account_email = crate::storage::normalize_account_email(&updated.alias);
      }
      updated.alias = alias.to_string();
      updated.auto_alias = false;
    }

    if let Some(raw_pid) = raw_proxy_pool_id {
      let clean_pid = raw_pid.trim();
      if clean_pid.is_empty() {
        updated.proxy_pool_id = None;
        updated.proxy_pool_node_id = None;
        if let Some(proxy) = proxy_update {
          updated.proxy_url = proxy.map(|url| platform::format_account_proxy(&url));
        }
      } else {
        if !locked.store.proxy_pools.iter().any(|p| p.id == clean_pid) {
          return Err("所选代理池不存在".to_string());
        }
        updated.proxy_pool_id = Some(clean_pid.to_string());
        updated.proxy_url = None;
        if let Some(raw_nid) = raw_proxy_pool_node_id {
          let clean_nid = raw_nid.trim();
          updated.proxy_pool_node_id = if clean_nid.is_empty() {
            None
          } else {
            Some(clean_nid.to_string())
          };
        }
      }
    } else if let Some(proxy) = proxy_update {
      updated.proxy_url = proxy.map(|url| platform::format_account_proxy(&url));
      if updated.proxy_url.is_some() {
        updated.proxy_pool_id = None;
        updated.proxy_pool_node_id = None;
      }
    } else if let Some(raw_nid) = raw_proxy_pool_node_id {
      if updated.proxy_pool_id.is_some() {
        let clean_nid = raw_nid.trim();
        updated.proxy_pool_node_id = if clean_nid.is_empty() {
          None
        } else {
          Some(clean_nid.to_string())
        };
      }
    }

    if let Some(via) = proxy_via_relay {
      updated.proxy_via_relay = via && updated.proxy_pool_id.is_none() && updated.proxy_url.is_some();
    } else if updated.proxy_pool_id.is_some() || updated.proxy_url.is_none() {
      updated.proxy_via_relay = false;
    }

    if updated.proxy_via_relay {
      if let Some(raw_relay) = raw_proxy_relay_url {
        let trimmed = raw_relay.trim();
        updated.proxy_relay_url = if trimmed.is_empty() {
          None
        } else {
          Some(crate::singbox_sidecar::normalize_manual_relay_input(trimmed)?)
        };
      }
    } else {
      updated.proxy_relay_url = None;
    }

    if updated.proxy_pool_id.is_some() || updated.proxy_url.is_none() || updated.proxy_via_relay {
      updated.proxy_skip_system_proxy = false;
    } else if let Some(skip) = proxy_skip_system_proxy {
      updated.proxy_skip_system_proxy = skip;
    }

    if let Some(tz) = timezone_update {
      updated.timezone = tz;
    }
    if let Some(raw_group) = raw_group_name {
      updated.group_name = crate::storage::normalize_account_group_name(raw_group);
    }
    let proxy_changed = updated.proxy_url != locked.store.accounts[index].proxy_url
      || updated.proxy_via_relay != locked.store.accounts[index].proxy_via_relay
      || updated.proxy_relay_url != locked.store.accounts[index].proxy_relay_url
      || updated.proxy_skip_system_proxy != locked.store.accounts[index].proxy_skip_system_proxy
      || updated.proxy_pool_id != locked.store.accounts[index].proxy_pool_id
      || updated.proxy_pool_node_id != locked.store.accounts[index].proxy_pool_node_id;
    let timezone_changed = updated.timezone != locked.store.accounts[index].timezone;
    if (proxy_changed || timezone_changed) && !locked.conflicts.is_empty() {
      return Err("请先处理 UUID 归属冲突后再修改代理或时区".to_string());
    }
    if updated == locked.store.accounts[index] {
      return Ok(Self::snapshot_from_locked(&locked));
    }
    let previous = std::mem::replace(&mut locked.store.accounts[index], updated);
    if let Err(err) = locked.persist_metadata() {
      locked.store.accounts[index] = previous;
      return Err(err);
    }

    #[cfg(desktop)]
    if proxy_changed || timezone_changed {
      let key = AccountKey {
        provider_id: provider_id.clone(),
        uuid: uuid.clone(),
      };
      let native_stage = Self::uses_native_direct_stage(&locked.store.accounts[index]);
      let was_active = locked.active_slot.as_ref().is_some_and(|slot| slot.account_key == key);
      locked.prewarm_failed.remove(&key);
      if let Some(entry) = locked.warm_pool.remove(&key) {
        Self::close_warm_entry(app, entry);
      }
      if was_active && !native_stage {
        let next_seq = self.current_seq.fetch_add(1, Ordering::SeqCst) + 1;
        self.hide_foreground_slot(app, next_seq, &mut locked).await;
        locked.notice = None;
        let account = locked.store.accounts[index].clone();
        let app_data_dir = locked.app_data_dir.clone();
        let view_instance_id = self.view_counter.fetch_add(1, Ordering::SeqCst);
        drop(locked);
        let _ = self.sync_singbox_runtime(app).await;
        return self
          .open_desktop_session(app, account, app_data_dir, next_seq, view_instance_id, false)
          .await;
      } else {
        Self::apply_desktop_layout_locked(app, &locked);
      }
    }

    if let Some(slot) = &locked.active_slot {
      if slot.committed && slot.account_key.provider_id == provider_id && slot.account_key.uuid == uuid {
        let title = format!("{} · {}", spec.info.short_name, locked.store.accounts[index].alias);
        #[cfg(desktop)]
        if let Some(main_win) = app.get_window("main") {
          let _ = main_win.set_title(&title);
        }
        #[cfg(mobile)]
        {
          let _ = crate::platform::mobile::update_account_title(app, slot.switch_seq, &title).await;
        }
      }
    }

    let snap = Self::snapshot_from_locked(&locked);
    drop(locked);
    if proxy_changed {
      let _ = self.sync_singbox_runtime(app).await;
    }
    Ok(snap)
  }

  pub async fn fetch_subscription_nodes(
    &self,
    source: &str,
  ) -> Result<Vec<SubscriptionNode>, String> {
    crate::singbox_sidecar::fetch_subscription_nodes(source).await
  }

  #[allow(clippy::too_many_arguments)]
  pub async fn save_proxy_pool(
    &self,
    app: &AppHandle,
    pool_id: Option<&str>,
    raw_name: &str,
    raw_proxies: &[String],
    raw_timezone: Option<&str>,
    account_keys: &[AccountKey],
    subscription_url: Option<&str>,
    node_filter: Option<&str>,
    subscription_nodes: Option<Vec<SubscriptionNode>>,
    bypass_tun: bool,
    dynamic_rotating: bool,
    enable_ipv6: Option<bool>,
    account_node_assignments: Option<Vec<ProxyPoolAccountAssignment>>,
  ) -> Result<ManagerSnapshot, String> {
    let name = raw_name.trim();
    if name.is_empty() {
      return Err("代理池名称不能为空".to_string());
    }
    let has_nonempty_manual = raw_proxies
      .iter()
      .any(|l| !l.trim().is_empty() && !l.trim().starts_with('#'));
    let sub_nodes = subscription_nodes.unwrap_or_default();
    let has_active_sub = sub_nodes.iter().any(|n| n.enabled);
    if !has_nonempty_manual && !has_active_sub {
      return Err("请至少输入一条有效代理地址，或拉取并勾选至少 1 个订阅节点".to_string());
    }
    let proxies = if has_nonempty_manual {
      Self::expand_proxy_pool_entries(raw_proxies)?
    } else {
      Vec::new()
    };
    #[cfg(mobile)]
    if has_active_sub || proxies.iter().any(|p| crate::singbox_sidecar::parse_manual_singbox_node(p).is_some()) {
      let effective_ipv6 = if let Some(v) = enable_ipv6 {
        v
      } else {
        self.inner.lock().await.store.settings.relay_proxy.enable_ipv6
      };
      let mut all_nodes = sub_nodes.clone();
      for p in &proxies {
        if let Some(mn) = crate::singbox_sidecar::parse_manual_singbox_node(p) {
          all_nodes.push(mn);
        }
      }
      crate::singbox_sidecar::validate_subscription_nodes(&all_nodes, effective_ipv6).await?;
    }
    let timezone = raw_timezone
      .map(platform::parse_account_timezone)
      .transpose()?
      .flatten();
    let target_set: HashSet<(ProviderId, String)> = account_keys
      .iter()
      .map(|k| (k.provider_id.clone(), k.uuid.clone()))
      .collect();
    let explicit_assignments: Option<HashMap<(ProviderId, String), Option<String>>> =
      account_node_assignments.map(|list| {
        list
          .into_iter()
          .map(|item| {
            let clean_node = item
              .node_id
              .as_deref()
              .map(str::trim)
              .filter(|s| !s.is_empty())
              .map(ToString::to_string);
            ((item.member.provider_id, item.member.uuid), clean_node)
          })
          .collect()
      });

    let (resolved_id, prev_pool, prev_account_bindings, prev_enable_ipv6, snap) = {
      let mut locked = self.inner.lock().await;
      let resolved_id = pool_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| Uuid::new_v4().to_string());
      let prev_pool = locked
        .store
        .proxy_pools
        .iter()
        .find(|p| p.id == resolved_id)
        .cloned();
      let prev_enable_ipv6 = locked.store.settings.relay_proxy.enable_ipv6;
      let ipv6_changed = enable_ipv6.is_some_and(|v| v != prev_enable_ipv6);
      if let Some(v) = enable_ipv6 {
        locked.store.settings.relay_proxy.enable_ipv6 = v;
      }

      let clean_sub_url = subscription_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
      let clean_filter = node_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
      let sub_updated_ms = if !sub_nodes.is_empty() {
        Some(now_ms())
      } else {
        None
      };

      let pool = ProxyPool {
        id: resolved_id.clone(),
        name: name.to_string(),
        proxies: proxies.clone(),
        timezone: timezone.clone(),
        subscription_url: clean_sub_url,
        node_filter: clean_filter,
        subscription_nodes: sub_nodes,
        subscription_updated_at_ms: sub_updated_ms,
        bypass_tun,
        dynamic_rotating,
        updated_at_ms: now_ms(),
      };
      let prev_dynamic_rotating = prev_pool.as_ref().map(|p| p.dynamic_rotating);
      if let Some(pos) = locked.store.proxy_pools.iter().position(|p| p.id == resolved_id) {
        locked.store.proxy_pools[pos] = pool;
      } else {
        locked.store.proxy_pools.push(pool);
      }

      let mut affected_keys = Vec::new();
      let mut prev_account_bindings = Vec::new();
      let pool_snapshot = locked
        .store
        .proxy_pools
        .iter()
        .find(|p| p.id == resolved_id)
        .cloned();
      let node_exists_in_pool = |node_id: &str| -> bool {
        let Some(ref pl) = pool_snapshot else {
          return false;
        };
        if let Some(raw_manual) = node_id.strip_prefix("manual:") {
          return pl.proxies.iter().any(|p| p == raw_manual);
        }
        pl.subscription_nodes
          .iter()
          .any(|n| n.enabled && n.id == node_id)
      };
      for acc in &mut locked.store.accounts {
        let key_tuple = (acc.provider_id.clone(), acc.uuid.clone());
        let should_bind = target_set.contains(&key_tuple);
        let was_bound = acc.proxy_pool_id.as_deref() == Some(resolved_id.as_str());
        let orig_binding = (
          acc.provider_id.clone(),
          acc.uuid.clone(),
          acc.proxy_pool_id.clone(),
          acc.proxy_pool_node_id.clone(),
          acc.proxy_url.clone(),
          acc.timezone.clone(),
        );
        let mut modified_fields = false;
        if should_bind {
          let mut changed = false;
          if !was_bound {
            acc.proxy_pool_id = Some(resolved_id.clone());
            acc.proxy_pool_node_id = None;
            acc.proxy_url = None;
            if acc.timezone.is_none() {
              acc.timezone = timezone.clone();
            }
            changed = true;
            modified_fields = true;
          }
          if let Some(ref map) = explicit_assignments {
            if let Some(desired_raw) = map.get(&key_tuple) {
              let desired = desired_raw
                .as_deref()
                .filter(|nid| node_exists_in_pool(nid))
                .map(ToString::to_string);
              if acc.proxy_pool_node_id != desired {
                acc.proxy_pool_node_id = desired;
                changed = true;
                modified_fields = true;
              }
            }
          }
          if let Some(ref pinned_id) = acc.proxy_pool_node_id {
            if !node_exists_in_pool(pinned_id) {
              acc.proxy_pool_node_id = None;
              changed = true;
              modified_fields = true;
            }
          }
          if !changed && prev_dynamic_rotating.is_some_and(|prev| prev != dynamic_rotating) {
            changed = true;
          }
          if changed || (ipv6_changed && acc.proxy_via_relay) {
            affected_keys.push(AccountKey {
              provider_id: acc.provider_id.clone(),
              uuid: acc.uuid.clone(),
            });
          }
        } else if was_bound {
          acc.proxy_pool_id = None;
          acc.proxy_pool_node_id = None;
          modified_fields = true;
          affected_keys.push(AccountKey {
            provider_id: acc.provider_id.clone(),
            uuid: acc.uuid.clone(),
          });
        } else if ipv6_changed && acc.proxy_via_relay {
          affected_keys.push(AccountKey {
            provider_id: acc.provider_id.clone(),
            uuid: acc.uuid.clone(),
          });
        }
        if modified_fields {
          prev_account_bindings.push(orig_binding);
        }
      }

      locked.persist_metadata()?;
      self.mark_store_dirty();

      let evict_urls: Vec<Option<Url>> = locked
        .store
        .accounts
        .iter()
        .filter(|a| {
          a.proxy_pool_id.as_deref() == Some(resolved_id.as_str())
            || affected_keys
              .iter()
              .any(|k| k.provider_id == a.provider_id && k.uuid == a.uuid)
        })
        .map(|a| Self::resolve_account_effective_proxy(&locked.store, a).ok().flatten())
        .collect();
      for u in &evict_urls {
        crate::protocol_client::evict_protocol_http_client(u.as_ref());
      }

      #[cfg(desktop)]
      for key in affected_keys {
        locked.prewarm_failed.remove(&key);
        if let Some(entry) = locked.warm_pool.remove(&key) {
          Self::close_warm_entry(app, entry);
        }
      }
      #[cfg(not(desktop))]
      let _ = app;

      let snap = Self::snapshot_from_locked(&locked);
      (
        resolved_id,
        prev_pool,
        prev_account_bindings,
        prev_enable_ipv6,
        snap,
      )
    };

    if let Err(err) = self.sync_singbox_runtime(app).await {
      let rollback_snap = {
        let mut locked = self.inner.lock().await;
        if let Some(old_pool) = prev_pool {
          if let Some(pos) = locked.store.proxy_pools.iter().position(|p| p.id == resolved_id) {
            locked.store.proxy_pools[pos] = old_pool;
          } else {
            locked.store.proxy_pools.push(old_pool);
          }
        } else {
          locked.store.proxy_pools.retain(|p| p.id != resolved_id);
        }
        locked.store.settings.relay_proxy.enable_ipv6 = prev_enable_ipv6;
        for (pid, uuid, old_pool_id, old_node_id, old_proxy_url, old_tz) in prev_account_bindings {
          if let Some(acc) = locked
            .store
            .accounts
            .iter_mut()
            .find(|a| a.provider_id == pid && a.uuid == uuid)
          {
            acc.proxy_pool_id = old_pool_id;
            acc.proxy_pool_node_id = old_node_id;
            acc.proxy_url = old_proxy_url;
            acc.timezone = old_tz;
          }
        }
        locked.persist_or_notify(MessageWrites::Unchanged);
        Self::snapshot_from_locked(&locked)
      };
      let _ = self.sync_singbox_runtime(app).await;
      self.emit_snapshot(app, &rollback_snap);
      return Err(err);
    }
    #[cfg(desktop)]
    {
      let locked = self.inner.lock().await;
      Self::sync_bound_pool_routes(&locked.store, &resolved_id);
    }
    #[cfg(mobile)]
    let _ = resolved_id;
    Ok(snap)
  }

  pub async fn rotate_account_proxy_session(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
    raw_uuid: &str,
  ) -> Result<ManagerSnapshot, String> {
    let provider_id =
      ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    let next_nonce: String = Uuid::new_v4().simple().to_string().chars().take(10).collect();

    let mut locked = self.inner.lock().await;
    let index = locked
      .store
      .accounts
      .iter()
      .position(|a| a.provider_id == provider_id && a.uuid == uuid)
      .ok_or_else(|| "未找到匹配的账号记录".to_string())?;

    let old_effective = Self::resolve_account_effective_proxy(&locked.store, &locked.store.accounts[index])
      .ok()
      .flatten();
    locked.store.accounts[index].proxy_session_nonce = Some(next_nonce);
    let alias = locked.store.accounts[index].alias.clone();

    locked.persist_metadata()?;
    self.mark_store_dirty();

    crate::protocol_client::evict_protocol_http_client(old_effective.as_ref());
    if provider_id == ProviderId::muse() {
      crate::protocol_muse::evict_unary_noise_pool_for_account(&uuid);
    }
    if let Some(ref pid) = locked.store.accounts[index].proxy_pool_id.clone() {
      Self::sync_bound_pool_routes(&locked.store, pid);
    } else if let Ok(Some(new_eff)) =
      Self::resolve_account_effective_proxy(&locked.store, &locked.store.accounts[index])
    {
      crate::protocol_client::evict_protocol_http_client(Some(&new_eff));
    }

    let notice_text = format!("已为「{alias}」刷新代理会话 IP");
    let key = AccountKey {
      provider_id: provider_id.clone(),
      uuid: uuid.clone(),
    };

    #[cfg(desktop)]
    {
      let native_stage = Self::uses_native_direct_stage(&locked.store.accounts[index]);
      let was_active = locked
        .active_slot
        .as_ref()
        .is_some_and(|slot| slot.account_key == key);
      locked.prewarm_failed.remove(&key);
      if let Some(entry) = locked.warm_pool.remove(&key) {
        Self::close_warm_entry(app, entry);
      }
      if was_active && !native_stage {
        let next_seq = self.current_seq.fetch_add(1, Ordering::SeqCst) + 1;
        self.hide_foreground_slot(app, next_seq, &mut locked).await;
        locked.notice = Some(notice_text);
        let account = locked.store.accounts[index].clone();
        let app_data_dir = locked.app_data_dir.clone();
        let view_instance_id = self.view_counter.fetch_add(1, Ordering::SeqCst);
        drop(locked);
        let _ = self.sync_singbox_runtime(app).await;
        return self
          .open_desktop_session(app, account, app_data_dir, next_seq, view_instance_id, false)
          .await;
      }
      Self::apply_desktop_layout_locked(app, &locked);
    }
    #[cfg(not(desktop))]
    let _ = (&key, app);

    locked.notice = Some(notice_text);
    Ok(Self::snapshot_from_locked(&locked))
  }

  pub async fn delete_proxy_pool(
    &self,
    app: &AppHandle,
    pool_id: &str,
  ) -> Result<ManagerSnapshot, String> {
    let snap = {
      let mut locked = self.inner.lock().await;
      locked.store.proxy_pools.retain(|p| p.id != pool_id);
      if locked.store.settings.relay_proxy.pool_id.as_deref() == Some(pool_id) {
        locked.store.settings.relay_proxy.pool_id = None;
        locked.store.settings.relay_proxy.node_id = None;
        if locked
          .store
          .settings
          .relay_proxy
          .manual_url
          .as_deref()
          .is_none_or(|s| s.trim().is_empty())
        {
          locked.store.settings.relay_proxy.enabled = false;
        }
      }
      let mut affected_keys = Vec::new();
      for acc in &mut locked.store.accounts {
        if acc.proxy_pool_id.as_deref() == Some(pool_id) {
          acc.proxy_pool_id = None;
          acc.proxy_pool_node_id = None;
          affected_keys.push(AccountKey {
            provider_id: acc.provider_id.clone(),
            uuid: acc.uuid.clone(),
          });
        }
      }
      locked.persist_metadata()?;
      self.mark_store_dirty();
      #[cfg(desktop)]
      for key in affected_keys {
        locked.prewarm_failed.remove(&key);
        if let Some(entry) = locked.warm_pool.remove(&key) {
          Self::close_warm_entry(app, entry);
        }
      }
      #[cfg(not(desktop))]
      let _ = app;
      Self::snapshot_from_locked(&locked)
    };

    let _ = self.sync_singbox_runtime(app).await;
    crate::proxy_failover::remove_pool(pool_id);
    Ok(snap)
  }

  pub async fn reset_proxy_pool_failover(
    &self,
    app: &AppHandle,
    pool_id: Option<&str>,
  ) -> Result<ManagerSnapshot, String> {
    let clean_pid = pool_id.map(str::trim).filter(|s| !s.is_empty());
    let cleared = crate::proxy_failover::reset_pool_cooldowns(clean_pid);
    let snap = {
      let mut locked = self.inner.lock().await;
      let evict_urls: Vec<Option<Url>> = locked
        .store
        .accounts
        .iter()
        .filter(|a| match clean_pid {
          Some(pid) => a.proxy_pool_id.as_deref() == Some(pid),
          None => a.proxy_pool_id.is_some(),
        })
        .map(|a| Self::resolve_account_effective_proxy(&locked.store, a).ok().flatten())
        .collect();
      for u in &evict_urls {
        crate::protocol_client::evict_protocol_http_client(u.as_ref());
      }
      locked.notice = Some(if cleared > 0 {
        "已重置代理池故障冷却状态，账号将按首选节点重新路由".to_string()
      } else {
        "当前没有处于冷却或自动接管状态的代理池节点".to_string()
      });
      Self::snapshot_from_locked(&locked)
    };
    self.emit_snapshot(app, &snap);
    Ok(snap)
  }

  pub async fn update_relay_proxy_settings(
    &self,
    app: &AppHandle,
    enabled: bool,
    pool_id: Option<&str>,
    node_id: Option<&str>,
    manual_url: Option<&str>,
    bypass_tun: Option<bool>,
    enable_ipv6: Option<bool>,
  ) -> Result<ManagerSnapshot, String> {
    let clean_pool_id = pool_id
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .map(ToString::to_string);
    let clean_node_id = if clean_pool_id.is_some() {
      node_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
    } else {
      None
    };
    let clean_manual_url = if let Some(raw) = manual_url.map(str::trim).filter(|s| !s.is_empty()) {
      Some(crate::singbox_sidecar::normalize_manual_relay_input(raw)?)
    } else {
      None
    };

    if enabled && clean_pool_id.is_none() && clean_manual_url.is_none() {
      return Err("启用前置线路中转时，请选择代理池节点或填写有效代理地址".to_string());
    }

    let snap = {
      let mut locked = self.inner.lock().await;
      if let Some(ref pid) = clean_pool_id {
        if !locked.store.proxy_pools.iter().any(|p| &p.id == pid) {
          return Err("所选前置代理池不存在".to_string());
        }
      }
      let next_bypass = bypass_tun.unwrap_or(locked.store.settings.relay_proxy.bypass_tun);
      let next_ipv6 = enable_ipv6.unwrap_or(locked.store.settings.relay_proxy.enable_ipv6);
      let next_cfg = crate::storage::RelayProxyConfig {
        enabled,
        pool_id: clean_pool_id,
        node_id: clean_node_id,
        manual_url: clean_manual_url,
        bypass_tun: next_bypass,
        enable_ipv6: next_ipv6,
      };
      if enabled
        && crate::singbox_sidecar::resolve_relay_outbound(&next_cfg, &locked.store.proxy_pools)
          .is_none()
      {
        return Err("所选前置线路节点无效或当前代理池暂无可用节点".to_string());
      }
      let prev = locked.store.settings.relay_proxy.clone();
      locked.store.settings.relay_proxy = next_cfg;
      if let Err(err) = locked.persist_metadata() {
        locked.store.settings.relay_proxy = prev;
        return Err(err);
      }
      self.mark_store_dirty();
      #[cfg(desktop)]
      {
        let affected_keys: Vec<AccountKey> = locked
          .store
          .accounts
          .iter()
          .filter(|a| a.proxy_via_relay)
          .map(|a| AccountKey {
            provider_id: a.provider_id.clone(),
            uuid: a.uuid.clone(),
          })
          .collect();
        for key in affected_keys {
          locked.prewarm_failed.remove(&key);
          if let Some(entry) = locked.warm_pool.remove(&key) {
            Self::close_warm_entry(app, entry);
          }
        }
      }
      locked.notice = Some(if enabled {
        "已保存并启用全局前置线路中转代理".to_string()
      } else {
        "已关闭全局前置线路中转代理".to_string()
      });
      Self::snapshot_from_locked(&locked)
    };

    self.sync_singbox_runtime(app).await?;
    self.emit_snapshot(app, &snap);
    Ok(snap)
  }

  pub async fn test_proxy_pool(
    &self,
    app: &AppHandle,
    raw_provider: &str,
    raw_proxies: &[String],
    subscription_nodes: Option<Vec<SubscriptionNode>>,
    bypass_tun: bool,
    enable_ipv6: Option<bool>,
  ) -> Result<Vec<ProxyPoolNodeTestResult>, String> {
    crate::observability::record_feature("proxy_pool.test");
    let has_nonempty_manual = raw_proxies
      .iter()
      .any(|l| !l.trim().is_empty() && !l.trim().starts_with('#'));
    let sub_nodes = subscription_nodes.unwrap_or_default();
    let has_active_sub = sub_nodes.iter().any(|n| n.enabled);
    if !has_nonempty_manual && !has_active_sub {
      return Err("请至少输入一条有效代理地址或勾选至少 1 个订阅节点".to_string());
    }
    let effective_ipv6 = if let Some(v) = enable_ipv6 {
      v
    } else {
      self.inner.lock().await.store.settings.relay_proxy.enable_ipv6
    };
    let proxies = if has_nonempty_manual {
      Self::expand_proxy_pool_entries(raw_proxies)?
    } else {
      Vec::new()
    };
    let mut direct_proxies: Vec<String> = Vec::new();
    let mut singbox_manual_nodes: Vec<SubscriptionNode> = Vec::new();
    for p in proxies {
      if let Some(mn) = crate::singbox_sidecar::parse_manual_singbox_node(&p) {
        singbox_manual_nodes.push(mn);
      } else {
        direct_proxies.push(p);
      }
    }
    #[cfg(mobile)]
    {
      let mut all_nodes = sub_nodes.clone();
      all_nodes.extend(singbox_manual_nodes.clone());
      crate::singbox_sidecar::validate_subscription_nodes(&all_nodes, effective_ipv6).await?;
    }
    let trimmed_provider = raw_provider.trim();
    let (pid_str, target_url): (String, Option<String>) =
      if trimmed_provider.is_empty() || trimmed_provider.eq_ignore_ascii_case("generic") {
        ("muse".to_string(), None)
      } else {
        let provider_id =
          ProviderId::parse(trimmed_provider).ok_or_else(|| "无效的服务标识".to_string())?;
        let entry_url = resolve_provider(&provider_id)
          .map(|spec| spec.info.entry_url)
          .filter(|u| !u.trim().is_empty());
        (provider_id.as_str().to_string(), entry_url)
      };
    let sem = Arc::new(tokio::sync::Semaphore::new(12));
    let mut tasks = Vec::with_capacity(direct_proxies.len());
    for proxy in direct_proxies {
      let resolved = platform::resolve_proxy_url_template(&proxy, &pid_str, "probe000", Some("probe"));
      let permit_sem = Arc::clone(&sem);
      let target_owned = target_url.clone();
      tasks.push(tokio::spawn(async move {
        let _permit = permit_sem.acquire_owned().await;
        match platform::test_proxy_node_for_target(&resolved, target_owned.as_deref()).await {
          Ok(res) => ProxyPoolNodeTestResult {
            node_id: None,
            proxy,
            ok: res.ok,
            latency_ms: res.latency_ms,
            message: res.message,
          },
          Err(err) => ProxyPoolNodeTestResult {
            node_id: None,
            proxy,
            ok: false,
            latency_ms: 0,
            message: err,
          },
        }
      }));
    }
    let mut results = Vec::with_capacity(tasks.len());
    for task in tasks {
      if let Ok(item) = task.await {
        results.push(item);
      }
    }

    if has_active_sub || !singbox_manual_nodes.is_empty() {
      let mut temp_nodes = sub_nodes;
      temp_nodes.extend(singbox_manual_nodes);
      let sub_res = crate::singbox_sidecar::test_subscription_nodes_temp(
        app,
        &temp_nodes,
        bypass_tun,
        effective_ipv6,
        target_url.as_deref(),
      )
      .await?;
      for (node_id, label, outcome) in sub_res {
        let is_manual = node_id.starts_with("manual:");
        let out_node_id = if is_manual { None } else { Some(node_id) };
        match outcome {
          Ok((ms, msg)) => results.push(ProxyPoolNodeTestResult {
            node_id: out_node_id,
            proxy: label,
            ok: true,
            latency_ms: ms,
            message: msg,
          }),
          Err(err) => results.push(ProxyPoolNodeTestResult {
            node_id: out_node_id,
            proxy: label,
            ok: false,
            latency_ms: 0,
            message: err,
          }),
        }
      }
    }
    Ok(results)
  }

  pub async fn check_accounts_proxy_health(
    &self,
    raw_provider: &str,
  ) -> Result<Vec<AccountProxyHealthResult>, String> {
    let provider_id =
      ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let spec = resolve_provider(&provider_id)
      .ok_or_else(|| "未找到对应的服务配置".to_string())?;
    let entry_url = spec.info.entry_url;

    let (accounts, pools, relay_enabled) = {
      let locked = self.inner.lock().await;
      let accs = locked
        .store
        .accounts
        .iter()
        .filter(|a| a.provider_id == provider_id)
        .cloned()
        .collect::<Vec<_>>();
      (
        accs,
        locked.store.proxy_pools.clone(),
        locked.store.settings.relay_proxy.enabled,
      )
    };

    let mut unique_proxies = HashSet::new();
    for acc in &accounts {
      if let Some(pid) = acc.proxy_pool_id.as_deref() {
        if let Some(pool) = pools.iter().find(|p| p.id == pid) {
          for p in &pool.proxies {
            if crate::singbox_sidecar::parse_manual_singbox_node(p).is_some() {
              continue;
            }
            unique_proxies.insert(platform::resolve_proxy_url_template_with_session(
              p,
              acc.provider_id.as_str(),
              &acc.uuid,
              Some(&acc.alias),
              acc.proxy_session_nonce.as_deref(),
              true,
            ));
          }
          for u in crate::singbox_sidecar::get_pool_local_proxies(&pool.id) {
            unique_proxies.insert(u.to_string());
          }
          continue;
        }
      }
      if acc.proxy_pool_id.is_none()
        && acc.proxy_via_relay
        && (relay_enabled || acc.proxy_relay_url.is_some())
      {
        if let Some(chained) = crate::singbox_sidecar::get_chained_account_proxy(&acc.uuid) {
          unique_proxies.insert(chained.to_string());
          continue;
        }
      }
      if let Some(p) = acc.proxy_url.as_deref() {
        let resolved = platform::resolve_proxy_url_template_with_session(
          p,
          acc.provider_id.as_str(),
          &acc.uuid,
          Some(&acc.alias),
          acc.proxy_session_nonce.as_deref(),
          true,
        );
        let probe_key = if acc.proxy_pool_id.is_none()
          && !acc.proxy_via_relay
          && acc.proxy_skip_system_proxy
        {
          platform::parse_account_proxy(&resolved)
            .ok()
            .flatten()
            .and_then(|u| crate::proxy_bridge::resolve_local_http_proxy_direct(&u).ok())
            .map(|u| u.to_string())
            .unwrap_or(resolved)
        } else {
          resolved
        };
        unique_proxies.insert(probe_key);
      }
    }

    let mut tasks = Vec::with_capacity(unique_proxies.len());
    #[cfg(mobile)]
    let health_limit = Arc::new(tokio::sync::Semaphore::new(8));
    for proxy in unique_proxies {
      let target = entry_url.clone();
      #[cfg(mobile)]
      let health_limit = Arc::clone(&health_limit);
      tasks.push(tokio::spawn(async move {
        #[cfg(mobile)]
        let _permit = health_limit.acquire_owned().await;
        let res = match platform::test_account_proxy(&target, &proxy).await {
          Ok(r) => (r.ok, Some(r.latency_ms), r.message),
          Err(e) => (false, None, e),
        };
        (proxy, res)
      }));
    }

    let mut result_map: HashMap<String, (bool, Option<u64>, String)> = HashMap::new();
    for task in tasks {
      if let Ok((proxy, res)) = task.await {
        result_map.insert(proxy, res);
      }
    }

    let mut out = Vec::with_capacity(accounts.len());
    for acc in accounts {
      if let Some(pid) = acc.proxy_pool_id.as_deref() {
        if let Some(pool) = pools.iter().find(|p| p.id == pid) {
          let sb_nodes = crate::singbox_sidecar::get_pool_local_nodes(&pool.id);
          let active_takeover_id =
            crate::proxy_failover::get_account_active_node_id(&pool.id, &acc.uuid)
              .filter(|(_, failover_active)| *failover_active)
              .map(|(node_id, _)| node_id);
          let effective_node_id = active_takeover_id.as_deref().or_else(|| {
            acc
              .proxy_pool_node_id
              .as_deref()
              .map(str::trim)
              .filter(|id| !id.is_empty())
          });
          let is_takeover = active_takeover_id.is_some();
          if let Some(node_id) = effective_node_id {
            let (matched_name, proxy_key) = if let Some(manual_raw) = node_id.strip_prefix("manual:") {
              if let Some(sb_manual) = sb_nodes.iter().find(|n| n.node_id == node_id) {
                (Some(sb_manual.name.clone()), Some(sb_manual.url.to_string()))
              } else if pool.proxies.iter().any(|p| p == manual_raw)
                && crate::singbox_sidecar::parse_manual_singbox_node(manual_raw).is_none()
              {
                let resolved = platform::resolve_proxy_url_template_with_session(
                  manual_raw,
                  acc.provider_id.as_str(),
                  &acc.uuid,
                  Some(&acc.alias),
                  acc.proxy_session_nonce.as_deref(),
                  true,
                );
                (Some(manual_raw.to_string()), Some(resolved))
              } else {
                (None, None)
              }
            } else {
              let node = sb_nodes.iter().find(|n| n.node_id == node_id);
              (
                node.map(|n| n.name.clone()),
                node.map(|n| n.url.to_string()),
              )
            };
            let (ok, latency_ms, message) = proxy_key
              .as_deref()
              .and_then(|k| result_map.get(k))
              .cloned()
              .unwrap_or((false, None, "绑定的代理池或指定节点不可用".to_string()));
            out.push(AccountProxyHealthResult {
              provider_id: acc.provider_id,
              uuid: acc.uuid,
              configured: true,
              ok,
              latency_ms,
              message,
              route_label: matched_name.map(|name| {
                format!(
                  "{} · {} ({})",
                  pool.name,
                  name,
                  if is_takeover { "自动接管" } else { "固定" }
                )
              }),
            });
            continue;
          }
          let mut best_ms: Option<u64> = None;
          let mut ok_count = 0usize;
          let mut total_nodes = 0usize;
          let mut first_err = None;
          for p in &pool.proxies {
            if crate::singbox_sidecar::parse_manual_singbox_node(p).is_some() {
              continue;
            }
            total_nodes += 1;
            let resolved_p = platform::resolve_proxy_url_template_with_session(
              p,
              acc.provider_id.as_str(),
              &acc.uuid,
              Some(&acc.alias),
              acc.proxy_session_nonce.as_deref(),
              true,
            );
            if let Some((ok, ms, msg)) = result_map.get(&resolved_p) {
              if *ok {
                ok_count += 1;
                if let Some(m) = ms {
                  best_ms = Some(best_ms.map_or(*m, |prev| prev.min(*m)));
                }
              } else if first_err.is_none() {
                first_err = Some(msg.clone());
              }
            }
          }
          let mut ordered_names: Vec<String> =
            Vec::with_capacity(pool.proxies.len() + sb_nodes.len());
          let mut ordered_ids: Vec<String> =
            Vec::with_capacity(pool.proxies.len() + sb_nodes.len());
          for p in &pool.proxies {
            if crate::singbox_sidecar::parse_manual_singbox_node(p).is_some() {
              continue;
            }
            ordered_ids.push(format!("manual:{p}"));
            ordered_names.push(p.clone());
          }
          for n in &sb_nodes {
            ordered_ids.push(n.node_id.clone());
            ordered_names.push(n.name.clone());
            if let Some((ok, ms, msg)) = result_map.get(n.url.as_str()) {
              if *ok {
                ok_count += 1;
                if let Some(m) = ms {
                  best_ms = Some(best_ms.map_or(*m, |prev| prev.min(*m)));
                }
              } else if first_err.is_none() {
                first_err = Some(msg.clone());
              }
            }
          }
          total_nodes += sb_nodes.len();
          let route_label = if ordered_names.is_empty() {
            None
          } else {
            let clean_pref = acc
              .proxy_pool_node_id
              .as_deref()
              .map(str::trim)
              .filter(|s| !s.is_empty());
            let (idx, pinned) = match clean_pref.and_then(|pref| {
              ordered_ids.iter().position(|id| id == pref)
            }) {
              Some(i) => (i, true),
              None => (
                crate::proxy_bridge::hash_pool_node_index(&acc.uuid, ordered_names.len()),
                false,
              ),
            };
            Some(format!(
              "{} · {} ({})",
              pool.name,
              ordered_names[idx],
              if pinned { "固定" } else { "自动" }
            ))
          };
          let ok = ok_count > 0;
          let route_prefix = route_label
            .as_ref()
            .map(|r| format!("[{r}] "))
            .unwrap_or_default();
          let message = if ok {
            format!(
              "{route_prefix}代理池「{}」可用 ({}/{} 节点 · {}ms)",
              pool.name,
              ok_count,
              total_nodes,
              best_ms.unwrap_or(0)
            )
          } else {
            format!(
              "{route_prefix}代理池「{}」全部节点不可用：{}",
              pool.name,
              first_err.unwrap_or_else(|| "连接失败".to_string())
            )
          };
          out.push(AccountProxyHealthResult {
            provider_id: acc.provider_id,
            uuid: acc.uuid,
            configured: true,
            ok,
            latency_ms: best_ms,
            message,
            route_label,
          });
          continue;
        }
      }
      if acc.proxy_pool_id.is_none()
        && acc.proxy_via_relay
        && (relay_enabled || acc.proxy_relay_url.is_some())
      {
        if let Some(chained) = crate::singbox_sidecar::get_chained_account_proxy(&acc.uuid) {
          let (ok, latency_ms, message) = result_map
            .get(chained.as_str())
            .cloned()
            .unwrap_or((false, None, "中转链式代理未检测到状态".to_string()));
          out.push(AccountProxyHealthResult {
            provider_id: acc.provider_id,
            uuid: acc.uuid,
            configured: true,
            ok,
            latency_ms,
            message,
            route_label: Some("中转 → 落地代理".to_string()),
          });
          continue;
        }
      }
      if let Some(raw_proxy) = acc.proxy_url.as_deref() {
        let resolved_single = platform::resolve_proxy_url_template_with_session(
          raw_proxy,
          acc.provider_id.as_str(),
          &acc.uuid,
          Some(&acc.alias),
          acc.proxy_session_nonce.as_deref(),
          true,
        );
        let is_direct_landing =
          acc.proxy_pool_id.is_none() && !acc.proxy_via_relay && acc.proxy_skip_system_proxy;
        let probe_key = if is_direct_landing {
          platform::parse_account_proxy(&resolved_single)
            .ok()
            .flatten()
            .and_then(|u| crate::proxy_bridge::resolve_local_http_proxy_direct(&u).ok())
            .map(|u| u.to_string())
            .unwrap_or(resolved_single)
        } else {
          resolved_single
        };
        let (ok, latency_ms, message) = result_map
          .get(&probe_key)
          .cloned()
          .unwrap_or((false, None, "未检测到代理状态".to_string()));
        out.push(AccountProxyHealthResult {
          provider_id: acc.provider_id,
          uuid: acc.uuid,
          configured: true,
          ok,
          latency_ms,
          message,
          route_label: if is_direct_landing {
            Some("直连 → 落地代理".to_string())
          } else {
            None
          },
        });
      } else {
        out.push(AccountProxyHealthResult {
          provider_id: acc.provider_id,
          uuid: acc.uuid,
          configured: false,
          ok: true,
          latency_ms: None,
          message: "未配置独立代理（使用系统网络）".to_string(),
          route_label: None,
        });
      }
    }
    Ok(out)
  }

  pub async fn copy_account_cookie(
    &self,
    app: &AppHandle,
    raw_provider: &str,
    raw_uuid: &str,
  ) -> Result<(), String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    let key = AccountKey {
      provider_id: provider_id.clone(),
      uuid,
    };
    let locked = self.inner.lock().await;
    if !locked.conflicts.is_empty() {
      return Err("存在 UUID 归属冲突，请先完成归属裁决".to_string());
    }
    if locked.store.pending_cleanup.contains(&key)
      || !locked.store.accounts.iter().any(|account| {
        account.provider_id == key.provider_id && account.uuid == key.uuid
      })
    {
      return Err("账号归属核对失败，未找到可用的账号".to_string());
    }
    let spec = resolve_provider(&provider_id)
      .ok_or_else(|| "未找到对应的服务配置".to_string())?;
    if !spec.info.enabled {
      return Err("该服务尚未开放应用内嵌".to_string());
    }
    let url = Url::parse(&spec.info.entry_url).map_err(|_| "服务入口地址无效".to_string())?;

    #[cfg(target_os = "macos")]
    {
      drop(locked);
      let uuid = Uuid::parse_str(&key.uuid).map_err(|_| "账号资料标识无效".to_string())?;
      let specs =
        platform::read_macos_cookie_specs_for_hosts(app, uuid, spec.cookie_hosts()).await?;
      if specs.is_empty() {
        return Err("该账号暂无可复制的 Cookie，请先登录".to_string());
      }
      if let Ok((_, summary)) = platform::read_macos_cookies_for_url(app, uuid, url).await {
        self.apply_cookie_expiry_summary(app, &key, summary).await;
      }
      let json = platform::format_exported_cookies_json(&specs, (now_ms() / 1000) as i64);
      platform::write_cookie_clipboard(app, json).await
    }
    #[cfg(windows)]
    {
      let allowed_hosts = spec.cookie_hosts();
      drop(locked);
      let specs_res = self
        .read_windows_cookie_specs_for_hosts(app, &key, allowed_hosts)
        .await;
      let summary_res = self.read_windows_cookies_for_url(app, &key, url).await;
      let specs = specs_res?;
      if specs.is_empty() {
        return Err("该账号暂无可复制的 Cookie，请先登录".to_string());
      }
      if let Ok((_, summary)) = summary_res {
        self.apply_cookie_expiry_summary(app, &key, summary).await;
      }
      let json = platform::format_exported_cookies_json(&specs, (now_ms() / 1000) as i64);
      platform::write_cookie_clipboard(app, json).await
    }
    #[cfg(mobile)]
    {
      drop(locked);
      let urls = Self::collect_provider_cookie_urls(&spec)
        .into_iter()
        .map(|u| u.to_string())
        .collect::<Vec<_>>();
      let mobile_specs = platform::mobile::export_profile_cookies(
        app,
        &key.uuid,
        spec.cookie_hosts(),
        urls,
      )
      .await?;
      if mobile_specs.is_empty() {
        return Err("该账号暂无可复制的 Cookie，请先登录".to_string());
      }
      let specs: Vec<platform::ImportedCookieSpec> = mobile_specs
        .into_iter()
        .map(|c| platform::ImportedCookieSpec {
          name: c.name,
          value: c.value,
          domain: c.domain,
          path: c.path,
          secure: c.secure,
          http_only: c.http_only,
          same_site: c.same_site,
          max_age_secs: c.max_age_secs,
        })
        .collect();
      let json = platform::format_exported_cookies_json(&specs, (now_ms() / 1000) as i64);
      platform::mobile::copy_profile_cookie(app, &key.uuid, url.as_str(), Some(json)).await
    }
    #[cfg(not(any(target_os = "macos", windows, mobile)))]
    {
      drop(locked);
      let _ = (app, url);
      Err("当前平台不支持复制 Cookie".to_string())
    }
  }

  pub(super) fn invalidate_windows_protocol_cookie_cache(&self, key: &AccountKey) {
    if let Ok(mut cache) = self.windows_protocol_cookie_cache.lock() {
      cache.remove(key);
    }
  }

  #[cfg(windows)]
  pub(super) async fn read_windows_webview_cookies(
    webview: tauri::Webview,
    url: Url,
  ) -> Result<(String, platform::CookieExpirySummary), String> {
    platform::read_windows_cookies_for_url(&webview, &url).await
  }

  #[cfg(windows)]
  pub(super) async fn resolve_or_create_windows_cookie_webview(
    &self,
    app: &AppHandle,
    key: &AccountKey,
    label_prefix: &str,
  ) -> Result<Option<(PathBuf, Uuid, tauri::Webview, Option<tokio::sync::OwnedSemaphorePermit>)>, String> {
    self
      .resolve_or_create_windows_cookie_webview_inner(app, key, label_prefix, true)
      .await
  }

  #[cfg(windows)]
  async fn resolve_or_create_windows_cookie_webview_inner(
    &self,
    app: &AppHandle,
    key: &AccountKey,
    label_prefix: &str,
    allow_cold_spawn: bool,
  ) -> Result<Option<(PathBuf, Uuid, tauri::Webview, Option<tokio::sync::OwnedSemaphorePermit>)>, String> {
    let uuid = Uuid::parse_str(&key.uuid).map_err(|_| "账号资料标识无效".to_string())?;
    let (profile_dir, existing, proxy) = {
      let locked = self.inner.lock().await;
      let p_dir = locked.app_data_dir.join("profiles").join(&key.uuid);
      let existing_wv = locked
        .warm_pool
        .get(key)
        .and_then(|entry| app.get_webview(&entry.webview_label));
      let proxy_opt = if existing_wv.is_some() || !allow_cold_spawn {
        None
      } else {
        let account = locked
          .store
          .accounts
          .iter()
          .find(|account| account.provider_id == key.provider_id && account.uuid == key.uuid)
          .ok_or_else(|| "未找到可用的账号".to_string())?;
        Self::resolve_account_effective_proxy(&locked.store, account)?
      };
      (p_dir, existing_wv, proxy_opt)
    };

    if let Some(webview) = existing {
      return Ok(Some((profile_dir, uuid, webview, None)));
    }
    if !allow_cold_spawn || !profile_dir.is_dir() {
      return Ok(None);
    }

    let permit = Arc::clone(&self.windows_cookie_read_semaphore)
      .acquire_owned()
      .await
      .map_err(|_| "Cookie 读取队列不可用".to_string())?;
    {
      let locked = self.inner.lock().await;
      if let Some(webview) = locked
        .warm_pool
        .get(key)
        .and_then(|entry| app.get_webview(&entry.webview_label))
      {
        return Ok(Some((profile_dir, uuid, webview, None)));
      }
    }

    let window = app.get_window("main").ok_or_else(|| "主窗口不存在".to_string())?;
    let (position, size) = Self::initial_hidden_child_rect(&window);
    let instance_id = self.view_counter.fetch_add(1, Ordering::SeqCst);
    let webview = platform::create_windows_account_webview(&window, &profile_dir, position, size, || {
      let builder = tauri::webview::WebviewBuilder::new(
        format!("{label_prefix}-{instance_id}"),
        tauri::WebviewUrl::External("about:blank".parse().expect("valid blank url")),
      )
      .data_directory(profile_dir.clone())
      .on_navigation(|url| url.as_str() == "about:blank")
      .focused(false);
      platform::with_windows_account_proxy(builder, proxy.as_ref(), &app.config().identifier)
    }).await?;
    let _ = webview.hide();
    Ok(Some((profile_dir, uuid, webview, Some(permit))))
  }

  #[cfg(windows)]
  pub(super) async fn read_windows_cookies_for_url(
    &self,
    app: &AppHandle,
    key: &AccountKey,
    url: Url,
  ) -> Result<(String, platform::CookieExpirySummary), String> {
    let Some((profile_dir, uuid, webview, permit)) = self
      .resolve_or_create_windows_cookie_webview(app, key, "cookie")
      .await?
    else {
      return Err("该账号暂无可复制的 Cookie，请先登录".to_string());
    };

    let result = async {
      platform::verify_desktop_profile_binding(&webview, uuid, &profile_dir).await?;
      Self::read_windows_webview_cookies(webview.clone(), url).await
    }
    .await;
    if permit.is_some() {
      let wv_close = webview.clone();
      let _ = app.run_on_main_thread(move || {
        let _ = wv_close.close();
      });
      if result.is_err() {
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
      }
    }
    drop(permit);
    result
  }

  #[cfg(windows)]
  pub(super) async fn read_windows_cookie_specs_for_hosts(
    &self,
    app: &AppHandle,
    key: &AccountKey,
    allowed_hosts: Vec<String>,
  ) -> Result<Vec<platform::ImportedCookieSpec>, String> {
    self
      .read_windows_cookie_specs_for_hosts_with_spawn(app, key, allowed_hosts, true)
      .await
  }

  #[cfg(windows)]
  pub(super) async fn read_windows_cookie_specs_for_hosts_with_spawn(
    &self,
    app: &AppHandle,
    key: &AccountKey,
    allowed_hosts: Vec<String>,
    allow_cold_spawn: bool,
  ) -> Result<Vec<platform::ImportedCookieSpec>, String> {
    let Some((profile_dir, uuid, webview, permit)) = self
      .resolve_or_create_windows_cookie_webview_inner(app, key, "sync-cookie", allow_cold_spawn)
      .await?
    else {
      return Ok(Vec::new());
    };

    let result = async {
      platform::verify_desktop_profile_binding(&webview, uuid, &profile_dir).await?;
      platform::read_windows_cookie_specs(&webview, allowed_hosts).await
    }
    .await;

    if permit.is_some() {
      let wv_close = webview.clone();
      let _ = app.run_on_main_thread(move || {
        let _ = wv_close.close();
      });
      if result.is_err() {
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
      }
    }
    drop(permit);
    result
  }

  #[cfg_attr(not(windows), allow(dead_code))]
  pub(super) fn save_deferred_windows_cookies(
    profile_dir: &Path,
    specs: &[platform::ImportedCookieSpec],
    clear_hosts: &[String],
  ) -> Result<(), String> {
    Self::save_deferred_windows_cookies_with_mode(profile_dir, specs, clear_hosts, false)
  }

  #[cfg_attr(not(windows), allow(dead_code))]
  pub(super) fn save_deferred_windows_cookies_with_mode(
    profile_dir: &Path,
    specs: &[platform::ImportedCookieSpec],
    clear_hosts: &[String],
    merge_only: bool,
  ) -> Result<(), String> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(1);
    if specs.is_empty() {
      return Ok(());
    }
    std::fs::create_dir_all(profile_dir)
      .map_err(|e| format!("创建账号缓存目录失败: {e}"))?;
    let payload = DeferredWindowsCookieImport {
      clear_hosts: clear_hosts.to_vec(),
      specs: specs.to_vec(),
      saved_at_ms: now_ms(),
      merge_only,
    };
    let json = serde_json::to_vec(&payload)
      .map_err(|e| format!("序列化延迟 Cookie 缓存失败: {e}"))?;
    let dest = profile_dir.join(DEFERRED_WINDOWS_COOKIES_FILE);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = profile_dir.join(format!(
      "{DEFERRED_WINDOWS_COOKIES_FILE}.tmp.{}.{}",
      std::process::id(),
      seq
    ));
    std::fs::write(&tmp, &json)
      .map_err(|e| format!("写入延迟 Cookie 缓存失败: {e}"))?;
    if let Err(e) = std::fs::rename(&tmp, &dest) {
      let _ = std::fs::remove_file(&tmp);
      return Err(format!("落盘延迟 Cookie 缓存失败: {e}"));
    }
    Ok(())
  }

  pub(super) fn muse_cookie_rotation_lock(&self, account_uuid: &str) -> Arc<tokio::sync::Mutex<()>> {
    let key = account_uuid.trim().to_ascii_lowercase();
    let mut map = self
      .muse_cookie_rotation_locks
      .lock()
      .unwrap_or_else(|e| e.into_inner());
    if map.len() > 128 {
      map.retain(|_, weak| weak.strong_count() > 0);
    }
    if let Some(existing) = map.get(&key).and_then(|w| w.upgrade()) {
      return existing;
    }
    let created = Arc::new(tokio::sync::Mutex::new(()));
    map.insert(key, Arc::downgrade(&created));
    created
  }

  #[cfg_attr(not(any(windows, target_os = "macos", mobile)), allow(dead_code))]
  fn build_rotated_muse_cookie_spec(
    rotated: &crate::protocol_muse::RotatedHatchSess,
  ) -> platform::ImportedCookieSpec {
    platform::ImportedCookieSpec {
      name: "hatch_sess".to_string(),
      value: rotated.value.clone(),
      domain: rotated.domain.clone(),
      path: rotated.path.clone(),
      secure: rotated.secure,
      http_only: rotated.http_only,
      same_site: rotated.same_site.clone(),
      max_age_secs: rotated.max_age_secs,
    }
  }

  #[cfg_attr(not(any(windows, target_os = "macos", mobile)), allow(dead_code))]
  pub(super) fn is_muse_hatch_sess_spec(spec: &platform::ImportedCookieSpec) -> bool {
    if spec.name.trim() != "hatch_sess" {
      return false;
    }
    let d = spec.domain.trim().trim_start_matches('.').to_ascii_lowercase();
    d == "muse.ai"
  }

  #[cfg_attr(not(any(windows, target_os = "macos", mobile)), allow(dead_code))]
  fn collect_muse_hatch_sess_in_specs(specs: &[platform::ImportedCookieSpec]) -> Vec<String> {
    let mut vals = Vec::new();
    for spec in specs {
      if !Self::is_muse_hatch_sess_spec(spec) {
        continue;
      }
      let val = spec.value.trim();
      if !val.is_empty() && !vals.iter().any(|existing| existing == val) {
        vals.push(val.to_string());
      }
    }
    vals
  }

  #[cfg_attr(not(any(windows, target_os = "macos", mobile)), allow(dead_code))]
  pub(super) fn merge_rotated_muse_specs(
    existing: &[platform::ImportedCookieSpec],
    new_spec: platform::ImportedCookieSpec,
  ) -> Vec<platform::ImportedCookieSpec> {
    let mut merged: Vec<platform::ImportedCookieSpec> = existing
      .iter()
      .filter(|spec| !Self::is_muse_hatch_sess_spec(spec))
      .cloned()
      .collect();
    merged.push(new_spec);
    merged
  }

  #[cfg_attr(not(any(windows, target_os = "macos", mobile)), allow(dead_code))]
  pub(super) fn overlay_deferred_specs(
    base: &[platform::ImportedCookieSpec],
    overlay: &[platform::ImportedCookieSpec],
  ) -> Vec<platform::ImportedCookieSpec> {
    let mut merged = base.to_vec();
    for item in overlay {
      if Self::is_muse_hatch_sess_spec(item) {
        merged = Self::merge_rotated_muse_specs(&merged, item.clone());
      } else {
        let item_dom = item.domain.trim().trim_start_matches('.').to_ascii_lowercase();
        merged.retain(|cur| {
          !(cur.name.trim() == item.name.trim()
            && cur.domain.trim().trim_start_matches('.').eq_ignore_ascii_case(&item_dom)
            && cur.path == item.path)
        });
        merged.push(item.clone());
      }
    }
    merged
  }

  #[cfg_attr(not(any(windows, target_os = "macos", mobile)), allow(dead_code))]
  fn cas_matches_sent_hatch_sess(
    current_vals: &[String],
    sent_vals: &[String],
    new_value: &str,
  ) -> bool {
    !current_vals.is_empty()
      && !current_vals.iter().any(|cur| cur == new_value)
      && current_vals
        .iter()
        .any(|cur| sent_vals.iter().any(|sent| sent == cur))
  }

  #[cfg_attr(not(any(windows, target_os = "macos", mobile)), allow(dead_code))]
  fn read_cached_muse_hatch_sess_vals(&self, base_key: &AccountKey) -> Vec<String> {
    if let Ok(cache) = self.windows_protocol_cookie_cache.lock() {
      if let Some((hdr, _)) = cache.get(base_key) {
        let vals = crate::protocol_muse::collect_cookie_values_from_header(hdr, "hatch_sess");
        if !vals.is_empty() {
          return vals;
        }
      }
    }
    let key_str = format!("{}:{}", base_key.provider_id.as_str(), base_key.uuid);
    let sc = self
      .sync_cookie_cache
      .lock()
      .unwrap_or_else(|e| e.into_inner());
    sc.get(&key_str)
      .map(|specs| Self::collect_muse_hatch_sess_in_specs(specs))
      .unwrap_or_default()
  }

  pub(super) fn should_spawn_headless_needs_auth_recheck_in(
    map: &mut HashMap<String, std::time::Instant>,
    account_uuid: &str,
    now: std::time::Instant,
  ) -> bool {
    const COOLDOWN: std::time::Duration = std::time::Duration::from_secs(10);
    let key = account_uuid.trim().to_ascii_lowercase();
    if key.is_empty() {
      return false;
    }
    if map.len() > 256 {
      map.retain(|_, ts| now.saturating_duration_since(*ts) < COOLDOWN);
    }
    if let Some(prev) = map.get(&key) {
      if now.saturating_duration_since(*prev) < COOLDOWN {
        return false;
      }
    }
    map.insert(key, now);
    true
  }

  pub(super) fn invalidate_headless_muse_auth_caches(
    &self,
    account_uuid: &str,
    sent_cookie_header: &str,
    proxy_url: Option<&Url>,
  ) -> AccountKey {
    let key = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: account_uuid.trim().to_string(),
    };
    let base_key = base_account_key(&key);
    self.invalidate_windows_protocol_cookie_cache(&base_key);
    crate::protocol_muse::evict_muse_creds_cache_for_cookie(sent_cookie_header, proxy_url);
    crate::protocol_muse::evict_unary_noise_pool_for_account(&base_key.uuid);
    base_key
  }

  pub(crate) fn on_headless_muse_needs_auth(
    self: &Arc<Self>,
    app: &AppHandle,
    account_uuid: &str,
    sent_cookie_header: &str,
    proxy_url: Option<&Url>,
  ) {
    static RECHECK_COOLDOWN: std::sync::OnceLock<
      std::sync::Mutex<HashMap<String, std::time::Instant>>,
    > = std::sync::OnceLock::new();
    let base_key =
      self.invalidate_headless_muse_auth_caches(account_uuid, sent_cookie_header, proxy_url);
    let should_spawn = RECHECK_COOLDOWN
      .get_or_init(|| std::sync::Mutex::new(HashMap::new()))
      .lock()
      .ok()
      .map(|mut map| {
        Self::should_spawn_headless_needs_auth_recheck_in(
          &mut map,
          &base_key.uuid,
          std::time::Instant::now(),
        )
      })
      .unwrap_or(false);
    if !should_spawn {
      return;
    }
    let mgr = Arc::clone(self);
    let app_bg = app.clone();
    tauri::async_runtime::spawn(async move {
      // Built-in double-check in refresh_lightweight_account_status:
      // re-reads fresh cookie from storage and only marks LoggedOut if confirmed 401/unauthenticated.
      let _ = tokio::time::timeout(
        std::time::Duration::from_secs(25),
        mgr.refresh_lightweight_account_status(&app_bg, base_key, false),
      )
      .await;
    });
  }

  pub(crate) async fn persist_rotated_muse_cookie_if_any(
    &self,
    app: &AppHandle,
    key: &AccountKey,
    sent_cookie_header: &str,
    proxy_url: Option<&Url>,
  ) -> bool {
    self
      .persist_rotated_muse_cookie_inner(Some(app), key, sent_cookie_header, proxy_url)
      .await
  }

  pub(super) async fn persist_rotated_muse_cookie_inner(
    &self,
    app: Option<&AppHandle>,
    key: &AccountKey,
    sent_cookie_header: &str,
    proxy_url: Option<&Url>,
  ) -> bool {
    if !key.provider_id.is_muse() {
      return false;
    }
    if crate::protocol_muse::peek_rotated_hatch_sess(sent_cookie_header).is_none() {
      return false;
    }
    let sent_vals =
      crate::protocol_muse::collect_cookie_values_from_header(sent_cookie_header, "hatch_sess");
    if sent_vals.is_empty() {
      let _ = crate::protocol_muse::take_rotated_hatch_sess(sent_cookie_header);
      return false;
    }
    let old_len = sent_vals.last().map(|s| s.len()).unwrap_or(0);

    let base_key = base_account_key(key);
    let rot_lock = self.muse_cookie_rotation_lock(&base_key.uuid);
    let _rot_guard = rot_lock.lock().await;

    let Some(rotated) = crate::protocol_muse::peek_rotated_hatch_sess(sent_cookie_header) else {
      return false;
    };
    if sent_vals.iter().any(|v| v == &rotated.value) {
      let _ = crate::protocol_muse::take_rotated_hatch_sess(sent_cookie_header);
      return false;
    }

    let (profile_dir, in_warm_pool, warm_wv) = {
      let locked = self.inner.lock().await;
      let Some(acc) = locked
        .store
        .accounts
        .iter()
        .find(|a| a.provider_id == base_key.provider_id && a.uuid == base_key.uuid)
      else {
        let _ = crate::protocol_muse::take_rotated_hatch_sess(sent_cookie_header);
        return false;
      };
      if acc.auth_state == AuthState::LoggedOut {
        let _ = crate::protocol_muse::take_rotated_hatch_sess(sent_cookie_header);
        return false;
      }
      let pdir = locked.app_data_dir.join("profiles").join(&base_key.uuid);
      #[cfg(windows)]
      let (warm, wv) = {
        let entry = locked.warm_pool.get(&base_key);
        let wv = entry.and_then(|e| app.and_then(|a| a.get_webview(&e.webview_label)));
        (entry.is_some(), wv)
      };
      #[cfg(not(windows))]
      let (warm, wv): (bool, Option<()>) = (false, None);
      (pdir, warm, wv)
    };

    let muse_cookie_hosts = resolve_provider(&base_key.provider_id)
      .map(|s| s.cookie_hosts())
      .unwrap_or_else(|| vec!["muse.ai".to_string()]);
    let key_str = format!("{}:{}", base_key.provider_id.as_str(), base_key.uuid);
    let new_spec = Self::build_rotated_muse_cookie_spec(&rotated);

    #[cfg(any(windows, target_os = "macos", mobile))]
    let merged_specs: Vec<platform::ImportedCookieSpec>;
    #[cfg(any(windows, target_os = "macos", mobile))]
    let mut is_partial_merge_only = false;

    #[cfg(windows)]
    {
      if in_warm_pool {
        let Some(wv) = warm_wv else {
          crate::observability::log_account_audit(
            base_key.provider_id.as_str(),
            &base_key.uuid,
            "cookie_rotate",
            "skipped",
            "warm_webview_unavailable",
          );
          return false;
        };
        let live_specs = match platform::read_windows_cookie_specs(&wv, muse_cookie_hosts.clone()).await {
          Ok(specs) => specs,
          Err(err) => {
            crate::observability::log_account_audit(
              base_key.provider_id.as_str(),
              &base_key.uuid,
              "cookie_rotate",
              "error",
              &format!("read_warm_webview_failed: {err}"),
            );
            return false;
          }
        };
        let current_vals = Self::collect_muse_hatch_sess_in_specs(&live_specs);
        if !Self::cas_matches_sent_hatch_sess(&current_vals, &sent_vals, &rotated.value) {
          if !current_vals.is_empty() {
            let _ = crate::protocol_muse::take_rotated_hatch_sess(sent_cookie_header);
          }
          return false;
        }
        if let Err(err) = platform::write_windows_cookie_specs(&wv, &[new_spec.clone()], &[]).await {
          crate::observability::log_account_audit(
            base_key.provider_id.as_str(),
            &base_key.uuid,
            "cookie_rotate",
            "error",
            &format!("write_warm_webview_failed: {err}"),
          );
          return false;
        }
        Self::clear_deferred_windows_cookies(&profile_dir);
        merged_specs = Self::merge_rotated_muse_specs(&live_specs, new_spec.clone());
      } else if let Some(deferred) = Self::load_deferred_windows_cookies(&profile_dir) {
        let current_vals = Self::collect_muse_hatch_sess_in_specs(&deferred.specs);
        if !Self::cas_matches_sent_hatch_sess(&current_vals, &sent_vals, &rotated.value) {
          if !current_vals.is_empty() {
            let _ = crate::protocol_muse::take_rotated_hatch_sess(sent_cookie_header);
          }
          return false;
        }
        let next_specs = Self::merge_rotated_muse_specs(&deferred.specs, new_spec.clone());
        if let Err(err) = Self::save_deferred_windows_cookies_with_mode(
          &profile_dir,
          &next_specs,
          &deferred.clear_hosts,
          deferred.merge_only,
        ) {
          crate::observability::log_account_audit(
            base_key.provider_id.as_str(),
            &base_key.uuid,
            "cookie_rotate",
            "error",
            &format!("save_deferred_failed: {err}"),
          );
          return false;
        }
        is_partial_merge_only = deferred.merge_only;
        merged_specs = next_specs;
      } else {
        let current_vals = self.read_cached_muse_hatch_sess_vals(&base_key);
        if !Self::cas_matches_sent_hatch_sess(&current_vals, &sent_vals, &rotated.value) {
          if !current_vals.is_empty() {
            let _ = crate::protocol_muse::take_rotated_hatch_sess(sent_cookie_header);
          }
          return false;
        }
        let existing_cached_specs = {
          let sc = self
            .sync_cookie_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
          sc.get(&key_str).cloned().unwrap_or_default()
        };
        let next_specs = Self::merge_rotated_muse_specs(&existing_cached_specs, new_spec.clone());
        if let Err(err) =
          Self::save_deferred_windows_cookies_with_mode(&profile_dir, &next_specs, &[], true)
        {
          crate::observability::log_account_audit(
            base_key.provider_id.as_str(),
            &base_key.uuid,
            "cookie_rotate",
            "error",
            &format!("save_deferred_cold_failed: {err}"),
          );
          return false;
        }
        is_partial_merge_only = true;
        merged_specs = next_specs;
      }
    }

    #[cfg(target_os = "macos")]
    {
      let _ = (&profile_dir, in_warm_pool, warm_wv);
      let current_vals = self.read_cached_muse_hatch_sess_vals(&base_key);
      if !Self::cas_matches_sent_hatch_sess(&current_vals, &sent_vals, &rotated.value) {
        if !current_vals.is_empty() {
          let _ = crate::protocol_muse::take_rotated_hatch_sess(sent_cookie_header);
        }
        return false;
      }
      let Some(app_handle) = app else {
        return false;
      };
      let Ok(parsed_uuid) = Uuid::parse_str(&base_key.uuid) else {
        let _ = crate::protocol_muse::take_rotated_hatch_sess(sent_cookie_header);
        return false;
      };
      if let Err(err) =
        platform::write_macos_cookies_to_store(app_handle, parsed_uuid, &[new_spec.clone()], &[])
          .await
      {
        crate::observability::log_account_audit(
          base_key.provider_id.as_str(),
          &base_key.uuid,
          "cookie_rotate",
          "error",
          &format!("write_macos_cookie_failed: {err}"),
        );
        return false;
      }
      let existing_cached_specs = {
        let sc = self
          .sync_cookie_cache
          .lock()
          .unwrap_or_else(|e| e.into_inner());
        sc.get(&key_str).cloned().unwrap_or_default()
      };
      is_partial_merge_only = existing_cached_specs.is_empty();
      merged_specs = Self::merge_rotated_muse_specs(&existing_cached_specs, new_spec.clone());
    }

    #[cfg(mobile)]
    {
      let _ = (&profile_dir, in_warm_pool, warm_wv);
      let current_vals = self.read_cached_muse_hatch_sess_vals(&base_key);
      if !Self::cas_matches_sent_hatch_sess(&current_vals, &sent_vals, &rotated.value) {
        if !current_vals.is_empty() {
          let _ = crate::protocol_muse::take_rotated_hatch_sess(sent_cookie_header);
        }
        return false;
      }
      let Some(app_handle) = app else {
        return false;
      };
      let entry_url = resolve_provider(&base_key.provider_id)
        .map(|s| s.info.entry_url)
        .unwrap_or_else(|| "https://muse.ai/".to_string());
      let headers = vec![platform::imported_cookie_to_set_cookie_header(&new_spec)];
      let mobile_specs = vec![platform::mobile::MobileImportedCookie {
        name: new_spec.name.clone(),
        value: new_spec.value.clone(),
        domain: new_spec.domain.clone(),
        path: new_spec.path.clone(),
        secure: new_spec.secure,
        http_only: new_spec.http_only,
        same_site: new_spec.same_site.clone(),
        max_age_secs: new_spec.max_age_secs,
      }];
      if let Err(err) = platform::mobile::import_profile_cookies(
        app_handle,
        &base_key.uuid,
        &entry_url,
        headers,
        mobile_specs,
        Vec::new(),
      )
      .await
      {
        crate::observability::log_account_audit(
          base_key.provider_id.as_str(),
          &base_key.uuid,
          "cookie_rotate",
          "error",
          &format!("write_mobile_cookie_failed: {err}"),
        );
        return false;
      }
      let existing_cached_specs = {
        let sc = self
          .sync_cookie_cache
          .lock()
          .unwrap_or_else(|e| e.into_inner());
        sc.get(&key_str).cloned().unwrap_or_default()
      };
      is_partial_merge_only = existing_cached_specs.is_empty();
      merged_specs = Self::merge_rotated_muse_specs(&existing_cached_specs, new_spec.clone());
    }

    #[cfg(not(any(windows, target_os = "macos", mobile)))]
    {
      let _ = (
        app,
        proxy_url,
        old_len,
        &profile_dir,
        in_warm_pool,
        warm_wv,
        &muse_cookie_hosts,
        &key_str,
        &new_spec,
      );
      let _ = crate::protocol_muse::take_rotated_hatch_sess(sent_cookie_header);
      return false;
    }

    #[cfg(any(windows, target_os = "macos", mobile))]
    {
      let _ = crate::protocol_muse::take_rotated_hatch_sess(sent_cookie_header);
      let rotated_at = now_ms();
      if let Ok(mut cache) = self.windows_protocol_cookie_cache.lock() {
        let updated_hdr = if let Some((existing_hdr, _)) = cache.get(&base_key) {
          crate::protocol_muse::replace_cookie_in_header(existing_hdr, "hatch_sess", &rotated.value)
        } else {
          let built = Self::build_cookie_header_for_hosts(&merged_specs, &muse_cookie_hosts);
          if built.trim().is_empty() {
            crate::protocol_muse::replace_cookie_in_header(
              sent_cookie_header,
              "hatch_sess",
              &rotated.value,
            )
          } else {
            built
          }
        };
        cache.insert(base_key.clone(), (updated_hdr, rotated_at));
      }
      {
        let mut sc = self
          .sync_cookie_cache
          .lock()
          .unwrap_or_else(|e| e.into_inner());
        if is_partial_merge_only {
          if let Some(existing) = sc.get(&key_str).cloned() {
            sc.insert(key_str, Self::overlay_deferred_specs(&existing, &merged_specs));
          }
        } else {
          sc.insert(key_str, merged_specs);
        }
      }
      crate::protocol_muse::evict_muse_creds_cache_for_cookie(sent_cookie_header, proxy_url);

      let snap_opt = {
        let mut locked = self.inner.lock().await;
        if let Some(target) = locked
          .store
          .accounts
          .iter_mut()
          .find(|a| a.provider_id == base_key.provider_id && a.uuid == base_key.uuid)
        {
          if target.auth_state == AuthState::LoggedOut {
            None
          } else {
            target.auth_updated_at_ms = target.auth_updated_at_ms.max(rotated_at);
            target.credential_updated_at_ms = Some(rotated_at);
            if let Some(max_age) = rotated.max_age_secs {
              if max_age > 0 && target.cookie_expires_at_ms.is_some() {
                let next_exp = rotated_at.saturating_add((max_age as u64).saturating_mul(1000));
                if target.cookie_expires_at_ms.is_some_and(|cur| cur < next_exp) {
                  target.cookie_expires_at_ms = Some(next_exp);
                }
              }
            }
            locked.persist_or_notify(MessageWrites::Unchanged);
            Some(Self::snapshot_from_locked(&locked))
          }
        } else {
          None
        }
      };
      if let Some(snap) = snap_opt {
        self.mark_store_dirty();
        if let Some(app_handle) = app {
          self.emit_snapshot(app_handle, &snap);
        }
        crate::observability::log_account_audit(
          base_key.provider_id.as_str(),
          &base_key.uuid,
          "cookie_rotate",
          "ok",
          &format!(
            "name=hatch_sess domain={} old_len={} new_len={}",
            rotated.domain,
            old_len,
            rotated.value.len()
          ),
        );
        return true;
      }
      false
    }
  }

  #[cfg_attr(not(windows), allow(dead_code))]
  pub(super) fn load_deferred_windows_cookies(
    profile_dir: &Path,
  ) -> Option<DeferredWindowsCookieImport> {
    let path = profile_dir.join(DEFERRED_WINDOWS_COOKIES_FILE);
    let raw = std::fs::read(&path).ok()?;
    let parsed = serde_json::from_slice::<DeferredWindowsCookieImport>(&raw).ok()?;
    (!parsed.specs.is_empty()).then_some(parsed)
  }

  pub(super) fn clear_deferred_windows_cookies(profile_dir: &Path) {
    let _ = std::fs::remove_file(profile_dir.join(DEFERRED_WINDOWS_COOKIES_FILE));
  }

  #[cfg_attr(not(windows), allow(dead_code))]
  pub(super) fn build_cookie_header_for_hosts(
    specs: &[platform::ImportedCookieSpec],
    cookie_hosts: &[String],
  ) -> String {
    let hosts: Vec<String> = cookie_hosts
      .iter()
      .map(|h| h.trim().trim_start_matches('.').to_ascii_lowercase())
      .filter(|h| !h.is_empty())
      .collect();
    let filtered = specs
      .iter()
      .filter(|c| {
        if c.name.trim().is_empty() {
          return false;
        }
        if hosts.is_empty() {
          return true;
        }
        let d = c.domain.trim().trim_start_matches('.').to_ascii_lowercase();
        hosts.iter().any(|h| d == *h || d.ends_with(&format!(".{h}")))
      })
      .map(|c| format!("{}={}", c.name.trim(), c.value))
      .collect::<Vec<_>>()
      .join("; ");
    if !filtered.trim().is_empty() {
      return filtered;
    }
    specs
      .iter()
      .filter(|c| !c.name.trim().is_empty())
      .map(|c| format!("{}={}", c.name.trim(), c.value))
      .collect::<Vec<_>>()
      .join("; ")
  }

  #[cfg(windows)]
  pub(super) async fn flush_deferred_windows_cookies_to_webview(
    &self,
    key: &AccountKey,
    profile_dir: &Path,
    webview: &tauri::Webview,
  ) {
    let base_key = base_account_key(key);
    let _muse_rot_guard = if base_key.provider_id.is_muse() {
      Some(self.muse_cookie_rotation_lock(&base_key.uuid).lock_owned().await)
    } else {
      None
    };
    let Some(deferred) = Self::load_deferred_windows_cookies(profile_dir) else {
      return;
    };
    match platform::write_windows_cookie_specs(webview, &deferred.specs, &deferred.clear_hosts).await {
      Ok(()) => {
        Self::clear_deferred_windows_cookies(profile_dir);
        let key_str = format!("{}:{}", base_key.provider_id.as_str(), base_key.uuid);
        if deferred.merge_only {
          {
            let mut sc = self
              .sync_cookie_cache
              .lock()
              .unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = sc.get(&key_str).cloned() {
              sc.insert(key_str, Self::overlay_deferred_specs(&existing, &deferred.specs));
            }
          }
          // Invalidate protocol header cache so the next read fetches the full cookie jar from the warm WebView2.
          self.invalidate_windows_protocol_cookie_cache(&base_key);
        } else {
          {
            let mut sc = self
              .sync_cookie_cache
              .lock()
              .unwrap_or_else(|e| e.into_inner());
            sc.insert(key_str, deferred.specs.clone());
          }
          let cookie_hosts = resolve_provider(&key.provider_id)
            .map(|s| s.cookie_hosts())
            .unwrap_or_default();
          let seeded_header = Self::build_cookie_header_for_hosts(&deferred.specs, &cookie_hosts);
          if !seeded_header.is_empty() {
            if let Ok(mut cache) = self.windows_protocol_cookie_cache.lock() {
              cache.insert(base_key, (seeded_header, now_ms()));
            }
          }
        }
      }
      Err(err) => {
        eprintln!(
          "[sync-deferred-cookie] flush failed {:?} {}: {}",
          key.provider_id, key.uuid, err
        );
      }
    }
  }

  pub(super) async fn write_imported_cookies_to_store(
    &self,
    app: &AppHandle,
    key: &AccountKey,
    url: &Url,
    proxy_raw: &str,
    profile_dir: &Path,
    specs: &[platform::ImportedCookieSpec],
    clear_hosts: &[String],
  ) -> Result<Option<platform::CookieExpirySummary>, String> {
    #[cfg(target_os = "macos")]
    {
      let _ = (url, proxy_raw, profile_dir);
      let parsed_uuid = Uuid::parse_str(&key.uuid).map_err(|_| "账号资料标识无效".to_string())?;
      platform::write_macos_cookies_to_store(app, parsed_uuid, specs, clear_hosts).await?;
      let seeded_header = specs
        .iter()
        .filter(|c| !c.name.trim().is_empty())
        .map(|c| format!("{}={}", c.name.trim(), c.value))
        .collect::<Vec<_>>()
        .join("; ");
      if let Ok(mut cache) = self.windows_protocol_cookie_cache.lock() {
        let cache_key = base_account_key(key);
        if seeded_header.is_empty() {
          cache.remove(&cache_key);
        } else {
          cache.insert(cache_key, (seeded_header, now_ms()));
        }
      }
      return Ok(None);
    }

    #[cfg(all(desktop, not(target_os = "macos")))]
    {
      let _ = url;
      let parsed_uuid = Uuid::parse_str(&key.uuid).map_err(|_| "账号资料标识无效".to_string())?;
      #[cfg(not(windows))]
      let tauri_cookies = specs
        .iter()
        .map(platform::imported_cookie_to_tauri)
        .collect::<Result<Vec<_>, _>>()?;

      let existing_wv = {
        let locked = self.inner.lock().await;
        locked
          .warm_pool
          .get(key)
          .and_then(|entry| app.get_webview(&entry.webview_label))
      };

      let (wv, created_temp) = match existing_wv {
        Some(wv) => (wv, false),
        None => {
          let proxy = platform::parse_account_proxy(proxy_raw)?;
          let window = app.get_window("main").ok_or_else(|| "主窗口不存在".to_string())?;
          let instance_id = self.view_counter.fetch_add(1, Ordering::SeqCst);
          let build = || tauri::webview::WebviewBuilder::new(
            format!("cookie-import-{instance_id}"),
            tauri::WebviewUrl::External("about:blank".parse().expect("valid blank url")),
          )
          .on_navigation(|nav_url| nav_url.as_str() == "about:blank")
          .focused(false)
          .data_directory(profile_dir.to_path_buf());
          let (position, size) = Self::initial_hidden_child_rect(&window);
          #[cfg(windows)]
          let temp_wv = platform::create_windows_account_webview(&window, profile_dir, position, size, || {
            platform::with_windows_account_proxy(build(), proxy.as_ref(), &app.config().identifier)
          }).await?;
          #[cfg(not(windows))]
          let temp_wv = window
            .add_child(build(), position, size)
            .map_err(|_| "无法创建 Cookie 导入视图，请重试".to_string())?;
          let _ = temp_wv.hide();
          (temp_wv, true)
        }
      };

      let apply_res: Result<Option<platform::CookieExpirySummary>, String> = async {
        platform::verify_desktop_profile_binding(&wv, parsed_uuid, profile_dir).await?;
        #[cfg(windows)]
        platform::write_windows_cookie_specs(&wv, specs, clear_hosts).await?;
        #[cfg(not(windows))]
        {
          if !clear_hosts.is_empty() {
            if let Ok(existing_cookies) = wv.cookies() {
              for old in existing_cookies {
                if let Some(dom) = old.domain() {
                  let clean_dom = dom.trim_start_matches('.').to_ascii_lowercase();
                  let matched = clear_hosts.iter().any(|h| {
                    let ch = h.trim().trim_start_matches('.').to_ascii_lowercase();
                    !ch.is_empty() && (clean_dom == ch || clean_dom.ends_with(&format!(".{ch}")))
                  });
                  if matched {
                    let _ = wv.delete_cookie(old);
                  }
                }
              }
            }
          }
          for cookie in tauri_cookies {
            wv.set_cookie(cookie)
              .map_err(|err| format!("写入 Cookie 失败: {err}"))?;
          }
        }
        tokio::time::sleep(std::time::Duration::from_millis(350)).await;
        #[cfg(windows)]
        {
          if created_temp {
            if let Ok((_, summary)) = Self::read_windows_webview_cookies(wv.clone(), url.clone()).await
            {
              return Ok(Some(summary));
            }
          }
        }
        Ok(None)
      }
      .await;

      if created_temp {
        let _ = wv.close();
      }
      if apply_res.is_ok() {
        Self::clear_deferred_windows_cookies(profile_dir);
        let seeded_header = specs
          .iter()
          .filter(|c| !c.name.trim().is_empty())
          .map(|c| format!("{}={}", c.name.trim(), c.value))
          .collect::<Vec<_>>()
          .join("; ");
        if let Ok(mut cache) = self.windows_protocol_cookie_cache.lock() {
          let cache_key = base_account_key(key);
          if seeded_header.is_empty() {
            cache.remove(&cache_key);
          } else {
            cache.insert(cache_key, (seeded_header, now_ms()));
          }
        }
      }
      apply_res
    }

    #[cfg(mobile)]
    {
      let _ = (proxy_raw, profile_dir);
      let headers = specs
        .iter()
        .map(platform::imported_cookie_to_set_cookie_header)
        .collect::<Vec<_>>();
      let mobile_specs = specs
        .iter()
        .map(|s| platform::mobile::MobileImportedCookie {
          name: s.name.clone(),
          value: s.value.clone(),
          domain: s.domain.clone(),
          path: s.path.clone(),
          secure: s.secure,
          http_only: s.http_only,
          same_site: s.same_site.clone(),
          max_age_secs: s.max_age_secs,
        })
        .collect::<Vec<_>>();
      platform::mobile::import_profile_cookies(
        app,
        &key.uuid,
        url.as_str(),
        headers,
        mobile_specs,
        clear_hosts.to_vec(),
      )
      .await?;
      let seeded_header = specs
        .iter()
        .filter(|c| !c.name.trim().is_empty())
        .map(|c| format!("{}={}", c.name.trim(), c.value))
        .collect::<Vec<_>>()
        .join("; ");
      if let Ok(mut cache) = self.windows_protocol_cookie_cache.lock() {
        let cache_key = base_account_key(key);
        if seeded_header.is_empty() {
          cache.remove(&cache_key);
        } else {
          cache.insert(cache_key, (seeded_header, now_ms()));
        }
      }
      Ok(None)
    }

    #[cfg(not(any(desktop, mobile)))]
    {
      let _ = (self, app, key, url, proxy_raw, profile_dir, specs);
      Err("当前平台不支持导入 Cookie".to_string())
    }
  }

  pub async fn import_account_cookies(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
    raw_uuid: &str,
    raw_cookies: &str,
  ) -> Result<ManagerSnapshot, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    let key = AccountKey {
      provider_id: provider_id.clone(),
      uuid: uuid.clone(),
    };

    let (spec, url, default_host, proxy_raw, profile_dir) = {
      let locked = self.inner.lock().await;
      if !locked.conflicts.is_empty() {
        return Err("存在 UUID 归属冲突，请先完成归属裁决".to_string());
      }
      if locked.store.pending_cleanup.contains(&key) {
        return Err("该账号正在清理缓存，请稍后再试".to_string());
      }
      let account = locked
        .store
        .accounts
        .iter()
        .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
        .ok_or_else(|| "未找到对应的账号记录".to_string())?;
      let spec = resolve_provider(&provider_id)
        .ok_or_else(|| "未找到对应的服务配置".to_string())?;
      if !spec.info.enabled {
        return Err("该服务尚未开放应用内嵌".to_string());
      }
      let url = Url::parse(&spec.info.entry_url).map_err(|_| "服务入口地址无效".to_string())?;
      let default_host = url
        .host_str()
        .ok_or_else(|| "服务入口域名无效".to_string())?
        .to_string();
      let effective_proxy_raw = Self::resolve_account_effective_proxy(&locked.store, account)
        .ok()
        .flatten()
        .and_then(|u| crate::proxy_bridge::resolve_local_http_proxy(&u).ok().or(Some(u)))
        .map(|u| u.to_string())
        .unwrap_or_default();
      (
        spec,
        url,
        default_host,
        effective_proxy_raw,
        locked.app_data_dir.join("profiles").join(&key.uuid),
      )
    };

    let cookie_hosts = spec.cookie_hosts();
    let specs = platform::parse_imported_cookies(
      raw_cookies,
      &default_host,
      &cookie_hosts,
      (now_ms() / 1000) as i64,
    )?;
    let cookie_hint = platform::extract_identity_hint_from_cookies(&specs);

    let _muse_rot_guard = if provider_id.is_muse() {
      Some(self.muse_cookie_rotation_lock(&uuid).lock_owned().await)
    } else {
      None
    };
    let win_cold_summary = self
      .write_imported_cookies_to_store(
        app,
        &key,
        &url,
        &proxy_raw,
        &profile_dir,
        &specs,
        &cookie_hosts,
      )
      .await?;
    crate::observability::record_feature("account.import_cookie");
    let key_names: Vec<&str> = specs.iter().map(|s| s.name.as_str()).take(20).collect();
    crate::observability::log_account_audit(
      provider_id.as_str(),
      &uuid,
      "import_cookie",
      "ok",
      &format!("count={} keys={}", specs.len(), key_names.join(",")),
    );
    Self::clear_translate_thread_cache_for_account(&provider_id, &uuid);
    if provider_id.is_muse() {
      crate::protocol_muse::invalidate_account_caches(&uuid);
    }
    if provider_id.is_gemini() {
      crate::protocol_gemini::clear_persisted_state(&profile_dir, &uuid);
    }
    if provider_id.is_hark() {
      self.clear_pending_hark_login(&uuid);
    }

    #[cfg(desktop)]
    {
      let (was_active, was_warm, dot_protocol_mode, xiaodou_protocol_mode) = {
        let mut locked = self.inner.lock().await;
        if provider_id.is_hark() && locked.hark_browser_waiting_uuid.as_deref() == Some(uuid.as_str()) {
          locked.hark_browser_waiting_uuid = None;
        }
        if provider_id.is_gemini() && locked.gemini_browser_waiting_uuid.as_deref() == Some(uuid.as_str()) {
          locked.gemini_browser_waiting_uuid = None;
        }
        locked.account_page_errors.remove(&key);
        locked.prewarm_failed.remove(&key);
        locked.cookie_checked_at.remove(&key);
        if let Some(hint) = cookie_hint {
          locked.cookie_identity_hints.insert(key.clone(), hint);
        }
        let mut dot_protocol_mode = false;
        let mut xiaodou_protocol_mode = false;
        if let Some(target) = locked
          .store
          .accounts
          .iter_mut()
          .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
        {
          dot_protocol_mode = target.provider_id.is_dot() || target.provider_id.is_gemini();
          xiaodou_protocol_mode = target.provider_id.is_xiaodou() && target.lightweight_chat;
          target.auth_state = if provider_id.is_custom() {
            AuthState::Authenticated
          } else {
            AuthState::Unknown
          };
          let imported_at = now_ms();
          target.auth_updated_at_ms = imported_at;
          target.credential_updated_at_ms = Some(imported_at);
          target.cookie_expires_at_ms = None;
          target.cookie_session_only = false;
        }
        locked.persist_or_notify(MessageWrites::Unchanged);
        self.mark_store_dirty();
        let active = locked
          .active_slot
          .as_ref()
          .is_some_and(|s| s.account_key == key);
        let warm = locked.warm_pool.contains_key(&key);
        (active, warm, dot_protocol_mode, xiaodou_protocol_mode)
      };

      if provider_id.is_cue() {
        let snap = self.refresh_cue_account_status(app, &uuid).await?;
        self.schedule_auth_cloud_push(app);
        return Ok(snap);
      }
      if xiaodou_protocol_mode || dot_protocol_mode {
        let snap = self.refresh_lightweight_account_status(app, key, true).await?;
        self.schedule_auth_cloud_push(app);
        return Ok(snap);
      }

      if was_active || was_warm {
        let _ = self.reload_account(app, raw_provider, raw_uuid).await?;
        self.schedule_auth_cloud_push(app);
        let snap = {
          let mut locked = self.inner.lock().await;
          locked.notice = Some("已通过 Cookie 更新账号登录态并刷新页面".to_string());
          Self::snapshot_from_locked(&locked)
        };
        self.emit_snapshot(app, &snap);
        return Ok(snap);
      }

      if !provider_id.is_custom() {
        if let Some(summary) = win_cold_summary {
          self.apply_cookie_expiry_summary(app, &key, summary).await;
        } else {
          self.refresh_account_cookie_expiry(app, key.clone(), true).await;
        }
      }

      self.schedule_auth_cloud_push(app);
      let snap = {
        let mut locked = self.inner.lock().await;
        locked.notice = Some("已通过 Cookie 更新账号登录态，点击账号即可加载".to_string());
        Self::snapshot_from_locked(&locked)
      };
      self.emit_snapshot(app, &snap);
      Ok(snap)
    }

    #[cfg(mobile)]
    {
      let _ = win_cold_summary;
      {
        let mut locked = self.inner.lock().await;
        locked.account_page_errors.remove(&key);
        if let Some(hint) = cookie_hint {
          locked.cookie_identity_hints.insert(key.clone(), hint);
        }
        if let Some(target) = locked
          .store
          .accounts
          .iter_mut()
          .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
        {
          target.auth_state = if provider_id.is_custom() {
            AuthState::Authenticated
          } else {
            AuthState::Unknown
          };
          let imported_at = now_ms();
          target.auth_updated_at_ms = imported_at;
          target.credential_updated_at_ms = Some(imported_at);
          target.cookie_expires_at_ms = None;
          target.cookie_session_only = false;
        }
        locked.persist_or_notify(MessageWrites::Unchanged);
        self.mark_store_dirty();
      }
      if provider_id.is_cue() {
        let snap = self.refresh_cue_account_status(app, &uuid).await?;
        self.schedule_auth_cloud_push(app);
        return Ok(snap);
      }
      if provider_id.is_xiaodou() || provider_id.is_dot() {
        let snap = self.refresh_lightweight_account_status(app, key, true).await?;
        self.schedule_auth_cloud_push(app);
        return Ok(snap);
      }
      let snap = {
        let mut locked = self.inner.lock().await;
        locked.notice = Some("已通过 Cookie 更新账号登录态，点击账号即可进入".to_string());
        Self::snapshot_from_locked(&locked)
      };
      self.schedule_auth_cloud_push(app);
      self.emit_snapshot(app, &snap);
      Ok(snap)
    }

    #[cfg(not(any(desktop, mobile)))]
    {
      let _ = (win_cold_summary, cookie_hint);
      Err("当前平台不支持导入 Cookie".to_string())
    }
  }

  pub(crate) fn remove_accounts_from_store(
    store: &mut crate::storage::AccountsStoreFile,
    key_set: &HashSet<AccountKey>,
  ) -> Vec<AccountRecord> {
    let mut removed = Vec::new();
    let mut kept = Vec::with_capacity(store.accounts.len());
    for acc in store.accounts.drain(..) {
      let key = AccountKey {
        provider_id: acc.provider_id.clone(),
        uuid: acc.uuid.clone(),
      };
      if key_set.contains(&key) {
        removed.push(acc);
      } else {
        kept.push(acc);
      }
    }
    store.accounts = kept;
    if removed.is_empty() {
      return removed;
    }
    let removed_keys: HashSet<AccountKey> = removed
      .iter()
      .map(|a| AccountKey {
        provider_id: a.provider_id.clone(),
        uuid: a.uuid.clone(),
      })
      .collect();
    store.cue_direct_chats.retain(|chat| {
      let pid = chat.provider_id.clone().unwrap_or_else(ProviderId::cue);
      !removed_keys.contains(&AccountKey {
        provider_id: pid,
        uuid: chat.account_uuid.clone(),
      })
    });
    for group in &mut store.group_chats {
      group
        .members
        .retain(|m| !removed_keys.contains(&base_account_key(m)));
      group
        .member_roles
        .retain(|mr| !removed_keys.contains(&base_account_key(&mr.member)));
      group
        .thread_bindings
        .retain(|tb| !removed_keys.contains(&base_account_key(&tb.member)));
      if group
        .commander
        .as_ref()
        .is_some_and(|c| removed_keys.contains(&base_account_key(c)))
      {
        group.commander = group.members.first().cloned();
      }
    }
    if store
      .last_committed
      .as_ref()
      .is_some_and(|k| removed_keys.contains(k))
    {
      store.last_committed = None;
    }
    for key in removed_keys {
      if !store.pending_cleanup.contains(&key) {
        store.pending_cleanup.push(key);
      }
    }
    removed
  }

  pub async fn batch_remove_accounts(
    &self,
    app: &AppHandle,
    account_keys: &[AccountKey],
  ) -> Result<ManagerSnapshot, String> {
    if account_keys.is_empty() {
      return Err("请至少选择一个账号".to_string());
    }
    let mut normalized_keys = Vec::new();
    let mut key_set = HashSet::new();
    for k in account_keys {
      let Some(uuid) = normalize_uuid(&k.uuid) else {
        continue;
      };
      let norm = AccountKey {
        provider_id: k.provider_id.clone(),
        uuid,
      };
      if key_set.insert(norm.clone()) {
        normalized_keys.push(norm);
      }
    }
    if key_set.is_empty() {
      return Err("未找到有效账号".to_string());
    }

    for key in &normalized_keys {
      self.invalidate_sync_cookie_cache(key);
      if key.provider_id.is_cue() {
        self.stop_cue_realtime_listener(&key.uuid);
        self.clear_pending_cue_login(&key.uuid);
      }
      if key.provider_id.is_hark() {
        self.clear_pending_hark_login(&key.uuid);
      }
      if key.provider_id.is_dot() {
        self.cancel_pending_dot_oauth_for_uuid(&key.uuid);
        self.cancel_dot_watchers_for_account(&key.uuid);
      }
      self.invalidate_windows_protocol_cookie_cache(key);
      Self::clear_translate_thread_cache_for_account(&key.provider_id, &key.uuid);
    }

    let (removed_keys, any_via_relay, closed_desktop_view, dot_profile_dirs, all_profile_dirs) = {
      let mut locked = self.inner.lock().await;
      if !locked.conflicts.is_empty() {
        return Err("存在 UUID 归属冲突，请先完成归属裁决".to_string());
      }
      let previous = locked.store.clone();
      let removed = Self::remove_accounts_from_store(&mut locked.store, &key_set);
      if removed.is_empty() {
        return Err("未找到匹配的账号记录".to_string());
      }
      if let Err(error) = locked.persist_metadata() {
        locked.store = previous;
        return Err(error);
      }
      drop(previous);
      self.mark_store_dirty();

      let removed_keys: Vec<AccountKey> = removed
        .iter()
        .map(|a| AccountKey {
          provider_id: a.provider_id.clone(),
          uuid: a.uuid.clone(),
        })
        .collect();
      let removed_set: HashSet<AccountKey> = removed_keys.iter().cloned().collect();
      let any_via_relay = removed.iter().any(|a| a.proxy_via_relay);

      #[cfg(desktop)]
      locked
        .group_context_synced
        .retain(|(_, k), _| !removed_set.contains(&base_account_key(k)));
      locked
        .group_member_context_ids
        .retain(|(_, k), _| !removed_set.contains(&base_account_key(k)));
      locked
        .last_active_per_provider
        .retain(|_, v| !removed_set.contains(v));
      locked
        .account_page_errors
        .retain(|k, _| !removed_set.contains(k));
      locked
        .cookie_identity_hints
        .retain(|k, _| !removed_set.contains(k));

      for key in &removed_keys {
        if locked.cue_browser_waiting_uuid.as_deref() == Some(key.uuid.as_str()) {
          locked.cue_browser_waiting_uuid = None;
        }
        if locked.hark_browser_waiting_uuid.as_deref() == Some(key.uuid.as_str()) {
          locked.hark_browser_waiting_uuid = None;
        }
        if locked.dot_browser_waiting_uuid.as_deref() == Some(key.uuid.as_str()) {
          locked.dot_browser_waiting_uuid = None;
          locked.dot_oauth_authorize_url = None;
        }
        if key.provider_id.is_gemini()
          && locked.gemini_browser_waiting_uuid.as_deref() == Some(key.uuid.as_str())
        {
          self.cancel_pending_gemini_browser_login_for_uuid(&key.uuid);
          locked.gemini_browser_waiting_uuid = None;
        }
      }

      let active_matches = locked
        .active_slot
        .as_ref()
        .is_some_and(|s| removed_set.contains(&s.account_key));
      if active_matches {
        let next_seq = self.current_seq.fetch_add(1, Ordering::SeqCst) + 1;
        self.hide_foreground_slot(app, next_seq, &mut locked).await;
      }

      #[cfg(desktop)]
      let closed_desktop_view = {
        locked.prewarm_failed.retain(|k| !removed_set.contains(k));
        locked
          .cookie_checked_at
          .retain(|k, _| !removed_set.contains(k));
        let mut closed = false;
        for key in &removed_keys {
          if let Some(warm_entry) = locked.warm_pool.remove(key) {
            Self::close_warm_entry(app, warm_entry);
            closed = true;
          }
        }
        if closed {
          Self::apply_desktop_layout_locked(app, &locked);
        }
        closed
      };
      #[cfg(not(desktop))]
      let closed_desktop_view = false;

      let dot_profile_dirs: Vec<PathBuf> = removed_keys
        .iter()
        .filter(|k| k.provider_id.is_dot())
        .map(|k| locked.app_data_dir.join("profiles").join(&k.uuid))
        .collect();
      let all_profile_dirs: Vec<PathBuf> = removed_keys
        .iter()
        .map(|k| locked.app_data_dir.join("profiles").join(&k.uuid))
        .collect();
      (
        removed_keys,
        any_via_relay,
        closed_desktop_view,
        dot_profile_dirs,
        all_profile_dirs,
      )
    };

    for pdir in &all_profile_dirs {
      Self::clear_deferred_windows_cookies(pdir);
    }
    for pdir in &dot_profile_dirs {
      crate::protocol_dot::clear_oauth_credentials(pdir);
    }

    if closed_desktop_view {
      tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    }

    let mut deleted_keys = HashSet::new();
    for key in &removed_keys {
      if self.delete_profile_for_key(app, &key.uuid).await.is_ok() {
        deleted_keys.insert(key.clone());
      }
    }
    if !deleted_keys.is_empty() {
      let mut locked = self.inner.lock().await;
      locked.store.pending_cleanup.retain(|k| !deleted_keys.contains(k));
      locked.persist_or_notify(MessageWrites::Unchanged);
    }

    if any_via_relay {
      let _ = self.sync_singbox_runtime(app).await;
    }
    crate::observability::log_account_audit(
      "batch",
      removed_keys
        .first()
        .map(|k| k.uuid.as_str())
        .unwrap_or("batch"),
      "batch_remove",
      "ok",
      &format!("count={}", removed_keys.len()),
    );
    Ok(self.get_snapshot().await)
  }

  pub async fn remove_account(
    &self,
    app: &AppHandle,
    raw_provider: &str,
    raw_uuid: &str,
  ) -> Result<ManagerSnapshot, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    let key = AccountKey {
      provider_id: provider_id.clone(),
      uuid: uuid.clone(),
    };
    self.invalidate_sync_cookie_cache(&key);
    if provider_id.is_cue() {
      self.stop_cue_realtime_listener(&uuid);
      self.clear_pending_cue_login(&uuid);
    }
    if provider_id.is_hark() {
      self.clear_pending_hark_login(&uuid);
    }
    if provider_id.is_dot() {
      self.cancel_pending_dot_oauth_for_uuid(&uuid);
      self.cancel_dot_watchers_for_account(&uuid);
    }
    self.invalidate_windows_protocol_cookie_cache(&key);
    Self::clear_translate_thread_cache_for_account(&provider_id, &uuid);
    crate::proxy_failover::remove_account(&uuid);

    let (closed_desktop_view, removed_via_relay, profile_dir_for_dot) = {
      let mut locked = self.inner.lock().await;
      if !locked.conflicts.is_empty() {
        return Err("存在 UUID 归属冲突，请先完成归属裁决".to_string());
      }
      let idx = locked
        .store
        .accounts
        .iter()
        .position(|a| a.provider_id == provider_id && a.uuid == uuid)
        .ok_or_else(|| "账号归属核对失败，未找到该账号".to_string())?;

      let previous = locked.store.clone();
      let removed_via_relay = locked.store.accounts.remove(idx).proxy_via_relay;
      locked.store.cue_direct_chats.retain(|chat| {
        chat.account_uuid != uuid || chat.provider_id.as_ref().unwrap_or(&ProviderId::cue()) != &provider_id
      });
      for group in &mut locked.store.group_chats {
        group
          .members
          .retain(|m| base_account_key(m) != key);
        group
          .member_roles
          .retain(|mr| base_account_key(&mr.member) != key);
        group
          .thread_bindings
          .retain(|tb| base_account_key(&tb.member) != key);
        if group.commander.as_ref().is_some_and(|c| base_account_key(c) == key) {
          group.commander = group.members.first().cloned();
        }
      }
      if locked.store.last_committed.as_ref() == Some(&key) {
        locked.store.last_committed = None;
      }
      if !locked.store.pending_cleanup.contains(&key) {
        locked.store.pending_cleanup.push(key.clone());
      }
      if let Err(error) = locked.persist_metadata() {
        locked.store = previous;
        return Err(error);
      }
      drop(previous);
      self.mark_store_dirty();
      #[cfg(desktop)]
      locked
        .group_context_synced
        .retain(|(_, k), _| base_account_key(k) != key);
      locked
        .group_member_context_ids
        .retain(|(_, k), _| base_account_key(k) != key);
      if locked.last_active_per_provider.get(&provider_id) == Some(&key) {
        locked.last_active_per_provider.remove(&provider_id);
      }
      locked.account_page_errors.remove(&key);
      locked.cookie_identity_hints.remove(&key);
      if locked.cue_browser_waiting_uuid.as_deref() == Some(uuid.as_str()) {
        locked.cue_browser_waiting_uuid = None;
      }
      if locked.hark_browser_waiting_uuid.as_deref() == Some(uuid.as_str()) {
        locked.hark_browser_waiting_uuid = None;
      }
      if locked.dot_browser_waiting_uuid.as_deref() == Some(uuid.as_str()) {
        locked.dot_browser_waiting_uuid = None;
        locked.dot_oauth_authorize_url = None;
      }
      if provider_id.is_gemini() && locked.gemini_browser_waiting_uuid.as_deref() == Some(uuid.as_str()) {
        self.cancel_pending_gemini_browser_login_for_uuid(&uuid);
        locked.gemini_browser_waiting_uuid = None;
      }
      let active_matches = locked
        .active_slot
        .as_ref()
        .map(|s| s.account_key == key)
        .unwrap_or(false);
      if active_matches {
        let next_seq = self.current_seq.fetch_add(1, Ordering::SeqCst) + 1;
        self.hide_foreground_slot(app, next_seq, &mut locked).await;
      }

      #[cfg(desktop)]
      {
        locked.prewarm_failed.remove(&key);
        locked.cookie_checked_at.remove(&key);
        let closed = if let Some(warm_entry) = locked.warm_pool.remove(&key) {
          Self::close_warm_entry(app, warm_entry);
          Self::apply_desktop_layout_locked(app, &locked);
          true
        } else {
          false
        };
        let pdir = locked.app_data_dir.join("profiles").join(&uuid);
        (closed, removed_via_relay, pdir)
      }
      #[cfg(not(desktop))]
      {
        let pdir = locked.app_data_dir.join("profiles").join(&uuid);
        (false, removed_via_relay, pdir)
      }
    };

    Self::clear_deferred_windows_cookies(&profile_dir_for_dot);
    if provider_id.is_dot() {
      crate::protocol_dot::clear_oauth_credentials(&profile_dir_for_dot);
    }

    if closed_desktop_view {
      tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    }

    if self.delete_profile_for_key(app, &uuid).await.is_ok() {
      let mut locked = self.inner.lock().await;
      locked.store.pending_cleanup.retain(|k| k != &key);
      locked.persist_or_notify(MessageWrites::Unchanged);
    }

    if removed_via_relay {
      let _ = self.sync_singbox_runtime(app).await;
    }
    Ok(self.get_snapshot().await)
  }

  pub async fn reorder_accounts(
    &self,
    raw_provider: &str,
    ordered_uuids: Vec<String>,
  ) -> Result<ManagerSnapshot, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let mut locked = self.inner.lock().await;
    if !locked.conflicts.is_empty() {
      return Err("存在 UUID 归属冲突，请先处理冲突后再调整顺序".to_string());
    }

    let slot_indices: Vec<usize> = locked
      .store
      .accounts
      .iter()
      .enumerate()
      .filter_map(|(idx, acc)| (acc.provider_id == provider_id).then_some(idx))
      .collect();

    if ordered_uuids.len() != slot_indices.len() {
      return Err("账号数量变化，请刷新后重试".to_string());
    }

    let existing_by_uuid: HashMap<String, usize> = slot_indices
      .iter()
      .map(|&idx| (locked.store.accounts[idx].uuid.clone(), idx))
      .collect();

    let mut seen = HashSet::with_capacity(ordered_uuids.len());
    let mut reordered = Vec::with_capacity(ordered_uuids.len());
    for raw_uuid in ordered_uuids {
      let uuid = normalize_uuid(&raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
      if !seen.insert(uuid.clone()) {
        return Err("存在重复的账号排序项".to_string());
      }
      let &src_idx = existing_by_uuid
        .get(&uuid)
        .ok_or_else(|| "账号列表已变更，请刷新后重试".to_string())?;
      reordered.push(locked.store.accounts[src_idx].clone());
    }

    let unchanged = slot_indices
      .iter()
      .zip(reordered.iter())
      .all(|(&idx, record)| locked.store.accounts[idx].uuid == record.uuid);
    if unchanged {
      return Ok(Self::snapshot_from_locked(&locked));
    }

    let previous = locked.store.accounts.clone();
    for (slot_idx, record) in slot_indices.into_iter().zip(reordered.into_iter()) {
      locked.store.accounts[slot_idx] = record;
    }
    if let Err(err) = locked.persist_metadata() {
      locked.store.accounts = previous;
      return Err(err);
    }
    self.mark_store_dirty();

    Ok(Self::snapshot_from_locked(&locked))
  }

  pub async fn reorder_providers(
    &self,
    ordered_provider_ids: Vec<String>,
  ) -> Result<ManagerSnapshot, String> {
    if ordered_provider_ids.is_empty() {
      return Err("服务排序列表不能为空".to_string());
    }
    let valid_ids: Vec<String> = all_provider_infos()
      .into_iter()
      .map(|p| p.id.as_str().to_string())
      .collect();
    let valid_set: HashSet<&str> = valid_ids.iter().map(String::as_str).collect();
    let mut seen = HashSet::with_capacity(ordered_provider_ids.len());
    let mut next_order = Vec::with_capacity(valid_ids.len());
    for raw_id in ordered_provider_ids {
      let id = raw_id.trim().to_ascii_lowercase();
      if id.is_empty() || !valid_set.contains(id.as_str()) {
        return Err("无效的服务标识".to_string());
      }
      if !seen.insert(id.clone()) {
        return Err("存在重复的服务排序项".to_string());
      }
      next_order.push(id);
    }

    let mut locked = self.inner.lock().await;
    for existing in &locked.store.settings.provider_order {
      if valid_set.contains(existing.as_str()) && seen.insert(existing.clone()) {
        next_order.push(existing.clone());
      }
    }
    for id in valid_ids {
      if seen.insert(id.clone()) {
        next_order.push(id);
      }
    }

    if locked.store.settings.provider_order == next_order {
      return Ok(Self::snapshot_from_locked(&locked));
    }
    let previous = std::mem::replace(&mut locked.store.settings.provider_order, next_order);
    if let Err(err) = locked.persist_metadata() {
      locked.store.settings.provider_order = previous;
      return Err(err);
    }
    self.mark_store_dirty();
    Ok(Self::snapshot_from_locked(&locked))
  }

  pub async fn reorder_group_chats(
    &self,
    ordered_group_ids: Vec<String>,
  ) -> Result<ManagerSnapshot, String> {
    let mut locked = self.inner.lock().await;
    let total = locked.store.group_chats.len();
    if ordered_group_ids.len() != total {
      return Err("群聊数量已变化，请刷新后重试".to_string());
    }
    let idx_by_id: HashMap<String, usize> = locked
      .store
      .group_chats
      .iter()
      .enumerate()
      .map(|(idx, g)| (g.id.clone(), idx))
      .collect();
    let mut seen = HashSet::with_capacity(total);
    let mut reordered = Vec::with_capacity(total);
    for raw_id in ordered_group_ids {
      let id = raw_id.trim().to_string();
      if id.is_empty() || !seen.insert(id.clone()) {
        return Err("存在无效或重复的群聊排序项".to_string());
      }
      let &src_idx = idx_by_id
        .get(&id)
        .ok_or_else(|| "群聊列表已变更，请刷新后重试".to_string())?;
      reordered.push(locked.store.group_chats[src_idx].clone());
    }

    let unchanged = locked
      .store
      .group_chats
      .iter()
      .zip(reordered.iter())
      .all(|(cur, next)| cur.id == next.id);
    if unchanged {
      return Ok(Self::snapshot_from_locked(&locked));
    }

    let previous = std::mem::replace(&mut locked.store.group_chats, reordered);
    if let Err(err) = locked.persist_metadata() {
      locked.store.group_chats = previous;
      return Err(err);
    }
    self.mark_store_dirty();
    Ok(Self::snapshot_from_locked(&locked))
  }

  pub async fn batch_set_account_group(
    &self,
    account_keys: &[AccountKey],
    raw_group_name: Option<&str>,
  ) -> Result<ManagerSnapshot, String> {
    if account_keys.is_empty() {
      return Err("请至少选择一个账号".to_string());
    }
    let next_group = raw_group_name.and_then(crate::storage::normalize_account_group_name);
    let key_set: HashSet<(ProviderId, String)> = account_keys
      .iter()
      .filter_map(|k| normalize_uuid(&k.uuid).map(|u| (k.provider_id.clone(), u)))
      .collect();
    if key_set.is_empty() {
      return Err("未找到有效账号".to_string());
    }
    let mut locked = self.inner.lock().await;
    if !locked.conflicts.is_empty() {
      return Err("请先处理 UUID 归属冲突后再调整分组".to_string());
    }
    let previous = locked.store.accounts.clone();
    let mut changed = false;
    let mut matched = 0usize;
    for acc in &mut locked.store.accounts {
      if key_set.contains(&(acc.provider_id.clone(), acc.uuid.clone())) {
        matched += 1;
        if acc.group_name != next_group {
          acc.group_name = next_group.clone();
          changed = true;
        }
      }
    }
    if matched == 0 {
      return Err("未找到匹配的账号记录".to_string());
    }
    if !changed {
      return Ok(Self::snapshot_from_locked(&locked));
    }
    if let Err(err) = locked.persist_metadata() {
      locked.store.accounts = previous;
      return Err(err);
    }
    self.mark_store_dirty();
    Ok(Self::snapshot_from_locked(&locked))
  }

  pub async fn rename_account_group(
    &self,
    old_name: &str,
    new_name: Option<&str>,
    raw_provider: Option<&str>,
  ) -> Result<ManagerSnapshot, String> {
    let target_old = crate::storage::normalize_account_group_name(old_name)
      .ok_or_else(|| "原分组名称不能为空".to_string())?;
    let next_group = new_name.and_then(crate::storage::normalize_account_group_name);
    let provider_filter = match raw_provider.map(str::trim).filter(|s| !s.is_empty()) {
      Some(raw) => Some(ProviderId::parse(raw).ok_or_else(|| "无效的服务标识".to_string())?),
      None => None,
    };
    let mut locked = self.inner.lock().await;
    if !locked.conflicts.is_empty() {
      return Err("请先处理 UUID 归属冲突后再管理分组".to_string());
    }
    let previous = locked.store.accounts.clone();
    let prev_switch_group = locked.store.settings.muse_video_switch_group.clone();
    let prev_switch_scope = locked.store.settings.muse_video_switch_scope.clone();
    let mut changed = false;
    let mut matched = 0usize;
    for acc in &mut locked.store.accounts {
      if let Some(ref pid) = provider_filter {
        if &acc.provider_id != pid {
          continue;
        }
      }
      if acc.group_name.as_deref() == Some(target_old.as_str()) {
        matched += 1;
        if acc.group_name != next_group {
          acc.group_name = next_group.clone();
          changed = true;
        }
      }
    }
    if matched == 0 {
      return Err("未找到匹配的分组".to_string());
    }
    let old_matches_setting = locked
      .store
      .settings
      .muse_video_switch_group
      .as_deref()
      .and_then(crate::storage::normalize_account_group_name)
      .as_deref()
      == Some(target_old.as_str());
    if old_matches_setting {
      locked.store.settings.muse_video_switch_group = next_group.clone();
      if next_group.is_none() && locked.store.settings.muse_video_switch_scope == "specific_group" {
        locked.store.settings.muse_video_switch_scope = "same_group".to_string();
      }
      changed = true;
    }
    if !changed {
      return Ok(Self::snapshot_from_locked(&locked));
    }
    if let Err(err) = locked.persist_metadata() {
      locked.store.accounts = previous;
      locked.store.settings.muse_video_switch_group = prev_switch_group;
      locked.store.settings.muse_video_switch_scope = prev_switch_scope;
      return Err(err);
    }
    self.mark_store_dirty();
    Ok(Self::snapshot_from_locked(&locked))
  }

  pub async fn mark_muse_video_quota_cooldown(&self, app: &AppHandle, uuid: &str) -> u64 {
    let target_uuid = normalize_uuid(uuid).unwrap_or_else(|| uuid.trim().to_ascii_lowercase());
    let now = now_ms();
    let (until_ms, snap_opt) = {
      let mut locked = self.inner.lock().await;
      let hours = locked.store.settings.muse_video_cooldown_hours.clamp(1, 168) as u64;
      let until = now.saturating_add(hours * 3_600_000);
      let mut changed = false;
      for acc in &mut locked.store.accounts {
        if acc.provider_id.is_muse() && acc.uuid == target_uuid {
          if acc.video_quota_cooldown_until_ms.unwrap_or(0) < until {
            acc.video_quota_cooldown_until_ms = Some(until);
            changed = true;
          }
          break;
        }
      }
      if changed {
        let _ = locked.persist_metadata();
        self.mark_store_dirty();
        (until, Some(Self::snapshot_from_locked(&locked)))
      } else {
        (until, None)
      }
    };
    if let Some(snap) = snap_opt {
      self.emit_snapshot(app, &snap);
    }
    until_ms
  }

  pub async fn clear_account_video_cooldown(
    &self,
    app: &AppHandle,
    provider_id: &ProviderId,
    uuid: &str,
  ) -> Result<ManagerSnapshot, String> {
    let target_uuid = normalize_uuid(uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    let now = now_ms();
    let snap = {
      let mut locked = self.inner.lock().await;
      let Some(acc) = locked
        .store
        .accounts
        .iter_mut()
        .find(|a| &a.provider_id == provider_id && a.uuid == target_uuid)
      else {
        return Err("未找到对应账号".to_string());
      };
      let prev_cleared = acc.video_quota_cooldown_cleared_at_ms.unwrap_or(0);
      let next_cleared = now.max(prev_cleared.saturating_add(1));
      acc.video_quota_cooldown_until_ms = None;
      acc.video_quota_cooldown_cleared_at_ms = Some(next_cleared);
      locked.persist_metadata()?;
      self.mark_store_dirty();
      Self::snapshot_from_locked(&locked)
    };
    self.emit_snapshot(app, &snap);
    Ok(snap)
  }

  pub async fn mark_muse_video_delivery_succeeded(&self, app: &AppHandle, uuid: &str) {
    let target_uuid = normalize_uuid(uuid).unwrap_or_else(|| uuid.trim().to_ascii_lowercase());
    let now = now_ms();
    let snap_opt = {
      let mut locked = self.inner.lock().await;
      let mut changed = false;
      for acc in &mut locked.store.accounts {
        if acc.provider_id.is_muse() && acc.uuid == target_uuid {
          if acc.video_quota_cooldown_until_ms.is_some() {
            let prev_cleared = acc.video_quota_cooldown_cleared_at_ms.unwrap_or(0);
            let next_cleared = now.max(prev_cleared.saturating_add(1));
            acc.video_quota_cooldown_until_ms = None;
            acc.video_quota_cooldown_cleared_at_ms = Some(next_cleared);
            changed = true;
          }
          break;
        }
      }
      if changed {
        let _ = locked.persist_metadata();
        self.mark_store_dirty();
        Some(Self::snapshot_from_locked(&locked))
      } else {
        None
      }
    };
    if let Some(snap) = snap_opt {
      self.emit_snapshot(app, &snap);
    }
  }

  pub async fn get_account_video_cooldown_until_ms(
    &self,
    provider_id: &str,
    uuid: &str,
  ) -> Option<u64> {
    let target_uuid = normalize_uuid(uuid).unwrap_or_else(|| uuid.trim().to_ascii_lowercase());
    let now = now_ms();
    let locked = self.inner.lock().await;
    locked
      .store
      .accounts
      .iter()
      .find(|a| a.provider_id.as_str().eq_ignore_ascii_case(provider_id) && a.uuid == target_uuid)
      .and_then(|a| a.video_quota_cooldown_until_ms)
      .filter(|&u| u > now)
  }

  pub async fn is_account_video_cooled(&self, provider_id: &ProviderId, uuid: &str) -> bool {
    let Some(target_uuid) = normalize_uuid(uuid) else {
      return false;
    };
    let now = now_ms();
    let locked = self.inner.lock().await;
    locked
      .store
      .accounts
      .iter()
      .find(|a| &a.provider_id == provider_id && a.uuid == target_uuid)
      .and_then(|a| a.video_quota_cooldown_until_ms)
      .is_some_and(|until| until > now)
  }

  pub async fn muse_video_switch_config(&self) -> (bool, u8) {
    let locked = self.inner.lock().await;
    (
      locked.store.settings.muse_video_auto_switch_enabled,
      locked.store.settings.muse_video_max_switches.clamp(1, 10),
    )
  }

  pub async fn pick_next_muse_video_fallback(
    &self,
    origin_uuid: &str,
    excluded_uuids: &HashSet<String>,
    require_setting_enabled: bool,
  ) -> Option<(AccountKey, String)> {
    let norm_origin = normalize_uuid(origin_uuid).unwrap_or_else(|| origin_uuid.trim().to_ascii_lowercase());
    let now = now_ms();
    let locked = self.inner.lock().await;
    let s = &locked.store.settings;
    if require_setting_enabled && !s.muse_video_auto_switch_enabled {
      return None;
    }
    let origin_group = locked
      .store
      .accounts
      .iter()
      .find(|a| a.provider_id.is_muse() && a.uuid == norm_origin)
      .and_then(|a| a.group_name.as_deref())
      .and_then(crate::storage::normalize_account_group_name);
    let specific_group = s
      .muse_video_switch_group
      .as_deref()
      .and_then(crate::storage::normalize_account_group_name);
    let scope = s.muse_video_switch_scope.trim();

    let mut candidates: Vec<&AccountRecord> = locked
      .store
      .accounts
      .iter()
      .filter(|acc| {
        if !acc.provider_id.is_muse()
          || acc.auth_state != AuthState::Authenticated
          || excluded_uuids.contains(&acc.uuid)
        {
          return false;
        }
        if acc.video_quota_cooldown_until_ms.is_some_and(|u| u > now) {
          return false;
        }
        let acc_group = acc
          .group_name
          .as_deref()
          .and_then(crate::storage::normalize_account_group_name);
        match scope {
          "all" => true,
          "specific_group" => {
            if let Some(ref target) = specific_group {
              acc_group.as_deref() == Some(target.as_str())
            } else {
              acc_group == origin_group
            }
          }
          _ => acc_group == origin_group,
        }
      })
      .collect();

    candidates.sort_by(|a, b| {
      b.quota_percent
        .unwrap_or(50)
        .cmp(&a.quota_percent.unwrap_or(50))
        .then_with(|| a.created_at_ms.cmp(&b.created_at_ms))
    });
    candidates.first().map(|acc| {
      (
        AccountKey {
          provider_id: acc.provider_id.clone(),
          uuid: acc.uuid.clone(),
        },
        acc.alias.clone(),
      )
    })
  }
}
