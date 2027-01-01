use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::storage::{
  AppSettings, DEFAULT_POOL_FAILOVER_COOLDOWN_MINS, DEFAULT_POOL_FAILOVER_THRESHOLD,
  normalize_pool_failover_cooldown_mins, normalize_pool_failover_recovery_mode,
  normalize_pool_failover_threshold,
};

pub const DEFAULT_FAILURE_DEBOUNCE_MS: u64 = 1_500;
const SLOW_LATENCY_TIER_1_MS: u64 = 1_500;
const SLOW_LATENCY_TIER_2_MS: u64 = 3_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryMode {
  ReturnToPreferred,
  StickyOnTakeover,
}

impl RecoveryMode {
  pub fn parse(raw: &str) -> Self {
    match normalize_pool_failover_recovery_mode(raw).as_str() {
      "sticky_on_takeover" => Self::StickyOnTakeover,
      _ => Self::ReturnToPreferred,
    }
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolFailoverPolicy {
  pub enabled: bool,
  pub fail_threshold: u8,
  pub cooldown_secs: u64,
  pub failure_debounce_ms: u64,
  pub recovery_mode: RecoveryMode,
}

impl Default for PoolFailoverPolicy {
  fn default() -> Self {
    Self {
      enabled: true,
      fail_threshold: DEFAULT_POOL_FAILOVER_THRESHOLD,
      cooldown_secs: u64::from(DEFAULT_POOL_FAILOVER_COOLDOWN_MINS) * 60,
      failure_debounce_ms: DEFAULT_FAILURE_DEBOUNCE_MS,
      recovery_mode: RecoveryMode::ReturnToPreferred,
    }
  }
}

impl PoolFailoverPolicy {
  pub fn from_settings(settings: &AppSettings) -> Self {
    let threshold = normalize_pool_failover_threshold(settings.pool_failover_threshold);
    let cooldown_mins = normalize_pool_failover_cooldown_mins(settings.pool_failover_cooldown_mins);
    Self {
      enabled: settings.pool_auto_failover_enabled,
      fail_threshold: threshold,
      cooldown_secs: u64::from(cooldown_mins) * 60,
      failure_debounce_ms: DEFAULT_FAILURE_DEBOUNCE_MS,
      recovery_mode: RecoveryMode::parse(&settings.pool_failover_recovery_mode),
    }
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolNodeRef {
  pub node_id: String,
  pub node_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedRoute {
  pub node_id: String,
  pub node_index: usize,
  pub failover_active: bool,
  pub route_changed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailureOutcome {
  pub newly_degraded: bool,
  pub failover_target: Option<ResolvedRoute>,
}

/// Strictly sanitized read-only runtime failover status for UI / MCP display.
/// Never contains proxy URLs, credentials, subscription URLs, or raw public IPs.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountFailoverRuntimeState {
  pub pool_id: String,
  pub account_uuid: String,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub preferred_node_id: Option<String>,
  pub active_node_id: String,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub active_node_name: Option<String>,
  pub failover_active: bool,
  pub degraded_node_count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PoolFailoverSummary {
  pub degraded_node_count: usize,
  pub active_failover_accounts: usize,
}

#[derive(Debug, Clone, Default)]
struct NodeHealth {
  consecutive_failures: u8,
  last_failure_at: Option<Instant>,
  cooldown_until: Option<Instant>,
  last_rtt_ms: Option<u64>,
}

impl NodeHealth {
  fn is_cooling(&self, now: Instant) -> bool {
    self.cooldown_until.is_some_and(|until| now < until)
  }

  fn latency_tier(&self) -> u8 {
    match self.last_rtt_ms {
      None => 0,
      Some(ms) if ms < SLOW_LATENCY_TIER_1_MS => 0,
      Some(ms) if ms < SLOW_LATENCY_TIER_2_MS => 1,
      Some(_) => 2,
    }
  }
}

#[derive(Debug, Clone, Default)]
struct AccountLease {
  preferred_node_id: Option<String>,
  baseline_node_id: Option<String>,
  takeover_node_id: Option<String>,
  last_served_node_id: Option<String>,
}

#[derive(Debug, Clone, Default)]
struct PoolRuntimeState {
  node_names: HashMap<String, String>,
  health: HashMap<String, NodeHealth>,
  accounts: HashMap<String, AccountLease>,
}

impl PoolRuntimeState {
  fn expire_cooldowns(&mut self, now: Instant, recovery_mode: RecoveryMode) {
    let mut recovered_ids = Vec::new();
    for (node_id, health) in &mut self.health {
      if let Some(until) = health.cooldown_until {
        if now >= until {
          health.cooldown_until = None;
          health.consecutive_failures = 0;
          health.last_failure_at = None;
          recovered_ids.push(node_id.clone());
        }
      }
    }
    if recovery_mode == RecoveryMode::ReturnToPreferred && !recovered_ids.is_empty() {
      let recovered_set: HashSet<&str> = recovered_ids.iter().map(String::as_str).collect();
      for lease in self.accounts.values_mut() {
        let baseline = lease
          .preferred_node_id
          .as_deref()
          .or(lease.baseline_node_id.as_deref());
        if baseline.is_some_and(|b| recovered_set.contains(b)) {
          lease.takeover_node_id = None;
        }
      }
    }
  }

  fn is_node_healthy(&self, node_id: &str, now: Instant) -> bool {
    self
      .health
      .get(node_id)
      .map(|h| !h.is_cooling(now))
      .unwrap_or(true)
  }

  fn degraded_count(&self, now: Instant) -> usize {
    self
      .health
      .values()
      .filter(|h| h.is_cooling(now))
      .count()
  }

  fn effective_loads(
    &self,
    available_ids: &HashSet<&str>,
    exclude_account: Option<&str>,
    now: Instant,
  ) -> HashMap<String, usize> {
    let mut loads: HashMap<String, usize> = HashMap::new();
    for (acc_uuid, lease) in &self.accounts {
      if exclude_account.is_some_and(|ex| ex == acc_uuid) {
        continue;
      }
      let active = lease
        .takeover_node_id
        .as_deref()
        .filter(|id| available_ids.contains(*id) && self.is_node_healthy(id, now))
        .or_else(|| {
          lease
            .preferred_node_id
            .as_deref()
            .filter(|id| available_ids.contains(*id) && self.is_node_healthy(id, now))
        })
        .or_else(|| {
          lease
            .baseline_node_id
            .as_deref()
            .filter(|id| available_ids.contains(*id) && self.is_node_healthy(id, now))
        });
      if let Some(node_id) = active {
        *loads.entry(node_id.to_string()).or_insert(0) += 1;
      }
    }
    loads
  }

  fn pick_least_loaded_node<'a>(
    &self,
    account_uuid: &str,
    candidates: &[&'a PoolNodeRef],
    available_ids: &HashSet<&str>,
    now: Instant,
  ) -> Option<&'a PoolNodeRef> {
    let loads = self.effective_loads(available_ids, Some(account_uuid), now);
    candidates
      .iter()
      .copied()
      .min_by_key(|node| {
        let load = loads.get(&node.node_id).copied().unwrap_or(0);
        let tier = self
          .health
          .get(&node.node_id)
          .map(NodeHealth::latency_tier)
          .unwrap_or(0);
        let tie = hrw_hash(account_uuid, &node.node_id);
        (load, tier, tie)
      })
  }
}

fn hrw_hash(account_uuid: &str, node_id: &str) -> u64 {
  let mut hash: u64 = 14695981039346656037;
  for b in account_uuid.as_bytes() {
    hash ^= *b as u64;
    hash = hash.wrapping_mul(1099511628211);
  }
  hash ^= 0xff;
  hash = hash.wrapping_mul(1099511628211);
  for b in node_id.as_bytes() {
    hash ^= *b as u64;
    hash = hash.wrapping_mul(1099511628211);
  }
  hash
}

fn clean_opt(raw: Option<&str>) -> Option<String> {
  raw
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(ToString::to_string)
}

fn short_node_hash(raw: &str) -> String {
  let h = hrw_hash("node", raw);
  format!("{:08x}", (h & 0xffff_ffff) as u32)
}

/// Strictly redacts node IDs before exposing them to UI/MCP snapshots so raw manual
/// proxy URLs (which may contain credentials or IPs) can never leak.
pub fn sanitize_node_id_for_display(node_id: &str) -> String {
  let trimmed = node_id.trim();
  if trimmed.starts_with("manual:") || trimmed.contains("://") || trimmed.contains('@') {
    format!("manual:{}", short_node_hash(trimmed))
  } else {
    trimmed.chars().take(64).collect()
  }
}

/// Strictly redacts node display labels so raw proxy URLs / credentials / raw IPs never leak.
pub fn sanitize_node_display_name(raw_name: &str) -> String {
  let trimmed = raw_name.trim();
  if trimmed.is_empty() {
    return "代理节点".to_string();
  }
  let low = trimmed.to_ascii_lowercase();
  if low.contains("://") || low.starts_with("manual:") {
    if low.contains("socks5") || low.contains("socks://") {
      return "SOCKS5 手动节点".to_string();
    }
    if low.contains("http://") || low.contains("https://") {
      return "HTTP 手动节点".to_string();
    }
    return "手动代理节点".to_string();
  }
  if trimmed.contains('@') && trimmed.contains(':') {
    return "手动代理节点".to_string();
  }
  trimmed.chars().take(80).collect()
}

#[derive(Debug, Default)]
pub struct PoolFailoverCoordinator {
  policy: PoolFailoverPolicy,
  pools: HashMap<String, PoolRuntimeState>,
}

impl PoolFailoverCoordinator {
  pub fn new(policy: PoolFailoverPolicy) -> Self {
    Self {
      policy,
      pools: HashMap::new(),
    }
  }

  pub fn policy(&self) -> PoolFailoverPolicy {
    self.policy
  }

  pub fn set_policy(&mut self, next: PoolFailoverPolicy) {
    let disabling = self.policy.enabled && !next.enabled;
    self.policy = next;
    if disabling {
      for pool in self.pools.values_mut() {
        for lease in pool.accounts.values_mut() {
          lease.takeover_node_id = None;
        }
      }
    }
  }

  pub fn sync_pool_account_bindings(
    &mut self,
    pool_id: &str,
    bindings: &[(String, Option<String>)],
    available_nodes: &[PoolNodeRef],
    now: Instant,
  ) {
    let pool = self.pools.entry(pool_id.to_string()).or_default();
    pool.expire_cooldowns(now, self.policy.recovery_mode);
    for node in available_nodes {
      if pool.node_names.get(&node.node_id).map(String::as_str) != Some(node.node_name.as_str()) {
        pool
          .node_names
          .insert(node.node_id.clone(), node.node_name.clone());
      }
    }
    let available_ids: HashSet<&str> = available_nodes
      .iter()
      .map(|n| n.node_id.as_str())
      .collect();
    let keep_accounts: HashSet<&str> = bindings.iter().map(|(u, _)| u.as_str()).collect();
    pool
      .accounts
      .retain(|acc_uuid, _| keep_accounts.contains(acc_uuid.as_str()));

    // First register all explicitly pinned preferred nodes so unpinned baseline allocation
    // immediately respects pinned loads.
    for (acc_uuid, raw_pref) in bindings {
      let pref = clean_opt(raw_pref.as_deref());
      let lease = pool.accounts.entry(acc_uuid.clone()).or_default();
      if lease.preferred_node_id != pref {
        lease.preferred_node_id = pref.clone();
        if pref.is_some() {
          lease.baseline_node_id = pref.clone();
          lease.takeover_node_id = None;
        }
      } else if let Some(ref p) = pref {
        lease.baseline_node_id = Some(p.clone());
      }
      if !available_ids.is_empty() {
        if lease
          .takeover_node_id
          .as_deref()
          .is_some_and(|tk| !available_ids.contains(tk))
        {
          lease.takeover_node_id = None;
        }
      }
    }

    if !available_nodes.is_empty() {
      let all_refs: Vec<&PoolNodeRef> = available_nodes.iter().collect();
      for (acc_uuid, raw_pref) in bindings {
        if clean_opt(raw_pref.as_deref()).is_some() {
          continue;
        }
        let needs_baseline = pool
          .accounts
          .get(acc_uuid)
          .and_then(|l| l.baseline_node_id.as_deref())
          .is_none_or(|b| !available_ids.contains(b));
        if needs_baseline {
          if let Some(chosen) =
            pool.pick_least_loaded_node(acc_uuid, &all_refs, &available_ids, now)
          {
            let chosen_id = chosen.node_id.clone();
            if let Some(lease) = pool.accounts.get_mut(acc_uuid) {
              lease.baseline_node_id = Some(chosen_id);
            }
          }
        }
      }
    }
  }

  pub fn resolve_active_node(
    &mut self,
    pool_id: &str,
    account_uuid: &str,
    preferred_node_id: Option<&str>,
    available_nodes: &[PoolNodeRef],
    now: Instant,
  ) -> Option<ResolvedRoute> {
    if available_nodes.is_empty() {
      return None;
    }
    let policy = self.policy;
    let pool = self.pools.entry(pool_id.to_string()).or_default();
    pool.expire_cooldowns(now, policy.recovery_mode);
    for node in available_nodes {
      if pool.node_names.get(&node.node_id).map(String::as_str) != Some(node.node_name.as_str()) {
        pool
          .node_names
          .insert(node.node_id.clone(), node.node_name.clone());
      }
    }
    let available_ids: HashSet<&str> = available_nodes
      .iter()
      .map(|n| n.node_id.as_str())
      .collect();
    let pref = clean_opt(preferred_node_id);

    // Ensure baseline exists and is aligned with preferred_node_id.
    {
      let lease = pool.accounts.entry(account_uuid.to_string()).or_default();
      if lease.preferred_node_id != pref {
        lease.preferred_node_id = pref.clone();
        if pref.is_some() {
          lease.baseline_node_id = pref.clone();
          lease.takeover_node_id = None;
        }
      }
      if lease
        .takeover_node_id
        .as_deref()
        .is_some_and(|tk| !available_ids.contains(tk))
      {
        lease.takeover_node_id = None;
      }
    }

    let baseline_id = if let Some(ref p) = pref {
      if available_ids.contains(p.as_str()) {
        if let Some(lease) = pool.accounts.get_mut(account_uuid) {
          lease.baseline_node_id = Some(p.clone());
        }
        p.clone()
      } else {
        if !policy.enabled {
          return None;
        }
        let healthy_refs: Vec<&PoolNodeRef> = available_nodes
          .iter()
          .filter(|n| pool.is_node_healthy(&n.node_id, now))
          .collect();
        let search_refs: Vec<&PoolNodeRef> = if healthy_refs.is_empty() {
          available_nodes.iter().collect()
        } else {
          healthy_refs
        };
        let chosen = pool
          .pick_least_loaded_node(account_uuid, &search_refs, &available_ids, now)?
          .node_id
          .clone();
        if let Some(lease) = pool.accounts.get_mut(account_uuid) {
          lease.baseline_node_id = Some(chosen.clone());
        }
        chosen
      }
    } else {
      let existing_valid = pool
        .accounts
        .get(account_uuid)
        .and_then(|l| l.baseline_node_id.clone())
        .filter(|id| available_ids.contains(id.as_str()));
      if let Some(b) = existing_valid {
        b
      } else {
        let all_refs: Vec<&PoolNodeRef> = available_nodes.iter().collect();
        let chosen = pool
          .pick_least_loaded_node(account_uuid, &all_refs, &available_ids, now)?
          .node_id
          .clone();
        if let Some(lease) = pool.accounts.get_mut(account_uuid) {
          lease.baseline_node_id = Some(chosen.clone());
        }
        chosen
      }
    };

    // Strict upstream behavior when disabled or single-node pool (e.g. local single gateway).
    if !policy.enabled || available_nodes.len() <= 1 {
      let lease = pool.accounts.entry(account_uuid.to_string()).or_default();
      lease.takeover_node_id = None;
      let route_changed = lease
        .last_served_node_id
        .as_deref()
        .is_some_and(|prev| prev != baseline_id);
      lease.last_served_node_id = Some(baseline_id.clone());
      let idx = available_nodes
        .iter()
        .position(|n| n.node_id == baseline_id)?;
      return Some(ResolvedRoute {
        node_id: baseline_id,
        node_index: idx,
        failover_active: false,
        route_changed,
      });
    }

    let baseline_healthy = pool.is_node_healthy(&baseline_id, now);
    let existing_takeover = pool
      .accounts
      .get(account_uuid)
      .and_then(|l| l.takeover_node_id.clone())
      .filter(|tk| available_ids.contains(tk.as_str()) && pool.is_node_healthy(tk, now));

    let chosen_id = if baseline_healthy {
      if policy.recovery_mode == RecoveryMode::StickyOnTakeover {
        if let Some(tk) = existing_takeover {
          tk
        } else {
          if let Some(lease) = pool.accounts.get_mut(account_uuid) {
            lease.takeover_node_id = None;
          }
          baseline_id.clone()
        }
      } else {
        if let Some(lease) = pool.accounts.get_mut(account_uuid) {
          lease.takeover_node_id = None;
        }
        baseline_id.clone()
      }
    } else if let Some(tk) = existing_takeover {
      tk
    } else {
      let healthy_peers: Vec<&PoolNodeRef> = available_nodes
        .iter()
        .filter(|n| pool.is_node_healthy(&n.node_id, now))
        .collect();
      if healthy_peers.is_empty() {
        // Safety floor: all nodes degraded — remain fail-closed on baseline without thrashing.
        if let Some(lease) = pool.accounts.get_mut(account_uuid) {
          lease.takeover_node_id = None;
        }
        baseline_id.clone()
      } else {
        let best_id = pool
          .pick_least_loaded_node(account_uuid, &healthy_peers, &available_ids, now)?
          .node_id
          .clone();
        if let Some(lease) = pool.accounts.get_mut(account_uuid) {
          lease.takeover_node_id = if best_id != baseline_id {
            Some(best_id.clone())
          } else {
            None
          };
        }
        best_id
      }
    };

    let idx = available_nodes
      .iter()
      .position(|n| n.node_id == chosen_id)?;
    let failover_active = chosen_id != baseline_id
      || pref.as_deref().is_some_and(|p| p != chosen_id.as_str());
    let lease = pool.accounts.entry(account_uuid.to_string()).or_default();
    let route_changed = lease
      .last_served_node_id
      .as_deref()
      .is_some_and(|prev| prev != chosen_id);
    lease.last_served_node_id = Some(chosen_id.clone());

    Some(ResolvedRoute {
      node_id: chosen_id,
      node_index: idx,
      failover_active,
      route_changed,
    })
  }

  pub fn record_success(&mut self, pool_id: &str, node_id: &str, rtt_ms: u64) {
    let pool = self.pools.entry(pool_id.to_string()).or_default();
    let health = pool.health.entry(node_id.to_string()).or_default();
    health.consecutive_failures = 0;
    health.last_failure_at = None;
    health.cooldown_until = None;
    health.last_rtt_ms = Some(match health.last_rtt_ms {
      Some(prev) => (prev.saturating_mul(3).saturating_add(rtt_ms)) / 4,
      None => rtt_ms,
    });
  }

  pub fn record_failure_and_maybe_failover(
    &mut self,
    pool_id: &str,
    account_uuid: &str,
    failed_node_id: &str,
    preferred_node_id: Option<&str>,
    available_nodes: &[PoolNodeRef],
    now: Instant,
  ) -> FailureOutcome {
    let policy = self.policy;
    if !policy.enabled || available_nodes.len() <= 1 {
      return FailureOutcome {
        newly_degraded: false,
        failover_target: None,
      };
    }

    let (already_cooling, newly_degraded, has_healthy_peer) = {
      let pool = self.pools.entry(pool_id.to_string()).or_default();
      pool.expire_cooldowns(now, policy.recovery_mode);
      let debounce = Duration::from_millis(policy.failure_debounce_ms);
      let health = pool.health.entry(failed_node_id.to_string()).or_default();
      let was_cooling = health.is_cooling(now);
      let mut tripped = false;

      if !was_cooling {
        let within_debounce = policy.failure_debounce_ms > 0
          && health
            .last_failure_at
            .is_some_and(|prev| now.saturating_duration_since(prev) < debounce);
        if !within_debounce {
          health.last_failure_at = Some(now);
          health.consecutive_failures = health.consecutive_failures.saturating_add(1);
          if health.consecutive_failures >= policy.fail_threshold {
            health.cooldown_until = Some(now + Duration::from_secs(policy.cooldown_secs));
            tripped = true;
          }
        }
      }

      if tripped || was_cooling {
        if let Some(lease) = pool.accounts.get_mut(account_uuid) {
          if lease.takeover_node_id.as_deref() == Some(failed_node_id) {
            lease.takeover_node_id = None;
          }
        }
      }

      let healthy_peers = available_nodes
        .iter()
        .filter(|n| n.node_id != failed_node_id && pool.is_node_healthy(&n.node_id, now))
        .count();
      (was_cooling, tripped, healthy_peers > 0)
    };

    if (newly_degraded || already_cooling) && has_healthy_peer {
      let next = self.resolve_active_node(
        pool_id,
        account_uuid,
        preferred_node_id,
        available_nodes,
        now,
      );
      let failover_target = next.filter(|r| r.node_id != failed_node_id);
      return FailureOutcome {
        newly_degraded,
        failover_target,
      };
    }

    FailureOutcome {
      newly_degraded,
      failover_target: None,
    }
  }

  pub fn reset_pool_cooldowns(&mut self, pool_id: Option<&str>) -> usize {
    let mut affected = 0usize;
    match pool_id {
      Some(pid) => {
        if let Some(pool) = self.pools.get_mut(pid) {
          affected += pool.health.len();
          pool.health.clear();
          for lease in pool.accounts.values_mut() {
            if lease.takeover_node_id.take().is_some() {
              affected += 1;
            }
          }
        }
      }
      None => {
        for pool in self.pools.values_mut() {
          affected += pool.health.len();
          pool.health.clear();
          for lease in pool.accounts.values_mut() {
            if lease.takeover_node_id.take().is_some() {
              affected += 1;
            }
          }
        }
      }
    }
    affected
  }

  pub fn remove_pool(&mut self, pool_id: &str) {
    self.pools.remove(pool_id);
  }

  pub fn remove_account(&mut self, account_uuid: &str) {
    for pool in self.pools.values_mut() {
      pool.accounts.remove(account_uuid);
    }
  }

  pub fn get_account_active_node_id(
    &mut self,
    pool_id: &str,
    account_uuid: &str,
    now: Instant,
  ) -> Option<(String, bool)> {
    let pool = self.pools.get_mut(pool_id)?;
    pool.expire_cooldowns(now, self.policy.recovery_mode);
    let lease = pool.accounts.get(account_uuid)?;
    let baseline = lease
      .preferred_node_id
      .as_deref()
      .or(lease.baseline_node_id.as_deref());
    let active_id = lease
      .takeover_node_id
      .as_deref()
      .or(baseline)
      .or(lease.last_served_node_id.as_deref())?
      .to_string();
    let failover_active = lease
      .takeover_node_id
      .as_deref()
      .is_some_and(|tk| baseline.is_none_or(|b| tk != b));
    Some((active_id, failover_active))
  }

  pub fn get_account_runtime_state(
    &mut self,
    pool_id: &str,
    account_uuid: &str,
    now: Instant,
  ) -> Option<AccountFailoverRuntimeState> {
    let pool = self.pools.get_mut(pool_id)?;
    pool.expire_cooldowns(now, self.policy.recovery_mode);
    let lease = pool.accounts.get(account_uuid)?;
    let preferred = lease
      .preferred_node_id
      .as_deref()
      .map(sanitize_node_id_for_display);
    let baseline = lease
      .preferred_node_id
      .as_deref()
      .or(lease.baseline_node_id.as_deref());
    let raw_active_id = lease
      .takeover_node_id
      .as_deref()
      .or(baseline)
      .or(lease.last_served_node_id.as_deref())?
      .to_string();
    let failover_active = lease
      .takeover_node_id
      .as_deref()
      .is_some_and(|tk| baseline.is_none_or(|b| tk != b));
    let active_node_name = pool
      .node_names
      .get(&raw_active_id)
      .map(|n| sanitize_node_display_name(n));
    let degraded_node_count = pool.degraded_count(now);
    Some(AccountFailoverRuntimeState {
      pool_id: pool_id.to_string(),
      account_uuid: account_uuid.to_string(),
      preferred_node_id: preferred,
      active_node_id: sanitize_node_id_for_display(&raw_active_id),
      active_node_name,
      failover_active,
      degraded_node_count,
    })
  }

  pub fn snapshot_active_failovers(&mut self, now: Instant) -> Vec<AccountFailoverRuntimeState> {
    let mut out = Vec::new();
    for (pool_id, pool) in &mut self.pools {
      pool.expire_cooldowns(now, self.policy.recovery_mode);
      let degraded_node_count = pool.degraded_count(now);
      for (acc_uuid, lease) in &pool.accounts {
        let Some(ref tk) = lease.takeover_node_id else {
          continue;
        };
        let baseline = lease
          .preferred_node_id
          .as_deref()
          .or(lease.baseline_node_id.as_deref());
        if baseline == Some(tk.as_str()) {
          continue;
        }
        out.push(AccountFailoverRuntimeState {
          pool_id: pool_id.clone(),
          account_uuid: acc_uuid.clone(),
          preferred_node_id: lease
            .preferred_node_id
            .as_deref()
            .map(sanitize_node_id_for_display),
          active_node_id: sanitize_node_id_for_display(tk),
          active_node_name: pool
            .node_names
            .get(tk)
            .map(|n| sanitize_node_display_name(n)),
          failover_active: true,
          degraded_node_count,
        });
      }
    }
    out.sort_by(|a, b| {
      a.pool_id
        .cmp(&b.pool_id)
        .then_with(|| a.account_uuid.cmp(&b.account_uuid))
    });
    out
  }

  pub fn get_pool_summary(&mut self, pool_id: &str, now: Instant) -> PoolFailoverSummary {
    let Some(pool) = self.pools.get_mut(pool_id) else {
      return PoolFailoverSummary::default();
    };
    pool.expire_cooldowns(now, self.policy.recovery_mode);
    let degraded_node_count = pool.degraded_count(now);
    let active_failover_accounts = pool
      .accounts
      .values()
      .filter(|lease| {
        let baseline = lease
          .preferred_node_id
          .as_deref()
          .or(lease.baseline_node_id.as_deref());
        lease
          .takeover_node_id
          .as_deref()
          .is_some_and(|tk| baseline.is_none_or(|b| tk != b))
      })
      .count();
    PoolFailoverSummary {
      degraded_node_count,
      active_failover_accounts,
    }
  }
}

static GLOBAL_COORDINATOR: OnceLock<Mutex<PoolFailoverCoordinator>> = OnceLock::new();

fn global() -> &'static Mutex<PoolFailoverCoordinator> {
  GLOBAL_COORDINATOR.get_or_init(|| Mutex::new(PoolFailoverCoordinator::default()))
}

pub fn is_enabled() -> bool {
  global()
    .lock()
    .map(|g| g.policy().enabled)
    .unwrap_or(true)
}

pub fn set_policy_from_settings(settings: &AppSettings) {
  if let Ok(mut g) = global().lock() {
    g.set_policy(PoolFailoverPolicy::from_settings(settings));
  }
}

pub fn sync_pool_account_bindings(
  pool_id: &str,
  bindings: &[(String, Option<String>)],
  available_nodes: &[PoolNodeRef],
) {
  if let Ok(mut g) = global().lock() {
    g.sync_pool_account_bindings(pool_id, bindings, available_nodes, Instant::now());
  }
}

pub fn resolve_active_node(
  pool_id: &str,
  account_uuid: &str,
  preferred_node_id: Option<&str>,
  available_nodes: &[PoolNodeRef],
) -> Option<ResolvedRoute> {
  let mut g = global().lock().ok()?;
  g.resolve_active_node(pool_id, account_uuid, preferred_node_id, available_nodes, Instant::now())
}

pub fn record_success(pool_id: &str, node_id: &str, rtt_ms: u64) {
  if let Ok(mut g) = global().lock() {
    g.record_success(pool_id, node_id, rtt_ms);
  }
}

pub fn record_failure_and_maybe_failover(
  pool_id: &str,
  account_uuid: &str,
  failed_node_id: &str,
  preferred_node_id: Option<&str>,
  available_nodes: &[PoolNodeRef],
) -> FailureOutcome {
  let Ok(mut g) = global().lock() else {
    return FailureOutcome {
      newly_degraded: false,
      failover_target: None,
    };
  };
  g.record_failure_and_maybe_failover(
    pool_id,
    account_uuid,
    failed_node_id,
    preferred_node_id,
    available_nodes,
    Instant::now(),
  )
}

pub fn reset_pool_cooldowns(pool_id: Option<&str>) -> usize {
  global()
    .lock()
    .map(|mut g| g.reset_pool_cooldowns(pool_id))
    .unwrap_or(0)
}

pub fn remove_pool(pool_id: &str) {
  if let Ok(mut g) = global().lock() {
    g.remove_pool(pool_id);
  }
}

pub fn remove_account(account_uuid: &str) {
  if let Ok(mut g) = global().lock() {
    g.remove_account(account_uuid);
  }
}

pub fn get_account_active_node_id(
  pool_id: &str,
  account_uuid: &str,
) -> Option<(String, bool)> {
  let mut g = global().lock().ok()?;
  g.get_account_active_node_id(pool_id, account_uuid, Instant::now())
}

pub fn get_account_runtime_state(
  pool_id: &str,
  account_uuid: &str,
) -> Option<AccountFailoverRuntimeState> {
  let mut g = global().lock().ok()?;
  g.get_account_runtime_state(pool_id, account_uuid, Instant::now())
}

pub fn snapshot_active_failovers() -> Vec<AccountFailoverRuntimeState> {
  global()
    .lock()
    .map(|mut g| g.snapshot_active_failovers(Instant::now()))
    .unwrap_or_default()
}

pub fn get_pool_summary(pool_id: &str) -> PoolFailoverSummary {
  global()
    .lock()
    .map(|mut g| g.get_pool_summary(pool_id, Instant::now()))
    .unwrap_or_default()
}

#[cfg(test)]
mod tests {
  use super::*;

  fn make_nodes(names: &[&str]) -> Vec<PoolNodeRef> {
    names
      .iter()
      .map(|id| PoolNodeRef {
        node_id: (*id).to_string(),
        node_name: format!("Node-{id}"),
      })
      .collect()
  }

  #[test]
  fn normal_dispersion_keeps_pinned_sticky_and_balances_unpinned_without_collisions() {
    let nodes = make_nodes(&["sb_1", "sb_2", "sb_3"]);
    let now = Instant::now();
    let mut coord = PoolFailoverCoordinator::new(PoolFailoverPolicy::default());
    let bindings = vec![
      ("acc-1".to_string(), Some("sb_1".to_string())),
      ("acc-2".to_string(), Some("sb_2".to_string())),
      ("acc-3".to_string(), Some("sb_3".to_string())),
      ("acc-4".to_string(), None),
      ("acc-5".to_string(), None),
      ("acc-6".to_string(), None),
    ];
    coord.sync_pool_account_bindings("pool-a", &bindings, &nodes, now);

    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut first_assignments: HashMap<String, String> = HashMap::new();
    for (acc, pref) in &bindings {
      let r = coord
        .resolve_active_node("pool-a", acc, pref.as_deref(), &nodes, now)
        .expect("route");
      assert!(!r.failover_active);
      if let Some(p) = pref {
        assert_eq!(&r.node_id, p);
      }
      *counts.entry(r.node_id.clone()).or_insert(0) += 1;
      first_assignments.insert(acc.clone(), r.node_id);
    }

    // Exact 2 accounts per node across 6 accounts / 3 nodes (zero collisions).
    assert_eq!(counts.get("sb_1"), Some(&2));
    assert_eq!(counts.get("sb_2"), Some(&2));
    assert_eq!(counts.get("sb_3"), Some(&2));

    // Repeated resolutions stay 100% sticky with zero drift.
    for (acc, pref) in &bindings {
      let r = coord
        .resolve_active_node("pool-a", acc, pref.as_deref(), &nodes, now + Duration::from_secs(10))
        .expect("sticky route");
      assert_eq!(Some(&r.node_id), first_assignments.get(acc));
      assert!(!r.route_changed);
    }
  }

  #[test]
  fn single_jitter_and_parallel_burst_debounce_do_not_switch_ip() {
    let nodes = make_nodes(&["sb_1", "sb_2", "sb_3"]);
    let t0 = Instant::now();
    let mut coord = PoolFailoverCoordinator::new(PoolFailoverPolicy {
      enabled: true,
      fail_threshold: 3,
      cooldown_secs: 600,
      failure_debounce_ms: 1_500,
      recovery_mode: RecoveryMode::ReturnToPreferred,
    });
    coord.sync_pool_account_bindings(
      "pool-j",
      &[("acc-1".to_string(), Some("sb_1".to_string()))],
      &nodes,
      t0,
    );

    // 6 parallel WebView sockets failing within 500ms coalesce into 1 wave (< threshold 3).
    for step in 0..6u64 {
      let out = coord.record_failure_and_maybe_failover(
        "pool-j",
        "acc-1",
        "sb_1",
        Some("sb_1"),
        &nodes,
        t0 + Duration::from_millis(step * 80),
      );
      assert!(!out.newly_degraded);
      assert!(out.failover_target.is_none());
    }

    // Second wave (+2s) still < 3 -> stays sticky on sb_1.
    let wave2 = coord.record_failure_and_maybe_failover(
      "pool-j",
      "acc-1",
      "sb_1",
      Some("sb_1"),
      &nodes,
      t0 + Duration::from_secs(2),
    );
    assert!(!wave2.newly_degraded);
    assert!(wave2.failover_target.is_none());
    let still_sticky = coord
      .resolve_active_node("pool-j", "acc-1", Some("sb_1"), &nodes, t0 + Duration::from_secs(2))
      .unwrap();
    assert_eq!(still_sticky.node_id, "sb_1");
    assert!(!still_sticky.failover_active);

    // A single success resets failure streak so a subsequent single blip does NOT trip failover.
    coord.record_success("pool-j", "sb_1", 320);
    let after_ok = coord.record_failure_and_maybe_failover(
      "pool-j",
      "acc-1",
      "sb_1",
      Some("sb_1"),
      &nodes,
      t0 + Duration::from_secs(5),
    );
    assert!(!after_ok.newly_degraded);
    assert!(after_ok.failover_target.is_none());
  }

  #[test]
  fn sustained_failure_fails_over_least_loaded_without_ip_pileup() {
    let nodes = make_nodes(&["sb_1", "sb_2", "sb_3", "sb_4"]);
    let t0 = Instant::now();
    let mut coord = PoolFailoverCoordinator::new(PoolFailoverPolicy {
      enabled: true,
      fail_threshold: 3,
      cooldown_secs: 600,
      failure_debounce_ms: 1_500,
      recovery_mode: RecoveryMode::ReturnToPreferred,
    });
    // 4 accounts pinned on sb_1, 2 on sb_2, 1 on sb_3, 1 on sb_4.
    let bindings = vec![
      ("a1".to_string(), Some("sb_1".to_string())),
      ("a2".to_string(), Some("sb_1".to_string())),
      ("a3".to_string(), Some("sb_1".to_string())),
      ("a4".to_string(), Some("sb_1".to_string())),
      ("b1".to_string(), Some("sb_2".to_string())),
      ("b2".to_string(), Some("sb_2".to_string())),
      ("c1".to_string(), Some("sb_3".to_string())),
      ("d1".to_string(), Some("sb_4".to_string())),
    ];
    coord.sync_pool_account_bindings("pool-lb", &bindings, &nodes, t0);

    // Trigger 3 distinct failure waves on sb_1 from a1.
    for w in 0..2u64 {
      let out = coord.record_failure_and_maybe_failover(
        "pool-lb",
        "a1",
        "sb_1",
        Some("sb_1"),
        &nodes,
        t0 + Duration::from_secs(w * 2),
      );
      assert!(!out.newly_degraded);
    }
    let trip = coord.record_failure_and_maybe_failover(
      "pool-lb",
      "a1",
      "sb_1",
      Some("sb_1"),
      &nodes,
      t0 + Duration::from_secs(4),
    );
    assert!(trip.newly_degraded);
    let a1_takeover = trip.failover_target.expect("a1 takeover");
    assert!(a1_takeover.failover_active);
    // Must pick one of the least-loaded nodes (sb_3 or sb_4, load=1), NOT sb_2 (load=2).
    assert!(a1_takeover.node_id == "sb_3" || a1_takeover.node_id == "sb_4");

    // Resolve remaining accounts a2, a3, a4 (whose preferred sb_1 is now known degraded pool-wide!).
    let t_resolve = t0 + Duration::from_secs(5);
    let mut final_loads: HashMap<String, usize> = HashMap::new();
    for (acc, pref) in &bindings {
      let r = coord
        .resolve_active_node("pool-lb", acc, pref.as_deref(), &nodes, t_resolve)
        .unwrap();
      assert_ne!(r.node_id, "sb_1");
      *final_loads.entry(r.node_id.clone()).or_insert(0) += 1;
    }

    // 8 total accounts spread evenly across 3 healthy nodes -> loads must be {3, 3, 2}, NEVER >= 4!
    assert_eq!(final_loads.get("sb_1"), None);
    let mut load_vals: Vec<usize> = final_loads.values().copied().collect();
    load_vals.sort();
    assert_eq!(load_vals, vec![2, 3, 3]);

    // Subsequent calls stay sticky to the chosen takeover node.
    let a2_first = coord
      .resolve_active_node("pool-lb", "a2", Some("sb_1"), &nodes, t_resolve)
      .unwrap();
    let a2_second = coord
      .resolve_active_node(
        "pool-lb",
        "a2",
        Some("sb_1"),
        &nodes,
        t_resolve + Duration::from_secs(30),
      )
      .unwrap();
    assert_eq!(a2_first.node_id, a2_second.node_id);
    assert!(a2_second.failover_active);

    let summary = coord.get_pool_summary("pool-lb", t_resolve);
    assert_eq!(summary.degraded_node_count, 1);
    assert_eq!(summary.active_failover_accounts, 4);
  }

  #[test]
  fn cooldown_recovery_modes_and_all_dead_safety_floor() {
    let nodes = make_nodes(&["sb_1", "sb_2"]);
    let t0 = Instant::now();

    // 1. ReturnToPreferred mode restores preferred node after cooldown expires.
    let mut coord_ret = PoolFailoverCoordinator::new(PoolFailoverPolicy {
      enabled: true,
      fail_threshold: 2,
      cooldown_secs: 60,
      failure_debounce_ms: 0,
      recovery_mode: RecoveryMode::ReturnToPreferred,
    });
    coord_ret.sync_pool_account_bindings(
      "pool-r",
      &[("acc-1".to_string(), Some("sb_1".to_string()))],
      &nodes,
      t0,
    );
    let _ = coord_ret.record_failure_and_maybe_failover("pool-r", "acc-1", "sb_1", Some("sb_1"), &nodes, t0);
    let trip = coord_ret.record_failure_and_maybe_failover("pool-r", "acc-1", "sb_1", Some("sb_1"), &nodes, t0);
    assert_eq!(trip.failover_target.as_ref().map(|r| r.node_id.as_str()), Some("sb_2"));

    let after_cd = coord_ret
      .resolve_active_node("pool-r", "acc-1", Some("sb_1"), &nodes, t0 + Duration::from_secs(61))
      .unwrap();
    assert_eq!(after_cd.node_id, "sb_1");
    assert!(!after_cd.failover_active);

    // 2. StickyOnTakeover keeps healthy takeover node even after preferred cooldown expires.
    let mut coord_stk = PoolFailoverCoordinator::new(PoolFailoverPolicy {
      enabled: true,
      fail_threshold: 2,
      cooldown_secs: 60,
      failure_debounce_ms: 0,
      recovery_mode: RecoveryMode::StickyOnTakeover,
    });
    coord_stk.sync_pool_account_bindings(
      "pool-s",
      &[("acc-1".to_string(), Some("sb_1".to_string()))],
      &nodes,
      t0,
    );
    let _ = coord_stk.record_failure_and_maybe_failover("pool-s", "acc-1", "sb_1", Some("sb_1"), &nodes, t0);
    let _ = coord_stk.record_failure_and_maybe_failover("pool-s", "acc-1", "sb_1", Some("sb_1"), &nodes, t0);
    let after_cd_stk = coord_stk
      .resolve_active_node("pool-s", "acc-1", Some("sb_1"), &nodes, t0 + Duration::from_secs(61))
      .unwrap();
    assert_eq!(after_cd_stk.node_id, "sb_2");
    assert!(after_cd_stk.failover_active);

    // 3. All-dead safety floor: when sb_2 ALSO fails 2 times while sb_1 is cooling, no healthy peer exists.
    let _ = coord_ret.record_failure_and_maybe_failover("pool-r", "acc-1", "sb_1", Some("sb_1"), &nodes, t0 + Duration::from_secs(62));
    let _ = coord_ret.record_failure_and_maybe_failover("pool-r", "acc-1", "sb_1", Some("sb_1"), &nodes, t0 + Duration::from_secs(62));
    let _ = coord_ret.record_failure_and_maybe_failover("pool-r", "acc-1", "sb_2", Some("sb_1"), &nodes, t0 + Duration::from_secs(63));
    let all_dead = coord_ret.record_failure_and_maybe_failover(
      "pool-r",
      "acc-1",
      "sb_2",
      Some("sb_1"),
      &nodes,
      t0 + Duration::from_secs(63),
    );
    assert!(all_dead.newly_degraded);
    assert!(all_dead.failover_target.is_none());

    // Resolution conservatively returns baseline (sb_1) so proxy_bridge stays fail-closed (502, never direct).
    let floor = coord_ret
      .resolve_active_node("pool-r", "acc-1", Some("sb_1"), &nodes, t0 + Duration::from_secs(64))
      .unwrap();
    assert_eq!(floor.node_id, "sb_1");
    assert!(!floor.failover_active);
  }

  #[test]
  fn disabled_policy_and_single_node_preserve_strict_pinning() {
    let nodes = make_nodes(&["sb_1", "sb_2"]);
    let t0 = Instant::now();
    let mut coord = PoolFailoverCoordinator::new(PoolFailoverPolicy {
      enabled: false,
      fail_threshold: 2,
      cooldown_secs: 600,
      failure_debounce_ms: 0,
      recovery_mode: RecoveryMode::ReturnToPreferred,
    });
    coord.sync_pool_account_bindings(
      "pool-off",
      &[("acc-1".to_string(), Some("sb_1".to_string()))],
      &nodes,
      t0,
    );
    for _ in 0..5 {
      let out = coord.record_failure_and_maybe_failover("pool-off", "acc-1", "sb_1", Some("sb_1"), &nodes, t0);
      assert!(!out.newly_degraded);
      assert!(out.failover_target.is_none());
    }
    let route = coord
      .resolve_active_node("pool-off", "acc-1", Some("sb_1"), &nodes, t0)
      .unwrap();
    assert_eq!(route.node_id, "sb_1");
    assert!(!route.failover_active);

    // Single-node pool (e.g. local single gateway) never fails over even when policy is enabled.
    let single = make_nodes(&["manual:http://127.0.0.1:18080"]);
    coord.set_policy(PoolFailoverPolicy::default());
    let single_out = coord.record_failure_and_maybe_failover(
      "pool-single",
      "acc-s",
      "manual:http://127.0.0.1:18080",
      Some("manual:http://127.0.0.1:18080"),
      &single,
      t0,
    );
    assert!(!single_out.newly_degraded);
    assert!(single_out.failover_target.is_none());
  }

  #[test]
  fn manual_proxy_urls_with_credentials_are_strictly_redacted_in_runtime_state() {
    let nodes = vec![
      PoolNodeRef {
        node_id: "manual:http://alice:s3cr3tpass@10.20.30.40:8080".to_string(),
        node_name: "http://alice:s3cr3tpass@10.20.30.40:8080".to_string(),
      },
      PoolNodeRef {
        node_id: "manual:socks5://bob:topsecret@10.20.30.41:1080".to_string(),
        node_name: "socks5://bob:topsecret@10.20.30.41:1080".to_string(),
      },
    ];
    let t0 = Instant::now();
    let mut coord = PoolFailoverCoordinator::new(PoolFailoverPolicy {
      enabled: true,
      fail_threshold: 2,
      cooldown_secs: 600,
      failure_debounce_ms: 0,
      recovery_mode: RecoveryMode::ReturnToPreferred,
    });
    let pref = nodes[0].node_id.clone();
    coord.sync_pool_account_bindings(
      "pool-sec",
      &[("acc-sec".to_string(), Some(pref.clone()))],
      &nodes,
      t0,
    );
    let _ = coord.record_failure_and_maybe_failover("pool-sec", "acc-sec", &pref, Some(&pref), &nodes, t0);
    let _ = coord.record_failure_and_maybe_failover("pool-sec", "acc-sec", &pref, Some(&pref), &nodes, t0);

    let rt = coord
      .get_account_runtime_state("pool-sec", "acc-sec", t0)
      .expect("runtime state");
    assert!(rt.failover_active);
    let json_text = serde_json::to_string(&rt).unwrap().to_lowercase();
    for forbidden in ["alice", "s3cr3tpass", "bob", "topsecret", "10.20.30.40", "10.20.30.41", "8080", "1080"] {
      assert!(!json_text.contains(forbidden), "runtime state leaked {forbidden}: {json_text}");
    }
    assert_eq!(rt.active_node_name.as_deref(), Some("SOCKS5 手动节点"));
  }

  #[test]
  fn latency_tier_breaks_equal_load_ties_and_reset_clears_state() {
    let nodes = make_nodes(&["sb_1", "sb_2", "sb_3"]);
    let t0 = Instant::now();
    let mut coord = PoolFailoverCoordinator::new(PoolFailoverPolicy {
      enabled: true,
      fail_threshold: 2,
      cooldown_secs: 600,
      failure_debounce_ms: 0,
      recovery_mode: RecoveryMode::ReturnToPreferred,
    });
    coord.sync_pool_account_bindings(
      "pool-lat",
      &[("acc-1".to_string(), Some("sb_1".to_string()))],
      &nodes,
      t0,
    );
    // Mark sb_2 fast (250ms, tier 0) and sb_3 slow (3500ms, tier 2) with equal load (0).
    coord.record_success("pool-lat", "sb_2", 250);
    coord.record_success("pool-lat", "sb_3", 3_500);

    let _ = coord.record_failure_and_maybe_failover("pool-lat", "acc-1", "sb_1", Some("sb_1"), &nodes, t0);
    let trip = coord.record_failure_and_maybe_failover("pool-lat", "acc-1", "sb_1", Some("sb_1"), &nodes, t0);
    assert_eq!(trip.failover_target.as_ref().map(|r| r.node_id.as_str()), Some("sb_2"));

    let active_list = coord.snapshot_active_failovers(t0);
    assert_eq!(active_list.len(), 1);
    assert_eq!(active_list[0].active_node_id, "sb_2");
    assert_eq!(active_list[0].active_node_name.as_deref(), Some("Node-sb_2"));
    assert!(active_list[0].failover_active);

    let cleared = coord.reset_pool_cooldowns(Some("pool-lat"));
    assert!(cleared >= 1);
    assert!(coord.snapshot_active_failovers(t0).is_empty());
    assert_eq!(coord.get_pool_summary("pool-lat", t0).degraded_node_count, 0);
  }
}
