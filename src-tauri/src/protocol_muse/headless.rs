use super::*;
use std::sync::Weak;

static MUSE_ISOLATED_SESSION_LOCKS: OnceLock<Mutex<HashMap<String, Weak<tokio::sync::Mutex<()>>>>> =
  OnceLock::new();

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MuseStrictTurnStatus {
  InProgress,
  WaitingApproval,
  Done,
}

#[derive(Debug, Clone)]
pub(crate) enum MuseStrictTurnOutcome {
  Found {
    status: MuseStrictTurnStatus,
    session_id: String,
    request_node_id: String,
    text: String,
    media: Vec<MuseStudioMediaItem>,
    pending_approval: Option<DirectApprovalRequest>,
    history_event_count: usize,
    history_truncated: bool,
  },
  NotFound {
    session_id: String,
    request_node_id: String,
    history_event_count: usize,
    history_truncated: bool,
  },
  SessionNotFound {
    session_id: String,
    request_node_id: String,
    reason: String,
  },
  NeedsAuth(String),
  TransportError(String),
}

pub(super) fn muse_session_lock(
  account_uuid: &str,
  session_id: Option<&str>,
) -> Arc<tokio::sync::Mutex<()>> {
  let acct = account_uuid.trim().to_ascii_lowercase();
  let key = match session_id.map(str::trim).filter(|s| !s.is_empty()) {
    Some(sid) => format!("{acct}::sid::{sid}"),
    None => format!("{acct}::__new__"),
  };
  let map = MUSE_ISOLATED_SESSION_LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
  let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
  if guard.len() > 128 {
    guard.retain(|_, weak| weak.strong_count() > 0);
  }
  if let Some(existing) = guard.get(&key).and_then(|w| w.upgrade()) {
    return existing;
  }
  let created = Arc::new(tokio::sync::Mutex::new(()));
  guard.insert(key, Arc::downgrade(&created));
  created
}

pub(super) fn is_html_webpage_http_url(url: &str, mime_type: Option<&str>) -> bool {
  if mime_type
    .map(str::trim)
    .is_some_and(|m| m.to_ascii_lowercase().starts_with("text/html"))
  {
    return true;
  }
  let clean = url
    .trim()
    .split(['?', '#'])
    .next()
    .unwrap_or("")
    .trim_end_matches('/')
    .to_ascii_lowercase();
  clean.ends_with(".html") || clean.ends_with(".htm")
}

pub(super) fn muse_session_list_contains(list_val: &Value, target_sid: &str) -> Option<bool> {
  let clean_target = target_sid.trim();
  if clean_target.is_empty() {
    return Some(false);
  }
  let root = unwrap_muse_api_result(list_val).ok()?;
  let rows = root
    .get("sessions")
    .or_else(|| root.get("data").and_then(|d| d.get("sessions")))
    .and_then(|v| v.as_array())
    .or_else(|| root.as_array())?;
  let found_active = rows.iter().any(|row| {
    let is_deleted = row.get("deleted").and_then(|v| v.as_bool()) == Some(true);
    !is_deleted
      && extract_muse_session_id(row).is_some_and(|sid| sid.trim() == clean_target)
  });
  if found_active {
    return Some(true);
  }
  let has_more = root
    .get("has_more")
    .or_else(|| root.get("hasMore"))
    .and_then(|v| v.as_bool())
    == Some(true)
    || root
      .get("next_cursor")
      .or_else(|| root.get("nextCursor"))
      .and_then(|v| v.as_str())
      .is_some_and(|s| !s.trim().is_empty());
  if has_more {
    None
  } else {
    Some(false)
  }
}

pub(super) async fn verify_muse_session_exists_in_list(
  conn: &mut MuseNoiseConn,
  session_id: &str,
) -> Result<Option<bool>, String> {
  let (st, list_val) = conn
    .unary_json(SERVICE_DAEMON, "GET", "/api/session/list", &[], Duration::from_secs(10))
    .await?;
  if st == 401 || st == 403 {
    return Err("auth_expired".to_string());
  }
  if !(200..300).contains(&st) {
    return Ok(None);
  }
  Ok(muse_session_list_contains(&list_val, session_id))
}

struct StrictTurnAnalysis {
  found: bool,
  is_latest_turn: bool,
  still_in_progress: bool,
  text: String,
  cands: Vec<MuseMediaCandidate>,
  history_event_count: usize,
  history_truncated: bool,
}

fn analyze_strict_muse_history_turn(
  hist_val: &Value,
  request_node_id: &str,
  history_limit: usize,
) -> StrictTurnAnalysis {
  let all_entries = muse_history_entries_sorted(hist_val);
  let history_event_count = all_entries.len();
  let history_truncated = history_event_count >= history_limit;
  let clean_nid = request_node_id.trim();
  let Some((_, turn_entries, is_latest_turn)) =
    muse_history_turn_window_with_meta(hist_val, clean_nid)
  else {
    return StrictTurnAnalysis {
      found: false,
      is_latest_turn: false,
      still_in_progress: false,
      text: String::new(),
      cands: Vec::new(),
      history_event_count,
      history_truncated,
    };
  };
  let last_asst_in_progress = is_latest_turn
    && turn_entries
      .iter()
      .rev()
      .find(|ev| {
        let payload = ev.get("payload").unwrap_or(ev);
        history_entry_role(ev) == "assistant" && !is_muse_subagent_event(ev, payload)
      })
      .is_some_and(|ev| {
        let payload = ev.get("payload").unwrap_or(ev);
        let status_low = payload
          .get("status")
          .or_else(|| ev.get("status"))
          .and_then(|v| v.as_str())
          .map(|s| s.trim().to_ascii_lowercase())
          .unwrap_or_default();
        matches!(
          status_low.as_str(),
          "streaming" | "pending" | "in_progress" | "running" | "generating"
        ) || muse_message_done_has_pending_work(payload)
      });
  let (raw_text, cands) = collect_studio_candidates_and_text_from_entries(turn_entries);
  let text = strip_muse_sandbox_markdown_placeholders(&raw_text);
  let still_in_progress =
    is_latest_turn && (last_asst_in_progress || (text.trim().is_empty() && cands.is_empty()));
  StrictTurnAnalysis {
    found: true,
    is_latest_turn,
    still_in_progress,
    text,
    cands,
    history_event_count,
    history_truncated,
  }
}

pub(crate) async fn inspect_isolated_muse_session_turn(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  session_id: &str,
  request_node_id: &str,
  history_limit: usize,
  allow_thumbnail_fallback: bool,
  max_media_bytes: usize,
) -> MuseStrictTurnOutcome {
  if cookie_header.trim().is_empty() {
    return MuseStrictTurnOutcome::NeedsAuth("缺少 Muse 登录 Cookie".to_string());
  }
  let clean_sid = session_id.trim();
  let clean_nid = request_node_id.trim();
  if clean_sid.is_empty() || clean_nid.is_empty() {
    return MuseStrictTurnOutcome::TransportError(
      "缺少 session_id 或 request_node_id，无法核对远端回合".to_string(),
    );
  }
  let clamped_limit = history_limit.clamp(10, 200);
  let client = match build_protocol_http_client(proxy_url, 25) {
    Ok(c) => c,
    Err(e) => return MuseStrictTurnOutcome::TransportError(e),
  };
  let mut conn = match connect_muse_noise(&client, proxy_url, cookie_header).await {
    ProtocolOutcome::Ok(c) => c,
    ProtocolOutcome::NeedsAuth(m) => return MuseStrictTurnOutcome::NeedsAuth(m),
    ProtocolOutcome::FallbackWebView(m) => return MuseStrictTurnOutcome::TransportError(m),
    ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
  };

  let hist_path = muse_history_path_with_limit(Some(clean_sid), clamped_limit);
  let hist_val = match conn
    .unary_json(SERVICE_DAEMON, "GET", &hist_path, &[], Duration::from_secs(12))
    .await
  {
    Ok((st, _)) if st == 401 || st == 403 => {
      return MuseStrictTurnOutcome::NeedsAuth("Muse 登录已过期".to_string());
    }
    Ok((st, val)) if st == 404 => {
      let detail = format_muse_fs_error_detail(&val);
      return MuseStrictTurnOutcome::SessionNotFound {
        session_id: clean_sid.to_string(),
        request_node_id: clean_nid.to_string(),
        reason: if detail.is_empty() {
          format!("指定 Muse 会话不存在或不属于当前账号 (session_id={clean_sid}, HTTP 404)")
        } else {
          format!("指定 Muse 会话不存在或不属于当前账号 (HTTP 404): {detail}")
        },
      };
    }
    Ok((st, val)) if (200..300).contains(&st) => {
      if let Err(detail) = unwrap_muse_api_result(&val) {
        if is_muse_session_not_found_error(&detail) {
          return MuseStrictTurnOutcome::SessionNotFound {
            session_id: clean_sid.to_string(),
            request_node_id: clean_nid.to_string(),
            reason: format!("指定 Muse 会话不存在或已失效: {detail}"),
          };
        }
      }
      val
    }
    Ok((st, val)) => {
      let detail = format_muse_fs_error_detail(&val);
      let msg = format!("查询 Muse 会话历史返回 HTTP {st}: {detail}");
      if is_muse_session_not_found_error(&msg) {
        return MuseStrictTurnOutcome::SessionNotFound {
          session_id: clean_sid.to_string(),
          request_node_id: clean_nid.to_string(),
          reason: msg,
        };
      }
      return MuseStrictTurnOutcome::TransportError(msg);
    }
    Err(e) => {
      return MuseStrictTurnOutcome::TransportError(format!("查询 Muse 会话历史失败: {e}"));
    }
  };

  // Strict node lookup: NEVER fall back to latest_turn when request_node_id is absent.
  let analysis = analyze_strict_muse_history_turn(&hist_val, clean_nid, clamped_limit);
  if !analysis.found {
    if analysis.history_event_count == 0 {
      match verify_muse_session_exists_in_list(&mut conn, clean_sid).await {
        Ok(Some(false)) => {
          return MuseStrictTurnOutcome::SessionNotFound {
            session_id: clean_sid.to_string(),
            request_node_id: clean_nid.to_string(),
            reason: format!(
              "指定 Muse 会话不存在、已删除或不属于当前账号 (session_id={clean_sid})"
            ),
          };
        }
        Err(e) if e == "auth_expired" => {
          return MuseStrictTurnOutcome::NeedsAuth("Muse 登录已过期".to_string());
        }
        _ => {}
      }
    }
    return MuseStrictTurnOutcome::NotFound {
      session_id: clean_sid.to_string(),
      request_node_id: clean_nid.to_string(),
      history_event_count: analysis.history_event_count,
      history_truncated: analysis.history_truncated,
    };
  }

  if analysis.is_latest_turn {
    if let Some(approval) =
      fetch_matching_pending_approval_strict(&mut conn, &HashSet::new(), Some(clean_sid)).await
    {
      return MuseStrictTurnOutcome::Found {
        status: MuseStrictTurnStatus::WaitingApproval,
        session_id: clean_sid.to_string(),
        request_node_id: clean_nid.to_string(),
        text: analysis.text,
        media: Vec::new(),
        pending_approval: Some(approval),
        history_event_count: analysis.history_event_count,
        history_truncated: analysis.history_truncated,
      };
    }
  }

  if analysis.still_in_progress {
    return MuseStrictTurnOutcome::Found {
      status: MuseStrictTurnStatus::InProgress,
      session_id: clean_sid.to_string(),
      request_node_id: clean_nid.to_string(),
      text: analysis.text,
      media: Vec::new(),
      pending_approval: None,
      history_event_count: analysis.history_event_count,
      history_truncated: analysis.history_truncated,
    };
  }

  let media = if analysis.cands.is_empty() {
    Vec::new()
  } else {
    collect_studio_media_items(
      &mut conn,
      proxy_url,
      cookie_header,
      &analysis.cands,
      allow_thumbnail_fallback,
      max_media_bytes,
    )
    .await
  };

  MuseStrictTurnOutcome::Found {
    status: MuseStrictTurnStatus::Done,
    session_id: clean_sid.to_string(),
    request_node_id: clean_nid.to_string(),
    text: analysis.text,
    media,
    pending_approval: None,
    history_event_count: analysis.history_event_count,
    history_truncated: analysis.history_truncated,
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn strict_history_turn_never_falls_back_to_latest_turn_and_detects_in_progress() {
    let hist = serde_json::json!({
      "chat_events": [
        { "seq": 1, "event": "message.user", "payload": { "node_id": "turn-1", "content": "first" } },
        { "seq": 2, "event": "message.assistant", "payload": { "message_id": "a1", "status": "completed", "display_text": "reply-1" } },
        { "seq": 3, "event": "message.user", "payload": { "node_id": "turn-2", "content": "second" } },
        { "seq": 4, "event": "message.assistant", "payload": { "message_id": "a2", "status": "streaming", "display_text": "partial-2" } }
      ]
    });

    // Missing node_id MUST return found=false and NEVER fall back to turn-2 or turn-1.
    let missing = analyze_strict_muse_history_turn(&hist, "turn-missing", 60);
    assert!(!missing.found);
    assert!(missing.text.is_empty());
    assert_eq!(missing.history_event_count, 4);
    assert!(!missing.history_truncated);

    // Earlier turn-1 is completed and not the latest turn.
    let t1 = analyze_strict_muse_history_turn(&hist, "turn-1", 60);
    assert!(t1.found);
    assert!(!t1.is_latest_turn);
    assert!(!t1.still_in_progress);
    assert_eq!(t1.text, "reply-1");

    // Latest turn-2 with status=streaming is reported still_in_progress=true.
    let t2 = analyze_strict_muse_history_turn(&hist, "turn-2", 60);
    assert!(t2.found);
    assert!(t2.is_latest_turn);
    assert!(t2.still_in_progress);
    assert_eq!(t2.text, "partial-2");

    // Latest turn where user landed with zero assistant output yet is also still_in_progress=true.
    let landed_only = serde_json::json!({
      "chat_events": [
        { "seq": 1, "event": "message.user", "payload": { "node_id": "turn-pending", "content": "go" } }
      ]
    });
    let tp = analyze_strict_muse_history_turn(&landed_only, "turn-pending", 1);
    assert!(tp.found);
    assert!(tp.is_latest_turn);
    assert!(tp.still_in_progress);
    assert!(tp.history_truncated);

    assert_eq!(infer_mime_from_ext("sample_metrics.csv"), Some("text/csv"));
    assert_eq!(infer_mime_from_ext("notes.md"), Some("text/markdown"));
    assert_eq!(infer_mime_from_ext("data.json"), Some("application/json"));

    let sess_list = serde_json::json!({
      "ok": true,
      "result": {
        "sessions": [
          { "session_id": "sid-alive", "deleted": false },
          { "session_id": "sid-deleted", "deleted": true }
        ]
      }
    });
    assert_eq!(muse_session_list_contains(&sess_list, "sid-alive"), Some(true));
    assert_eq!(muse_session_list_contains(&sess_list, "sid-deleted"), Some(false));
    assert_eq!(muse_session_list_contains(&sess_list, "sid-foreign"), Some(false));
    let paginated = serde_json::json!({
      "ok": true,
      "result": { "sessions": [{ "session_id": "sid-1" }], "has_more": true }
    });
    assert_eq!(muse_session_list_contains(&paginated, "sid-other"), None);
  }

  #[test]
  fn html_webpage_url_filter_skips_external_html_only() {
    assert!(is_html_webpage_http_url("https://docs.example.org/guide/index.html", None));
    assert!(is_html_webpage_http_url("https://news.example.org/story.HTM?utm=1#top", None));
    assert!(is_html_webpage_http_url("https://example.org/article", Some("text/html; charset=utf-8")));
    assert!(!is_html_webpage_http_url("https://cdn.example.org/report.pdf", None));
    assert!(!is_html_webpage_http_url("https://cdn.example.org/data.csv?dl=1", Some("text/csv")));
    assert!(!is_html_webpage_http_url("https://cdn.example.org/img.png", Some("image/png")));
  }

  #[test]
  fn muse_session_lock_allows_concurrent_sessions_and_serializes_same_session() {
    let lock_a1 = muse_session_lock("acc-concurrent-test", Some("sid-alpha"));
    let lock_a2 = muse_session_lock("acc-concurrent-test", Some("sid-alpha"));
    let lock_b1 = muse_session_lock("acc-concurrent-test", Some("sid-beta"));

    // Same (account, session) returns the exact same Mutex -> serializes access.
    assert!(Arc::ptr_eq(&lock_a1, &lock_a2));
    // Different session_id on the SAME account returns a distinct Mutex -> true concurrency!
    assert!(!Arc::ptr_eq(&lock_a1, &lock_b1));

    let guard_a = lock_a1.try_lock().expect("first lock on sid-alpha succeeds");
    assert!(lock_a2.try_lock().is_err(), "same session must block concurrent acquisition");
    let guard_b = lock_b1
      .try_lock()
      .expect("distinct session on same account must acquire concurrently");
    drop(guard_a);
    drop(guard_b);
  }
}
