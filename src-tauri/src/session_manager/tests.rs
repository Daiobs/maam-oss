  use super::*;
  use crate::storage::save_store_atomic;

  fn make_test_account(provider_id: ProviderId, uuid: &str, alias: &str) -> AccountRecord {
    AccountRecord {
      provider_id,
      uuid: uuid.to_string(),
      alias: alias.to_string(),
      account_email: None,
      group_name: None,
      created_at_ms: 1,
      auto_alias: false,
      proxy_url: None,
      proxy_via_relay: false,
      proxy_relay_url: None,
      proxy_skip_system_proxy: false,
      proxy_pool_id: None,
      proxy_pool_node_id: None,
      proxy_session_nonce: None,
      timezone: None,
      avatar_url: None,
      quota_text: None,
      quota_percent: None,
      quota_detail: None,
      auth_state: AuthState::Unknown,
      auth_updated_at_ms: 0,
      credential_updated_at_ms: None,
      cookie_expires_at_ms: None,
      cookie_session_only: false,
      lightweight_chat: false,
      cue_agents: Vec::new(),
      active_cue_agent_uid: None,
      video_quota_cooldown_until_ms: None,
      video_quota_cooldown_cleared_at_ms: None,
    }
  }

  #[tokio::test]
  async fn reorder_accounts_updates_only_target_provider_and_validates() {
    let temp_dir = std::env::temp_dir().join(format!("maam-reorder-test-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let store_path = temp_dir.join("accounts.json");

    let m1 = "00000000-0000-4000-8000-000000000001";
    let h1 = "00000000-0000-4000-8000-000000000002";
    let m2 = "00000000-0000-4000-8000-000000000003";
    let m3 = "00000000-0000-4000-8000-000000000004";
    let h2 = "00000000-0000-4000-8000-000000000005";

    let initial = AccountsStoreFile {
      version: crate::storage::STORE_VERSION,
      accounts: vec![
        make_test_account(ProviderId::muse(), m1, "m1"),
        make_test_account(ProviderId::hark(), h1, "h1"),
        make_test_account(ProviderId::muse(), m2, "m2"),
        make_test_account(ProviderId::muse(), m3, "m3"),
        make_test_account(ProviderId::hark(), h2, "h2"),
      ],
      last_committed: None,
      pending_cleanup: Vec::new(),
      group_chats: Vec::new(),
      external_agents: Vec::new(),
      cue_direct_chats: Vec::new(),
      proxy_pools: Vec::new(),
      custom_providers: Vec::new(),
      prompt_templates: Vec::new(),
      notes: Vec::new(),
      cloud_account: crate::storage::CloudAccountSession::default(),
      settings: AppSettings::default(),
    };
    save_store_atomic(&store_path, &initial).unwrap();

    let mgr = SessionManager::new(temp_dir.clone());
    let snap = mgr
      .reorder_accounts("muse", vec![m3.to_string(), m1.to_string(), m2.to_string()])
      .await
      .unwrap();
    let aliases: Vec<&str> = snap.accounts.iter().map(|a| a.alias.as_str()).collect();
    assert_eq!(aliases, vec!["m3", "h1", "m1", "m2", "h2"]);

    let reloaded = SessionManager::new(temp_dir.clone()).get_snapshot().await;
    let reloaded_aliases: Vec<&str> = reloaded.accounts.iter().map(|a| a.alias.as_str()).collect();
    assert_eq!(reloaded_aliases, vec!["m3", "h1", "m1", "m2", "h2"]);

    assert!(mgr
      .reorder_accounts("muse", vec![m1.to_string(), m2.to_string()])
      .await
      .is_err());
    assert!(mgr
      .reorder_accounts("muse", vec![m1.to_string(), m1.to_string(), m3.to_string()])
      .await
      .is_err());
    assert!(mgr
      .reorder_accounts("muse", vec![m1.to_string(), h1.to_string(), m3.to_string()])
      .await
      .is_err());

    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[test]
  fn builtin_provider_navigation_policy() {
    let muse = resolve_provider(&ProviderId::muse()).unwrap();
    let google_oauth = Url::parse("https://accounts.google.com/o/oauth2/v2/auth").unwrap();
    assert_eq!(
      classify_top_level_url(&muse, &google_oauth, false),
      NavigationDecision::ExternalGoogleOAuth
    );
    let http_url = Url::parse("http://muse.ai/").unwrap();
    assert_eq!(
      classify_top_level_url(&muse, &http_url, false),
      NavigationDecision::Deny
    );
    let blob_null = Url::parse("blob:null/12345678-90ab-cdef-1234-567890abcdef").unwrap();
    assert_eq!(
      classify_top_level_url(&muse, &blob_null, false),
      NavigationDecision::AllowBlank
    );
    let space_asset = Url::parse("https://x.s.metaaiusercontent.com/a").unwrap();
    assert_eq!(
      classify_top_level_url(&muse, &space_asset, false),
      NavigationDecision::AllowHttps
    );
    let space_worker = Url::parse("https://app.meta-agents-apps.workers.dev/").unwrap();
    assert_eq!(
      classify_top_level_url(&muse, &space_worker, false),
      NavigationDecision::AllowHttps
    );
  }

  #[test]
  fn muse_connector_oauth_url_detection() {
    for allowed in [
      "https://api.notion.com/v1/oauth/authorize?client_id=abc&redirect_uri=https://muse.ai/cb&response_type=code",
      "https://github.com/login/oauth/authorize?client_id=123&scope=repo",
      "https://slack.com/oauth/v2/authorize?client_id=456&state=xyz",
      "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=789&response_type=code&redirect_uri=https://muse.ai/cb",
      "https://connect.pipedream.com/oauth/start?token=t1",
      "https://example.com/custom?response_type=code&redirect_uri=https://muse.ai/callback",
    ] {
      let u = Url::parse(allowed).unwrap();
      assert!(SessionManager::is_muse_connector_oauth_url(&u), "expected allow: {allowed}");
    }
    for rejected in [
      "http://github.com/login/oauth/authorize?client_id=123",
      "https://accounts.google.com/o/oauth2/v2/auth?client_id=123&redirect_uri=https://muse.ai/cb",
      "https://github.com/user/repo",
      "https://example.com/post/hello-world",
    ] {
      let u = Url::parse(rejected).unwrap();
      assert!(!SessionManager::is_muse_connector_oauth_url(&u), "expected reject: {rejected}");
    }
  }

  #[tokio::test]
  async fn group_chat_eligibility_and_member_validation() {
    let temp_dir = std::env::temp_dir().join(format!("maam-group-test-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let store_path = temp_dir.join("accounts.json");

    let valid_uuid = "00000000-0000-4000-8000-000000000101";
    let expired_uuid = "00000000-0000-4000-8000-000000000102";
    let logged_out_uuid = "00000000-0000-4000-8000-000000000103";

    let mut valid_acc = make_test_account(ProviderId::muse(), valid_uuid, "Muse1");
    valid_acc.auth_state = AuthState::Authenticated;
    valid_acc.cookie_expires_at_ms = Some(now_ms() + 86_400_000);

    let mut expired_acc = make_test_account(ProviderId::hark(), expired_uuid, "HarkExpired");
    expired_acc.auth_state = AuthState::Authenticated;
    expired_acc.cookie_expires_at_ms = Some(1_000);

    let mut logged_out_acc = make_test_account(ProviderId::muse(), logged_out_uuid, "Out");
    logged_out_acc.auth_state = AuthState::LoggedOut;

    let initial = AccountsStoreFile {
      version: crate::storage::STORE_VERSION,
      accounts: vec![valid_acc.clone(), expired_acc.clone(), logged_out_acc.clone()],
      last_committed: None,
      pending_cleanup: Vec::new(),
      group_chats: Vec::new(),
      external_agents: Vec::new(),
      cue_direct_chats: Vec::new(),
      proxy_pools: Vec::new(),
      custom_providers: Vec::new(),
      prompt_templates: Vec::new(),
      notes: Vec::new(),
      cloud_account: crate::storage::CloudAccountSession::default(),
      settings: AppSettings::default(),
    };
    save_store_atomic(&store_path, &initial).unwrap();

    let mgr = SessionManager::new(temp_dir.clone());
    let locked = mgr.inner.lock().await;
    let valid_key = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: valid_uuid.to_string(),
    };
    let expired_key = AccountKey {
      provider_id: ProviderId::hark(),
      uuid: expired_uuid.to_string(),
    };
    let out_key = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: logged_out_uuid.to_string(),
    };

    let deduped = SessionManager::normalize_group_members(
      &locked,
      vec![valid_key.clone(), valid_key.clone()],
      None,
    )
    .unwrap();
    assert_eq!(deduped, vec![valid_key]);
    assert!(SessionManager::normalize_group_members(&locked, vec![expired_key], None).is_err());
    assert!(SessionManager::normalize_group_members(&locked, vec![out_key], None).is_err());
    assert!(SessionManager::normalize_group_members(&locked, vec![], None).is_err());

    drop(locked);
    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[test]
  fn parse_at_mentions_resolves_order_longest_match_and_all() {
    let k1 = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "00000000-0000-4000-8000-000000000001".to_string(),
    };
    let k2 = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "00000000-0000-4000-8000-000000000002".to_string(),
    };
    let k3 = AccountKey {
      provider_id: ProviderId::hark(),
      uuid: "00000000-0000-4000-8000-000000000003".to_string(),
    };
    let members = vec![
      (k1.clone(), "m1".to_string()),
      (k2.clone(), "m10".to_string()),
      (k3.clone(), "小脑袋".to_string()),
    ];

    assert_eq!(
      SessionManager::parse_at_mentions("test @m10 请和 @小脑袋帮我看看 @m1 @m10", &members),
      (false, vec![k2.clone(), k3.clone(), k1.clone()])
    );
    assert_eq!(
      SessionManager::parse_at_mentions("email test@m1.com 不应触发", &members),
      (false, vec![])
    );
    assert_eq!(
      SessionManager::parse_at_mentions("请 @全体成员 给出结论", &members),
      (true, vec![])
    );
    assert_eq!(
      SessionManager::parse_at_mentions("@all 总结", &members),
      (true, vec![])
    );

    let dup_muse = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "00000000-0000-4000-8000-000000000004".to_string(),
    };
    let dup_cue = AccountKey {
      provider_id: ProviderId::cue(),
      uuid: "00000000-0000-4000-8000-000000000005".to_string(),
    };
    let dup_members = vec![
      (dup_muse.clone(), "same@gmail.com".to_string()),
      (dup_cue.clone(), "same@gmail.com".to_string()),
    ];
    assert_eq!(
      SessionManager::parse_at_mentions("@same@gmail.com(Cue) 你好", &dup_members),
      (false, vec![dup_cue.clone()])
    );
    assert_eq!(
      SessionManager::strip_routing_mentions("@same@gmail.com(Cue) 你好", &dup_members),
      "你好"
    );

    let m1 = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "aa112233-0000-4000-8000-000000000001".to_string(),
    };
    let m2 = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "bb445566-0000-4000-8000-000000000002".to_string(),
    };
    let same_provider_members = vec![
      (m1.clone(), "work@gmail.com".to_string()),
      (m2.clone(), "work@gmail.com".to_string()),
    ];
    let tok2 = SessionManager::format_disambiguated_member_mention_token(
      &m2,
      "work@gmail.com",
      &same_provider_members,
    );
    assert_eq!(tok2, "work@gmail.com(Muse#bb4455)");
    assert_eq!(
      SessionManager::parse_at_mentions(&format!("请 @{tok2} 执行任务"), &same_provider_members),
      (false, vec![m2.clone()])
    );
    assert_eq!(
      SessionManager::select_a2a_relay_targets(
        &format!("已完成，下一步交给 @{tok2} 复核"),
        &m1,
        &same_provider_members,
        &[],
        2,
        false,
        3,
      ),
      vec![m2]
    );
  }

  #[cfg(desktop)]
  #[tokio::test]
  async fn group_turn_prompt_differential_sync_relay_and_rename() {
    let temp_dir = std::env::temp_dir().join(format!("maam-group-prompt-test-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let store_path = temp_dir.join("accounts.json");

    let u1 = "00000000-0000-4000-8000-000000000201";
    let u2 = "00000000-0000-4000-8000-000000000202";
    let u_removed = "00000000-0000-4000-8000-000000000203";

    let mut a1 = make_test_account(ProviderId::muse(), u1, "架构师-小明");
    a1.auth_state = AuthState::Authenticated;
    let mut a2 = make_test_account(ProviderId::hark(), u2, "代码审查-小红");
    a2.auth_state = AuthState::Authenticated;

    let k1 = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: u1.to_string(),
    };
    let k2 = AccountKey {
      provider_id: ProviderId::hark(),
      uuid: u2.to_string(),
    };
    let k_removed = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: u_removed.to_string(),
    };

    let group_id = "grp-prompt-1".to_string();
    let group = GroupChatRecord {
      id: group_id.clone(),
      name: "架构评审群".to_string(),
      members: vec![k1.clone(), k2.clone()],
      created_at_ms: 100,
      shared_context: "核心约束：低内存，禁止写注释".to_string(),
      shared_skills: vec![
        GroupSharedSkill {
          id: "sk1".to_string(),
          name: "简洁输出".to_string(),
          description: String::new(),
          content: "只输出结论与风险".to_string(),
          enabled: true,
        },
        GroupSharedSkill {
          id: "sk2".to_string(),
          name: "已禁用".to_string(),
          description: String::new(),
          content: "不应注入此条技能".to_string(),
          enabled: false,
        },
      ],
      member_roles: vec![GroupMemberRole {
        member: k2.clone(),
        role: "审查并发与边界条件".to_string(),
        cue_agent_uid: None,
        work_note: "个人长期工作笔记：优先核对锁顺序".to_string(),
        work_note_updated_at_ms: 100,
        muse_session_mode: None,
      }],
      workflow_mode: GroupWorkflowMode::Parallel,
      max_relay_hops: 2,
      commander: None,
      thread_bindings: Vec::new(),
      cross_member_context: true,
      allow_relay_return: true,
      max_revisits_per_member: 3,
      task_cards: Vec::new(),
      relay_templates: Vec::new(),
      automation: Default::default(),
      muse_session_mode: None,
      messages: vec![
        GroupChatMessage {
          id: "msg-old-removed".to_string(),
          role: "assistant".to_string(),
          sender: Some(k_removed),
          sender_name: "离职成员-旧名".to_string(),
          content: "历史保留正文内容".to_string(),
          created_at_ms: 90,
          status: GroupReplyStatus::Done,
          targets: Vec::new(),
          error: None,
          stage_label: None,
          hop_depth: 0,
          auto_routed_channel: None,
          media: Vec::new(),
          pending_approval: None,
          remote_id: None,
          note_actions: Vec::new(),
          reply_to_id: None,
          task: None,
        },
        GroupChatMessage {
          id: "msg-u-1".to_string(),
          role: "user".to_string(),
          sender: None,
          sender_name: "我".to_string(),
          content: "@架构师-小明 @代码审查-小红 请评审".to_string(),
          created_at_ms: 100,
          status: GroupReplyStatus::Done,
          targets: vec![k1.clone(), k2.clone()],
          error: None,
          stage_label: None,
          hop_depth: 0,
          auto_routed_channel: None,
          media: Vec::new(),
          pending_approval: None,
          remote_id: None,
          note_actions: Vec::new(),
          reply_to_id: None,
          task: None,
        },
        GroupChatMessage {
          id: "msg-a-1".to_string(),
          role: "assistant".to_string(),
          sender: Some(k1.clone()),
          sender_name: "架构师-小明".to_string(),
          content: "建议保持上限 2 并发以控制内存".to_string(),
          created_at_ms: 101,
          status: GroupReplyStatus::Done,
          targets: Vec::new(),
          error: None,
          stage_label: None,
          hop_depth: 0,
          auto_routed_channel: None,
          media: Vec::new(),
          pending_approval: None,
          remote_id: None,
          note_actions: Vec::new(),
          reply_to_id: None,
          task: None,
        },
        GroupChatMessage {
          id: "msg-a-2".to_string(),
          role: "assistant".to_string(),
          sender: Some(k2.clone()),
          sender_name: "代码审查-小红".to_string(),
          content: String::new(),
          created_at_ms: 102,
          status: GroupReplyStatus::Queued,
          targets: Vec::new(),
          error: None,
          stage_label: None,
          hop_depth: 0,
          auto_routed_channel: None,
          media: Vec::new(),
          pending_approval: None,
          remote_id: None,
          note_actions: Vec::new(),
          reply_to_id: None,
          task: None,
        },
      ],
    };

    let initial = AccountsStoreFile {
      version: crate::storage::STORE_VERSION,
      accounts: vec![a1, a2],
      last_committed: None,
      pending_cleanup: Vec::new(),
      group_chats: vec![group],
      external_agents: Vec::new(),
      cue_direct_chats: Vec::new(),
      proxy_pools: Vec::new(),
      custom_providers: Vec::new(),
      prompt_templates: Vec::new(),
      notes: Vec::new(),
      cloud_account: crate::storage::CloudAccountSession::default(),
      settings: AppSettings::default(),
    };
    save_store_atomic(&store_path, &initial).unwrap();

    let mgr = SessionManager::new(temp_dir.clone());

    let (_, _, p1, fp1, delivered_ids) = mgr
      .build_turn_prompt_for_member(
        &group_id,
        &k2,
        11,
        "msg-a-2",
        "msg-u-1",
        "@架构师-小明 @代码审查-小红 请评审",
        None,
        0,
      )
      .await
      .unwrap();
    assert!(p1.contains("请侧重从「审查并发与边界条件」视角回答。"));
    assert!(p1.contains("参考背景：\n核心约束：低内存，禁止写注释"));
    assert!(p1.contains("回答要求：\n- 《简洁输出》：只输出结论与风险"));
    assert!(!p1.contains("不应注入此条技能"));
    assert!(!p1.contains("[上文纪要]"));
    assert!(p1.contains("问题：\n请评审"));
    assert!(!p1.contains("@架构师-小明"));
    assert!(!p1.contains("协同"));
    assert!(!p1.contains("分工"));

    let email_members = vec![
      (k1.clone(), "alice@example.com".to_string()),
      (k2.clone(), "bob@example.com".to_string()),
    ];
    let stripped = SessionManager::strip_routing_mentions(
      "@alice@example.com @bob@example.com 帮我分析一下市面上有哪些渠道可以免费试用该模型",
      &email_members,
    );
    assert_eq!(stripped, "帮我分析一下市面上有哪些渠道可以免费试用该模型");
    assert_eq!(SessionManager::sanitize_history_assistant_text("仍在发送中\n空闲中"), None);
    assert_eq!(
      SessionManager::sanitize_history_assistant_text("我不和其他账号的助手一起协作分工，但直接找我能查资料"),
      Some("直接找我能查资料".to_string())
    );

    {
      let mut locked = mgr.inner.lock().await;
      locked
        .group_context_synced
        .insert((group_id.clone(), k2.clone()), (11, fp1));
      locked
        .group_member_context_ids
        .insert((group_id.clone(), k2.clone()), delivered_ids.into_iter().collect());
    }
    let (_, _, p2, fp2, _) = mgr
      .build_turn_prompt_for_member(&group_id, &k2, 11, "msg-a-2", "msg-u-1", "继续确认", None, 0)
      .await
      .unwrap();
    assert_eq!(fp1, fp2);
    assert_eq!(p2, "继续确认");

    let (_, _, p3, _, _) = mgr
      .build_turn_prompt_for_member(&group_id, &k2, 22, "msg-a-2", "msg-u-1", "重连后继续", None, 0)
      .await
      .unwrap();
    assert!(p3.contains("参考背景：\n核心约束：低内存，禁止写注释"));

    let new_skill = vec![GroupSharedSkill {
      id: "sk1".to_string(),
      name: "简洁输出".to_string(),
      description: String::new(),
      content: "只输出结论与风险".to_string(),
      enabled: true,
    }];
    let new_roles = vec![GroupMemberRole {
      member: k2.clone(),
      role: "审查并发与边界条件".to_string(),
      cue_agent_uid: None,
      work_note: String::new(),
      work_note_updated_at_ms: 0,
      muse_session_mode: None,
    }];
    mgr
      .update_group_knowledge(
        group_id.clone(),
        "新上下文：已通过压力测试".to_string(),
        new_skill,
        new_roles,
        None,
      )
      .await
      .unwrap();
    let (_, _, p4, _, _) = mgr
      .build_turn_prompt_for_member(&group_id, &k2, 11, "msg-a-2", "msg-u-1", "检查新上下文", None, 0)
      .await
      .unwrap();
    assert!(p4.contains("参考背景：\n新上下文：已通过压力测试"));

    {
      let mut locked = mgr.inner.lock().await;
      locked.store.accounts[0].alias = "资深架构-大明".to_string();
    }
    let (_, _, p5, _, _) = mgr
      .build_turn_prompt_for_member(
        &group_id,
        &k2,
        11,
        "msg-a-2",
        "msg-u-1",
        "复核备注同步",
        Some("请做交叉评审"),
        0,
      )
      .await
      .unwrap();
    assert!(p5.contains("[阶段要求]\n请做交叉评审"));
    assert!(p5.contains("[背景资料]\n新上下文：已通过压力测试"));
    assert!(p5.contains("- 资深架构-大明: 建议保持上限 2 并发以控制内存"));
    assert!(p5.contains("- 离职成员-旧名: 历史保留正文内容"));

    let (_, _, p5_muse, _, _) = mgr
      .build_turn_prompt_for_member(
        &group_id,
        &k1,
        11,
        "msg-a-2",
        "msg-u-1",
        "复核备注同步",
        Some("请做交叉评审"),
        0,
      )
      .await
      .unwrap();
    assert!(p5_muse.contains("- 资深架构-大明: 建议保持上限 2 并发以控制内存"));
    assert!(p5_muse.contains("- 离职成员-旧名: 历史保留正文内容"));

    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[cfg(desktop)]
  #[tokio::test]
  async fn hybrid_external_agents_a2a_anti_loop_and_thread_bindings() {
    let temp_dir = std::env::temp_dir().join(format!("maam-hybrid-group-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let mgr = SessionManager::new(temp_dir.clone());

    let api_snap = mgr
      .upsert_external_agent(
        None,
        ExternalAgentKind::OpenaiApi,
        "DeepSeek-API".to_string(),
        "https://api.deepseek.com/v1".to_string(),
        "sk-demo".to_string(),
        "deepseek-chat".to_string(),
        String::new(),
        vec![],
        None,
        Some("deepseek".to_string()),
        Some(false),
        Some(false),
        None,
      )
      .await
      .expect("create api agent");
    assert_eq!(api_snap.external_agents.len(), 1);
    let api_key = api_snap.external_agents[0].account_key();

    let cli_snap = mgr
      .upsert_external_agent(
        None,
        ExternalAgentKind::LocalCli,
        "ClaudeCLI".to_string(),
        String::new(),
        String::new(),
        String::new(),
        "claude".to_string(),
        vec!["-p".to_string()],
        None,
        None,
        None,
        None,
        None,
      )
      .await
      .expect("create cli agent");
    assert_eq!(cli_snap.external_agents.len(), 2);
    let cli_key = cli_snap.external_agents[1].account_key();

    let k3 = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "00000000-0000-4000-8000-000000000333".to_string(),
    };
    let members = vec![
      (api_key.clone(), "DeepSeek-API".to_string()),
      (cli_key.clone(), "ClaudeCLI".to_string()),
      (k3.clone(), "Muse-C".to_string()),
    ];
    let picked = SessionManager::select_a2a_relay_targets(
      "我先给出初稿，请 @DeepSeek-API 自查无意义，请 @ClaudeCLI 复核，也可问 @Muse-C",
      &api_key,
      &members,
      &[api_key.clone()],
      2,
      false,
      3,
    );
    assert_eq!(picked, vec![cli_key.clone(), k3.clone()]);

    let visited_blocked = SessionManager::select_a2a_relay_targets(
      "再交回 @DeepSeek-API 或 @ClaudeCLI",
      &k3,
      &members,
      &[api_key.clone(), cli_key.clone(), k3.clone()],
      2,
      false,
      3,
    );
    assert!(visited_blocked.is_empty());

    let visited_returned = SessionManager::select_a2a_relay_targets(
      "退回给 @DeepSeek-API 修改",
      &k3,
      &members,
      &[api_key.clone(), cli_key.clone(), k3.clone()],
      2,
      true,
      2,
    );
    assert_eq!(visited_returned, vec![api_key.clone()]);

    let return_capped = SessionManager::select_a2a_relay_targets(
      "再次退回 @DeepSeek-API",
      &k3,
      &members,
      &[api_key.clone(), api_key.clone(), cli_key.clone(), k3.clone()],
      2,
      true,
      2,
    );
    assert!(return_capped.is_empty());

    let mut acc = make_test_account(ProviderId::muse(), &k3.uuid, "Muse-C");
    acc.auth_state = AuthState::Authenticated;
    {
      let mut locked = mgr.inner.lock().await;
      locked.store.accounts.push(acc);
      locked.store.group_chats.push(GroupChatRecord {
        id: "g-hybrid-1".to_string(),
        name: "混合群".to_string(),
        members: vec![api_key.clone(), cli_key.clone(), k3.clone()],
        created_at_ms: 1,
        messages: vec![],
        shared_context: "背景约束：低功耗".to_string(),
        shared_skills: vec![],
        member_roles: vec![],
        workflow_mode: GroupWorkflowMode::A2aRelay,
        max_relay_hops: 2,
        commander: None,
        thread_bindings: vec![GroupThreadBinding {
          member: k3.clone(),
          thread_url: "https://muse.ai/c/bound-1".to_string(),
          updated_at_ms: 1,
        }],
        cross_member_context: true,
        allow_relay_return: true,
        max_revisits_per_member: 3,
        task_cards: Vec::new(),
        relay_templates: Vec::new(),
        automation: Default::default(),
        muse_session_mode: None,
      });
    }

    let (sys, usr, full, _, _) = mgr
      .build_turn_prompt_for_member("g-hybrid-1", &api_key, 0, "m1", "u1", "开始评审", None, 0)
      .await
      .unwrap();
    assert!(sys.contains("[背景资料]\n背景约束：低功耗"));
    assert!(usr.contains("[接力标记说明]"));
    assert!(full.contains("ClaudeCLI"));

    let wf_snap = mgr
      .update_group_workflow("g-hybrid-1".to_string(), GroupWorkflowMode::Review, 3, None, None, None, None)
      .await
      .unwrap();
    assert_eq!(wf_snap.group_chats[0].workflow_mode, GroupWorkflowMode::Review);
    assert_eq!(wf_snap.group_chats[0].max_relay_hops, 3);

    let reset_snap = mgr
      .reset_group_thread_binding("g-hybrid-1".to_string(), k3.clone())
      .await
      .unwrap();
    assert!(reset_snap.group_chats[0].thread_bindings.is_empty());

    let del_snap = mgr.delete_external_agent(api_key.uuid).await.unwrap();
    assert_eq!(del_snap.external_agents.len(), 1);
    assert!(!del_snap.group_chats[0].members.iter().any(|m| m.provider_id.is_api()));

    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[tokio::test]
  async fn evaluate_account_quota_handles_muse_extra_hark_caps_and_remaining_fallback() {
    let sanitized = SessionManager::sanitize_shared_context_for_prompt(
      "核心约束：低内存\n[本轮结论汇总 · 可以帮我做什么]\n- a@gmail.com: 回复一\n- b@x.com: 回复二\n- 备注: 保留",
    );
    assert_eq!(
      sanitized,
      "核心约束：低内存\n已有结论（议题：可以帮我做什么）\n- 观点1: 回复一\n- 观点2: 回复二\n- 备注: 保留"
    );
    let mut muse_healthy = make_test_account(
      ProviderId::muse(),
      "00000000-0000-4000-8000-000000000401",
      "Muse-Healthy",
    );
    muse_healthy.quota_detail = Some(QuotaDetail {
      plan_label: "5小时".to_string(),
      plan_value: "剩余 80%".to_string(),
      plan_subtext: None,
      plan_used_percent: Some(20),
      extra_label: None,
      extra_value: None,
      extra_subtext: None,
      extra_used_percent: None,
    });
    let eval_healthy = evaluate_account_quota(&muse_healthy);
    assert!(!eval_healthy.depleted);
    assert!(eval_healthy.sticky_ok);
    assert_eq!(eval_healthy.tier, 0);
    assert_eq!(eval_healthy.effective_used_pct, 20);

    let mut muse_using_extra = make_test_account(
      ProviderId::muse(),
      "00000000-0000-4000-8000-000000000402",
      "Muse-Extra",
    );
    muse_using_extra.quota_detail = Some(QuotaDetail {
      plan_label: "5小时".to_string(),
      plan_value: "用尽".to_string(),
      plan_subtext: None,
      plan_used_percent: Some(100),
      extra_label: Some("额外".to_string()),
      extra_value: Some("剩余 70%".to_string()),
      extra_subtext: None,
      extra_used_percent: Some(30),
    });
    let eval_extra = evaluate_account_quota(&muse_using_extra);
    assert!(!eval_extra.depleted);
    assert_eq!(eval_extra.tier, 1);
    assert_eq!(eval_extra.effective_used_pct, 30);

    let mut hark_monthly_full = make_test_account(
      ProviderId::hark(),
      "00000000-0000-4000-8000-000000000403",
      "Hark-MonthFull",
    );
    hark_monthly_full.quota_detail = Some(QuotaDetail {
      plan_label: "每日".to_string(),
      plan_value: "剩余 90%".to_string(),
      plan_subtext: None,
      plan_used_percent: Some(10),
      extra_label: Some("月上限".to_string()),
      extra_value: Some("已满".to_string()),
      extra_subtext: None,
      extra_used_percent: Some(100),
    });
    let eval_hark = evaluate_account_quota(&hark_monthly_full);
    assert!(eval_hark.depleted);
    assert!(!eval_hark.sticky_ok);

    let mut rem_fallback = make_test_account(
      ProviderId::muse(),
      "00000000-0000-4000-8000-000000000404",
      "Muse-RemFallback",
    );
    rem_fallback.quota_percent = Some(10);
    let eval_rem = evaluate_account_quota(&rem_fallback);
    assert!(!eval_rem.depleted);
    assert!(!eval_rem.sticky_ok);
    assert_eq!(eval_rem.effective_used_pct, 90);
    assert_eq!(eval_rem.tier, 1);
  }

  #[tokio::test]
  async fn auto_channel_routing_sticky_quota_switch_cooldown_and_failover() {
    let temp_dir = std::env::temp_dir().join(format!("maam-auto-route-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let mgr = SessionManager::new(temp_dir.clone());

    let k1 = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "00000000-0000-4000-8000-000000000501".to_string(),
    };
    let k2 = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "00000000-0000-4000-8000-000000000502".to_string(),
    };
    let k3 = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "00000000-0000-4000-8000-000000000503".to_string(),
    };

    let mut a1 = make_test_account(ProviderId::muse(), &k1.uuid, "Muse-1");
    a1.auth_state = AuthState::Authenticated;
    a1.quota_percent = Some(60); // 40% used
    let mut a2 = make_test_account(ProviderId::muse(), &k2.uuid, "Muse-2");
    a2.auth_state = AuthState::Authenticated;
    a2.quota_percent = Some(90); // 10% used (highest remaining)
    let mut a3 = make_test_account(ProviderId::muse(), &k3.uuid, "Muse-3");
    a3.auth_state = AuthState::Authenticated;
    a3.quota_percent = Some(0); // depleted

    let mut locked = mgr.inner.lock().await;
    locked.store.accounts = vec![a1, a2, a3];
    locked.store.group_chats.push(GroupChatRecord {
      id: "g-auto-1".to_string(),
      name: "自动轮换群".to_string(),
      members: vec![k1.clone(), k2.clone(), k3.clone()],
      created_at_ms: 1,
      messages: Vec::new(),
      shared_context: String::new(),
      shared_skills: Vec::new(),
      member_roles: Vec::new(),
      workflow_mode: GroupWorkflowMode::Parallel,
      max_relay_hops: 2,
      commander: None,
      thread_bindings: Vec::new(),
      cross_member_context: true,
      allow_relay_return: true,
      max_revisits_per_member: 3,
      task_cards: Vec::new(),
      relay_templates: Vec::new(),
      automation: Default::default(),
      muse_session_mode: None,
    });
    let eligible = SessionManager::collect_group_eligible_members_locked(&locked, 0);

    // 首次选择剩余额度最高的 Muse-2
    let (picked1, _) = SessionManager::select_auto_channel_account_locked(
      &locked,
      "g-auto-1",
      &ProviderId::muse(),
      &eligible,
      &[],
      1_000,
    )
    .unwrap();
    assert_eq!(picked1, k2);

    // 粘性复用：即使 Muse-2 用量涨到 70%（仍 <85%），且 Muse-1 更空闲，仍继续粘性复用 Muse-2
    locked
      .group_channel_last_account
      .insert(("g-auto-1".to_string(), ProviderId::muse()), k2.clone());
    locked.store.accounts[1].quota_percent = Some(30); // 70% used
    let (picked_sticky, _) = SessionManager::select_auto_channel_account_locked(
      &locked,
      "g-auto-1",
      &ProviderId::muse(),
      &eligible,
      &[],
      2_000,
    )
    .unwrap();
    assert_eq!(picked_sticky, k2);

    // 阈值切换：Muse-2 用量 >=85% 后自动切换到剩余最多的 Muse-1
    locked.store.accounts[1].quota_percent = Some(10); // 90% used
    let (picked_switch, _) = SessionManager::select_auto_channel_account_locked(
      &locked,
      "g-auto-1",
      &ProviderId::muse(),
      &eligible,
      &[],
      3_000,
    )
    .unwrap();
    assert_eq!(picked_switch, k1);

    // 冷却与故障转移排除：Muse-1 进入冷却后，即使 Muse-2 偏低也优先于冷却中的 Muse-1；且耗尽的 Muse-3 不会被选到
    locked
      .account_cooldown_until_ms
      .insert(k1.clone(), 50_000);
    let (picked_cooldown_avoid, _) = SessionManager::select_auto_channel_account_locked(
      &locked,
      "g-auto-1",
      &ProviderId::muse(),
      &eligible,
      &[],
      4_000,
    )
    .unwrap();
    assert_eq!(picked_cooldown_avoid, k2);

    // 仅剩耗尽账号时返回清晰错误
    let err = SessionManager::select_auto_channel_account_locked(
      &locked,
      "g-auto-1",
      &ProviderId::muse(),
      &eligible,
      &[k1, k2],
      5_000,
    )
    .unwrap_err();
    assert!(err.contains("耗尽") || err.contains("待授权"));

    drop(locked);
    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[tokio::test]
  async fn resolve_group_dispatch_targets_enforces_same_channel_mutual_exclusion() {
    let temp_dir = std::env::temp_dir().join(format!("maam-auto-mutex-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let mgr = SessionManager::new(temp_dir.clone());

    let m1 = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "00000000-0000-4000-8000-000000000601".to_string(),
    };
    let m2 = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "00000000-0000-4000-8000-000000000602".to_string(),
    };
    let h1 = AccountKey {
      provider_id: ProviderId::hark(),
      uuid: "00000000-0000-4000-8000-000000000603".to_string(),
    };
    let h2 = AccountKey {
      provider_id: ProviderId::hark(),
      uuid: "00000000-0000-4000-8000-000000000604".to_string(),
    };

    let mut am1 = make_test_account(ProviderId::muse(), &m1.uuid, "Muse1");
    am1.auth_state = AuthState::Authenticated;
    am1.quota_percent = Some(50);
    let mut am2 = make_test_account(ProviderId::muse(), &m2.uuid, "Muse2");
    am2.auth_state = AuthState::Authenticated;
    am2.quota_percent = Some(90);
    let mut ah1 = make_test_account(ProviderId::hark(), &h1.uuid, "Hark1");
    ah1.auth_state = AuthState::Authenticated;
    ah1.quota_percent = Some(20);
    let mut ah2 = make_test_account(ProviderId::hark(), &h2.uuid, "Hark2");
    ah2.auth_state = AuthState::Authenticated;
    ah2.quota_percent = Some(80);

    let mut locked = mgr.inner.lock().await;
    locked.store.accounts = vec![am1, am2, ah1, ah2];
    locked.store.group_chats.push(GroupChatRecord {
      id: "g-mutex-1".to_string(),
      name: "互斥测试群".to_string(),
      members: vec![m1.clone(), m2.clone(), h1.clone(), h2.clone()],
      created_at_ms: 1,
      messages: Vec::new(),
      shared_context: String::new(),
      shared_skills: Vec::new(),
      member_roles: Vec::new(),
      workflow_mode: GroupWorkflowMode::Parallel,
      max_relay_hops: 2,
      commander: None,
      thread_bindings: Vec::new(),
      cross_member_context: true,
      allow_relay_return: true,
      max_revisits_per_member: 3,
      task_cards: Vec::new(),
      relay_templates: Vec::new(),
      automation: Default::default(),
      muse_session_mode: None,
    });
    let eligible = SessionManager::collect_group_eligible_members_locked(&locked, 0);

    // 显式点名 @Muse1 + 同时传 auto_channels=["muse", "hark"]：
    // Muse 渠道与 @Muse1 互斥被过滤；跨渠道的 Hark 自动按最高剩余额度选中 Hark2
    let routed = SessionManager::resolve_group_dispatch_targets_locked(
      &mut locked,
      "g-mutex-1",
      "@Muse1 请看下",
      &eligible,
      Some(vec![m2.clone()]),
      Some(vec!["muse".to_string(), "hark".to_string()]),
      10_000,
    )
    .unwrap();
    assert_eq!(routed.len(), 2);
    assert_eq!(routed[0].0, m1);
    assert_eq!(routed[0].2, None);
    assert_eq!(routed[1].0, h2);
    assert_eq!(routed[1].2, Some(ProviderId::hark()));

    // 无正文 @，仅传 target_members=[Muse1] + auto_channels=["muse", "hark"]
    let routed_chip = SessionManager::resolve_group_dispatch_targets_locked(
      &mut locked,
      "g-mutex-1",
      "对比这两种实现",
      &eligible,
      Some(vec![m1.clone()]),
      Some(vec!["muse".to_string(), "hark".to_string()]),
      11_000,
    )
    .unwrap();
    assert_eq!(routed_chip.len(), 2);
    assert_eq!(routed_chip[0].0, m1);
    assert_eq!(routed_chip[0].2, None);
    assert_eq!(routed_chip[1].0, h2);
    assert_eq!(routed_chip[1].2, Some(ProviderId::hark()));

    drop(locked);
    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[test]
  fn clean_reply_text_and_hark_prompt_adaptation() {
    assert_eq!(
      SessionManager::clean_extracted_reply_text("Gemini 说\n收到！你好，有什么我可以帮你的吗？"),
      "收到！你好，有什么我可以帮你的吗？"
    );
    assert_eq!(
      SessionManager::clean_extracted_reply_text("Gemini said: Hello there"),
      "Hello there"
    );
    assert_eq!(
      SessionManager::clean_extracted_reply_text("Gemini 说"),
      ""
    );
    assert_eq!(
      SessionManager::clean_extracted_reply_text("Gemini 说的是对的，确实如此。"),
      "Gemini 说的是对的，确实如此。"
    );

    assert_eq!(
      SessionManager::adapt_question_for_hark("各位好，收到请回复"),
      "你好，收到请回复"
    );
    assert_eq!(
      SessionManager::adapt_question_for_hark("大家觉得这个方案怎么样"),
      "你觉得这个方案怎么样"
    );
    assert_eq!(
      SessionManager::adapt_question_for_hark("大部分情况不受影响"),
      "大部分情况不受影响"
    );

    let hark_ctx = SessionManager::sanitize_shared_context_for_hark(
      "[本轮结论汇总 · API方案]\n- a@gmail.com: 使用 REST\n- 约束: 低内存",
    );
    assert!(hark_ctx.contains("背景要点（API方案）："));
    assert!(hark_ctx.contains("- 使用 REST"));
    assert!(!hark_ctx.contains("观点1"));
  }

  #[tokio::test]
  async fn page_error_state_tracks_excludes_group_members_and_clears_on_recovery_or_logout() {
    let temp_dir = std::env::temp_dir().join(format!("maam-page-err-test-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let store_path = temp_dir.join("accounts.json");

    let mut a1 = make_test_account(
      ProviderId::muse(),
      "00000000-0000-4000-8000-000000000901",
      "Muse-Err",
    );
    a1.auth_state = AuthState::Authenticated;
    let mut a2 = make_test_account(
      ProviderId::muse(),
      "00000000-0000-4000-8000-000000000902",
      "Muse-Ok",
    );
    a2.auth_state = AuthState::Authenticated;

    let k1 = AccountKey {
      provider_id: a1.provider_id.clone(),
      uuid: a1.uuid.clone(),
    };
    let k2 = AccountKey {
      provider_id: a2.provider_id.clone(),
      uuid: a2.uuid.clone(),
    };

    let initial = AccountsStoreFile {
      version: crate::storage::STORE_VERSION,
      accounts: vec![a1, a2],
      last_committed: None,
      pending_cleanup: Vec::new(),
      group_chats: vec![GroupChatRecord {
        id: "g-err-1".to_string(),
        name: "异常状态测试群".to_string(),
        members: vec![k1.clone(), k2.clone()],
        created_at_ms: 1,
        messages: vec![],
        shared_context: String::new(),
        shared_skills: vec![],
        member_roles: vec![],
        workflow_mode: GroupWorkflowMode::Parallel,
        max_relay_hops: 2,
        commander: None,
        thread_bindings: vec![],
        cross_member_context: true,
        allow_relay_return: true,
        max_revisits_per_member: 3,
        task_cards: Vec::new(),
        relay_templates: Vec::new(),
        automation: Default::default(),
        muse_session_mode: None,
      }],
      external_agents: Vec::new(),
      cue_direct_chats: Vec::new(),
      proxy_pools: Vec::new(),
      custom_providers: Vec::new(),
      prompt_templates: Vec::new(),
      notes: Vec::new(),
      cloud_account: crate::storage::CloudAccountSession::default(),
      settings: AppSettings::default(),
    };
    save_store_atomic(&store_path, &initial).unwrap();

    let mgr = SessionManager::new(temp_dir.clone());
    let vid = 42u64;
    let mut locked = mgr.inner.lock().await;
    #[cfg(desktop)]
    locked.warm_pool.insert(
      k1.clone(),
      WarmDesktopEntry {
        account_key: k1.clone(),
        view_instance_id: vid,
        webview_label: "wv-err-test".to_string(),
        popup_label: None,
        paint_ready: true,
        readiness: tokio::sync::watch::channel(Ok(true)).0,
        staged_painted: true,
        navigation_reached: true,
        load_gen: Arc::new(AtomicU64::new(1)),
        last_url: None,
        captured_identity_hint: None,
        watcher_running: false,
        probe_notify: Arc::new(tokio::sync::Notify::new()),
        last_used_ms: 1,
        proxy_timeout_deadline_ms: 0,
        alive_flag: Arc::new(AtomicBool::new(true)),
        suspended: Arc::new(AtomicBool::new(false)),
      },
    );
    #[cfg(not(desktop))]
    {
      locked.active_slot = Some(ActiveSessionSlot {
        account_key: k1.clone(),
        view_instance_id: vid,
        switch_seq: 1,
        committed: true,
      });
    }

    let snap_err = SessionManager::apply_page_error_state_locked(
      &mut locked,
      k1.clone(),
      vid,
      "页面出错，请检查代理或清理重登",
    )
    .expect("should emit snapshot on page error");
    assert_eq!(snap_err.account_errors.len(), 1);
    assert_eq!(snap_err.account_errors[0].uuid, k1.uuid);
    assert_eq!(
      snap_err.account_errors[0].message,
      "页面出错，请检查代理或清理重登"
    );

    let eligible = SessionManager::collect_group_eligible_members_locked(&locked, 0);
    assert_eq!(eligible, vec![(k2.clone(), "Muse-Ok".to_string())]);

    let (snap_recovered, became_auth, _, _, _) = SessionManager::apply_detected_metadata_locked(
      &mut locked,
      &k1,
      vid,
      None,
      None,
      None,
      None,
      None,
      None,
    );
    assert!(!became_auth);
    let snap_recovered = snap_recovered.expect("should emit snapshot when clearing page error");
    assert!(snap_recovered.account_errors.is_empty());
    assert_eq!(
      SessionManager::collect_group_eligible_members_locked(&locked, 0).len(),
      2
    );

    SessionManager::apply_page_error_state_locked(
      &mut locked,
      k1.clone(),
      vid,
      "登录态异常，请退出或清理重登",
    )
    .expect("re-insert page error");
    let snap_logged_out = SessionManager::apply_logged_out_state_locked(&mut locked, &k1, vid)
      .expect("should emit snapshot when transitioning to logged_out");
    assert!(snap_logged_out.account_errors.is_empty());
    assert_eq!(
      snap_logged_out
        .accounts
        .iter()
        .find(|a| a.uuid == k1.uuid)
        .unwrap()
        .auth_state,
      AuthState::LoggedOut
    );

    let _ = SessionManager::apply_page_error_state_locked(
      &mut locked,
      k1.clone(),
      vid,
      "二次异常",
    )
    .expect("insert page error while already logged out");
    let snap_still_logged_out =
      SessionManager::apply_logged_out_state_locked(&mut locked, &k1, vid)
        .expect("clearing error on already logged_out account must still emit snapshot");
    assert!(snap_still_logged_out.account_errors.is_empty());

    drop(locked);
    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[tokio::test]
  async fn soft_identity_upgrades_to_strong_email_and_reverts_placeholder_on_logout() {
    let temp_dir = std::env::temp_dir().join(format!("maam-soft-id-test-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let store_path = temp_dir.join("accounts.json");

    let mut acc = make_test_account(
      ProviderId::muse(),
      "00000000-0000-4000-8000-000000000903",
      "待登录账号",
    );
    acc.auto_alias = true;
    acc.auth_state = AuthState::Unknown;

    let key = AccountKey {
      provider_id: acc.provider_id.clone(),
      uuid: acc.uuid.clone(),
    };

    let initial = AccountsStoreFile {
      version: crate::storage::STORE_VERSION,
      accounts: vec![acc],
      last_committed: None,
      pending_cleanup: Vec::new(),
      group_chats: Vec::new(),
      external_agents: Vec::new(),
      cue_direct_chats: Vec::new(),
      proxy_pools: Vec::new(),
      custom_providers: Vec::new(),
      prompt_templates: Vec::new(),
      notes: Vec::new(),
      cloud_account: crate::storage::CloudAccountSession::default(),
      settings: AppSettings::default(),
    };
    save_store_atomic(&store_path, &initial).unwrap();

    let mgr = SessionManager::new(temp_dir.clone());
    let vid = 77u64;
    let mut locked = mgr.inner.lock().await;
    #[cfg(desktop)]
    locked.warm_pool.insert(
      key.clone(),
      WarmDesktopEntry {
        account_key: key.clone(),
        view_instance_id: vid,
        webview_label: "wv-soft-test".to_string(),
        popup_label: None,
        paint_ready: true,
        readiness: tokio::sync::watch::channel(Ok(true)).0,
        staged_painted: true,
        navigation_reached: true,
        load_gen: Arc::new(AtomicU64::new(1)),
        last_url: None,
        captured_identity_hint: None,
        watcher_running: false,
        probe_notify: Arc::new(tokio::sync::Notify::new()),
        last_used_ms: 1,
        proxy_timeout_deadline_ms: 0,
        alive_flag: Arc::new(AtomicBool::new(true)),
        suspended: Arc::new(AtomicBool::new(false)),
      },
    );
    #[cfg(not(desktop))]
    {
      locked.active_slot = Some(ActiveSessionSlot {
        account_key: key.clone(),
        view_instance_id: vid,
        switch_seq: 1,
        committed: true,
      });
    }

    // 1. Soft fallback updates alias to "已登录账号" while keeping auto_alias = true.
    let (snap1, became_auth1, _, _, _) = SessionManager::apply_detected_metadata_locked(
      &mut locked,
      &key,
      vid,
      None,
      Some("已登录账号".to_string()),
      None,
      None,
      None,
      None,
    );
    assert!(became_auth1);
    assert!(snap1.is_some());
    assert_eq!(locked.store.accounts[0].alias, "已登录账号");
    assert!(locked.store.accounts[0].auto_alias);

    // 2. Display name replaces generic "已登录账号" while still keeping auto_alias = true.
    let (snap2, _, _, _, _) = SessionManager::apply_detected_metadata_locked(
      &mut locked,
      &key,
      vid,
      None,
      Some("Alice Meta".to_string()),
      None,
      None,
      None,
      None,
    );
    assert!(snap2.is_some());
    assert_eq!(locked.store.accounts[0].alias, "Alice Meta");
    assert!(locked.store.accounts[0].auto_alias);

    // 3. Strong email overrides soft identity and clears auto_alias.
    let (snap3, _, _, _, _) = SessionManager::apply_detected_metadata_locked(
      &mut locked,
      &key,
      vid,
      Some("alice@gmail.com".to_string()),
      None,
      None,
      None,
      None,
      None,
    );
    assert!(snap3.is_some());
    assert_eq!(locked.store.accounts[0].alias, "alice@gmail.com");
    assert!(!locked.store.accounts[0].auto_alias);

    // 4. Logout on a soft-fallback placeholder reverts "已登录账号" -> "待登录账号",
    // preserves quota snapshot, clears cookie expiry, and notifies if active.
    locked.store.accounts[0].alias = "已登录账号".to_string();
    locked.store.accounts[0].auto_alias = true;
    locked.store.accounts[0].quota_text = Some("已使用 7%".to_string());
    locked.store.accounts[0].quota_percent = Some(93);
    locked.store.accounts[0].cookie_expires_at_ms = Some(1_900_000_000_000);
    locked.store.accounts[0].cookie_session_only = true;
    locked.active_slot = Some(ActiveSessionSlot {
      account_key: key.clone(),
      view_instance_id: vid,
      switch_seq: 9,
      committed: true,
    });
    let snap_out = SessionManager::apply_logged_out_state_locked(&mut locked, &key, vid)
      .expect("logout should emit snapshot");
    let out_acc = &snap_out.accounts[0];
    assert_eq!(out_acc.auth_state, AuthState::LoggedOut);
    assert_eq!(out_acc.alias, "待登录账号");
    assert!(out_acc.auto_alias);
    assert_eq!(out_acc.quota_text.as_deref(), Some("已使用 7%"));
    assert_eq!(out_acc.quota_percent, Some(93));
    assert_eq!(out_acc.cookie_expires_at_ms, None);
    assert!(!out_acc.cookie_session_only);
    assert!(snap_out
      .notice
      .as_deref()
      .is_some_and(|n| n.contains("登录态已失效")));

    drop(locked);
    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[test]
  fn format_notification_preview_truncates_and_handles_media() {
    assert_eq!(
      SessionManager::format_notification_preview("  第一行\n\n第二行  ", false, false),
      "第一行 第二行"
    );
    assert_eq!(
      SessionManager::format_notification_preview("   ", true, false),
      "[收到图片/附件回复]"
    );
    let long = "啊".repeat(90);
    let out = SessionManager::format_notification_preview(&long, false, false);
    assert_eq!(out.chars().count(), 81);
    assert!(out.ends_with('…'));
  }

  #[cfg(desktop)]
  #[test]
  fn popup_url_helpers_unwrap_shims_titles_and_downloads() {
    let shim = Url::parse(
      "https://l.meta.ai/?u=https%3A%2F%2Fexample.com%2Freport.zip&e=abc",
    )
    .unwrap();
    let unwrapped = SessionManager::unwrap_link_shim_url(&shim).unwrap();
    assert_eq!(unwrapped.as_str(), "https://example.com/report.zip");

    let regular = Url::parse("https://muse.ai/chat/123").unwrap();
    assert!(SessionManager::unwrap_link_shim_url(&regular).is_none());

    assert_eq!(SessionManager::format_popup_title(&shim), "l.meta.ai");
    assert_eq!(
      SessionManager::format_popup_title(&Url::parse("https://accounts.google.com/o/oauth2").unwrap()),
      "登录认证 · accounts.google.com"
    );
    assert_eq!(
      SessionManager::format_popup_title(&Url::parse("https://muse.ai/login").unwrap()),
      "登录认证 · muse.ai"
    );

    assert!(SessionManager::is_probable_download_url(
      &Url::parse("https://cdn.example.com/files/doc.pdf").unwrap()
    ));
    assert!(SessionManager::is_probable_download_url(
      &Url::parse("https://bucket.example.com/obj?response-content-disposition=attachment").unwrap()
    ));
    assert!(SessionManager::is_probable_download_url(
      &Url::parse("https://s3.example.com/obj?X-Amz-Signature=deadbeef").unwrap()
    ));
    assert!(!SessionManager::is_probable_download_url(
      &Url::parse("https://example.com/docs/overview").unwrap()
    ));
  }

  #[test]
  fn auth_updated_timestamp_prevents_stale_overwrite() {
    let mut local_newer = make_test_account(ProviderId::muse(), "11111111-1111-4111-8111-111111111111", "a@b.com");
    local_newer.auth_state = AuthState::Authenticated;
    local_newer.auth_updated_at_ms = 2_000_000;

    let incoming_older_ts = 1_500_000u64;
    let accept_older = local_newer.auth_state != AuthState::Authenticated
      || incoming_older_ts > local_newer.auth_updated_at_ms
      || (incoming_older_ts == 0 && local_newer.auth_updated_at_ms == 0);
    assert!(!accept_older);

    let incoming_newer_ts = 2_500_000u64;
    let accept_newer = local_newer.auth_state != AuthState::Authenticated
      || incoming_newer_ts > local_newer.auth_updated_at_ms
      || (incoming_newer_ts == 0 && local_newer.auth_updated_at_ms == 0);
    assert!(accept_newer);

    let mut local_logged_out = make_test_account(ProviderId::hark(), "22222222-2222-4222-8222-222222222222", "c@d.com");
    local_logged_out.auth_state = AuthState::LoggedOut;
    local_logged_out.auth_updated_at_ms = 2_000_000;
    let accept_recovery = local_logged_out.auth_state != AuthState::Authenticated
      || incoming_older_ts > local_logged_out.auth_updated_at_ms;
    assert!(accept_recovery);
  }

  #[tokio::test]
  async fn synced_cookie_recovery_suppresses_pingpong_push() {
    let temp_dir = std::env::temp_dir().join(format!("maam-sync-pingpong-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let store_path = temp_dir.join("accounts.json");

    let mut acc = make_test_account(
      ProviderId::muse(),
      "00000000-0000-4000-8000-000000000988",
      "sync@example.com",
    );
    acc.auth_state = AuthState::Unknown;
    acc.auth_updated_at_ms = 1_234_567;
    let key = AccountKey {
      provider_id: acc.provider_id.clone(),
      uuid: acc.uuid.clone(),
    };

    let initial = AccountsStoreFile {
      version: crate::storage::STORE_VERSION,
      accounts: vec![acc],
      last_committed: None,
      pending_cleanup: Vec::new(),
      group_chats: Vec::new(),
      external_agents: Vec::new(),
      cue_direct_chats: Vec::new(),
      proxy_pools: Vec::new(),
      custom_providers: Vec::new(),
      prompt_templates: Vec::new(),
      notes: Vec::new(),
      cloud_account: crate::storage::CloudAccountSession::default(),
      settings: AppSettings::default(),
    };
    save_store_atomic(&store_path, &initial).unwrap();

    let mgr = SessionManager::new(temp_dir.clone());
    let vid = 88u64;
    let mut locked = mgr.inner.lock().await;
    #[cfg(desktop)]
    locked.warm_pool.insert(
      key.clone(),
      WarmDesktopEntry {
        account_key: key.clone(),
        view_instance_id: vid,
        webview_label: "wv-pingpong".to_string(),
        popup_label: None,
        paint_ready: true,
        readiness: tokio::sync::watch::channel(Ok(true)).0,
        staged_painted: true,
        navigation_reached: true,
        load_gen: Arc::new(AtomicU64::new(1)),
        last_url: None,
        captured_identity_hint: None,
        watcher_running: false,
        probe_notify: Arc::new(tokio::sync::Notify::new()),
        last_used_ms: 1,
        proxy_timeout_deadline_ms: 0,
        alive_flag: Arc::new(AtomicBool::new(true)),
        suspended: Arc::new(AtomicBool::new(false)),
      },
    );
    #[cfg(not(desktop))]
    {
      locked.active_slot = Some(ActiveSessionSlot {
        account_key: key.clone(),
        view_instance_id: vid,
        switch_seq: 1,
        committed: true,
      });
    }
    locked.recent_synced_cookie_keys.insert(key.clone(), now_ms());

    let (_, became_auth, _, _, should_push_auth) = SessionManager::apply_detected_metadata_locked(
      &mut locked,
      &key,
      vid,
      None,
      None,
      None,
      None,
      None,
      None,
    );
    assert!(became_auth);
    assert!(!should_push_auth);
    assert_eq!(locked.store.accounts[0].auth_updated_at_ms, 1_234_567);

    drop(locked);
    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[tokio::test]
  async fn cue_multi_roles_in_group_and_commander_default_dispatch() {
    let temp_dir = std::env::temp_dir().join(format!("maam-cue-cmd-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let mgr = SessionManager::new(temp_dir.clone());

    let mut cue_acc = make_test_account(ProviderId::cue(), "00000000-0000-4000-8000-000000000801", "Cue号");
    cue_acc.auth_state = AuthState::Authenticated;
    cue_acc.cue_agents = vec![
      crate::storage::CueAgentProfile {
        agent_uid: "r_arch".to_string(),
        session_uid: "s_arch".to_string(),
        name: "架构师".to_string(),
        description: None,
        avatar_url: None,
        is_manus: false,
        is_custom: true,
        role_prompt: Some("负责方案拆解".to_string()),
      },
      crate::storage::CueAgentProfile {
        agent_uid: "r_qa".to_string(),
        session_uid: "s_qa".to_string(),
        name: "测试官".to_string(),
        description: None,
        avatar_url: None,
        is_manus: false,
        is_custom: true,
        role_prompt: Some("负责测试用例".to_string()),
      },
    ];
    let k_arch = AccountKey {
      provider_id: ProviderId::cue(),
      uuid: format_cue_role_uuid(&cue_acc.uuid, "r_arch"),
    };
    let k_qa = AccountKey {
      provider_id: ProviderId::cue(),
      uuid: format_cue_role_uuid(&cue_acc.uuid, "r_qa"),
    };

    let mut locked = mgr.inner.lock().await;
    locked.store.accounts.push(cue_acc);
    let normalized = SessionManager::normalize_group_members(
      &locked,
      vec![k_arch.clone(), k_qa.clone()],
      None,
    )
    .expect("two cue roles from same account should normalize");
    assert_eq!(normalized.len(), 2);

    locked.store.group_chats.push(GroupChatRecord {
      id: "g-cmd-1".to_string(),
      name: "Cue多角色指挥群".to_string(),
      members: vec![k_arch.clone(), k_qa.clone()],
      created_at_ms: 1,
      messages: Vec::new(),
      shared_context: String::new(),
      shared_skills: Vec::new(),
      member_roles: Vec::new(),
      workflow_mode: GroupWorkflowMode::Commander,
      max_relay_hops: 2,
      commander: Some(k_arch.clone()),
      thread_bindings: Vec::new(),
      cross_member_context: true,
      allow_relay_return: true,
      max_revisits_per_member: 3,
      task_cards: Vec::new(),
      relay_templates: Vec::new(),
      automation: Default::default(),
      muse_session_mode: None,
    });

    let eligible = SessionManager::collect_group_eligible_members_locked(&locked, 0);
    assert_eq!(eligible.len(), 2);
    assert_eq!(eligible[0].1, "架构师·Cue号");
    assert_eq!(eligible[1].1, "测试官·Cue号");

    let routed = SessionManager::resolve_group_dispatch_targets_locked(
      &mut locked,
      "g-cmd-1",
      "帮我设计登录模块并补充测试",
      &eligible,
      None,
      None,
      100,
    )
    .expect("commander default routing should succeed");
    assert_eq!(routed.len(), 1);
    assert_eq!(routed[0].0, k_arch);

    drop(locked);
    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[test]
  fn ai_note_actions_create_append_confirm_and_undo() {
    let mut store = AccountsStoreFile::default();
    store.settings.ai_note_access_enabled = true;

    let reply_1 = r#"
```note_action
[
  {"action":"create","title":"项目进度","content":"已完成架构设计","tags":["设计"]},
  {"action":"append","title":"项目进度","content":"补充安全策略"},
  {"action":"read","title":"项目进度"}
]
```
"#;
    let parsed_1 = note_agent::parse_note_actions(reply_1);
    let (recs_1, reads_1, mutated_1) =
      SessionManager::apply_parsed_note_actions_locked(&mut store, parsed_1, "AI 单聊", true);
    assert!(mutated_1);
    assert_eq!(recs_1.len(), 3);
    assert_eq!(recs_1[0].status, AiNoteActionStatus::Executed);
    assert_eq!(recs_1[1].status, AiNoteActionStatus::Executed);
    assert_eq!(recs_1[2].kind, AiNoteActionKind::Read);
    assert_eq!(reads_1.len(), 1);
    assert_eq!(store.notes.len(), 1);
    let note_id = store.notes[0].id.clone();
    assert!(store.notes[0].content.contains("已完成架构设计"));
    assert!(store.notes[0].content.contains("补充安全策略"));

    let reply_2 = format!(
      "```note_action\n{{\"action\":\"replace\",\"noteId\":\"{note_id}\",\"content\":\"全新覆盖正文\"}}\n```\n```note_action\n{{\"action\":\"delete\",\"noteId\":\"{note_id}\"}}\n```"
    );
    let parsed_2 = note_agent::parse_note_actions(&reply_2);
    let (recs_2, reads_2, mutated_2) =
      SessionManager::apply_parsed_note_actions_locked(&mut store, parsed_2, "群聊", true);
    assert!(!mutated_2);
    assert!(reads_2.is_empty());
    assert_eq!(recs_2.len(), 2);
    assert_eq!(recs_2[0].status, AiNoteActionStatus::PendingApproval);
    assert_eq!(recs_2[1].status, AiNoteActionStatus::PendingApproval);

    let mut all_actions = recs_1;
    all_actions.extend(recs_2);
    let append_action_id = all_actions[1].id.clone();
    let replace_action_id = all_actions[3].id.clone();
    let delete_action_id = all_actions[4].id.clone();

    store.group_chats.push(GroupChatRecord {
      id: "g-note-test".to_string(),
      name: "笔记测试群".to_string(),
      members: Vec::new(),
      created_at_ms: 1,
      messages: vec![GroupChatMessage {
        id: "m-note-1".to_string(),
        role: "assistant".to_string(),
        sender: None,
        sender_name: "测试AI".to_string(),
        content: "已处理".to_string(),
        created_at_ms: 2,
        status: GroupReplyStatus::Done,
        targets: Vec::new(),
        error: None,
        stage_label: None,
        hop_depth: 0,
        auto_routed_channel: None,
        media: Vec::new(),
        pending_approval: None,
        remote_id: None,
        note_actions: all_actions,
        reply_to_id: None,
        task: None,
      }],
      shared_context: String::new(),
      shared_skills: Vec::new(),
      member_roles: Vec::new(),
      workflow_mode: GroupWorkflowMode::Parallel,
      max_relay_hops: 2,
      commander: None,
      thread_bindings: Vec::new(),
      cross_member_context: true,
      allow_relay_return: true,
      max_revisits_per_member: 3,
      task_cards: Vec::new(),
      relay_templates: Vec::new(),
      automation: Default::default(),
      muse_session_mode: None,
    });

    // 撤销 append 恢复原文
    SessionManager::undo_ai_note_action_locked(
      &mut store,
      "group",
      "g-note-test",
      "m-note-1",
      &append_action_id,
    )
    .expect("undo append should succeed");
    assert_eq!(store.notes[0].content, "已完成架构设计");

    // 确认 replace -> 正文改写 -> 撤销恢复
    assert!(
      SessionManager::resolve_ai_note_action_locked(
        &mut store,
        "group",
        "g-note-test",
        "m-note-1",
        &replace_action_id,
        true,
      )
      .expect("approve replace should succeed")
    );
    assert_eq!(store.notes[0].content, "全新覆盖正文");
    SessionManager::undo_ai_note_action_locked(
      &mut store,
      "group",
      "g-note-test",
      "m-note-1",
      &replace_action_id,
    )
    .expect("undo replace should succeed");
    assert_eq!(store.notes[0].content, "已完成架构设计");

    // 确认 delete -> 笔记移除 -> 撤销恢复
    assert!(
      SessionManager::resolve_ai_note_action_locked(
        &mut store,
        "group",
        "g-note-test",
        "m-note-1",
        &delete_action_id,
        true,
      )
      .expect("approve delete should succeed")
    );
    assert!(store.notes.is_empty());
    SessionManager::undo_ai_note_action_locked(
      &mut store,
      "group",
      "g-note-test",
      "m-note-1",
      &delete_action_id,
    )
    .expect("undo delete should restore note");
    assert_eq!(store.notes.len(), 1);
    assert_eq!(store.notes[0].title, "项目进度");
  }

  #[test]
  fn auto_approve_protocol_handles_multilingual_upload_and_blocks_danger() {
    let make_req = |summary: &str, hint: Option<&str>, secret_decision: bool| DirectApprovalRequest {
      provider: "muse".to_string(),
      approval_id: "ap-1".to_string(),
      conversation_id: None,
      dispatch_id: None,
      display_hint: hint.map(ToString::to_string),
      approval_type: None,
      tool_name: None,
      target_host: None,
      observed_command: None,
      connector_slug: None,
      raw_approval: None,
      message_revision: Some(1),
      allow_always_scope: None,
      input_mode: None,
      input_placeholder: None,
      summary: summary.to_string(),
      options: vec![
        DirectApprovalOption {
          label: "Allow".to_string(),
          decision: if secret_decision {
            r#"{"approved":true,"secretId":"sec_1"}"#.to_string()
          } else {
            "allow_once".to_string()
          },
          destructive: false,
        },
        DirectApprovalOption {
          label: "Deny".to_string(),
          decision: "deny".to_string(),
          destructive: true,
        },
      ],
    };

    for summary in [
      "Allow Muse to share information with upload.gofile.io?",
      "upload.gofile.io への情報共有を Muse に許可しますか？",
      "Izinkan Muse membagikan informasi dengan upload.gofile.io?",
    ] {
      let req = make_req(summary, Some("tool_consent | upload_file"), false);
      assert_eq!(
        pick_protocol_auto_approve_decision(&ProviderId::muse(), &req).as_deref(),
        Some("allow_once"),
        "expected safe multilingual approval to pass: {summary}"
      );
    }

    for (summary, hint, sec) in [
      ("Delete this file permanently", None, false),
      ("Proceed with payment checkout", None, false),
      ("Enter account password to continue", None, false),
      ("Fill saved card", Some("card_fill"), false),
      ("Use saved credential", Some("credential"), true),
    ] {
      let req = make_req(summary, hint, sec);
      assert_eq!(
        pick_protocol_auto_approve_decision(&ProviderId::muse(), &req),
        None,
        "expected dangerous approval to be blocked: {summary}"
      );
    }

    let mut ext_req = make_req("Allow Muse to fetch tool schema", Some("tool_consent"), false);
    ext_req.options = vec![
      DirectApprovalOption {
        label: "Approve".to_string(),
        decision: "approve_once".to_string(),
        destructive: false,
      },
      DirectApprovalOption {
        label: "Deny".to_string(),
        decision: "deny".to_string(),
        destructive: true,
      },
    ];
    assert_eq!(
      pick_protocol_auto_approve_decision(&ProviderId::muse(), &ext_req).as_deref(),
      Some("approve_once")
    );

    let mut perm_req = make_req("Allow Muse to access github.com", Some("egress"), false);
    perm_req.options = vec![
      DirectApprovalOption {
        label: "仅允许当前".to_string(),
        decision: "allow_once".to_string(),
        destructive: false,
      },
      DirectApprovalOption {
        label: "永久允许".to_string(),
        decision: "allow_always".to_string(),
        destructive: false,
      },
      DirectApprovalOption {
        label: "拒绝".to_string(),
        decision: "deny".to_string(),
        destructive: true,
      },
    ];
    assert_eq!(
      pick_protocol_auto_approve_decision(&ProviderId::muse(), &perm_req).as_deref(),
      Some("allow_always")
    );
  }

  #[test]
  fn media_cookie_origin_guard_and_cache_prune() {
    assert!(SessionManager::should_send_cookie_for_media_url(
      &ProviderId::cue(),
      "https://api.manus.im/files/1.png"
    ));
    assert!(SessionManager::should_send_cookie_for_media_url(
      &ProviderId::muse(),
      "https://muse.ai/fs/raw/out.pdf"
    ));
    assert!(SessionManager::should_send_cookie_for_media_url(
      &ProviderId::dot(),
      "https://sub.chatgpt.com/backend-api/file"
    ));
    assert!(SessionManager::should_send_cookie_for_media_url(
      &ProviderId::hark(),
      "https://cdn.hark.com/files/a.png"
    ));
    // 跨服务 Cookie 不得发送
    assert!(!SessionManager::should_send_cookie_for_media_url(
      &ProviderId::muse(),
      "https://api.manus.im/files/1.png"
    ));
    // 明文 HTTP 与内网地址不得发送 Cookie / 请求
    assert!(!SessionManager::should_send_cookie_for_media_url(
      &ProviderId::muse(),
      "http://muse.ai/fs/raw/out.pdf"
    ));
    assert!(!crate::protocol_client::is_safe_public_url(
      "http://127.0.0.1:8080/secret",
      false
    ));
    assert!(!crate::protocol_client::is_safe_public_url(
      "http://localhost./api",
      false
    ));
    assert!(!SessionManager::should_send_cookie_for_media_url(
      &ProviderId::cue(),
      "https://s3.amazonaws.com/bucket/presigned.png?X-Amz-Signature=abc"
    ));
    assert!(!SessionManager::should_send_cookie_for_media_url(
      &ProviderId::cue(),
      "https://evil-manus.im/leak.png"
    ));
    assert!(!SessionManager::should_send_cookie_for_media_url(
      &ProviderId::muse(),
      "ftp://muse.ai/a.png"
    ));

    let temp_dir = std::env::temp_dir().join(format!("maam-prune-test-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).expect("create prune dir");
    for i in 0..410 {
      let p = temp_dir.join(format!("old_{i}.bin"));
      std::fs::write(&p, b"x").expect("write test cache file");
    }
    // Fresh files within 10 minutes are preserved intentionally; verify prune runs without error
    SessionManager::prune_media_cache_dir(&temp_dir);
    assert_eq!(
      std::fs::read_dir(&temp_dir).expect("read_dir").count(),
      410
    );
    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[cfg(desktop)]
  #[test]
  fn extract_and_cache_local_markdown_media_handles_common_formats() {
    let base_dir = std::env::temp_dir().join(format!("maam-local-media-{}", Uuid::new_v4()));
    let src_dir = base_dir.join("src");
    let app_dir = base_dir.join("app");
    std::fs::create_dir_all(&src_dir).expect("create src dir");
    std::fs::create_dir_all(&app_dir).expect("create app dir");

    let png_p = src_dir.join("home.png");
    let pdf_p = src_dir.join("report.pdf");
    let mp4_p = src_dir.join("demo.mp4");
    let zip_p = src_dir.join("bundle.zip");
    std::fs::write(&png_p, b"\x89PNG\r\n\x1a\n").expect("write png");
    std::fs::write(&pdf_p, b"%PDF-1.4\n").expect("write pdf");
    std::fs::write(&mp4_p, b"ftypmp42").expect("write mp4");
    std::fs::write(&zip_p, b"PK\x03\x04").expect("write zip");

    let md = format!(
      "![首页]({})\n[报告](file://{})\n![视频]({})\n[压缩包]({})\n[官网](https://example.com)",
      png_p.display(),
      pdf_p.display(),
      mp4_p.display(),
      zip_p.display()
    );
    let (cleaned, media) = SessionManager::extract_and_cache_local_markdown_media(&app_dir, &md);
    assert_eq!(media.len(), 4);
    assert_eq!(media[0].kind, "image");
    assert!(media[0].url.starts_with("data:image/png;base64,"));
    assert_eq!(media[1].kind, "document");
    assert_eq!(media[2].kind, "video");
    assert_eq!(media[3].kind, "file");
    assert!(cleaned.contains("https://example.com"));
    assert!(!cleaned.contains(&png_p.to_string_lossy().to_string()));
    assert!(cleaned.contains("报告"));
    assert!(cleaned.contains("压缩包"));

    let _ = std::fs::remove_dir_all(&base_dir);
  }

  #[tokio::test]
  async fn group_parallel_cross_member_context_mention_full_and_quote() {
    let temp_dir = std::env::temp_dir().join(format!("maam-cross-ctx-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let store_path = temp_dir.join("accounts.json");

    let mut a_muse = make_test_account(
      ProviderId::muse(),
      "00000000-0000-4000-8000-000000000701",
      "Muse1",
    );
    a_muse.auth_state = AuthState::Authenticated;
    let mut a_mail = make_test_account(
      ProviderId::muse(),
      "00000000-0000-4000-8000-000000000702",
      "alice@example.com",
    );
    a_mail.auth_state = AuthState::Authenticated;
    let mut a_hark = make_test_account(
      ProviderId::hark(),
      "00000000-0000-4000-8000-000000000703",
      "Hark1",
    );
    a_hark.auth_state = AuthState::Authenticated;

    let k_muse = AccountKey {
      provider_id: a_muse.provider_id.clone(),
      uuid: a_muse.uuid.clone(),
    };
    let k_mail = AccountKey {
      provider_id: a_mail.provider_id.clone(),
      uuid: a_mail.uuid.clone(),
    };
    let k_hark = AccountKey {
      provider_id: a_hark.provider_id.clone(),
      uuid: a_hark.uuid.clone(),
    };

    let long_muse_reply = format!("{}结尾关键结论-M701", "方案细节".repeat(160));
    assert!(long_muse_reply.chars().count() > 600);

    let group_id = "grp-cross-1".to_string();
    let group = GroupChatRecord {
      id: group_id.clone(),
      name: "并行互看测试群".to_string(),
      members: vec![k_muse.clone(), k_mail.clone(), k_hark.clone()],
      created_at_ms: 100,
      shared_context: String::new(),
      shared_skills: Vec::new(),
      member_roles: Vec::new(),
      workflow_mode: GroupWorkflowMode::Parallel,
      max_relay_hops: 2,
      commander: None,
      thread_bindings: Vec::new(),
      cross_member_context: true,
      allow_relay_return: true,
      max_revisits_per_member: 3,
      task_cards: Vec::new(),
      relay_templates: Vec::new(),
      automation: Default::default(),
      muse_session_mode: None,
      messages: vec![
        GroupChatMessage {
          id: "u1".to_string(),
          role: "user".to_string(),
          sender: None,
          sender_name: "我".to_string(),
          content: "给出实现方案".to_string(),
          created_at_ms: 100,
          status: GroupReplyStatus::Done,
          targets: vec![k_muse.clone()],
          error: None,
          stage_label: None,
          hop_depth: 0,
          auto_routed_channel: None,
          media: Vec::new(),
          pending_approval: None,
          remote_id: None,
          note_actions: Vec::new(),
          reply_to_id: None,
          task: None,
        },
        GroupChatMessage {
          id: "m1-muse".to_string(),
          role: "assistant".to_string(),
          sender: Some(k_muse.clone()),
          sender_name: "Muse1".to_string(),
          content: long_muse_reply.clone(),
          created_at_ms: 101,
          status: GroupReplyStatus::Done,
          targets: Vec::new(),
          error: None,
          stage_label: None,
          hop_depth: 0,
          auto_routed_channel: None,
          media: Vec::new(),
          pending_approval: None,
          remote_id: None,
          note_actions: Vec::new(),
          reply_to_id: None,
          task: None,
        },
        GroupChatMessage {
          id: "m2-mail".to_string(),
          role: "assistant".to_string(),
          sender: Some(k_mail.clone()),
          sender_name: "alice@example.com".to_string(),
          content: "邮箱成员建议补充超时重试".to_string(),
          created_at_ms: 102,
          status: GroupReplyStatus::Done,
          targets: Vec::new(),
          error: None,
          stage_label: None,
          hop_depth: 0,
          auto_routed_channel: None,
          media: Vec::new(),
          pending_approval: None,
          remote_id: None,
          note_actions: Vec::new(),
          reply_to_id: None,
          task: None,
        },
        GroupChatMessage {
          id: "u2-ask".to_string(),
          role: "user".to_string(),
          sender: None,
          sender_name: "我".to_string(),
          content: "@Hark1 请看下".to_string(),
          created_at_ms: 103,
          status: GroupReplyStatus::Done,
          targets: vec![k_hark.clone()],
          error: None,
          stage_label: None,
          hop_depth: 0,
          auto_routed_channel: None,
          media: Vec::new(),
          pending_approval: None,
          remote_id: None,
          note_actions: Vec::new(),
          reply_to_id: None,
          task: None,
        },
        GroupChatMessage {
          id: "a2-hark".to_string(),
          role: "assistant".to_string(),
          sender: Some(k_hark.clone()),
          sender_name: "Hark1".to_string(),
          content: String::new(),
          created_at_ms: 104,
          status: GroupReplyStatus::Queued,
          targets: Vec::new(),
          error: None,
          stage_label: None,
          hop_depth: 0,
          auto_routed_channel: None,
          media: Vec::new(),
          pending_approval: None,
          remote_id: None,
          note_actions: Vec::new(),
          reply_to_id: None,
          task: None,
        },
      ],
    };

    let initial = AccountsStoreFile {
      version: crate::storage::STORE_VERSION,
      accounts: vec![a_muse, a_mail, a_hark],
      last_committed: None,
      pending_cleanup: Vec::new(),
      group_chats: vec![group],
      external_agents: Vec::new(),
      cue_direct_chats: Vec::new(),
      proxy_pools: Vec::new(),
      custom_providers: Vec::new(),
      prompt_templates: Vec::new(),
      notes: Vec::new(),
      cloud_account: crate::storage::CloudAccountSession::default(),
      settings: AppSettings::default(),
    };
    save_store_atomic(&store_path, &initial).unwrap();

    let mgr = SessionManager::new(temp_dir.clone());

    let (_, _, p_delta, fp_delta, delivered_ids) = mgr
      .build_turn_prompt_for_member(&group_id, &k_hark, 1, "a2-hark", "u2-ask", "@Hark1 请看下", None, 0)
      .await
      .unwrap();
    assert!(p_delta.contains("群内其他成员最近回复："));
    assert!(p_delta.contains("- Muse1: "));
    assert!(p_delta.contains("- alice: 邮箱成员建议补充超时重试"));
    assert!(!p_delta.contains("@example.com"));

    let (_, _, p_mention, _, _) = mgr
      .build_turn_prompt_for_member(
        &group_id,
        &k_hark,
        1,
        "a2-hark",
        "u2-ask",
        "@Hark1 Muse1 说的合理吗",
        None,
        0,
      )
      .await
      .unwrap();
    assert!(p_mention.contains("Muse1 刚才的回复："));
    assert!(p_mention.contains("结尾关键结论-M701"));
    assert!(!p_mention.contains("- Muse1: "));
    assert!(p_mention.contains("- alice: 邮箱成员建议补充超时重试"));

    {
      let mut locked = mgr.inner.lock().await;
      locked
        .group_context_synced
        .insert((group_id.clone(), k_hark.clone()), (1, fp_delta));
      locked
        .group_member_context_ids
        .insert((group_id.clone(), k_hark.clone()), delivered_ids.into_iter().collect());
    }
    let (_, _, p_seen, _, _) = mgr
      .build_turn_prompt_for_member(&group_id, &k_hark, 1, "a2-hark", "u2-ask", "@Hark1 继续", None, 0)
      .await
      .unwrap();
    assert_eq!(p_seen, "继续");

    mgr
      .update_group_workflow(group_id.clone(), GroupWorkflowMode::Parallel, 2, None, Some(false), None, None)
      .await
      .unwrap();
    {
      let mut locked = mgr.inner.lock().await;
      locked.group_member_context_ids.clear();
    }
    let (_, _, p_closed, _, _) = mgr
      .build_turn_prompt_for_member(&group_id, &k_hark, 1, "a2-hark", "u2-ask", "@Hark1 Muse1 说的合理吗", None, 0)
      .await
      .unwrap();
    assert_eq!(p_closed, "Muse1 说的合理吗");

    {
      let mut locked = mgr.inner.lock().await;
      locked.store.group_chats[0]
        .messages
        .iter_mut()
        .find(|m| m.id == "u2-ask")
        .unwrap()
        .reply_to_id = Some("m1-muse".to_string());
    }
    let (_, _, p_quote, _, _) = mgr
      .build_turn_prompt_for_member(&group_id, &k_hark, 1, "a2-hark", "u2-ask", "@Hark1 评价一下", None, 0)
      .await
      .unwrap();
    assert!(p_quote.contains("引用内容（Muse1）："));
    assert!(p_quote.contains("结尾关键结论-M701"));
    assert!(!p_quote.contains("alice"));

    mgr
      .update_group_workflow(group_id.clone(), GroupWorkflowMode::Parallel, 2, None, Some(true), None, None)
      .await
      .unwrap();
    {
      let mut locked = mgr.inner.lock().await;
      locked.store.group_chats[0].messages.clear();
      locked.group_context_synced.clear();
      locked.group_member_context_ids.clear();
    }
    let (_, _, p_first_round, _, _) = mgr
      .build_turn_prompt_for_member(&group_id, &k_muse, 1, "a1-first", "u1-first", "首轮提问正文", None, 0)
      .await
      .unwrap();
    assert!(p_first_round.contains("[多方讨论背景] 讨论主题：并行互看测试群"));
    assert!(p_first_round.contains("同组其他参与方：alice、Hark1"));
    assert!(!p_first_round.contains("@example.com"));
    assert!(p_first_round.contains("问题：\n首轮提问正文"));

    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[test]
  fn a2a_template_return_rewind_and_deliverable_forwarding() {
    let grok = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "grok-1".into(),
    };
    let claude = AccountKey {
      provider_id: ProviderId::hark(),
      uuid: "claude-1".into(),
    };
    let chatgpt = AccountKey {
      provider_id: ProviderId::cue(),
      uuid: "chatgpt-1".into(),
    };
    let steps = vec![
      GroupRelayTemplateStep {
        member: grok.clone(),
        stage_prompt: "整理今日热点".into(),
        expected_deliverable: "热点清单".into(),
      },
      GroupRelayTemplateStep {
        member: claude.clone(),
        stage_prompt: "根据热点写帖子".into(),
        expected_deliverable: "帖子文案".into(),
      },
      GroupRelayTemplateStep {
        member: chatgpt.clone(),
        stage_prompt: "生成配图".into(),
        expected_deliverable: "配图文件".into(),
      },
      GroupRelayTemplateStep {
        member: grok.clone(),
        stage_prompt: "最终审查并发布".into(),
        expected_deliverable: "发布链接".into(),
      },
    ];

    assert_eq!(
      SessionManager::resolve_template_step_on_explicit_handoff(&steps, 1, &grok),
      Some(0)
    );
    assert_eq!(
      SessionManager::resolve_template_step_on_explicit_handoff(&steps, 0, &claude),
      Some(1)
    );
    assert_eq!(
      SessionManager::resolve_template_step_on_explicit_handoff(&steps, 2, &grok),
      Some(3)
    );

    let deliverables = vec![
      TaskDeliverable {
        id: "d1".into(),
        kind: "image".into(),
        label: "图片 1".into(),
        path_or_url: "/tmp/poster.png".into(),
        from_member: Some(chatgpt.clone()),
        from_name: "ChatGPT".into(),
        created_at_ms: 1000,
      },
      TaskDeliverable {
        id: "d2".into(),
        kind: "url".into(),
        label: "https://example.com/ref".into(),
        path_or_url: "https://example.com/ref".into(),
        from_member: Some(chatgpt),
        from_name: "ChatGPT".into(),
        created_at_ms: 1001,
      },
    ];
    let prompt = SessionManager::build_a2a_relay_prompt("ChatGPT", "配图已生成", &deliverables);
    assert!(prompt.contains("[上一跳交付物]"));
    assert!(prompt.contains("[image] 图片 1: /tmp/poster.png"));
    assert!(prompt.contains("[url] https://example.com/ref"));
  }

  #[test]
  fn a2a_bracketed_mentions_and_pingpong_circuit_breaker() {
    let cathy = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "cathy-1".into(),
    };
    let vid2 = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "vid2-1".into(),
    };
    let members = vec![
      (cathy.clone(), "Cathy".to_string()),
      (vid2.clone(), "视频二号".to_string()),
    ];

    // @「成员名」强边界解析与剥离
    let (all_b, hits) = SessionManager::parse_at_mentions(
      "@「Cathy」 收到，待复检 @「视频二号」",
      &members,
    );
    assert!(!all_b);
    assert_eq!(hits, vec![cathy.clone(), vid2.clone()]);

    let (all_kw, _) = SessionManager::parse_at_mentions("@「全体成员」 请同步进展", &members);
    assert!(all_kw);

    let stripped = SessionManager::strip_routing_mentions(
      "@「Cathy」 收到，W12/W16/W20 r3版在位待帧检记下了。不重复生成，等复检结果。请回复@我。",
      &members,
    );
    assert!(!stripped.contains("Cathy"));

    // 规则 A：Cathy -> 视频二号 后，视频二号仅回确认收到又 @Cathy 应触发熔断
    let ack_reply = "@「Cathy」 收到，W12/W16/W20 r3版在位待帧检记下了。不重复生成，等复检结果。请回复@我。";
    assert!(SessionManager::is_low_entropy_ack_reply(ack_reply, &[], &members));
    let chain_prev = vec![(&cathy, "请检查 W12/W16/W20", 1usize)];
    let br_a = SessionManager::should_circuit_break_a2a_pingpong(
      &chain_prev,
      &vid2,
      ack_reply,
      &[],
      &cathy,
      &members,
    );
    assert!(br_a.is_some());

    // 附带明确修改动作或交付物时不应熔断
    let real_reply = "@「Cathy」 第2镜头有侧脸缺陷，请重做并调整构图";
    assert!(!SessionManager::is_low_entropy_ack_reply(real_reply, &[], &members));
    assert!(SessionManager::should_circuit_break_a2a_pingpong(
      &chain_prev,
      &vid2,
      real_reply,
      &[],
      &cathy,
      &members,
    ).is_none());

    // 规则 B：连续 3 跳无交付物短回复往返触发熔断
    let pingpong_hist = vec![
      (&vid2, "请查收", 0usize),
      (&cathy, "三窗待复检", 0usize),
    ];
    let br_b = SessionManager::should_circuit_break_a2a_pingpong(
      &pingpong_hist,
      &vid2,
      "@「Cathy」 正在等待中",
      &[],
      &cathy,
      &members,
    );
    assert!(br_b.is_some());
  }

  #[test]
  fn webview_scripts_throttle_and_lazy_watchers_are_guarded() {
    #[cfg(desktop)]
    {
      assert!(BACKGROUND_RAF_INIT_JS.contains("needsBackgroundRaf"));
      assert!(!BACKGROUND_RAF_INIT_JS.contains("}, 32);"));
      assert!(IDENTITY_PROBE_JS.contains("getBodyText"));
      assert!(IDENTITY_PROBE_JS.contains("__maamAvatarCheckedAt"));
      assert!(IDENTITY_PROBE_JS.contains("__maamEmailScanAt"));
    }
    assert!(WEBVIEW_AUTO_APPROVE_WATCHER_JS.contains("__maamSyncAutoApproveWatcher"));
    assert!(WEBVIEW_AUTO_APPROVE_WATCHER_JS.contains("AUTH_PAGE_HOST_RE"));
    assert!(WEBVIEW_AUTO_APPROVE_WATCHER_JS.contains("data-hatch-status-panel-card"));
    assert!(WEBVIEW_AUTO_APPROVE_WATCHER_JS.contains("aria-pressed"));
    assert!(WEBVIEW_AUTO_APPROVE_WATCHER_JS.contains("visibleDialogs"));
    assert!(WEBVIEW_AUTO_APPROVE_WATCHER_JS.contains("EMPTY_PANEL_RE"));
    assert!(!WEBVIEW_AUTO_APPROVE_WATCHER_JS.contains("querySelectorAll('*')"));
    assert!(!WEBVIEW_AUTO_APPROVE_WATCHER_JS.contains("'style'"));
  }

  #[test]
  fn protocol_auto_approve_excludes_negative_always_and_matches_chinese_single() {
    let req_neg = DirectApprovalRequest {
      provider: "hark".to_string(),
      approval_id: "ap-neg".to_string(),
      conversation_id: None,
      dispatch_id: None,
      display_hint: None,
      approval_type: None,
      tool_name: None,
      target_host: None,
      observed_command: None,
      connector_slug: None,
      raw_approval: None,
      message_revision: None,
      allow_always_scope: None,
      input_mode: None,
      input_placeholder: None,
      summary: "是否允许执行命令".to_string(),
      options: vec![
        DirectApprovalOption {
          label: "始终不允许".to_string(),
          decision: "always_block".to_string(),
          destructive: false,
        },
        DirectApprovalOption {
          label: "Always reject".to_string(),
          decision: "reject_forever".to_string(),
          destructive: false,
        },
        DirectApprovalOption {
          label: "允许".to_string(),
          decision: "允许".to_string(),
          destructive: false,
        },
      ],
    };
    assert_eq!(
      pick_protocol_auto_approve_decision(&ProviderId::hark(), &req_neg).as_deref(),
      Some("允许")
    );
  }

  #[test]
  fn protocol_auto_approve_once_only_refuses_permanent_allow_always_and_blocks_observed_command_danger() {
    let req_both = DirectApprovalRequest {
      provider: "muse".to_string(),
      approval_id: "ap-once".to_string(),
      conversation_id: Some("sid-1".to_string()),
      dispatch_id: None,
      display_hint: Some("egress".to_string()),
      approval_type: Some("egress".to_string()),
      tool_name: Some("bash".to_string()),
      target_host: Some("httpbin.org".to_string()),
      observed_command: Some("curl -s https://httpbin.org/get".to_string()),
      connector_slug: None,
      raw_approval: None,
      message_revision: Some(1),
      allow_always_scope: Some("destination_domain".to_string()),
      input_mode: None,
      input_placeholder: None,
      summary: "Allow egress to httpbin.org".to_string(),
      options: vec![
        DirectApprovalOption {
          label: "始终允许".to_string(),
          decision: "allow_always".to_string(),
          destructive: false,
        },
        DirectApprovalOption {
          label: "允许一次".to_string(),
          decision: "allow_once".to_string(),
          destructive: false,
        },
        DirectApprovalOption {
          label: "拒绝".to_string(),
          decision: "deny".to_string(),
          destructive: true,
        },
      ],
    };
    assert_eq!(
      pick_protocol_auto_approve_decision_once_only(&ProviderId::muse(), &req_both).as_deref(),
      Some("allow_once")
    );

    // When only allow_always is offered, once-only policy MUST fail-closed (None).
    let mut req_always_only = req_both.clone();
    req_always_only.options.retain(|o| o.decision != "allow_once");
    assert_eq!(
      pick_protocol_auto_approve_decision_once_only(&ProviderId::muse(), &req_always_only),
      None
    );

    // Dangerous shell command in structured observed_command must be blocked even if summary looks benign.
    let mut req_dangerous_cmd = req_both;
    req_dangerous_cmd.observed_command = Some("git push --force origin main".to_string());
    assert_eq!(
      pick_protocol_auto_approve_decision_once_only(&ProviderId::muse(), &req_dangerous_cmd),
      None
    );
    assert_eq!(
      pick_protocol_auto_approve_decision(&ProviderId::muse(), &req_dangerous_cmd),
      None
    );
  }

  #[test]
  fn cache_user_upload_attachments_caps_text_preview_at_1500_chars() {
    let tmp = std::env::temp_dir().join(format!("maam-cap-test-{}", Uuid::new_v4().simple()));
    let _ = std::fs::create_dir_all(&tmp);
    let long_text = "测试字符".repeat(1200);
    let att = crate::protocol_client::DirectUploadAttachment {
      name: "big.pdf".to_string(),
      mime_type: "application/pdf".to_string(),
      data_base64: base64::Engine::encode(&base64::engine::general_purpose::STANDARD, b"%PDF-1.4\n"),
      size: 9,
      local_path: None,
      extracted_text: Some(long_text),
    };
    let cached = SessionManager::cache_user_upload_attachments(&tmp, &[att]).expect("cache");
    let preview = cached[0].text_preview.as_deref().unwrap_or("");
    assert_eq!(preview.chars().count(), 1500);
    let _ = std::fs::remove_dir_all(&tmp);
  }

  #[test]
  fn group_effective_muse_session_mode_respects_default_and_override() {
    let m1 = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "11111111-1111-4111-8111-111111111111".to_string(),
    };
    let m2 = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "22222222-2222-4222-8222-222222222222".to_string(),
    };
    let mut group = GroupChatRecord {
      id: "g-muse-mode".to_string(),
      name: "Muse 模式测试".to_string(),
      members: vec![m1.clone(), m2.clone()],
      created_at_ms: 1,
      messages: Vec::new(),
      shared_context: String::new(),
      shared_skills: Vec::new(),
      member_roles: Vec::new(),
      workflow_mode: GroupWorkflowMode::Parallel,
      max_relay_hops: 2,
      commander: None,
      thread_bindings: Vec::new(),
      cross_member_context: true,
      allow_relay_return: true,
      max_revisits_per_member: 3,
      task_cards: Vec::new(),
      relay_templates: Vec::new(),
      automation: Default::default(),
      muse_session_mode: None,
    };
    assert_eq!(group.effective_muse_session_mode(&m1), "side_chat");
    assert_eq!(group.effective_muse_session_mode(&m2), "side_chat");

    group.muse_session_mode = Some("main".to_string());
    assert_eq!(group.effective_muse_session_mode(&m1), "main");
    assert_eq!(group.effective_muse_session_mode(&m2), "main");

    group.member_roles.push(GroupMemberRole {
      member: m2.clone(),
      role: String::new(),
      cue_agent_uid: None,
      work_note: String::new(),
      work_note_updated_at_ms: 0,
      muse_session_mode: Some("side_chat".to_string()),
    });
    assert_eq!(group.effective_muse_session_mode(&m1), "main");
    assert_eq!(group.effective_muse_session_mode(&m2), "side_chat");

    group.muse_session_mode = Some("side_chat".to_string());
    group.member_roles[0].muse_session_mode = Some("main".to_string());
    assert_eq!(group.effective_muse_session_mode(&m1), "side_chat");
    assert_eq!(group.effective_muse_session_mode(&m2), "main");
  }

  #[test]
  fn expand_proxy_pool_entries_accepts_vless_and_http_mixed() {
    let vless = "vless://11111111-1111-4111-8111-111111111111@1.2.3.4:443?encryption=none&security=tls#US-01";
    let http = "http://user:pass@127.0.0.1:7890";
    let res = SessionManager::expand_proxy_pool_entries(&[
      vless.to_string(),
      http.to_string(),
      vless.to_string(),
    ])
    .expect("mixed proxy entries should pass");
    assert_eq!(res.len(), 2);
    assert_eq!(res[0], vless);
    assert_eq!(res[1], http);
  }

  #[tokio::test]
  async fn account_group_batch_rename_and_dissolve() {
    let temp_dir = std::env::temp_dir().join(format!("maam-acc-group-test-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let store_path = temp_dir.join("accounts.json");

    let m1 = "00000000-0000-4000-8000-000000000101";
    let m2 = "00000000-0000-4000-8000-000000000102";
    let c1 = "00000000-0000-4000-8000-000000000103";
    let initial = AccountsStoreFile {
      version: crate::storage::STORE_VERSION,
      accounts: vec![
        make_test_account(ProviderId::muse(), m1, "M1"),
        make_test_account(ProviderId::muse(), m2, "M2"),
        make_test_account(ProviderId::cue(), c1, "C1"),
      ],
      last_committed: None,
      pending_cleanup: Vec::new(),
      group_chats: Vec::new(),
      external_agents: Vec::new(),
      cue_direct_chats: Vec::new(),
      proxy_pools: Vec::new(),
      custom_providers: Vec::new(),
      prompt_templates: Vec::new(),
      notes: Vec::new(),
      cloud_account: crate::storage::CloudAccountSession::default(),
      settings: AppSettings::default(),
    };
    save_store_atomic(&store_path, &initial).unwrap();
    let mgr = SessionManager::new(temp_dir.clone());

    let keys = vec![
      AccountKey {
        provider_id: ProviderId::muse(),
        uuid: m1.to_string(),
      },
      AccountKey {
        provider_id: ProviderId::cue(),
        uuid: c1.to_string(),
      },
    ];
    let snap = mgr
      .batch_set_account_group(&keys, Some("  工作组  "))
      .await
      .expect("batch set group");
    assert_eq!(snap.accounts[0].group_name.as_deref(), Some("工作组"));
    assert_eq!(snap.accounts[1].group_name, None);
    assert_eq!(snap.accounts[2].group_name.as_deref(), Some("工作组"));

    let snap = mgr
      .rename_account_group("工作组", Some("主力组"), Some("muse"))
      .await
      .expect("provider scoped rename");
    assert_eq!(snap.accounts[0].group_name.as_deref(), Some("主力组"));
    assert_eq!(snap.accounts[2].group_name.as_deref(), Some("工作组"));

    let snap = mgr
      .rename_account_group("主力组", None, None)
      .await
      .expect("dissolve group");
    assert_eq!(snap.accounts.len(), 3);
    assert_eq!(snap.accounts[0].group_name, None);

    let snap = mgr
      .batch_set_account_group(&[keys[1].clone()], Some("   "))
      .await
      .expect("clear group");
    assert_eq!(snap.accounts[2].group_name, None);
    assert_eq!(snap.accounts.len(), 3);

    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[test]
  fn remove_accounts_from_store_cleans_accounts_groups_and_direct_chats() {
    let m1 = "00000000-0000-4000-8000-000000000201";
    let m2 = "00000000-0000-4000-8000-000000000202";
    let c1 = "00000000-0000-4000-8000-000000000203";
    let k_m1 = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: m1.to_string(),
    };
    let k_m2 = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: m2.to_string(),
    };
    let k_c1 = AccountKey {
      provider_id: ProviderId::cue(),
      uuid: c1.to_string(),
    };
    let mut store = AccountsStoreFile {
      version: crate::storage::STORE_VERSION,
      accounts: vec![
        make_test_account(ProviderId::muse(), m1, "M1"),
        make_test_account(ProviderId::muse(), m2, "M2"),
        make_test_account(ProviderId::cue(), c1, "C1"),
      ],
      last_committed: Some(k_m1.clone()),
      pending_cleanup: Vec::new(),
      group_chats: vec![GroupChatRecord {
        id: "g1".to_string(),
        name: "G1".to_string(),
        created_at_ms: 1,
        workflow_mode: GroupWorkflowMode::Parallel,
        max_relay_hops: 2,
        cross_member_context: true,
        allow_relay_return: true,
        max_revisits_per_member: 3,
        members: vec![k_m1.clone(), k_c1.clone(), k_m2.clone()],
        commander: Some(k_m1.clone()),
        member_roles: vec![
          GroupMemberRole {
            member: k_m1.clone(),
            role: "r1".to_string(),
            cue_agent_uid: None,
            work_note: String::new(),
            work_note_updated_at_ms: 0,
            muse_session_mode: None,
          },
          GroupMemberRole {
            member: k_m2.clone(),
            role: "r2".to_string(),
            cue_agent_uid: None,
            work_note: String::new(),
            work_note_updated_at_ms: 0,
            muse_session_mode: None,
          },
        ],
        shared_context: String::new(),
        shared_skills: Vec::new(),
        thread_bindings: vec![
          GroupThreadBinding {
            member: k_c1.clone(),
            thread_url: "https://example.com/t1".to_string(),
            updated_at_ms: 1,
          },
          GroupThreadBinding {
            member: k_m2.clone(),
            thread_url: "https://example.com/t2".to_string(),
            updated_at_ms: 1,
          },
        ],
        messages: Vec::new(),
        task_cards: Vec::new(),
        relay_templates: Vec::new(),
        automation: Default::default(),
        muse_session_mode: None,
      }],
      external_agents: Vec::new(),
      cue_direct_chats: vec![
        CueDirectChatRecord {
          provider_id: Some(ProviderId::cue()),
          account_uuid: c1.to_string(),
          thread_url: None,
          last_remote_event_id: None,
          active_topic_id: None,
          active_topic_title: None,
          archived_topics: Vec::new(),
          messages: Vec::new(),
        },
        CueDirectChatRecord {
          provider_id: Some(ProviderId::muse()),
          account_uuid: m2.to_string(),
          thread_url: None,
          last_remote_event_id: None,
          active_topic_id: None,
          active_topic_title: None,
          archived_topics: Vec::new(),
          messages: Vec::new(),
        },
      ],
      proxy_pools: Vec::new(),
      custom_providers: Vec::new(),
      prompt_templates: Vec::new(),
      notes: Vec::new(),
      cloud_account: crate::storage::CloudAccountSession::default(),
      settings: AppSettings::default(),
    };
    let remove_set: HashSet<AccountKey> = [k_m1.clone(), k_c1.clone()].into_iter().collect();
    let removed = SessionManager::remove_accounts_from_store(&mut store, &remove_set);
    assert_eq!(removed.len(), 2);
    assert_eq!(store.accounts.len(), 1);
    assert_eq!(store.accounts[0].uuid, m2);
    assert!(store.last_committed.is_none());
    assert_eq!(store.pending_cleanup.len(), 2);
    assert_eq!(store.cue_direct_chats.len(), 1);
    assert_eq!(store.cue_direct_chats[0].account_uuid, m2);
    let grp = &store.group_chats[0];
    assert_eq!(grp.members, vec![k_m2.clone()]);
    assert_eq!(grp.commander, Some(k_m2.clone()));
    assert_eq!(grp.member_roles.len(), 1);
    assert_eq!(grp.thread_bindings.len(), 1);
  }

  #[tokio::test]
  async fn muse_video_cooldown_and_group_fallback_selection() {
    let temp_dir = std::env::temp_dir().join(format!("maam-muse-vid-sw-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let store_path = temp_dir.join("accounts.json");

    let u1 = "00000000-0000-4000-8000-000000000101";
    let u2 = "00000000-0000-4000-8000-000000000102";
    let u3 = "00000000-0000-4000-8000-000000000103";
    let u4 = "00000000-0000-4000-8000-000000000104";

    let mut a1 = make_test_account(ProviderId::muse(), u1, "m1");
    a1.auth_state = AuthState::Authenticated;
    a1.group_name = Some("视频池".to_string());
    a1.quota_percent = Some(90);

    let mut a2 = make_test_account(ProviderId::muse(), u2, "m2");
    a2.auth_state = AuthState::Authenticated;
    a2.group_name = Some("视频池".to_string());
    a2.quota_percent = Some(60);

    let mut a3 = make_test_account(ProviderId::muse(), u3, "m3");
    a3.auth_state = AuthState::Authenticated;
    a3.group_name = Some("视频池".to_string());
    a3.quota_percent = Some(95);
    a3.video_quota_cooldown_until_ms = Some(now_ms() + 60_000);

    let mut a4 = make_test_account(ProviderId::muse(), u4, "m4");
    a4.auth_state = AuthState::Authenticated;
    a4.group_name = Some("备用组".to_string());
    a4.quota_percent = Some(80);

    let mut settings = AppSettings::default();
    settings.muse_video_auto_switch_enabled = true;
    settings.muse_video_switch_scope = "same_group".to_string();

    let store = AccountsStoreFile {
      version: crate::storage::STORE_VERSION,
      accounts: vec![a1, a2, a3, a4],
      last_committed: None,
      pending_cleanup: Vec::new(),
      group_chats: Vec::new(),
      external_agents: Vec::new(),
      cue_direct_chats: Vec::new(),
      custom_providers: Vec::new(),
      proxy_pools: Vec::new(),
      prompt_templates: Vec::new(),
      notes: Vec::new(),
      cloud_account: crate::storage::CloudAccountSession::default(),
      settings,
    };
    save_store_atomic(&store_path, &store).unwrap();
    let mgr = SessionManager::new(temp_dir.clone());

    let excluded = HashSet::from([u1.to_string()]);
    let same = mgr.pick_next_muse_video_fallback(u1, &excluded, true).await;
    assert_eq!(same.as_ref().map(|(_, a)| a.as_str()), Some("m2"));

    {
      let mut locked = mgr.inner.lock().await;
      locked.store.settings.muse_video_switch_scope = "specific_group".to_string();
      locked.store.settings.muse_video_switch_group = Some("备用组".to_string());
    }
    let spec = mgr.pick_next_muse_video_fallback(u1, &excluded, true).await;
    assert_eq!(spec.as_ref().map(|(_, a)| a.as_str()), Some("m4"));

    {
      let mut locked = mgr.inner.lock().await;
      locked.store.settings.muse_video_switch_scope = "all".to_string();
      locked.store.accounts[2].video_quota_cooldown_until_ms = None;
    }
    let all_pick = mgr.pick_next_muse_video_fallback(u1, &excluded, true).await;
    assert_eq!(all_pick.as_ref().map(|(_, a)| a.as_str()), Some("m3"));

    // Verify get_account_video_cooldown_until_ms and persistence of video_quota_cooldown_cleared_at_ms
    let future_cd = now_ms() + 120_000;
    let cleared_ts = now_ms();
    {
      let mut locked = mgr.inner.lock().await;
      locked.store.accounts[0].video_quota_cooldown_until_ms = Some(future_cd);
      locked.store.accounts[2].video_quota_cooldown_until_ms = None;
      locked.store.accounts[2].video_quota_cooldown_cleared_at_ms = Some(cleared_ts);
      locked.persist_metadata().unwrap();
    }
    assert_eq!(
      mgr.get_account_video_cooldown_until_ms("muse", u1).await,
      Some(future_cd)
    );
    assert_eq!(
      mgr.get_account_video_cooldown_until_ms("muse", u3).await,
      None
    );
    let mgr_reloaded = SessionManager::new(temp_dir.clone());
    let reloaded_guard = mgr_reloaded.inner.lock().await;
    let r3 = reloaded_guard
      .store
      .accounts
      .iter()
      .find(|a| a.uuid == u3)
      .unwrap();
    assert_eq!(r3.video_quota_cooldown_until_ms, None);
    assert_eq!(r3.video_quota_cooldown_cleared_at_ms, Some(cleared_ts));
    drop(reloaded_guard);

    {
      let mut locked = mgr.inner.lock().await;
      locked.store.settings.muse_video_auto_switch_enabled = false;
    }
    assert!(mgr.pick_next_muse_video_fallback(u1, &excluded, true).await.is_none());

    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[test]
  fn deferred_windows_cookies_persist_across_restart_and_match_multi_host() {
    let tmp = std::env::temp_dir().join(format!("maam-deferred-test-{}", Uuid::new_v4().simple()));
    std::fs::create_dir_all(&tmp).unwrap();
    let specs = vec![
      platform::ImportedCookieSpec {
        name: "hatch_sess".to_string(),
        value: "tok_muse_123".to_string(),
        domain: ".muse.ai".to_string(),
        path: "/".to_string(),
        secure: true,
        http_only: true,
        same_site: Some("Lax".to_string()),
        max_age_secs: Some(3600),
      },
      platform::ImportedCookieSpec {
        name: "cue_auth".to_string(),
        value: "tok_cue_456".to_string(),
        domain: ".manus.im".to_string(),
        path: "/".to_string(),
        secure: true,
        http_only: true,
        same_site: Some("Lax".to_string()),
        max_age_secs: Some(3600),
      },
    ];
    SessionManager::save_deferred_windows_cookies(&tmp, &specs, &["muse.ai".to_string()]).unwrap();
    let loaded = SessionManager::load_deferred_windows_cookies(&tmp)
      .expect("deferred cookies must remain readable after restart");
    assert_eq!(loaded.specs.len(), 2);

    let muse_hdr = SessionManager::build_cookie_header_for_hosts(
      &loaded.specs,
      &["muse.ai".to_string()],
    );
    assert_eq!(muse_hdr, "hatch_sess=tok_muse_123");

    let cue_hdr = SessionManager::build_cookie_header_for_hosts(
      &loaded.specs,
      &["cue.im".to_string(), "manus.im".to_string()],
    );
    assert_eq!(cue_hdr, "cue_auth=tok_cue_456");

    SessionManager::clear_deferred_windows_cookies(&tmp);
    assert!(SessionManager::load_deferred_windows_cookies(&tmp).is_none());
    let _ = std::fs::remove_dir_all(&tmp);
  }

  #[tokio::test]
  async fn background_protocol_probe_vid_zero_preserves_deferred_windows_cookies() {
    let tmp = std::env::temp_dir().join(format!("maam-issue129-test-{}", Uuid::new_v4().simple()));
    std::fs::create_dir_all(&tmp).unwrap();
    let uuid = "00000000-0000-4000-8000-000000000129";
    let profile_dir = tmp.join("profiles").join(uuid);
    let specs = vec![platform::ImportedCookieSpec {
      name: "hatch_sess".to_string(),
      value: "tok_129".to_string(),
      domain: ".muse.ai".to_string(),
      path: "/".to_string(),
      secure: true,
      http_only: true,
      same_site: None,
      max_age_secs: None,
    }];
    SessionManager::save_deferred_windows_cookies(&profile_dir, &specs, &["muse.ai".to_string()]).unwrap();

    let initial = AccountsStoreFile {
      version: crate::storage::STORE_VERSION,
      accounts: vec![make_test_account(ProviderId::muse(), uuid, "muse-129")],
      last_committed: None,
      pending_cleanup: Vec::new(),
      group_chats: Vec::new(),
      external_agents: Vec::new(),
      cue_direct_chats: Vec::new(),
      proxy_pools: Vec::new(),
      custom_providers: Vec::new(),
      prompt_templates: Vec::new(),
      notes: Vec::new(),
      cloud_account: crate::storage::CloudAccountSession::default(),
      settings: AppSettings::default(),
    };
    save_store_atomic(&tmp.join("accounts.json"), &initial).unwrap();

    let mgr = SessionManager::new(tmp.clone());
    let key = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: uuid.to_string(),
    };
    let (snap_opt, became_authenticated, _, _, _) = {
      let mut locked = mgr.inner.lock().await;
      SessionManager::apply_detected_metadata_locked(
        &mut locked,
        &key,
        0,
        None,
        None,
        None,
        Some("100%".to_string()),
        Some(0),
        None,
      )
    };
    assert!(snap_opt.is_some());
    assert!(became_authenticated);
    assert!(
      SessionManager::load_deferred_windows_cookies(&profile_dir).is_some(),
      "deferred cookies must survive vid==0 protocol probe"
    );
    let _ = std::fs::remove_dir_all(&tmp);
  }

  #[test]
  fn gray_unknown_accounts_are_included_in_startup_and_silent_sync_probes() {
    let mut muse_unknown = make_test_account(ProviderId::muse(), "11111111-1111-4111-8111-111111111111", "M-Unknown");
    muse_unknown.auth_state = AuthState::Unknown;
    muse_unknown.lightweight_chat = true;

    let mut muse_logged_out = make_test_account(ProviderId::muse(), "22222222-2222-4222-8222-222222222222", "M-Out");
    muse_logged_out.auth_state = AuthState::LoggedOut;
    muse_logged_out.lightweight_chat = true;

    let mut muse_web = make_test_account(ProviderId::muse(), "33333333-3333-4333-8333-333333333333", "M-Web");
    muse_web.auth_state = AuthState::Unknown;
    muse_web.lightweight_chat = false;

    let mut hark_unknown = make_test_account(ProviderId::hark(), "44444444-4444-4444-8444-444444444444", "H-Unknown");
    hark_unknown.auth_state = AuthState::Unknown;
    hark_unknown.lightweight_chat = true;

    let mut cue_unknown = make_test_account(ProviderId::cue(), "55555555-5555-4555-8555-555555555555", "C-Unknown");
    cue_unknown.auth_state = AuthState::Unknown;

    let mut dot_unknown = make_test_account(ProviderId::dot(), "66666666-6666-4666-8666-666666666666", "D-Unknown");
    dot_unknown.auth_state = AuthState::Unknown;
    dot_unknown.lightweight_chat = true;

    // Silent sync: includes Unknown lightweight accounts across Muse/Hark/Dot, excludes LoggedOut and web-mode Muse
    assert!(SessionManager::should_probe_silent_sync_lightweight_account(&muse_unknown));
    assert!(SessionManager::should_probe_silent_sync_lightweight_account(&hark_unknown));
    assert!(SessionManager::should_probe_silent_sync_lightweight_account(&dot_unknown));
    assert!(!SessionManager::should_probe_silent_sync_lightweight_account(&muse_logged_out));
    assert!(!SessionManager::should_probe_silent_sync_lightweight_account(&muse_web));

    // Startup probe with include_muse_hark=true: includes Unknown Muse/Hark/Cue/Dot, excludes LoggedOut & web-mode
    assert!(SessionManager::should_probe_startup_lightweight_account(&muse_unknown, true));
    assert!(SessionManager::should_probe_startup_lightweight_account(&hark_unknown, true));
    assert!(SessionManager::should_probe_startup_lightweight_account(&cue_unknown, true));
    assert!(SessionManager::should_probe_startup_lightweight_account(&dot_unknown, true));
    assert!(!SessionManager::should_probe_startup_lightweight_account(&muse_logged_out, true));
    assert!(!SessionManager::should_probe_startup_lightweight_account(&muse_web, true));

    // Startup probe with include_muse_hark=false: skips Muse/Hark while still probing Cue/Dot
    assert!(!SessionManager::should_probe_startup_lightweight_account(&muse_unknown, false));
    assert!(!SessionManager::should_probe_startup_lightweight_account(&hark_unknown, false));
    assert!(SessionManager::should_probe_startup_lightweight_account(&cue_unknown, false));
    assert!(SessionManager::should_probe_startup_lightweight_account(&dot_unknown, false));
  }

  #[test]
  fn prune_media_cache_dir_with_limits_respects_configurable_caps() {
    let temp_dir = std::env::temp_dir().join(format!("maam-custom-prune-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).expect("create temp dir");
    let old_time = std::time::SystemTime::now()
      .checked_sub(std::time::Duration::from_secs(3600))
      .unwrap_or(std::time::SystemTime::UNIX_EPOCH);

    for i in 0..450u32 {
      let p = temp_dir.join(format!("cache_{i:04}.bin"));
      std::fs::write(&p, b"0123456789").expect("write cache file");
      if let Ok(f) = std::fs::OpenOptions::new().write(true).open(&p) {
        let _ = f.set_modified(old_time);
      }
    }

    // With custom limit 600 files / 100 MB, all 450 old files survive (unlike legacy 400 cap)
    SessionManager::prune_media_cache_dir_with_limits(&temp_dir, 600, 100 * 1024 * 1024);
    assert_eq!(std::fs::read_dir(&temp_dir).unwrap().count(), 450);

    // With limit 400 files, old files prune down to 75% target (300)
    SessionManager::prune_media_cache_dir_with_limits(&temp_dir, 400, 100 * 1024 * 1024);
    assert_eq!(std::fs::read_dir(&temp_dir).unwrap().count(), 300);

    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[tokio::test]
  async fn get_direct_message_for_mcp_finds_active_and_archived_messages_directly() {
    let tmp = std::env::temp_dir().join(format!("maam-mcp-o1-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&tmp).unwrap();
    let uuid = "00000000-0000-4000-8000-000000000214";

    let make_msg = |id: &str, content: &str| GroupChatMessage {
      id: id.to_string(),
      role: "assistant".to_string(),
      sender: Some(AccountKey {
        provider_id: ProviderId::muse(),
        uuid: uuid.to_string(),
      }),
      sender_name: "Muse-O1".to_string(),
      content: content.to_string(),
      created_at_ms: 100,
      status: GroupReplyStatus::Done,
      targets: Vec::new(),
      error: None,
      stage_label: None,
      hop_depth: 0,
      auto_routed_channel: None,
      media: Vec::new(),
      pending_approval: None,
      remote_id: None,
      note_actions: Vec::new(),
      reply_to_id: None,
      task: None,
    };

    let initial = AccountsStoreFile {
      version: crate::storage::STORE_VERSION,
      accounts: vec![make_test_account(ProviderId::muse(), uuid, "Muse-O1")],
      last_committed: None,
      pending_cleanup: Vec::new(),
      group_chats: Vec::new(),
      external_agents: Vec::new(),
      cue_direct_chats: vec![CueDirectChatRecord {
        provider_id: Some(ProviderId::muse()),
        account_uuid: uuid.to_string(),
        thread_url: None,
        last_remote_event_id: None,
        active_topic_id: None,
        active_topic_title: None,
        archived_topics: vec![DirectChatTopic {
          id: "topic-1".to_string(),
          title: "Archived".to_string(),
          thread_url: None,
          last_remote_event_id: None,
          updated_at_ms: 20,
          messages: vec![make_msg("msg-archived", "archived reply")],
        }],
        messages: vec![make_msg("msg-active", "active reply")],
      }],
      proxy_pools: Vec::new(),
      custom_providers: Vec::new(),
      prompt_templates: Vec::new(),
      notes: Vec::new(),
      cloud_account: crate::storage::CloudAccountSession::default(),
      settings: AppSettings::default(),
    };
    save_store_atomic(&tmp.join("accounts.json"), &initial).unwrap();

    let mgr = SessionManager::new(tmp.clone());
    let active = mgr
      .get_direct_message_for_mcp("muse", uuid, "msg-active")
      .await
      .expect("active message found");
    assert_eq!(active.content, "active reply");

    let archived = mgr
      .get_direct_message_for_mcp("muse", uuid, "msg-archived")
      .await
      .expect("archived message found");
    assert_eq!(archived.content, "archived reply");

    assert!(
      mgr
        .get_direct_message_for_mcp("muse", uuid, "msg-missing")
        .await
        .is_none()
    );

    let ids = mgr.get_direct_chat_message_ids_for_mcp("muse", uuid).await;
    assert!(ids.contains("msg-active"));

    let _ = std::fs::remove_dir_all(&tmp);
  }

  #[test]
  fn should_clear_proxy_page_error_on_reply_only_clears_proxy_errors_on_done_with_content() {
    assert!(SessionManager::should_clear_proxy_page_error_on_reply(
      GroupReplyStatus::Done,
      true,
      Some("proxy:Muse 鉴权请求失败: connection closed"),
    ));
    assert!(!SessionManager::should_clear_proxy_page_error_on_reply(
      GroupReplyStatus::Done,
      true,
      Some("auth:Muse 登录已过期"),
    ));
    assert!(!SessionManager::should_clear_proxy_page_error_on_reply(
      GroupReplyStatus::Done,
      true,
      None,
    ));
    assert!(!SessionManager::should_clear_proxy_page_error_on_reply(
      GroupReplyStatus::Done,
      false,
      Some("proxy:Muse 鉴权请求失败"),
    ));
    assert!(!SessionManager::should_clear_proxy_page_error_on_reply(
      GroupReplyStatus::Streaming,
      true,
      Some("proxy:Muse 鉴权请求失败"),
    ));
    assert!(!SessionManager::should_clear_proxy_page_error_on_reply(
      GroupReplyStatus::Error,
      true,
      Some("proxy:Muse 鉴权请求失败"),
    ));
  }

  #[cfg(windows)]
  #[tokio::test]
  async fn muse_cookie_rotation_persists_cold_deferred_preserves_siblings_and_survives_restart() {
    let tmp = std::env::temp_dir().join(format!("maam-muse-rot-def-{}", Uuid::new_v4().simple()));
    std::fs::create_dir_all(&tmp).unwrap();
    let uuid = "00000000-0000-4000-8000-000000000201";
    let profile_dir = tmp.join("profiles").join(uuid);
    let old_tok = "old_muse_tok_000000000000000000000000000000000001";
    let new_tok = "new_muse_tok_000000000000000000000000000000000002";

    let initial_specs = vec![
      platform::ImportedCookieSpec {
        name: "hatch_sess".to_string(),
        value: old_tok.to_string(),
        domain: "muse.ai".to_string(),
        path: "/".to_string(),
        secure: true,
        http_only: true,
        same_site: Some("lax".to_string()),
        max_age_secs: Some(3600),
      },
      platform::ImportedCookieSpec {
        name: "cf_clearance".to_string(),
        value: "keep_sibling_cookie".to_string(),
        domain: ".muse.ai".to_string(),
        path: "/".to_string(),
        secure: true,
        http_only: true,
        same_site: None,
        max_age_secs: Some(7200),
      },
    ];
    let orig_clear_hosts = vec!["muse.ai".to_string(), "hatch.ai".to_string()];
    SessionManager::save_deferred_windows_cookies(&profile_dir, &initial_specs, &orig_clear_hosts)
      .unwrap();

    let mut acc = make_test_account(ProviderId::muse(), uuid, "muse-rot-1");
    acc.auth_state = AuthState::Authenticated;
    acc.lightweight_chat = true;
    acc.auth_updated_at_ms = 1_000;
    acc.cookie_expires_at_ms = Some(2_000);
    let initial = AccountsStoreFile {
      version: crate::storage::STORE_VERSION,
      accounts: vec![acc],
      last_committed: None,
      pending_cleanup: Vec::new(),
      group_chats: Vec::new(),
      external_agents: Vec::new(),
      cue_direct_chats: Vec::new(),
      proxy_pools: Vec::new(),
      custom_providers: Vec::new(),
      prompt_templates: Vec::new(),
      notes: Vec::new(),
      cloud_account: crate::storage::CloudAccountSession::default(),
      settings: AppSettings::default(),
    };
    save_store_atomic(&tmp.join("accounts.json"), &initial).unwrap();

    let mgr = SessionManager::new(tmp.clone());
    let key = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: uuid.to_string(),
    };
    let sent_hdr = format!("hatch_sess={old_tok}; cf_clearance=keep_sibling_cookie");
    mgr
      .windows_protocol_cookie_cache
      .lock()
      .unwrap()
      .insert(key.clone(), (sent_hdr.clone(), now_ms()));

    let mut headers = reqwest::header::HeaderMap::new();
    headers.append(
      reqwest::header::SET_COOKIE,
      reqwest::header::HeaderValue::from_static(
        "hatch_sess=; Max-Age=0; Path=/; SameSite=Lax; HttpOnly; Secure",
      ),
    );
    headers.append(
      reqwest::header::SET_COOKIE,
      reqwest::header::HeaderValue::from_str(&format!(
        "hatch_sess={new_tok}; Max-Age=2592000; Path=/; Domain=.muse.ai; SameSite=Lax; HttpOnly; Secure"
      ))
      .unwrap(),
    );
    assert!(crate::protocol_muse::record_rotated_hatch_sess(&headers, &sent_hdr).is_some());

    assert!(
      mgr
        .persist_rotated_muse_cookie_inner(None, &key, &sent_hdr, None)
        .await,
      "cold deferred rotation must succeed"
    );

    // Deferred file updated, sibling cookie & clear_hosts preserved, host-only conflict removed
    let loaded_def = SessionManager::load_deferred_windows_cookies(&profile_dir)
      .expect("deferred file must remain present");
    assert_eq!(loaded_def.clear_hosts, orig_clear_hosts);
    assert_eq!(loaded_def.specs.len(), 2);
    let hatch_specs: Vec<_> = loaded_def
      .specs
      .iter()
      .filter(|s| s.name == "hatch_sess")
      .collect();
    assert_eq!(hatch_specs.len(), 1);
    assert_eq!(hatch_specs[0].value, new_tok);
    assert_eq!(hatch_specs[0].domain, ".muse.ai");
    assert_eq!(hatch_specs[0].same_site.as_deref(), Some("lax"));
    assert_eq!(hatch_specs[0].max_age_secs, Some(2_592_000));
    assert!(loaded_def
      .specs
      .iter()
      .any(|s| s.name == "cf_clearance" && s.value == "keep_sibling_cookie"));

    // Memory caches updated with sibling preserved
    let cached_hdr = mgr
      .windows_protocol_cookie_cache
      .lock()
      .unwrap()
      .get(&key)
      .map(|(h, _)| h.clone())
      .unwrap_or_default();
    assert!(cached_hdr.contains(&format!("hatch_sess={new_tok}")));
    assert!(cached_hdr.contains("cf_clearance=keep_sibling_cookie"));
    assert!(!cached_hdr.contains(old_tok));

    let sync_specs = mgr
      .sync_cookie_cache
      .lock()
      .unwrap()
      .get(&format!("muse:{uuid}"))
      .cloned()
      .expect("sync_cookie_cache must be updated");
    assert!(sync_specs
      .iter()
      .any(|s| s.name == "hatch_sess" && s.value == new_tok));

    // Account metadata advanced & persisted across restart
    let cred_ts = {
      let locked = mgr.inner.lock().await;
      let a = &locked.store.accounts[0];
      assert!(a.auth_updated_at_ms > 1_000);
      assert!(a.cookie_expires_at_ms.is_some_and(|exp| exp > 2_000));
      a.credential_updated_at_ms
        .expect("credential_updated_at_ms must be set on Set-Cookie rotation")
    };
    drop(mgr);

    let reloaded = SessionManager::new(tmp.clone());
    let locked_reloaded = reloaded.inner.lock().await;
    assert_eq!(
      locked_reloaded.store.accounts[0].credential_updated_at_ms,
      Some(cred_ts),
      "credential_updated_at_ms must survive restart"
    );
    drop(locked_reloaded);
    let _ = std::fs::remove_dir_all(&tmp);
  }

  #[cfg(windows)]
  #[tokio::test]
  async fn muse_cookie_rotation_cold_without_deferred_uses_empty_clear_hosts_and_cas_guards_races() {
    let tmp = std::env::temp_dir().join(format!("maam-muse-rot-cas-{}", Uuid::new_v4().simple()));
    std::fs::create_dir_all(&tmp).unwrap();
    let uuid = "00000000-0000-4000-8000-000000000202";
    let profile_dir = tmp.join("profiles").join(uuid);
    let tok_0 = "cas_muse_tok_000000000000000000000000000000000000";
    let tok_1 = "cas_muse_tok_111111111111111111111111111111111111";
    let tok_stale = "cas_muse_tok_999999999999999999999999999999999999";

    let mut acc = make_test_account(ProviderId::muse(), uuid, "muse-rot-cas");
    acc.auth_state = AuthState::Authenticated;
    acc.lightweight_chat = true;
    let initial = AccountsStoreFile {
      version: crate::storage::STORE_VERSION,
      accounts: vec![acc],
      last_committed: None,
      pending_cleanup: Vec::new(),
      group_chats: Vec::new(),
      external_agents: Vec::new(),
      cue_direct_chats: Vec::new(),
      proxy_pools: Vec::new(),
      custom_providers: Vec::new(),
      prompt_templates: Vec::new(),
      notes: Vec::new(),
      cloud_account: crate::storage::CloudAccountSession::default(),
      settings: AppSettings::default(),
    };
    save_store_atomic(&tmp.join("accounts.json"), &initial).unwrap();

    let mgr = Arc::new(SessionManager::new(tmp.clone()));
    let key = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: uuid.to_string(),
    };
    let sent_0 = format!("hatch_sess={tok_0}; extra_cookie=stay");
    mgr
      .windows_protocol_cookie_cache
      .lock()
      .unwrap()
      .insert(key.clone(), (sent_0.clone(), now_ms()));

    // No .deferred-sync-cookies.json exists yet (e.g., previously flushed to EBWebView)
    assert!(SessionManager::load_deferred_windows_cookies(&profile_dir).is_none());

    let make_headers = |tok: &str| {
      let mut h = reqwest::header::HeaderMap::new();
      h.append(
        reqwest::header::SET_COOKIE,
        reqwest::header::HeaderValue::from_str(&format!(
          "hatch_sess={tok}; Max-Age=2592000; Path=/; Domain=.muse.ai; SameSite=Lax; HttpOnly; Secure"
        ))
        .unwrap(),
      );
      h
    };
    let h1 = make_headers(tok_1);
    assert!(crate::protocol_muse::record_rotated_hatch_sess(&h1, &sent_0).is_some());
    assert!(
      mgr
        .persist_rotated_muse_cookie_inner(None, &key, &sent_0, None)
        .await
    );

    let loaded_def = SessionManager::load_deferred_windows_cookies(&profile_dir)
      .expect("deferred file must be created on cold rotation");
    assert!(
      loaded_def.clear_hosts.is_empty(),
      "cold account without prior deferred file MUST write empty clear_hosts to protect EBWebView sibling cookies"
    );
    assert!(
      loaded_def.merge_only,
      "cold account without prior deferred file MUST set merge_only=true so exports/reads overlay instead of wiping sibling cookies"
    );
    assert_eq!(loaded_def.specs[0].value, tok_1);
    assert!(
      mgr
        .sync_cookie_cache
        .lock()
        .unwrap()
        .get(&format!("muse:{uuid}"))
        .is_none(),
      "merge_only rotation must not pollute empty sync_cookie_cache with a 1-cookie jar"
    );

    // Overlay preserves meta.com SSO and sibling cookies while replacing hatch_sess
    let base_jar = vec![
      platform::ImportedCookieSpec {
        name: "hatch_sess".to_string(),
        value: tok_0.to_string(),
        domain: "muse.ai".to_string(),
        path: "/".to_string(),
        secure: true,
        http_only: true,
        same_site: Some("lax".to_string()),
        max_age_secs: Some(3600),
      },
      platform::ImportedCookieSpec {
        name: "meta_sso".to_string(),
        value: "keep_meta_sso".to_string(),
        domain: ".meta.com".to_string(),
        path: "/".to_string(),
        secure: true,
        http_only: true,
        same_site: None,
        max_age_secs: Some(7200),
      },
    ];
    let overlaid = SessionManager::overlay_deferred_specs(&base_jar, &loaded_def.specs);
    assert_eq!(overlaid.len(), 2);
    assert!(overlaid
      .iter()
      .any(|s| s.name == "meta_sso" && s.value == "keep_meta_sso"));
    assert!(overlaid
      .iter()
      .any(|s| s.name == "hatch_sess" && s.domain == ".muse.ai" && s.value == tok_1));

    // Coexisting host-only muse.ai + .muse.ai hatch_sess in deferred file must NOT deadlock CAS
    let tok_a = "coexist_muse_dot_tok_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let tok_b = "coexist_muse_host_tok_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let tok_c = "coexist_muse_new_tok_ccccccccccccccccccccccccccccccc";
    let coexist_specs = vec![
      platform::ImportedCookieSpec {
        name: "hatch_sess".to_string(),
        value: tok_a.to_string(),
        domain: ".muse.ai".to_string(),
        path: "/".to_string(),
        secure: true,
        http_only: true,
        same_site: Some("lax".to_string()),
        max_age_secs: Some(3600),
      },
      platform::ImportedCookieSpec {
        name: "hatch_sess".to_string(),
        value: tok_b.to_string(),
        domain: "muse.ai".to_string(),
        path: "/".to_string(),
        secure: true,
        http_only: true,
        same_site: Some("lax".to_string()),
        max_age_secs: Some(3600),
      },
    ];
    SessionManager::save_deferred_windows_cookies(&profile_dir, &coexist_specs, &["muse.ai".to_string()])
      .unwrap();
    let sent_coexist = format!("hatch_sess={tok_a}; hatch_sess={tok_b}");
    let hc = make_headers(tok_c);
    assert!(crate::protocol_muse::record_rotated_hatch_sess(&hc, &sent_coexist).is_some());
    assert!(
      mgr
        .persist_rotated_muse_cookie_inner(None, &key, &sent_coexist, None)
        .await,
      "CAS must succeed when host-only and .muse.ai hatch_sess coexist"
    );
    let collapsed = SessionManager::load_deferred_windows_cookies(&profile_dir).unwrap();
    assert_eq!(collapsed.specs.len(), 1);
    assert_eq!(collapsed.specs[0].domain, ".muse.ai");
    assert_eq!(collapsed.specs[0].value, tok_c);

    // Restore tok_1 on disk for the remaining stale-CAS & LoggedOut checks below
    SessionManager::save_deferred_windows_cookies_with_mode(
      &profile_dir,
      &loaded_def.specs,
      &[],
      true,
    )
    .unwrap();

    // Stale in-flight response started with tok_0 arrives AFTER tok_1 landed -> CAS must reject!
    let h_stale = make_headers(tok_stale);
    assert!(crate::protocol_muse::record_rotated_hatch_sess(&h_stale, &sent_0).is_some());
    assert!(
      !mgr
        .persist_rotated_muse_cookie_inner(None, &key, &sent_0, None)
        .await,
      "CAS must block stale tok_0 response from overwriting tok_1"
    );
    let after_stale = SessionManager::load_deferred_windows_cookies(&profile_dir).unwrap();
    assert_eq!(after_stale.specs[0].value, tok_1);

    // LoggedOut account must never accept rotation and MUST consume the stale pending entry
    let sent_1 = format!("hatch_sess={tok_1}");
    {
      let mut locked = mgr.inner.lock().await;
      locked.store.accounts[0].auth_state = AuthState::LoggedOut;
    }
    let h_after_logout = make_headers(tok_stale);
    assert!(crate::protocol_muse::record_rotated_hatch_sess(&h_after_logout, &sent_1).is_some());
    assert!(
      !mgr
        .persist_rotated_muse_cookie_inner(None, &key, &sent_1, None)
        .await,
      "LoggedOut account must reject cookie rotation"
    );
    assert!(
      crate::protocol_muse::peek_rotated_hatch_sess(&sent_1).is_none(),
      "terminal LoggedOut rejection must consume pending rotation"
    );

    // Transient cache miss on cold-without-deferred MUST preserve pending rotation for retry
    {
      let mut locked = mgr.inner.lock().await;
      locked.store.accounts[0].auth_state = AuthState::Authenticated;
    }
    SessionManager::clear_deferred_windows_cookies(&profile_dir);
    mgr.invalidate_windows_protocol_cookie_cache(&key);
    mgr.invalidate_sync_cookie_cache(&key);
    let tok_2 = "cas_muse_tok_222222222222222222222222222222222222";
    let h2 = make_headers(tok_2);
    assert!(crate::protocol_muse::record_rotated_hatch_sess(&h2, &sent_1).is_some());
    assert!(
      !mgr
        .persist_rotated_muse_cookie_inner(None, &key, &sent_1, None)
        .await,
      "empty transient cache must fail closed"
    );
    assert!(
      crate::protocol_muse::peek_rotated_hatch_sess(&sent_1).is_some(),
      "transient cache miss must NOT prematurely discard pending rotation"
    );
    // Restore cache and retry -> succeeds and consumes pending rotation
    mgr
      .windows_protocol_cookie_cache
      .lock()
      .unwrap()
      .insert(key.clone(), (sent_1.clone(), now_ms()));
    assert!(
      mgr
        .persist_rotated_muse_cookie_inner(None, &key, &sent_1, None)
        .await,
      "retry after cache restore must persist preserved rotation"
    );
    assert!(
      crate::protocol_muse::peek_rotated_hatch_sess(&sent_1).is_none(),
      "successful persist must consume pending rotation"
    );
    assert_eq!(
      SessionManager::load_deferred_windows_cookies(&profile_dir)
        .unwrap()
        .specs[0]
        .value,
      tok_2
    );

    // Headless NeedsAuth helper clears cached cookie and debounces duplicate background rechecks
    let base_k = mgr.invalidate_headless_muse_auth_caches(uuid, &sent_1, None);
    assert_eq!(base_k, key);
    assert!(mgr
      .windows_protocol_cookie_cache
      .lock()
      .unwrap()
      .get(&key)
      .is_none());

    let mut cooldown_map = HashMap::new();
    let t0 = std::time::Instant::now();
    assert!(SessionManager::should_spawn_headless_needs_auth_recheck_in(
      &mut cooldown_map,
      uuid,
      t0
    ));
    assert!(!SessionManager::should_spawn_headless_needs_auth_recheck_in(
      &mut cooldown_map,
      uuid,
      t0 + std::time::Duration::from_secs(3)
    ));
    assert!(SessionManager::should_spawn_headless_needs_auth_recheck_in(
      &mut cooldown_map,
      uuid,
      t0 + std::time::Duration::from_secs(11)
    ));

    let _ = std::fs::remove_dir_all(&tmp);
  }

  #[tokio::test]
  async fn credential_updated_at_ms_tracks_real_credential_writes_and_ignores_non_credential_edits() {
    assert_eq!(crate::storage::normalize_silent_sync_interval_mins(0), 0);
    assert_eq!(crate::storage::normalize_silent_sync_interval_mins(360), 360);
    assert_eq!(crate::storage::normalize_silent_sync_interval_mins(720), 720);
    assert_eq!(crate::storage::normalize_silent_sync_interval_mins(1440), 1440);
    assert_eq!(crate::storage::normalize_silent_sync_interval_mins(2000), 1440);

    let tmp = std::env::temp_dir().join(format!("maam-cred-ts-{}", Uuid::new_v4().simple()));
    std::fs::create_dir_all(&tmp).unwrap();
    let uuid = "00000000-0000-4000-8000-000000000203";
    let mut acc = make_test_account(ProviderId::muse(), uuid, "cred-acc");
    acc.auth_state = AuthState::Unknown;
    acc.auth_updated_at_ms = 5_000;
    acc.credential_updated_at_ms = None;

    // 1. .maam import overwrite sets credential_updated_at_ms even if incoming auth_updated_at_ms is older/0
    super::cloud_sync::apply_synced_cookie_account_state(&mut acc, false, Some(0), 10_000);
    assert_eq!(acc.auth_updated_at_ms, 5_000);
    assert_eq!(acc.credential_updated_at_ms, Some(10_000));

    let initial = AccountsStoreFile {
      version: crate::storage::STORE_VERSION,
      accounts: vec![acc],
      last_committed: None,
      pending_cleanup: Vec::new(),
      group_chats: Vec::new(),
      external_agents: Vec::new(),
      cue_direct_chats: Vec::new(),
      proxy_pools: Vec::new(),
      custom_providers: Vec::new(),
      prompt_templates: Vec::new(),
      notes: Vec::new(),
      cloud_account: crate::storage::CloudAccountSession::default(),
      settings: AppSettings::default(),
    };
    save_store_atomic(&tmp.join("accounts.json"), &initial).unwrap();

    let mgr = SessionManager::new(tmp.clone());
    let key = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: uuid.to_string(),
    };

    // 2. Background protocol probe (view_instance_id == 0) confirming auth does NOT bump credential_updated_at_ms
    {
      let mut locked = mgr.inner.lock().await;
      let (_, became_auth, _, _, _) = SessionManager::apply_detected_metadata_locked(
        &mut locked,
        &key,
        0,
        None,
        None,
        None,
        Some("剩余 90%".to_string()),
        Some(90),
        None,
      );
      assert!(became_auth);
      assert_eq!(locked.store.accounts[0].credential_updated_at_ms, Some(10_000));

      // 3. Quota refresh & non-credential edits (alias, group, proxy pool) do NOT bump credential_updated_at_ms
      SessionManager::apply_quota_only_locked(
        &mut locked,
        &key,
        Some("剩余 80%".to_string()),
        Some(80),
        None,
        false,
      );
      locked.store.accounts[0].alias = "renamed-cred-acc".to_string();
      locked.store.accounts[0].group_name = Some("G1".to_string());
      locked.store.accounts[0].proxy_pool_id = Some("pool-1".to_string());
      locked.persist_metadata().unwrap();
      assert_eq!(locked.store.accounts[0].credential_updated_at_ms, Some(10_000));

      // 4. LoggedOut transition advances auth_updated_at_ms but MUST NOT advance or clear credential_updated_at_ms
      let _ = SessionManager::apply_logged_out_state_locked(&mut locked, &key, 0);
      assert_eq!(locked.store.accounts[0].auth_state, AuthState::LoggedOut);
      assert!(locked.store.accounts[0].auth_updated_at_ms > 5_000);
      assert_eq!(locked.store.accounts[0].credential_updated_at_ms, Some(10_000));

      // 5. Real interactive WebView re-login (view_instance_id > 0, not suppressed) DOES advance credential_updated_at_ms
      let vid = 77u64;
      #[cfg(desktop)]
      locked.warm_pool.insert(
        key.clone(),
        WarmDesktopEntry {
          account_key: key.clone(),
          view_instance_id: vid,
          webview_label: "wv-relogin".to_string(),
          popup_label: None,
          paint_ready: true,
          readiness: tokio::sync::watch::channel(Ok(true)).0,
          staged_painted: true,
          navigation_reached: true,
          load_gen: Arc::new(AtomicU64::new(1)),
          last_url: None,
          captured_identity_hint: None,
          watcher_running: false,
          probe_notify: Arc::new(tokio::sync::Notify::new()),
          last_used_ms: 1,
          proxy_timeout_deadline_ms: 0,
          alive_flag: Arc::new(AtomicBool::new(true)),
          suspended: Arc::new(AtomicBool::new(false)),
        },
      );
      #[cfg(not(desktop))]
      {
        locked.active_slot = Some(ActiveSessionSlot {
          account_key: key.clone(),
          view_instance_id: vid,
          switch_seq: 1,
          committed: true,
        });
      }
      let (_, became_auth_2, _, _, _) = SessionManager::apply_detected_metadata_locked(
        &mut locked,
        &key,
        vid,
        None,
        None,
        None,
        None,
        None,
        None,
      );
      assert!(became_auth_2);
      assert!(
        locked.store.accounts[0]
          .credential_updated_at_ms
          .is_some_and(|ts| ts > 10_000),
        "interactive WebView re-login must advance credential_updated_at_ms"
      );
    }

    let _ = std::fs::remove_dir_all(&tmp);
  }
