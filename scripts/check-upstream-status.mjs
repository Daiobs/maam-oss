#!/usr/bin/env node
/**
 * Read-only upstream tracker for Daiobs/maam-oss.
 * Checks ldjx7/multi-agent-account-manager latest release, Issue #129 status,
 * and commits ahead of the fork base (v0.9.13 / c34fa71).
 *
 * Usage:
 *   node scripts/check-upstream-status.mjs
 */

import { readFileSync } from "node:fs";
import { resolve } from "node:path";

const UPSTREAM_REPO = "ldjx7/multi-agent-account-manager";
const ISSUE_NUMBER = 129;
const BASE_TAG = "v0.9.13";

function getLocalVersion() {
  try {
    const raw = readFileSync(resolve(process.cwd(), "src-tauri/tauri.conf.json"), "utf8");
    const cfg = JSON.parse(raw);
    return cfg.version || "0.9.13";
  } catch {
    return "0.9.13";
  }
}

async function fetchJson(url) {
  const headers = {
    Accept: "application/vnd.github+json",
    "User-Agent": "Daiobs-maam-oss-upstream-check/1.0",
  };
  const token = (process.env.GITHUB_TOKEN || process.env.GH_TOKEN || "").trim();
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  const resp = await fetch(url, { headers });
  if (!resp.ok) {
    throw new Error(`HTTP ${resp.status} for ${url}`);
  }
  return resp.json();
}

function cmpSemver(a, b) {
  const parse = (s) =>
    String(s || "")
      .trim()
      .replace(/^[vV]/, "")
      .split("-")[0]
      .split(".")
      .map((n) => Number.parseInt(n, 10) || 0);
  const pa = parse(a);
  const pb = parse(b);
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i++) {
    const diff = (pa[i] || 0) - (pb[i] || 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

async function main() {
  const localVer = getLocalVersion();
  const [release, issue, compare] = await Promise.all([
    fetchJson(`https://api.github.com/repos/${UPSTREAM_REPO}/releases/latest`),
    fetchJson(`https://api.github.com/repos/${UPSTREAM_REPO}/issues/${ISSUE_NUMBER}`),
    fetchJson(`https://api.github.com/repos/${UPSTREAM_REPO}/compare/${BASE_TAG}...main`),
  ]);

  const upstreamTag = release.tag_name || "unknown";
  const hasNewerRelease = cmpSemver(upstreamTag, localVer) > 0;
  const issueClosed = String(issue.state || "").toLowerCase() === "closed";

  console.log("=== Daiobs/maam-oss 上游只读状态巡检 ===");
  console.log(`上游仓库       : https://github.com/${UPSTREAM_REPO}`);
  console.log(`本地 Fork 基线 : v${localVer} (base tag: ${BASE_TAG})`);
  console.log(`上游最新正式版 : ${upstreamTag} (${release.published_at || "unknown"})`);
  console.log(`上游领先提交数 : ${compare.ahead_by ?? "?"} commits ahead of ${BASE_TAG}`);
  console.log(
    `Issue #${ISSUE_NUMBER} 状态 : ${String(issue.state || "unknown").toUpperCase()}` +
      (issue.state_reason ? ` (${issue.state_reason})` : "") +
      ` | 评论数: ${issue.comments ?? 0} | 更新于: ${issue.updated_at || "unknown"}`
  );
  console.log(`Issue 链接     : ${issue.html_url}`);
  console.log(`Release 链接   : ${release.html_url}`);
  console.log("");

  if (issueClosed && hasNewerRelease) {
    console.log(
      "[建议] 上游 Issue #129 已关闭且已有更新正式版，请核对 Release Notes 后导出 .maam 并迁回官方版！"
    );
  } else if (issueClosed) {
    console.log(
      `[提示] 上游 Issue #129 已关闭，但最新正式版仍为 ${upstreamTag}，可等待下一官方版本发布后迁回。`
    );
  } else if (hasNewerRelease) {
    console.log(
      `[提示] 上游已发布 ${upstreamTag}，但 Issue #129 仍为 OPEN。如需跟进新版可执行: git fetch upstream && git rebase upstream/main`
    );
  } else {
    console.log("[状态] 上游暂无新正式版且 Issue #129 仍未关闭，继续使用当前临时维护版即可。");
  }
}

main().catch((err) => {
  console.error(`[检查失败] ${err.message}`);
  process.exit(1);
});
