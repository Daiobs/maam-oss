#!/usr/bin/env node
/**
 * Read-only upstream tracker for Daiobs/maam-oss (branch: oss-main).
 * Checks ldjx7/multi-agent-account-manager latest release and commits ahead
 * of the current fork base (v0.9.15) to guide on-demand protocol rebases.
 *
 * Usage:
 *   node scripts/check-upstream-status.mjs
 */

import { readFileSync } from "node:fs";
import { resolve } from "node:path";

const UPSTREAM_REPO = "ldjx7/multi-agent-account-manager";
const BASE_TAG = "v0.9.15";

function getLocalVersion() {
  try {
    const raw = readFileSync(resolve(process.cwd(), "src-tauri/tauri.conf.json"), "utf8");
    const cfg = JSON.parse(raw);
    return cfg.version || "0.9.15";
  } catch {
    return "0.9.15";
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
  const [release, compare] = await Promise.all([
    fetchJson(`https://api.github.com/repos/${UPSTREAM_REPO}/releases/latest`),
    fetchJson(`https://api.github.com/repos/${UPSTREAM_REPO}/compare/${BASE_TAG}...main`),
  ]);

  const upstreamTag = release.tag_name || "unknown";
  const hasNewerRelease = cmpSemver(upstreamTag, localVer) > 0;

  console.log("=== Daiobs/maam-oss 上游只读状态巡检 ===");
  console.log(`上游仓库       : https://github.com/${UPSTREAM_REPO}`);
  console.log(`本地 Fork 基线 : v${localVer} (base tag: ${BASE_TAG}, branch: oss-main)`);
  console.log(`上游最新正式版 : ${upstreamTag} (${release.published_at || "unknown"})`);
  console.log(`上游领先提交数 : ${compare.ahead_by ?? "?"} commits ahead of ${BASE_TAG}`);
  console.log(`Release 链接   : ${release.html_url}`);
  console.log("");

  if (hasNewerRelease) {
    console.log(
      `[提示] 上游已发布 ${upstreamTag}，可评估底层协议变更后按需同步: git fetch upstream --tags && git checkout oss-main && git rebase upstream/main`
    );
  } else if ((compare.ahead_by ?? 0) > 0) {
    console.log(
      `[提示] 上游 main 较 ${BASE_TAG} 新增 ${compare.ahead_by} 个提交，暂无更新正式版；可持续关注协议适配改动。`
    );
  } else {
    console.log("[状态] 当前已与上游最新正式版同步，无需 rebase。");
  }
}

main().catch((err) => {
  console.error(`[检查失败] ${err.message}`);
  process.exit(1);
});
