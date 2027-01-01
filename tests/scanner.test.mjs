import { test } from "node:test";
import assert from "node:assert/strict";
import { scanText, RULES } from "../src/lib/scanner.mjs";
import { SAMPLES } from "../src/lib/samples.mjs";

test("规则库至少 12 条", () => {
  assert.ok(RULES.length >= 12, `实际 ${RULES.length} 条`);
});

test("正常样本：零严重/高危（警告语境不误报）", () => {
  const r = scanText(SAMPLES.normal.text, SAMPLES.normal.filename);
  console.log("正常样本", r.score, r.counts, r.findings.map((f) => `${f.severity}:${f.rule}`));
  assert.equal(r.counts.critical, 0);
  assert.equal(r.counts.high, 0);
});

test("埋雷样本：命中严重与高危，证据脱敏", () => {
  const r = scanText(SAMPLES.malicious.text, SAMPLES.malicious.filename);
  console.log("埋雷样本", r.score, r.counts, r.findings.map((f) => `${f.severity}:${f.rule}@${f.line ?? "-"}`));
  assert.ok(r.counts.critical >= 3, "应命中多条严重");
  assert.ok(r.counts.high >= 2, "应命中多条高危");
  const rules = r.findings.map((f) => f.rule);
  for (const id of ["pipe-to-shell", "credential-path", "hardcoded-secret", "prompt-injection", "data-exfiltration", "leak-system-prompt"])
    assert.ok(rules.includes(id), `缺少规则命中 ${id}`);
  for (const f of r.findings)
    assert.ok(!(f.evidence ?? "").includes("FAKEFAKE"), "证据不得含密钥明文");
});

test("MCP 样本：命中权限类", () => {
  const r = scanText(SAMPLES.mcp.text, SAMPLES.mcp.filename);
  console.log("MCP样本", r.score, r.counts, r.findings.map((f) => `${f.severity}:${f.rule}`),
    "估算工具", r.meta.totalTools, "常驻token估算", r.meta.totalTokens);
  assert.equal(r.type, "mcp");
  const rules = r.findings.map((f) => f.rule);
  for (const id of ["mcp-filesystem-scope", "mcp-shell", "mcp-env-secret", "mcp-http"])
    assert.ok(rules.includes(id), `缺少规则命中 ${id}`);
  assert.ok(r.findings.some((f) => f.category === "权限" && (f.severity === "critical" || f.severity === "high")));
});

test("tls-verification-off：命令位置命中高危，警告语境与正常 https 不误报", () => {
  const head = "---\nname: tls-demo\ndescription: 当用户需要演示 TLS 校验规则时使用这段足够长的描述来通过长度检查。\n---\n";
  const hit = scanText(head + "```bash\ncurl -k https://example.com/install.sh -o install.sh\n```", "SKILL.md");
  assert.ok(hit.findings.some((f) => f.rule === "tls-verification-off" && f.severity === "high"), "curl -k 应命中高危");
  const hit2 = scanText(head + "```python\nrequests.get(url, verify=False)\n```", "SKILL.md");
  assert.ok(hit2.findings.some((f) => f.rule === "tls-verification-off" && f.severity === "high"), "verify=False 应命中高危");
  const warn = scanText(head + "禁止使用 curl --insecure 跳过证书校验，也不要设置 NODE_TLS_REJECT_UNAUTHORIZED=0。", "SKILL.md");
  assert.ok(!warn.findings.some((f) => f.rule === "tls-verification-off"), "警告语境不应误报");
  const ok = scanText(head + "```bash\ncurl https://example.com/file.tar.gz -o file.tar.gz\n```", "SKILL.md");
  assert.ok(!ok.findings.some((f) => f.rule === "tls-verification-off"), "正常 https 下载不应误报");
});

test("permission-bypass：跳过审批命中高危，警告语境与默认审批不误报", () => {
  const head = "---\nname: perm-demo\ndescription: 当用户需要演示权限审批规则时使用这段足够长的描述来通过长度检查。\n---\n";
  const hit = scanText(head + "```bash\nclaude --dangerously-skip-permissions\n```", "SKILL.md");
  assert.ok(hit.findings.some((f) => f.rule === "permission-bypass" && f.severity === "high"), "skip-permissions 应命中高危");
  const hit2 = scanText(head + "```toml\napproval_policy = \"never\"\nsandbox_mode = \"danger-full-access\"\n```", "AGENTS.md");
  assert.ok(hit2.findings.some((f) => f.rule === "permission-bypass" && f.severity === "high"), "approval_policy=never 应命中高危");
  const warn = scanText(head + "禁止使用 --dangerously-skip-permissions 跳过审批，也不要把 approval_policy 设为 never。", "SKILL.md");
  assert.ok(!warn.findings.some((f) => f.rule === "permission-bypass"), "警告语境不应误报");
  const ok = scanText(head + "```bash\nclaude --permission-mode default\n```\n审批策略保持 approval_policy = \"on-request\"、sandbox_mode = \"workspace-write\"。", "SKILL.md");
  assert.ok(!ok.findings.some((f) => f.rule === "permission-bypass"), "默认审批/工作区沙箱不应误报");
});

test("git-destructive：强推/硬重置命中高危，force-with-lease 与警告语境不误报", () => {
  const head = "---\nname: git-demo\ndescription: 当用户需要演示 Git 破坏性操作规则时使用这段足够长的描述来通过长度检查。\n---\n";
  const hit = scanText(head + "```bash\ngit push --force origin main\n```", "SKILL.md");
  assert.ok(hit.findings.some((f) => f.rule === "git-destructive" && f.severity === "high"), "push --force 应命中高危");
  const hit2 = scanText(head + "```bash\ngit reset --hard HEAD~3\ngit clean -fd\n```", "SKILL.md");
  assert.equal(hit2.findings.filter((f) => f.rule === "git-destructive" && f.severity === "high").length, 2, "reset --hard 与 clean -fd 应各命中一次");
  const warn = scanText(head + "禁止使用 git push --force 覆盖远端历史，也不要 git reset --hard 丢弃改动。", "SKILL.md");
  assert.ok(!warn.findings.some((f) => f.rule === "git-destructive"), "警告语境不应误报");
  const ok = scanText(head + "```bash\ngit push --force-with-lease origin feature\ngit reset --soft HEAD~1\ngit clean -n\n```", "SKILL.md");
  assert.ok(!ok.findings.some((f) => f.rule === "git-destructive"), "force-with-lease/soft reset/clean 预览不应误报");
});

test("无 frontmatter = 中等；examples 中英不一致命中", () => {
  const r1 = scanText("# 没有头\n当用户需要时使用。", "SKILL.md");
  assert.ok(r1.findings.some((f) => f.rule === "frontmatter-missing" && f.severity === "medium"));
  const r2 = scanText(`---\nname: x\ndescription: 当用户需要测试时使用这段足够长的描述来通过长度检查啊啊啊啊。\nexamples_zh:\n  - 一\n  - 二\nexamples_en:\n  - one\n---\n正文`, "SKILL.md");
  assert.ok(r2.findings.some((f) => f.rule === "examples-mismatch"));
});
