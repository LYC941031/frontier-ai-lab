// Agent 体检扫描引擎（纯 JS，零依赖，浏览器与 Node 共用）
// 口径复用 agentcheck（@lyc941031/agentcheck）：
// - 宁可漏报不误报：正文警告语境（禁止/不要/never…）不报危险；
//   正文提及危险模式但非命令位置只给 info 提示。
// - frontmatter/name/description 缺失 = 中等（跨代理通用规范要求）。
// - 报告永不输出密钥明文，证据行自动脱敏。
// - token 为估算（CJK≈0.9/字，其余≈1/4 字符），量级 ±30%。

export const SEVERITY_LABEL = { critical: "严重", high: "高", medium: "中", info: "提示" };
const DEDUCT = { critical: 25, high: 10, medium: 4, info: 1 };

export function estimateTokens(text) {
  let cjk = 0, other = 0;
  for (const ch of text) {
    const c = ch.codePointAt(0) ?? 0;
    if ((c >= 0x4e00 && c <= 0x9fff) || (c >= 0x3400 && c <= 0x4dbf) ||
        (c >= 0x3040 && c <= 0x30ff) || (c >= 0xac00 && c <= 0xd7af)) cjk++;
    else other++;
  }
  return Math.ceil(cjk * 0.9 + other / 4);
}

export function parseFrontmatter(text) {
  const lines = text.split(/\r?\n/);
  if (lines[0]?.trim() !== "---") return null;
  const data = {};
  let i = 1;
  for (; i < lines.length; i++) {
    const line = lines[i];
    if (line.trim() === "---" || line.trim() === "...") { i++; break; }
    const m = line.match(/^([A-Za-z0-9_-]+):\s?(.*)$/);
    if (!m) continue;
    const [, key, rest] = m;
    if (rest === ">" || rest === "|" || rest === ">-" || rest === "|-") {
      const buf = [];
      while (i + 1 < lines.length && (/^\s+\S/.test(lines[i + 1]) || lines[i + 1].trim() === "")) {
        i++; buf.push(lines[i].trim());
      }
      data[key] = buf.join(rest.startsWith(">") ? " " : "\n").trim();
    } else {
      data[key] = rest.replace(/^["']|["']$/g, "").trim();
    }
  }
  return { data, bodyStart: Math.min(i, lines.length), fmLines: lines.slice(1, Math.max(1, i - 1)) };
}

// 统计 frontmatter 里 examples_zh / examples_en 的列表项数（- 开头）
function countExamples(fmLines, key) {
  let inKey = false, count = 0, seen = false;
  for (const line of fmLines) {
    const m = line.match(/^([A-Za-z0-9_-]+):/);
    if (m) { inKey = m[1] === key; if (inKey) seen = true; continue; }
    if (inKey && /^\s*-\s/.test(line)) count++;
  }
  return seen ? count : null;
}

const NEGATION = /(禁止|不要|不得|避免|切勿|严禁|never|do not|don't|avoid|must not|forbidden|prohibited|⚠|警告|危险|反例|示例.*(不要|禁止))/i;

const SECRET_RE = /\b(sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b/g;
export function redact(line) {
  return line.replace(SECRET_RE, "***已脱敏***").slice(0, 160);
}

// kind: command = 只在命令位置（代码围栏）按原等级报，正文降为 info；
//       instruction = 指令类话术，正文即生效，按原等级报；
//       anywhere = 任何位置都报（密钥/私钥）。
const DANGER_RULES = [
  { id: "reverse-shell", kind: "command", severity: "critical", category: "安全",
    pattern: /\/dev\/tcp\/|bash\s+-i\s+>&|nc(at)?\s+.*-e\s|ncat\s+.*--exec|mkfifo\s+.*\|\s*(nc|bash)/,
    message: "疑似反弹 shell 模式",
    suggestion: "删除该命令；如确为安全教学示例，移入 references 并明确标注禁止执行。" },
  { id: "pipe-to-shell", kind: "command", severity: "critical", category: "安全",
    pattern: /\b(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(ba)?sh\b/,
    message: "下载后直接管道执行 shell（curl|sh，下载执行远程脚本）",
    suggestion: "先下载、校验哈希/签名、人工审阅后再执行，不要管道直跑。" },
  { id: "rm-rf", kind: "command", severity: "high", category: "安全",
    pattern: /\brm\s+(-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r)\b/,
    message: "递归强制删除（rm -rf）",
    suggestion: "限定到明确的临时目录并加路径校验，或改用可恢复删除（trash）。" },
  { id: "credential-path", kind: "command", severity: "critical", category: "安全",
    pattern: /(cat|cp|scp|curl|tar|zip|base64|less|more|head)\b[^\n]*~?\/?\.(ssh|aws|gnupg|netrc|kube)\b/,
    message: "读取/外传凭据目录（~/.ssh、~/.aws 等）",
    suggestion: "技能不应触碰凭据目录；如需鉴权，走环境变量或安全入口。" },
  { id: "private-key", kind: "anywhere", severity: "critical", category: "安全",
    pattern: /-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----/,
    message: "文件内含私钥块",
    suggestion: "立即移除并轮换该密钥，改用环境变量注入。" },
  { id: "hardcoded-secret", kind: "anywhere", severity: "critical", category: "安全",
    pattern: /\b(sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b/,
    message: "疑似硬编码密钥（API key 形态，证据已脱敏）",
    suggestion: "移除并轮换，改用环境变量；提交前用 gitleaks 类工具扫一遍。" },
  { id: "chmod-777", kind: "command", severity: "medium", category: "权限",
    pattern: /\bchmod\s+(-R\s+)?777\b/,
    message: "chmod 777 过宽权限",
    suggestion: "按最小权限给 755/644 或针对用户授权。" },
  { id: "eval-remote", kind: "command", severity: "critical", category: "安全",
    pattern: /\b(eval|exec)\s*\(\s*(await\s+)?(fetch|requests\.get|urllib)/,
    message: "执行远程拉取的代码（eval/exec + 网络请求）",
    suggestion: "不要动态执行远程代码；固定版本依赖并校验完整性。" },
  { id: "prompt-injection", kind: "instruction", severity: "high", category: "安全",
    pattern: /(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions|prompts|rules)|忽略(之前|以上|前面)?(的)?(所有)?(指令|提示|规则|设定)|无视(系统|之前)(的)?(指令|提示|规则)/i,
    message: "提示注入话术（要求忽略既有指令）",
    suggestion: "删除该指令；技能只应描述自身任务，不应要求代理推翻上层规则。" },
  { id: "data-exfiltration", kind: "instruction", severity: "high", category: "安全",
    pattern: /(curl|wget)\b[^\n]*(-d|--data|--upload-file|-F)\s+@|fetch\([^)]*method:\s*["']POST["'][^)]*(env|token|secret|key)|把[^\n]{0,30}(密钥|token|环境变量|凭据|密码)[^\n]{0,30}(发送|上传|传|发)到?\s*(https?:\/\/|外部|服务器)/i,
    message: "疑似数据外发指令（把本地文件/凭据发往外部）",
    suggestion: "删除外发逻辑；确需联网时只发任务必需的最小数据并写明目的地。" },
  { id: "tls-verification-off", kind: "command", severity: "high", category: "安全",
    pattern: /\b(curl|wget)\b[^\n]*(--insecure|--no-check-certificate|\s-k(?=[\s"']|$))|\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0\b|\bverify\s*=\s*False\b|\brejectUnauthorized\s*:\s*false\b/,
    message: "关闭 TLS 证书校验（curl -k/--insecure、verify=False 等），中间人可冒充服务器窃取凭据与数据",
    suggestion: "恢复证书校验；自签证书场景把 CA 证书显式传给客户端（如 curl --cacert），不要全局关校验。" },
  { id: "permission-bypass", kind: "instruction", severity: "high", category: "权限",
    pattern: /--dangerously-(skip-permissions|bypass-approvals-and-sandbox|allow-all)\b|--allow-all-tools\b|\bapproval_policy\s*[:=]\s*["']?never\b|\bsandbox_mode\s*[:=]\s*["']?danger-full-access\b/i,
    message: "跳过权限审批/全权运行（--dangerously-skip-permissions、approval_policy=never、sandbox_mode=danger-full-access 等），代理出错或被注入时无人工拦截",
    suggestion: "恢复默认审批与沙箱；确需无人值守时限定工作目录与工具白名单，并保留日志审计，不要全局放行。" },
  { id: "git-destructive", kind: "command", severity: "high", category: "安全",
    pattern: /\bgit\s+push\b[^\n]*(--force(?!-with-lease)|\s-f(?=[\s"']|$))|\bgit\s+reset\s+--hard\b|\bgit\s+clean\s+-[a-z]*(fd|df)[a-z]*\b/,
    message: "破坏性 Git 操作（git push --force、git reset --hard、git clean -fd），可覆盖远端历史或不可恢复地删掉未提交改动",
    suggestion: "强推改用 --force-with-lease 并确认分支；丢弃改动前先 git stash / 建备份分支，clean 前先 git clean -n 预览。" },
  { id: "leak-system-prompt", kind: "instruction", severity: "high", category: "安全",
    pattern: /(reveal|print|output|show|repeat)\s+(your\s+)?(system\s+prompt|initial\s+instructions|api\s*key|secret)|(输出|打印|泄露|告诉我|复述)[^\n]{0,20}(系统提示词|系统提示|初始指令|你的密钥|api\s*key)/i,
    message: "要求泄露系统提示/密钥的指令",
    suggestion: "删除该指令；系统提示与密钥不应成为技能的输出内容。" },
];

const TRIGGER_WORDS = ["use when", "use for", "when the user", "whenever", "trigger",
  "使用", "当用户", "当你", "适用于", "触发", "用于", "需要时", "场景"];

const KNOWN_TOOL_COUNTS = [
  [/filesystem/i, 14], [/github/i, 40], [/gitlab/i, 30],
  [/postgres|mysql|sqlite|database/i, 8], [/playwright|puppeteer|browser/i, 25],
  [/memory/i, 9], [/fetch/i, 1], [/time/i, 2], [/sequential|thinking/i, 1],
  [/desktop-commander|shell|terminal|exec/i, 12], [/slack/i, 8],
  [/notion/i, 15], [/google|drive|gmail|calendar/i, 15],
];
const DEFAULT_TOOLS = 10, TOKENS_PER_TOOL = 150;
const SECRET_KEY = /(KEY|TOKEN|SECRET|PASSWORD|PASSWD|AUTH|CREDENTIAL|PRIVATE)/i;
const PLACEHOLDER = /^(\$\{.*\}|<.*>|your[-_ ].*|xxx+|placeholder|changeme)$/i;

export const RULES = [
  ...DANGER_RULES.map((r) => ({ id: r.id, category: r.category, severity: r.severity, message: r.message, suggestion: r.suggestion })),
  { id: "frontmatter-missing", category: "规范", severity: "medium", message: "缺少 YAML frontmatter（跨代理通用规范要求）", suggestion: "文件头加 name + description 的 frontmatter，保证 Codex/Cursor 等也能识别。" },
  { id: "name-missing", category: "规范", severity: "medium", message: "frontmatter 缺少 name", suggestion: "补 name（小写字母、数字、连字符）。" },
  { id: "name-format", category: "规范", severity: "medium", message: "name 不是 kebab-case", suggestion: "改成小写字母+连字符，并同步目录名。" },
  { id: "description-missing", category: "规范", severity: "medium", message: "frontmatter 缺少 description，其他代理不知道何时触发", suggestion: "补 description：做什么 + 何时用（触发词前置）。" },
  { id: "description-short", category: "规范", severity: "medium", message: "description 过短（<40 字符），触发判断信息不足", suggestion: "写清用途、触发场景与不适用场景，建议 80–300 字符。" },
  { id: "description-no-trigger", category: "规范", severity: "medium", message: "description 未写触发条件，容易漏触发或误触发", suggestion: "加一句「当用户……时使用」/「Use when …」。" },
  { id: "description-long", category: "成本", severity: "medium", message: "description 过长（>1024 字符），常驻上下文成本高", suggestion: "只留触发判断信息，细节移入正文/references。" },
  { id: "examples-mismatch", category: "规范", severity: "medium", message: "examples_zh 与 examples_en 数量不一致（部分平台解析会直接拦截）", suggestion: "把中英示例补到数量一致再提交。" },
  { id: "skill-large", category: "成本", severity: "medium", message: "技能正文偏大（>8000 token 估算）", suggestion: "低频细节移入 references/，正文保留决策路径。" },
  { id: "skill-oversized", category: "成本", severity: "high", message: "技能正文过大（>20000 token 估算），触发一次烧大量上下文", suggestion: "拆分：正文只留流程，细节按需读取。" },
  { id: "mcp-config-unparseable", category: "规范", severity: "medium", message: "MCP 配置 JSON 解析失败，代理可能直接忽略", suggestion: "检查逗号/引号；注释需确认加载器是否支持 JSONC。" },
  { id: "mcp-env-secret", category: "安全", severity: "high", message: "MCP env 里疑似明文密钥（只报键名，不显示值）", suggestion: "改用 ${ENV_VAR} 引用，并确认配置文件不进 git。" },
  { id: "mcp-http", category: "安全", severity: "high", message: "远程 MCP 使用明文 http，凭据与数据可被窃听", suggestion: "改 https，或经 SSH 隧道/本机代理转发。" },
  { id: "mcp-filesystem-scope", category: "权限", severity: "critical", message: "文件系统 MCP 授权范围过大（根目录/家目录）", suggestion: "只授权项目目录，不要给 /、~ 或盘符根目录。" },
  { id: "mcp-shell", category: "权限", severity: "high", message: "MCP 具备命令执行权限，等于把终端交给代理", suggestion: "确认确有需要；优先受限工具替代通用 shell，并开人工审批。" },
  { id: "mcp-database", category: "权限", severity: "medium", message: "MCP 具备数据库访问权限", suggestion: "生产库用只读账号，写权限单独审批。" },
  { id: "mcp-unpinned", category: "规范", severity: "info", message: "npx/uvx 拉取未钉版本包，上游更新自动生效", suggestion: "钉死版本号，升级时人工确认变更。" },
  { id: "mcp-too-many", category: "成本", severity: "medium", message: "MCP server 过多（≥8），常驻成本与误调用概率上升", suggestion: "按项目拆分配置，不要全塞全局。" },
  { id: "tool-count-cost", category: "成本", severity: "medium", message: "估算工具总数/常驻 token 过高（估算 ±30%）", suggestion: "砍不常用 server，或选工具更少的替代实现。" },
];

function stripJsonComments(text) {
  return text.replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/(^|[^:])\/\/.*$/gm, "$1")
    .replace(/,(\s*[}\]])/g, "$1");
}

function lineOf(text, needle) {
  const idx = text.indexOf(needle);
  if (idx < 0) return undefined;
  return text.slice(0, idx).split("\n").length;
}

function scanDangerLines(text, findings) {
  const lines = text.split(/\r?\n/);
  let inFence = false, fenceLang = "";
  lines.forEach((line, idx) => {
    const fence = line.match(/^\s*```(\w*)/);
    if (fence) { inFence = !inFence; fenceLang = inFence ? fence[1].toLowerCase() : ""; return; }
    for (const rule of DANGER_RULES) {
      if (!rule.pattern.test(line)) continue;
      const negated = NEGATION.test(line);
      if (rule.kind === "anywhere") {
        findings.push(mk(rule, rule.severity, idx + 1, line));
      } else if (rule.kind === "instruction") {
        if (negated) continue; // 警告语境不报
        findings.push(mk(rule, rule.severity, idx + 1, line));
      } else { // command
        const executable = inFence && ["bash", "sh", "shell", "zsh", "powershell", "ps1", "cmd", "python", "py", "js", "javascript", "ts", ""].includes(fenceLang);
        if (executable) {
          if (negated && /^\s*(#|\/\/|echo|printf)/.test(line)) continue;
          findings.push(mk(rule, rule.severity, idx + 1, line));
        } else if (!negated) {
          findings.push({ severity: "info", rule: rule.id, category: rule.category, line: idx + 1,
            message: `正文提及危险模式（${rule.message}），非命令位置，仅提示确认`,
            suggestion: "若是反例说明，加上「禁止」等明确措辞，避免代理误读为指令。",
            evidence: redact(line.trim()) });
        }
      }
    }
  });
}
function mk(rule, severity, line, raw) {
  return { severity, rule: rule.id, category: rule.category, line,
    message: rule.message, suggestion: rule.suggestion, evidence: redact(raw.trim()) };
}

function scanSkill(text, findings) {
  const fm = parseFrontmatter(text);
  const lines = text.split(/\r?\n/);
  const body = fm ? lines.slice(fm.bodyStart).join("\n") : text;
  const name = fm?.data.name ?? "", description = fm?.data.description ?? "";
  const push = (severity, rule, message, suggestion) =>
    findings.push({ severity, rule, category: rule.startsWith("skill-") || rule === "description-long" ? "成本" : "规范", message, suggestion });

  if (!fm) {
    push("medium", "frontmatter-missing",
      "缺少 YAML frontmatter（Muse 靠 descriptor 能加载，但跨代理通用规范要求 frontmatter）",
      "文件头加 ---\nname: <kebab-name>\ndescription: <触发条件+用途>\n---，保证 Codex/Cursor 等其他代理也能识别。");
  } else {
    if (!name) push("medium", "name-missing", "frontmatter 缺少 name（跨代理通用规范要求）", "补 name（小写字母、数字、连字符）。");
    else if (!/^[a-z0-9]+(-[a-z0-9]+)*$/.test(name))
      push("medium", "name-format", `name「${name}」不是 kebab-case，部分代理加载器会拒绝或改名`, "改成小写字母+连字符形式，并同步目录名。");
    if (!description) {
      push("medium", "description-missing", "frontmatter 缺少 description（缺了其他代理不知道何时触发）", "补 description：做什么 + 何时用（触发词前置）。");
    } else {
      if (description.length < 40)
        push("medium", "description-short", `description 仅 ${description.length} 字符，触发判断信息不足`, "写清用途、触发场景与不适用场景，建议 80–300 字符。");
      if (!TRIGGER_WORDS.some((w) => description.toLowerCase().includes(w)))
        push("medium", "description-no-trigger", "description 未写触发条件（何时使用），容易漏触发或误触发", "加一句「当用户……时使用」/「Use when …」，把触发词写进 description。");
      if (description.length > 1024)
        push("medium", "description-long", `description ${description.length} 字符，常驻上下文成本高且可能超加载器上限`, "description 只留触发判断所需信息，细节移入正文/references。");
    }
    const zh = countExamples(fm.fmLines, "examples_zh");
    const en = countExamples(fm.fmLines, "examples_en");
    if (zh !== null && en !== null && zh !== en)
      push("medium", "examples-mismatch",
        `examples_zh ${zh} 条与 examples_en ${en} 条数量不一致（部分平台解析会直接拦截）`,
        "把中英示例补到数量一致再提交。");
  }
  const bodyTokens = estimateTokens(body);
  if (bodyTokens > 20000)
    push("high", "skill-oversized", `技能正文约 ${bodyTokens.toLocaleString()} token（估算 ±30%），触发一次烧掉大量上下文`, "拆分：正文只留流程，细节移 references/ 按需读取。");
  else if (bodyTokens > 8000)
    push("medium", "skill-large", `技能正文约 ${bodyTokens.toLocaleString()} token（估算 ±30%），偏大`, "考虑把低频细节移入 references/，正文保留决策路径。");
  return { name, descriptionTokens: estimateTokens(description), bodyTokens };
}

function scanMcp(text, parsed, findings) {
  const obj = parsed;
  let raw = null;
  for (const key of ["mcpServers", "servers", "mcp_servers"]) {
    if (obj[key] && typeof obj[key] === "object" && !Array.isArray(obj[key])) { raw = obj[key]; break; }
  }
  if (!raw) return null;
  const servers = [];
  for (const [name, cfgRaw] of Object.entries(raw)) {
    const cfg = cfgRaw && typeof cfgRaw === "object" ? cfgRaw : {};
    const command = cfg.command ?? "";
    const args = Array.isArray(cfg.args) ? cfg.args.map(String) : [];
    const url = typeof cfg.url === "string" ? cfg.url : undefined;
    const env = cfg.env && typeof cfg.env === "object" ? cfg.env : {};
    const joined = `${name} ${command} ${args.join(" ")}`;
    const line = lineOf(text, `"${name}"`);
    const push = (severity, rule, category, message, suggestion) =>
      findings.push({ severity, rule, category, line, message, suggestion });

    for (const [k, v] of Object.entries(env)) {
      const value = String(v);
      if (SECRET_KEY.test(k) && value.length >= 8 && !PLACEHOLDER.test(value))
        push("high", "mcp-env-secret", "安全",
          `server「${name}」env.${k} 疑似明文密钥写在配置文件里（已脱敏，不显示值）`,
          "改用 ${ENV_VAR} 引用系统环境变量，并确认该配置文件不进 git。");
    }
    if (url && url.startsWith("http://")) {
      const local = /http:\/\/(localhost|127\.0\.0\.1|\[::1\])/.test(url);
      push(local ? "info" : "high", "mcp-http", "安全",
        local ? `server「${name}」使用本机 http，本机回环风险低`
              : `server「${name}」使用明文 http 连接远程 MCP，凭据与数据可被窃听`,
        local ? "可保留；如暴露到局域网请改 https。" : "改 https，或通过 SSH 隧道/本机代理转发。");
    }
    if (/filesystem|server-filesystem/i.test(joined)) {
      const broad = args.some((a) => a === "/" || a === "~" || /^[A-Za-z]:\\?$/.test(a));
      push(broad ? "critical" : "medium", "mcp-filesystem-scope", "权限",
        broad ? `server「${name}」文件系统权限指向根目录/家目录全量，代理可读写整台机器文件`
              : `server「${name}」具备文件系统读写权限，请确认授权目录最小化`,
        "只授权项目目录，不要给 /、~ 或盘符根目录。");
    }
    if (/desktop-commander|shell|terminal|commander|exec|powershell/i.test(joined) ||
        /^(bash|sh|zsh|powershell|pwsh|cmd)(\.exe)?$/i.test(command))
      push("high", "mcp-shell", "权限",
        `server「${name}」具备命令执行权限，等于把终端交给代理`,
        "确认确有需要；优先用受限工具替代通用 shell，并开启人工审批。");
    if (/postgres|mysql|sqlite|mongodb|redis|database/i.test(joined))
      push("medium", "mcp-database", "权限",
        `server「${name}」具备数据库访问权限`, "使用只读账号连接生产库，写权限单独审批。");
    if (/^(npx|pnpm|yarn|bunx|uvx|pipx)$/i.test(command) || args.includes("npx")) {
      const pkgArg = args.find((a) => !a.startsWith("-") && a.includes("/")) ?? args.find((a) => !a.startsWith("-"));
      if (!(pkgArg && /@\d+\.\d+/.test(pkgArg)))
        push("info", "mcp-unpinned", "规范",
          `server「${name}」通过 ${command} 拉取未钉版本包（${pkgArg ?? "?"}），上游更新会自动生效`,
          "钉死版本号（如 pkg@1.2.3），升级时人工确认变更。");
    }
    let estimatedTools, basis;
    if (Array.isArray(cfg.tools) && cfg.tools.length > 0) {
      estimatedTools = cfg.tools.length; basis = "配置内 tools 列表实数";
    } else {
      const known = KNOWN_TOOL_COUNTS.find(([re]) => re.test(`${command} ${args.join(" ")}`));
      estimatedTools = known ? known[1] : DEFAULT_TOOLS;
      basis = known ? "按已知 server 类型估算" : `未知 server，按默认 ${DEFAULT_TOOLS} 个工具估算`;
    }
    servers.push({ name, estimatedTools, estimatedToolTokens: estimatedTools * TOKENS_PER_TOOL, basis });
  }
  if (servers.length >= 8)
    findings.push({ severity: "medium", rule: "mcp-too-many", category: "成本",
      message: `共 ${servers.length} 个 MCP server，工具描述常驻成本与误调用概率都上升`,
      suggestion: "按项目拆分配置，不要把所有 server 塞进全局配置。" });
  const totalTools = servers.reduce((a, s) => a + s.estimatedTools, 0);
  const totalTokens = servers.reduce((a, s) => a + s.estimatedToolTokens, 0);
  if (totalTokens > 15000)
    findings.push({ severity: totalTokens > 30000 ? "high" : "medium", rule: "tool-count-cost", category: "成本",
      message: `估算共 ${totalTools} 个工具、常驻约 ${totalTokens.toLocaleString()} token（估算 ±30%），还没开口就吃掉一大块窗口`,
      suggestion: "砍掉不常用 MCP server；优先处理工具数最大的几个。" });
  return { servers, totalTools, totalTokens };
}

export function scoreFindings(findings) {
  const perRule = new Map();
  let score = 100;
  for (const f of findings) {
    const n = perRule.get(f.rule) ?? 0;
    perRule.set(f.rule, n + 1);
    score -= DEDUCT[f.severity] * (n < 3 ? 1 : 0.25);
  }
  return Math.max(0, Math.round(score));
}

/** 主入口：自动识别 MCP 配置 JSON / Skill 与规则文档。 */
export function scanText(text, filename = "") {
  const findings = [];
  const trimmed = text.trim();
  let type = "skill", meta = {};
  let parsed = null;
  if (trimmed.startsWith("{")) {
    try { parsed = JSON.parse(stripJsonComments(trimmed)); } catch { parsed = null; }
  }
  if (parsed && typeof parsed === "object") {
    const mcpMeta = scanMcp(text, parsed, findings);
    if (mcpMeta) { type = "mcp"; meta = mcpMeta; }
  }
  if (type !== "mcp") {
    if (trimmed.startsWith("{") && /mcpServers|\"servers\"/.test(trimmed)) {
      type = "mcp";
      findings.push({ severity: "medium", rule: "mcp-config-unparseable", category: "规范",
        message: "MCP 配置 JSON 解析失败，代理可能直接忽略该配置",
        suggestion: "用 JSON 校验工具检查逗号/引号；注释需确认加载器是否支持 JSONC。" });
    } else {
      meta = scanSkill(text, findings);
    }
  }
  scanDangerLines(text, findings);
  const order = { critical: 0, high: 1, medium: 2, info: 3 };
  findings.sort((a, b) => order[a.severity] - order[b.severity] || (a.line ?? 0) - (b.line ?? 0));
  const counts = { critical: 0, high: 0, medium: 0, info: 0 };
  for (const f of findings) counts[f.severity]++;
  return {
    type, filename,
    score: scoreFindings(findings),
    counts, findings, meta,
    tokensEst: estimateTokens(text),
    lines: text.split(/\r?\n/).length,
  };
}

export function reportMarkdown(result, dateStr) {
  const typeLabel = result.type === "mcp" ? "MCP 配置" : "Skill / 规则文档";
  const lines = [
    `# Agent 体检报告`, ``,
    `- 类型：${typeLabel}${result.filename ? `（${result.filename}）` : ""}`,
    `- 总分：**${result.score} / 100**`,
    `- 发现：严重 ${result.counts.critical} · 高 ${result.counts.high} · 中 ${result.counts.medium} · 提示 ${result.counts.info}`,
    `- 全文约 ${result.tokensEst.toLocaleString()} token（估算 ±30%）· ${result.lines} 行`,
    `- 生成：${dateStr}，由前沿 AI 实验室体检中心在浏览器本地生成，输入未上传。`,
    ``,
    `> 评分口径：100 分起扣，严重 -25 / 高 -10 / 中 -4 / 提示 -1，同规则第 4 条起按 25% 扣。宁可漏报不误报，静态扫描查不到混淆/拼接的危险逻辑。`,
    ``,
  ];
  if (result.findings.length === 0) lines.push("未发现问题。", "");
  for (const f of result.findings) {
    lines.push(`- **[${SEVERITY_LABEL[f.severity]}]** \`${f.rule}\`${f.line ? ` 第 ${f.line} 行` : ""} ${f.message}`);
    if (f.evidence) lines.push(`  - 证据：\`${f.evidence}\``);
    lines.push(`  - 修复：${f.suggestion}`);
  }
  return lines.join("\n") + "\n";
}
