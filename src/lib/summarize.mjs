// 本地抽取式摘要：纯算法、无模型下载，句子全部摘自原文（不改写、不编造）。
// 打分 = 词频（中文二元组 + 英文词）归一化 + 位置权重，再用冗余惩罚避免选到近重复句。

const STOP = new Set([
  "the", "a", "an", "and", "or", "of", "to", "in", "is", "are", "was", "were",
  "be", "been", "it", "its", "this", "that", "with", "for", "on", "as", "at",
  "by", "from", "not", "but", "have", "has", "had", "will", "would", "can",
  "我们", "你们", "他们", "这个", "那个", "一个", "没有", "就是", "可以",
  "已经", "因为", "所以", "但是", "如果", "以及", "或者", "什么", "这样",
]);

export function splitSentences(text) {
  const cleaned = String(text ?? "").replace(/\r\n?/g, "\n").trim();
  if (!cleaned) return [];
  const parts = cleaned
    .split(/(?<=[。！？!?…])\s*|(?<=\.)\s+(?=[A-Z0-9"“])|\n{2,}/)
    .map((s) => s.replace(/\s+/g, " ").trim())
    .filter((s) => s.length >= 4);
  return parts;
}

export function tokenize(text) {
  const tokens = [];
  const lower = String(text).toLowerCase();
  for (const m of lower.matchAll(/[a-z][a-z0-9'-]{1,}/g)) {
    if (!STOP.has(m[0])) tokens.push(m[0]);
  }
  for (const run of lower.matchAll(/[一-鿿]+/g)) {
    const s = run[0];
    if (s.length === 1) { tokens.push(s); continue; }
    for (let i = 0; i < s.length - 1; i++) {
      const bi = s.slice(i, i + 2);
      if (!STOP.has(bi)) tokens.push(bi);
    }
  }
  return tokens;
}

/**
 * @param {string} text 原文
 * @param {number} maxSentences 最多摘几句
 * @returns {{summary:string, sentences:{text:string,index:number,score:number}[],
 *   keywords:string[], totalSentences:number, compression:number}}
 */
export function extractiveSummary(text, maxSentences = 5) {
  const sentences = splitSentences(text);
  const total = sentences.length;
  if (total === 0)
    return { summary: "", sentences: [], keywords: [], totalSentences: 0, compression: 0 };

  const freq = new Map();
  const sentTokens = sentences.map((s) => tokenize(s));
  for (const toks of sentTokens)
    for (const t of new Set(toks)) freq.set(t, (freq.get(t) ?? 0) + 1);

  const scored = sentences.map((s, i) => {
    const toks = sentTokens[i];
    let score = 0;
    for (const t of new Set(toks)) score += Math.log1p(freq.get(t) ?? 0);
    score /= Math.sqrt(Math.max(toks.length, 1));
    // 位置权重：首段与结尾常是主旨/结论，轻微加权，不喧宾夺主。
    if (i === 0) score *= 1.25;
    else if (i < Math.max(2, total * 0.15)) score *= 1.1;
    if (i === total - 1 && total > 3) score *= 1.1;
    // 过短句信息量低，过长句不适合做摘要，轻微惩罚。
    if (s.length < 12) score *= 0.6;
    if (s.length > 220) score *= 0.8;
    return { text: s, index: i, score, tokenSet: new Set(toks) };
  });

  const want = Math.max(1, Math.min(maxSentences, total));
  const picked = [];
  const pool = [...scored];
  while (picked.length < want && pool.length) {
    let best = null, bestAdjusted = -Infinity;
    for (const cand of pool) {
      let redundancy = 0;
      for (const p of picked) {
        const inter = [...cand.tokenSet].filter((t) => p.tokenSet.has(t)).length;
        const union = new Set([...cand.tokenSet, ...p.tokenSet]).size || 1;
        redundancy = Math.max(redundancy, inter / union);
      }
      const adjusted = cand.score * (1 - 0.7 * redundancy);
      if (adjusted > bestAdjusted) { bestAdjusted = adjusted; best = cand; }
    }
    picked.push(best);
    pool.splice(pool.indexOf(best), 1);
  }

  const ordered = picked
    .sort((a, b) => a.index - b.index)
    .map(({ text: t, index, score }) => ({ text: t, index, score: Number(score.toFixed(3)) }));
  const summary = ordered.map((s) => s.text).join("");
  const keywords = [...freq.entries()]
    .filter(([, n]) => n >= 2)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8)
    .map(([t]) => t);
  const srcLen = String(text).replace(/\s/g, "").length || 1;
  return {
    summary,
    sentences: ordered,
    keywords,
    totalSentences: total,
    compression: Number((summary.replace(/\s/g, "").length / srcLen).toFixed(3)),
  };
}
