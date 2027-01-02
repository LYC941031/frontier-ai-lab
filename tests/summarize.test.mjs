import { test } from "node:test";
import assert from "node:assert/strict";
import { splitSentences, extractiveSummary } from "../src/lib/summarize.mjs";

const ARTICLE = [
  "本地运行是这个实验室的第一原则，输入不离开用户电脑。",
  "今天天气不错，适合出门散步。",
  "本地运行意味着模型在浏览器里计算，原文不需要上传服务器。",
  "隐私敏感的合同和邮件因此可以在本机处理，数据不出电脑。",
  "本地运行的代价是首次要下载模型，体积必须在页面上明示。",
  "楼下新开了一家面馆，味道还行。",
  "总之，本地运行用一次下载换长期隐私，适合处理敏感文本。",
].join("");

test("splitSentences 按中文标点切句", () => {
  assert.equal(splitSentences(ARTICLE).length, 7);
  assert.deepEqual(splitSentences(""), []);
});

test("抽取式摘要只摘原文句、不编造，且避开无关句", () => {
  const r = extractiveSummary(ARTICLE, 3);
  assert.equal(r.sentences.length, 3);
  for (const s of r.sentences) assert.ok(ARTICLE.includes(s.text), s.text);
  assert.ok(!r.summary.includes("面馆"));
  assert.ok(!r.summary.includes("散步"));
  assert.ok(r.summary.includes("本地运行"));
  assert.ok(r.compression > 0 && r.compression < 1);
  // 摘出的句子保持原文顺序
  const idx = r.sentences.map((s) => s.index);
  assert.deepEqual(idx, [...idx].sort((a, b) => a - b));
});

test("英文文本可摘要", () => {
  const text = [
    "Local AI runs models inside the browser.",
    "The weather is fine today.",
    "Running locally keeps private documents on the device.",
    "Local models need a one-time download before first use.",
  ].join(" ");
  const r = extractiveSummary(text, 2);
  assert.equal(r.sentences.length, 2);
  assert.ok(r.summary.toLowerCase().includes("local"));
});

test("空输入与短文本不崩", () => {
  assert.equal(extractiveSummary("", 5).summary, "");
  const r = extractiveSummary("只有一句话。", 5);
  assert.equal(r.sentences.length, 1);
});
