# 前沿 AI 实验室 Frontier AI Lab

能直接用的 AI 应用站，两个工具区共享一句承诺：**本地运行、输入不出你的电脑、零安装**。

- 线上地址（规划）：https://lab.aiunlockhub.com
- 技术栈：Astro 静态站，零后端，Cloudflare 托管

## 工具区

### Agent 体检中心 `/doctor/`

粘贴或上传 SKILL.md、MCP 配置 JSON、AGENTS.md / CLAUDE.md，浏览器本地扫描出体检报告：
总分、风险分级（严重/高/中/提示）、证据行号、修复建议，可导出 Markdown 报告。
内置正常 / 埋雷 / MCP 配置 3 个样本。全部规则公开在 `/doctor/rules/`。

口径与开源 CLI 工具 [agentcheck](https://github.com/LYC941031/agentcheck) 同源
（本仓是它的网页产品形态，两者交叉推荐、不合并）：

- 宁可漏报不误报：正文警告语境（「禁止 curl | sh」）不报危险；
  正文提及危险模式但非命令位置只给提示。
- frontmatter / name / description 缺失 = 中等（跨代理通用规范要求）。
- 报告永不输出密钥明文，证据自动脱敏；env 密钥只报键名。
- token 与工具数为估算（±30%），只作量级参考。
- 评分：100 分起扣，严重 -25 / 高 -10 / 中 -4 / 提示 -1，同规则第 4 条起按 25% 扣。

首版支持粘贴与单文件（.md/.json/.txt），暂不支持 zip 整包；整目录扫描请用 CLI 版 agentcheck。

### 本地 AI 实验室 `/lab/`

- **本地文档语义搜索** `/lab/doc-search/`：粘贴多段文本，一句话搜最相关段落。
  默认本地算法版（TF-IDF + 中文字符二元组，零下载）；可选 embedding 模型版
  （Transformers.js + Xenova/all-MiniLM-L6-v2 量化约 23MB，WebGPU 优先、Wasm 兜底，
  英文效果好、中文为弱项，页面标注实际模式）。
- **图片 OCR** `/lab/ocr/`：Tesseract.js 本地识别中英文印刷体，
  引擎与语言包首次下载约 15–20MB，图片不上传。

## 隐私

体检输入、文档文本、图片全部在浏览器本地处理，不上传任何服务器；
页面加载后断网，体检与本地算法搜索照样可用。本地 AI 工具从 CDN 下载的是
模型/引擎文件本身，不是你的数据，体积在各工具页明示。

## 本地运行

```bash
npm install
npm run dev     # 开发预览
npm test        # 扫描引擎样本测试（正常零高危 / 埋雷命中 / MCP 权限类）
npm run build   # 静态构建到 dist/
```

Node ≥ 20。唯一依赖 astro，样式为手写 CSS（黄黑信号色、跟随系统主题）。

## 每日更新机制

每天至少一个真实提交，两区轮换：单日给体检中心新增/修订一条扫描规则（附样本测试），
双日给本地实验室新增/升级一个工具或模型（附实测标注）。更新记录同步写进
`src/lib/site.mjs` 的 UPDATES，首页与 `/changelog/` 共用。

## 结构

```
src/lib/scanner.mjs   扫描引擎（纯 JS 零依赖，浏览器与 Node 测试共用）
src/lib/samples.mjs   内置 3 个样本（密钥为拼接假样本）
src/pages/            首页 / doctor / doctor/rules / lab / lab/doc-search / lab/ocr / changelog / about
tests/scanner.test.mjs 样本实测
```
