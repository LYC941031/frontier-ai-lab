// 每日更新日志：每天一条真实更新，首页与 changelog 页共用。
export const UPDATES = [
  {
    date: "2027-01-02",
    title: "本地实验室新增工具 05：本地文本摘要",
    body: "粘贴长文在本机摘出 3/5/8 句要点：默认抽取版零下载、零模型，纯本地算法按词频与位置打分并避开近重复句，每句逐字摘自原文不改写不编造，附高频词与压缩比；可选 Chrome 内置 Summarizer 改写摘要（桌面版 Chrome 138+，首次由 Chrome 下载内置模型、体积不对外暴露，主要支持英/西/日语，中文失败如实报错保留抽取版）。原文不出本机、无服务器兜底。实验室工具增至 5 个，体检规则 33 条。",
  },
  {
    date: "2027-01-01",
    title: "体检中心新增规则 33：破坏性 Git 操作",
    body: "新增 git-destructive 规则（安全类、高危），识别命令位置的 git push --force/-f、git reset --hard 与 git clean -fd——这类写法可覆盖远端历史或不可恢复地删掉未提交改动。正文警告语境（如「禁止使用 git push --force」）不误报，--force-with-lease、reset --soft 与 clean -n 预览不报。规则总数增至 33 条，实验室工具 4 个。",
  },
  {
    date: "2026-12-31",
    title: "体检中心新增规则 32：跳过权限审批",
    body: "新增 permission-bypass 规则（权限类、高危），识别 --dangerously-skip-permissions、--dangerously-bypass-approvals-and-sandbox、--allow-all-tools、approval_policy=never 与 sandbox_mode=danger-full-access——这类写法让代理出错或被提示注入时没有人工拦截。正文警告语境（如「禁止使用 --dangerously-skip-permissions」）不误报，默认审批与 workspace-write 沙箱不报。规则总数增至 32 条，实验室工具 4 个。",
  },
  {
    date: "2026-12-30",
    title: "本地实验室新增工具 04：语音转写",
    body: "上传录音（mp3/wav/m4a 等、30 分钟内），用 Whisper Tiny 多语言版（3900 万参数、q8 量化）在浏览器本机转成带分段时间戳的文字，可复制与下载 .txt。模型首次下载约 44MB 后缓存，音频不出本机、无服务器兜底；Tiny 是最小档，中文/口音/嘈杂录音易错，页面已明示请人工核对。实验室工具增至 4 个，体检规则 31 条。",
  },
  {
    date: "2026-12-29",
    title: "体检中心新增规则 31：关闭 TLS 证书校验",
    body: "新增 tls-verification-off 规则，识别 curl -k/--insecure、wget --no-check-certificate、verify=False、rejectUnauthorized: false 与 NODE_TLS_REJECT_UNAUTHORIZED=0，命令位置按高危报；正文警告语境（如「禁止使用 curl --insecure」）不误报，正常 https 下载不报。规则总数增至 31 条，实验室工具 3 个。",
  },
  {
    date: "2026-12-28",
    title: "本地实验室新增工具 03：本地翻译",
    body: "用 Chrome 内置 Translator API 在本机翻译（桌面版 Chrome 138+），源语言可由内置 LanguageDetector 自动检测；语言包首次按语言对下载（数十 MB 量级）后缓存，原文不出本机。不支持的浏览器如实标注、无服务器兜底。实验室工具增至 3 个。同日修复头部渲染缺陷（标题文字漏进页面、导航被挤到第二行）并重做页眉与首页视觉层级。",
  },
  {
    date: "2026-12-27",
    title: "首版上线：体检中心 + 本地 AI 实验室",
    body: "Agent 体检中心首版（30 条规则、3 个内置样本、报告导出）；本地 AI 实验室首批 2 个工具（文档语义搜索、图片 OCR）。全部在浏览器本地运行，输入不上传。",
  },
];
