import { defineConfig } from "astro/config";

// 独立产品站：纯静态、零后端。部署目标 lab.aiunlockhub.com（Cloudflare）。
export default defineConfig({
  site: "https://lab.aiunlockhub.com",
});
