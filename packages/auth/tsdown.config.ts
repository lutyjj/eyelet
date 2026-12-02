import { defineConfig } from "tsdown";

export default defineConfig({
  entry: { index: "src/index.ts" },
  unbundle: true,
  outputOptions: { comments: { jsdoc: false } },
  platform: "neutral",
  dts: true,
  exports: { devExports: true },
});
