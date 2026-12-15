import { build } from "esbuild";
import { readFile } from "node:fs/promises";

const notices = await Promise.all(["NOTICE", "LICENSE.noble-hashes"].map(file => readFile(file, "utf8")));

await build({
  entryPoints: ["src/index.ts"],
  outfile: "dist/local-keychain.js",
  bundle: true,
  format: "esm",
  platform: "browser",
  target: "es2022",
  banner: { js: "/*!\n" + notices.join("\n") + "*/" },
});
