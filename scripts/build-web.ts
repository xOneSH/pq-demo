// Bundles web/main.ts into one browser ES module at docs/app.js and copies the static page assets.
// docs/ is the GitHub Pages source. Requires the compiled contracts in out/ (npm run compile).
import { build, type Plugin } from "esbuild";
import { copyFileSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const docs = join(root, "docs");

// The browser has no file system: replace src/artifacts.ts with a module that holds the creation
// bytecode of XOnePQAccount, which is all the CREATE2 address computation needs.
const bakedArtifacts: Plugin = {
  name: "baked-artifacts",
  setup(b) {
    b.onLoad({ filter: /src[\\/]artifacts\.ts$/ }, () => {
      const art = JSON.parse(readFileSync(join(root, "out", "XOnePQAccount.json"), "utf8")) as { bytecode: string };
      return {
        loader: "ts",
        contents: `export function loadArtifact(name: string) {
  if (name !== "XOnePQAccount") throw new Error("artifact " + name + " is not bundled in the browser build");
  return { contractName: name, abi: [], bytecode: ${JSON.stringify(art.bytecode)} as \`0x\${string}\`, deployedBytecode: "0x" as const };
}
export function artifactsAvailable() { return true; }`,
      };
    });
  },
};

mkdirSync(docs, { recursive: true });
await build({
  entryPoints: [join(root, "web", "main.ts")],
  outfile: join(docs, "app.js"),
  bundle: true,
  format: "esm",
  platform: "browser",
  target: "es2022",
  minify: true,
  legalComments: "none",
  plugins: [bakedArtifacts],
  logLevel: "warning",
});
// The leanXMSS-160 panel hashes and signs in a Web Worker: a classic-script bundle of its own.
await build({
  entryPoints: [join(root, "web", "lxworker.ts")],
  outfile: join(docs, "lxworker.js"),
  bundle: true,
  format: "iife",
  platform: "browser",
  target: "es2022",
  minify: true,
  legalComments: "none",
  logLevel: "warning",
});
for (const asset of [
  "index.html",
  "styles.css",
  "ui.js",
  "chrome.webp",
  "dm.woff2",
  "space.woff2",
  "favicon.svg",
  "mark.svg",
  "DM-OFL.txt",
  "Space-OFL.txt"
]) {
  copyFileSync(join(root, "web", asset), join(docs, asset));
}
copyFileSync(join(root, "media", "one-bit.mp4"), join(docs, "one-bit.mp4"));
copyFileSync(join(root, "LICENSE"), join(docs, "LICENSE"));
writeFileSync(join(docs, ".nojekyll"), "");
console.log(`docs/app.js ${(statSync(join(docs, "app.js")).size / 1024).toFixed(0)} KiB, docs/lxworker.js ${(statSync(join(docs, "lxworker.js")).size / 1024).toFixed(0)} KiB`);
