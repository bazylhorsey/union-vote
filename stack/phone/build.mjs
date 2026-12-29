// Bundles the voter's code twice: for a browser and for the simulated voters.
import { build } from "esbuild";
import { cp } from "node:fs/promises";

const common = { bundle: true, target: "es2022", sourcemap: false, loader: { ".wasm": "binary" }, logLevel: "warning", legalComments: "eof", logOverride: { "empty-import-meta": "silent" } };
await build({ ...common, entryPoints: ["src/web.ts"], outfile: "dist/public/app.js", platform: "browser", format: "esm", alias: { crypto: "./src/no-node-crypto.ts" } });
await build({ ...common, entryPoints: ["src/election.ts"], outfile: "dist/election.cjs", platform: "node", format: "cjs" });
await cp("src/index.html", "dist/public/index.html");
