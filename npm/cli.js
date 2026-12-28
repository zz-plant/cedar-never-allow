#!/usr/bin/env node
"use strict";

const { spawnSync } = require("node:child_process");
const { chmodSync, existsSync, mkdirSync, writeFileSync } = require("node:fs");
const { homedir } = require("node:os");
const { join } = require("node:path");

const VERSION = process.env.NEVER_ALLOW_VERSION || "v0.1.0";
const REPO = "zz-plant/cedar-never-allow";

function assetName() {
  const platform = process.platform;
  const arch = process.arch;
  if (platform === "linux" && arch === "x64") return "never-allow-linux-x86_64";
  if (platform === "darwin" && arch === "arm64") return "never-allow-macos-arm64";
  if (platform === "darwin" && arch === "x64") return "never-allow-macos-x86_64";
  return null;
}

async function downloadBinary(asset, dest) {
  const url = `https://github.com/${REPO}/releases/download/${VERSION}/${asset}.tar.gz`;
  const response = await fetch(url, { redirect: "follow" });
  if (!response.ok) throw new Error(`download failed: HTTP ${response.status} for ${url}`);
  const { gunzipSync } = require("node:zlib");
  const { execFileSync } = require("node:child_process");
  const { mkdtempSync, readdirSync } = require("node:fs");
  const { tmpdir } = require("node:os");
  const dir = mkdtempSync(join(tmpdir(), "never-allow-"));
  const tgz = join(dir, "never-allow.tar.gz");
  writeFileSync(tgz, Buffer.from(await response.arrayBuffer()));
  execFileSync("tar", ["-xzf", tgz, "-C", dir]);
  const found = readdirSync(dir).find((name) => name === "never-allow");
  if (!found) throw new Error("downloaded archive did not contain never-allow");
  mkdirSync(join(dest, ".."), { recursive: true });
  writeFileSync(dest, require("node:fs").readFileSync(join(dir, found)));
  chmodSync(dest, 0o755);
}

async function main() {
  const args = process.argv.slice(2);
  let bin = process.env.NEVER_ALLOW_BIN;
  if (!bin) {
    const asset = assetName();
    if (!asset) {
      console.error(`never-allow: no prebuilt binary for ${process.platform}/${process.arch}; use cargo build --release`);
      process.exit(2);
    }
    bin = join(homedir(), ".cache", "never-allow", VERSION, asset, "never-allow");
    if (!existsSync(bin)) {
      try {
        await downloadBinary(asset, bin);
      } catch (error) {
        console.error(`never-allow: ${error.message}`);
        process.exit(2);
      }
    }
  }
  const result = spawnSync(bin, args, { stdio: "inherit" });
  if (result.error) {
    console.error(`never-allow: ${result.error.message}`);
    process.exit(2);
  }
  process.exit(result.status ?? 2);
}

main();
