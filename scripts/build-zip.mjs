#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");
const pluginDir = path.join(rootDir, "plugin");
const distDir = path.join(rootDir, "dist");

function validateManifest(manifest) {
  const errors = [];
  if (!manifest || typeof manifest !== "object") {
    return ["manifest must be a JSON object"];
  }
  if (!manifest.name) errors.push("name is required");
  if (typeof manifest.short !== "string" || !/^[A-Za-z0-9_-]+$/.test(manifest.short) || manifest.short === "default") {
    errors.push("short must match ^[A-Za-z0-9_-]+$ and not be 'default'");
  }
  const entry = manifest.entry || "script.js";
  if (!fs.existsSync(path.join(pluginDir, entry))) {
    errors.push(`entry file "${entry}" does not exist in plugin/`);
  }
  if (manifest.icon && !fs.existsSync(path.join(pluginDir, manifest.icon))) {
    errors.push(`icon file "${manifest.icon}" does not exist in plugin/`);
  }
  if (Array.isArray(manifest.pages)) {
    for (const page of manifest.pages) {
      if (!page.title) errors.push("page.title is required");
      if ((page.type || "iframe") === "iframe") {
        if (!page.file || !fs.existsSync(path.join(pluginDir, page.file))) {
          errors.push(`page.file "${page.file}" does not exist in plugin/`);
        }
      }
    }
  }
  const allowedManifestKeys = new Set([
    "$schema", "name", "short", "description", "author", "version", "url", "icon",
    "komari", "entry", "permissions", "configuration", "pages",
  ]);
  for (const key of Object.keys(manifest)) {
    if (!allowedManifestKeys.has(key)) errors.push(`unknown manifest field "${key}"`);
  }
  const allowedPermKeys = new Set([
    "node", "allowSystemRPC", "allowRoutes", "allowHooks", "allowHTMLInject",
    "allowExec", "allowListen", "allowAllFileAccess", "maxHTTPBodyBytes",
    "maxChildOutputBytes", "timeout",
  ]);
  if (manifest.permissions) {
    for (const key of Object.keys(manifest.permissions)) {
      if (!allowedPermKeys.has(key)) errors.push(`unknown permission "${key}"`);
    }
  }
  return errors;
}

const manifestPath = path.join(pluginDir, "komari-plugin.json");
const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
const errors = validateManifest(manifest);
if (errors.length > 0) {
  console.error("Manifest validation failed:\n - " + errors.join("\n - "));
  process.exit(1);
}

// Syntax-check all plugin JS files before packaging
const jsFiles = [
  path.join(pluginDir, "script.js"),
  ...fs.readdirSync(path.join(pluginDir, "lib"))
    .filter((f) => f.endsWith(".js"))
    .map((f) => path.join(pluginDir, "lib", f)),
];
for (const file of jsFiles) {
  execFileSync(process.execPath, ["--check", file], { stdio: "inherit" });
}

fs.mkdirSync(distDir, { recursive: true });
const zipName = `${manifest.short}-${manifest.version || "4.0.0"}.zip`;
const zipPath = path.join(distDir, zipName);
if (fs.existsSync(zipPath)) {
  fs.unlinkSync(zipPath);
}

// Package files relative to plugin/ so komari-plugin.json sits at ZIP root
execFileSync(
  "zip",
  ["-r", "-X", zipPath, "komari-plugin.json", "script.js", "lib", "pages", "assets", "-x", "*.DS_Store", "*/.data/*"],
  { cwd: pluginDir, stdio: "inherit" }
);

const zipBytes = fs.readFileSync(zipPath);
const sha256 = crypto.createHash("sha256").update(zipBytes).digest("hex");
fs.writeFileSync(`${zipPath}.sha256`, `${sha256}  ${zipName}\n`, "utf8");

console.log(`Built ${zipPath} (${zipBytes.length} bytes)`);
console.log(`SHA-256: ${sha256}`);
