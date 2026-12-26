#!/usr/bin/env node
import fs from "node:fs/promises";
import path from "node:path";
import { spawnSync } from "node:child_process";

const root = process.cwd();

const requiredFiles = [
  "LICENSE",
  "CHANGELOG.md",
  "PRODUCT.md",
  "CONTEXT.md",
  "README.md",
  "README.zh-CN.md",
  "SECURITY.md",
  "bin/pactium.mjs",
  "docs/API.md",
  "docs/FAQ.md",
  "docs/MIGRATION.md",
  "docs/README.md",
  "docs/TERM.md",
  "docs/architecture/ARCHITECTURE.md",
  "docs/logo.svg",
  "docs/protocols/CANONICAL-ENCODING.md",
  "docs/protocols/GATE-EVIDENCE-MAPPING.md",
  "docs/protocols/PROFILE.md",
  "docs/protocols/PROTOCOLS.md",
  "docs/protocols/TRUST-ANCHORS.md",
  "examples/README.md",
  "examples/export-proof-bundle.mjs",
  "examples/gate-evidence-mapping.mjs",
  "examples/record-operation.mjs",
  "examples/verify-envelope.mjs",
  "examples/workspace-projection.mjs",
  "package.json",
  "dist/index.js",
  "dist/index.d.ts",
  "dist/http.js",
  "dist/http.d.ts",
  "dist/storage/memory.js",
  "dist/storage/memory.d.ts",
  "dist/storage/do-sqlite.js",
  "dist/storage/do-sqlite.d.ts",
  "dist/storage/d1.js",
  "dist/storage/d1.d.ts",
  "dist/storage/node-sqlite.js",
  "dist/storage/node-sqlite.d.ts",
  "vectors/v1/CONTRACT.md",
  "vectors/v1/canonical-jcs.json",
  "vectors/v1/canonical-cbor.json",
  "vectors/v1/signed-envelope.json",
  "vectors/v1/mpc-shamir-and-blind-token.json",
  "vectors/v1/hash-dag-and-blind-commit.json",
  "vectors/v1/snapshot-proof.json"
];

const approvedExactFiles = new Set([
  ...requiredFiles
]);

const approvedPrefixes = ["dist/", "vectors/v1/"];

const deniedExactFiles = new Set([
  "AGENT.md",
  "docs/Manifest.md",
  "docs/QUALITY-GATES.md",
  "docs/RELEASE.md",
  "docs/TOOLING.md",
  "package-lock.json"
]);

const deniedPathPatterns = [
  { pattern: /^\.github\//, reason: "github_workflow_in_package" },
  { pattern: /^\.codex-research\//, reason: "research_cache_in_package" },
  { pattern: /^\.gemini\//, reason: "agent_cache_in_package" },
  { pattern: /^\.impeccable\//, reason: "agent_cache_in_package" },
  { pattern: /^\.kilo\//, reason: "agent_cache_in_package" },
  { pattern: /^build\//, reason: "build_cache_in_package" },
  { pattern: /^coverage\//, reason: "coverage_cache_in_package" },
  { pattern: /^docs\/adr\//, reason: "process_doc_in_package" },
  { pattern: /^docs\/optimization\//, reason: "process_doc_in_package" },
  { pattern: /^node_modules\//, reason: "dependency_cache_in_package" },
  { pattern: /^scripts\//, reason: "release_tooling_in_package" },
  { pattern: /^test-results\//, reason: "test_cache_in_package" },
  { pattern: /^tests\//, reason: "test_fixture_in_package" }
];

const deniedBinaryCacheExtensions = new Set([
  ".app",
  ".AppImage",
  ".asar",
  ".bin",
  ".br",
  ".db",
  ".dmg",
  ".exe",
  ".gz",
  ".msi",
  ".pack",
  ".rar",
  ".sqlite",
  ".tar",
  ".tgz",
  ".wasm",
  ".zip",
  ".zst"
]);

const forbiddenDocLinkPattern =
  /\]\((?:\.\.\/|\.\/)?(?:AGENT\.md|docs\/(?:adr|optimization|Manifest\.md|QUALITY-GATES\.md|RELEASE\.md|TOOLING\.md)|(?:\.\.\/)?(?:adr|optimization|Manifest\.md|QUALITY-GATES\.md|RELEASE\.md|TOOLING\.md))/i;

function addFinding(findings, file, reason, detail = "") {
  findings.push({ file, reason, detail });
}

async function readText(relativePath) {
  return fs.readFile(path.join(root, relativePath), "utf8");
}

function normalizePackagePath(filePath) {
  return path.normalize(filePath).replace(/\\/g, "/");
}

function stripLinkDecoration(target) {
  const trimmed = target.trim();
  if (trimmed.startsWith("<") && trimmed.endsWith(">")) return trimmed.slice(1, -1);
  return trimmed;
}

function isExternalOrAnchorTarget(target) {
  return target === "" || target.startsWith("#") || target.startsWith("//") || /^[a-z][a-z0-9+.-]*:/i.test(target);
}

function resolvePackageLinkTarget(fromFile, rawTarget) {
  const target = stripLinkDecoration(rawTarget);
  if (isExternalOrAnchorTarget(target)) return null;
  const withoutFragment = target.split("#", 1)[0].split("?", 1)[0];
  if (isExternalOrAnchorTarget(withoutFragment)) return null;
  if (withoutFragment.startsWith("/")) return normalizePackagePath(withoutFragment.slice(1));
  if (path.isAbsolute(withoutFragment)) return null;
  return normalizePackagePath(path.join(path.dirname(fromFile), withoutFragment));
}

function extractLinkedTargets(text) {
  const targets = [];
  const markdownLinkPattern = /!?\[[^\]]*\]\(\s*([^)\s]+)(?:\s+["'][^"']*["'])?\s*\)/g;
  const htmlLinkPattern = /\b(?:href|src)=["']([^"']+)["']/gi;
  for (const pattern of [markdownLinkPattern, htmlLinkPattern]) {
    let match;
    while ((match = pattern.exec(text)) !== null) {
      targets.push(match[1]);
    }
  }
  return targets;
}

function packageContainsTarget(packageFiles, packageFileSet, targetPath) {
  if (packageFileSet.has(targetPath)) return true;
  const directoryPrefix = targetPath.endsWith("/") ? targetPath : `${targetPath}/`;
  return packageFiles.some((file) => file.path.startsWith(directoryPrefix));
}

function runNpmPackDryRun() {
  const result = spawnSync("npm", ["pack", "--dry-run", "--json"], {
    cwd: root,
    encoding: "utf8"
  });
  if (result.status !== 0) {
    throw new Error(`npm pack --dry-run --json failed\n${result.stderr || result.stdout}`);
  }
  const parsed = JSON.parse(result.stdout);
  const packages = Array.isArray(parsed) ? parsed : Object.values(parsed);
  if (packages.length !== 1 || !Array.isArray(packages[0]?.files)) {
    throw new Error("Expected npm pack JSON to contain exactly one package with files array.");
  }
  return packages[0];
}

function isApprovedFile(filePath) {
  if (approvedExactFiles.has(filePath)) return true;
  return approvedPrefixes.some((prefix) => filePath.startsWith(prefix));
}

async function main() {
  const findings = [];
  const pack = runNpmPackDryRun();
  const packageFiles = pack.files || [];
  const packageFileSet = new Set(packageFiles.map((f) => f.path));

  for (const requiredFile of requiredFiles) {
    if (!packageFileSet.has(requiredFile)) {
      addFinding(findings, requiredFile, "missing_required_package_file");
    }
  }
  for (const file of packageFiles) {
    if (!isApprovedFile(file.path)) {
      addFinding(findings, file.path, "unexpected_package_file");
    }
    if (deniedExactFiles.has(file.path)) {
      addFinding(findings, file.path, "process_doc_in_package");
    }
    for (const { pattern, reason } of deniedPathPatterns) {
      if (pattern.test(file.path)) addFinding(findings, file.path, reason);
    }
    if (deniedBinaryCacheExtensions.has(path.extname(file.path))) {
      addFinding(findings, file.path, "binary_or_cache_artifact_in_package");
    }
    if (file.size > 1_000_000) {
      addFinding(findings, file.path, "oversized_package_file", `${file.size} bytes`);
    }
  }

  const binFile = packageFiles.find((f) => f.path === "bin/pactium.mjs");
  if (binFile && (binFile.mode & 0o111) === 0) {
    addFinding(findings, binFile.path, "bin_file_not_executable", `mode ${binFile.mode.toString(8)}`);
  }

  const markdownFiles = packageFiles
    .map((f) => f.path)
    .filter((f) => [".md", ".mdx"].includes(path.extname(f).toLowerCase()));
  for (const file of markdownFiles) {
    const text = await readText(file);
    if (forbiddenDocLinkPattern.test(text)) {
      addFinding(findings, file, "published_doc_links_unpublished_process_doc");
    }
    for (const target of extractLinkedTargets(text)) {
      const resolvedTarget = resolvePackageLinkTarget(file, target);
      if (!resolvedTarget) continue;
      if (!packageContainsTarget(packageFiles, packageFileSet, resolvedTarget)) {
        addFinding(
          findings,
          file,
          "published_doc_links_missing_package_file",
          `${target} resolves to ${resolvedTarget}, which is not included in the npm package.`
        );
      }
    }
  }

  if (findings.length > 0) {
    process.stderr.write(
      `${JSON.stringify({ ok: false, checked: "pactium-package-contents", package: `${pack.name}@${pack.version}`, findings }, null, 2)}\n`
    );
    process.exit(1);
  }

  process.stdout.write(
    `${JSON.stringify({ ok: true, checked: "pactium-package-contents", package: `${pack.name}@${pack.version}`, fileCount: packageFiles.length, unpackedSize: pack.unpackedSize }, null, 2)}\n`
  );
}

main().catch((error) => {
  process.stderr.write(`${error instanceof Error ? error.stack || error.message : String(error)}\n`);
  process.exit(1);
});
