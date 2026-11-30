#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const COORDINATOR_DIR = path.resolve(__dirname, "..");
const DEFAULT_CONFIG = path.join(COORDINATOR_DIR, "manifests", "sources.json");
const DEFAULT_OUT = path.join(COORDINATOR_DIR, ".wrangler", "manifests");
const DEFAULT_BUCKET = "devctl-artifacts";

const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const VERSION_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const FILE_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const PLATFORM_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$/;
const BUCKET_RE = /^[a-z0-9][a-z0-9-]{1,62}$/;
const SHA256_RE = /^[0-9a-f]{64}$/i;

function fail(message) {
  console.error(`error: ${message}`);
  process.exit(1);
}

function assertSafeSegment(value, pattern, label) {
  if (typeof value !== "string" || !pattern.test(value) || value.includes("..")) {
    fail(`invalid ${label}: ${String(value)}`);
  }
  return value;
}

function assertSafeHttpsUrl(value, label) {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > 2048 ||
    !/^https:\/\//i.test(value) ||
    /[\s\x00-\x1f\x7f]/.test(value)
  ) {
    fail(`invalid HTTPS URL for ${label}: ${String(value)}`);
  }
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    fail(`unparseable URL for ${label}: ${value}`);
  }
  if (parsed.protocol !== "https:" || !parsed.hostname || parsed.username || parsed.password) {
    fail(`unsafe URL for ${label}: ${value}`);
  }
  return value;
}

function inferPlatform(filename) {
  const lower = filename.toLowerCase();
  if (lower === "sha256sums" || lower.endsWith(".txt") || lower.endsWith(".sig")) {
    return {};
  }
  let os;
  if (lower.includes("darwin") || lower.includes("macos")) os = "darwin";
  else if (lower.includes("linux")) os = "linux";
  else if (lower.includes("windows")) os = "windows";

  let arch;
  if (lower.includes("arm64") || lower.includes("aarch64")) arch = "arm64";
  else if (lower.includes("amd64") || lower.includes("x86_64") || lower.includes("x64")) arch = "amd64";

  const out = {};
  if (os) out.os = os;
  if (arch) out.arch = arch;
  return out;
}

function parseArgs(argv) {
  const opts = {
    config: DEFAULT_CONFIG,
    out: DEFAULT_OUT,
    bucket: DEFAULT_BUCKET,
    upload: false,
    only: null,
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") {
      console.log(`Usage: node scripts/manifests.mjs [options]

Options:
  --config <path>   Source metadata JSON (default: manifests/sources.json)
  --out <dir>       Output directory (default: .wrangler/manifests)
  --bucket <name>   R2 bucket name (default: devctl-artifacts)
  --only <name>     Only upload/generate <name>/manifest.json (skips root manifest unless omitted)
  --upload          Upload generated manifest(s) to remote R2 via wrangler
  -h, --help        Show this help
`);
      process.exit(0);
    }
    if (arg === "--upload") {
      opts.upload = true;
    } else if (arg === "--config" && argv[i + 1]) {
      opts.config = path.resolve(argv[++i]);
    } else if (arg === "--out" && argv[i + 1]) {
      opts.out = path.resolve(argv[++i]);
    } else if (arg === "--bucket" && argv[i + 1]) {
      opts.bucket = argv[++i];
    } else if (arg === "--only" && argv[i + 1]) {
      opts.only = argv[++i];
    } else {
      fail(`unknown or incomplete argument: ${arg}`);
    }
  }
  if (!BUCKET_RE.test(opts.bucket)) {
    fail(`invalid bucket name: ${opts.bucket}`);
  }
  if (opts.only !== null) {
    assertSafeSegment(opts.only, NAME_RE, "artifact name");
  }
  return opts;
}

function buildManifests(source) {
  if (!source || typeof source !== "object" || Array.isArray(source)) {
    fail("source config must be a JSON object");
  }
  if (source.schema !== 1) {
    fail(`unsupported source schema: ${String(source.schema)}`);
  }
  if (!source.artifacts || typeof source.artifacts !== "object" || Array.isArray(source.artifacts)) {
    fail("source config missing artifacts map");
  }

  const rootItems = [];
  const perArtifact = new Map();

  for (const [rawName, spec] of Object.entries(source.artifacts)) {
    const name = assertSafeSegment(rawName, NAME_RE, "artifact name");
    if (!spec || typeof spec !== "object" || Array.isArray(spec)) {
      fail(`artifact ${name} must be an object`);
    }
    if (!Array.isArray(spec.versions) || spec.versions.length === 0) {
      fail(`artifact ${name} must define at least one version`);
    }

    const seenVersions = new Set();
    const versions = [];

    for (const verSpec of spec.versions) {
      if (!verSpec || typeof verSpec !== "object" || Array.isArray(verSpec)) {
        fail(`artifact ${name} has invalid version entry`);
      }
      const version = assertSafeSegment(verSpec.version, VERSION_RE, `${name} version`);
      if (seenVersions.has(version)) {
        fail(`duplicate version ${version} in ${name}`);
      }
      seenVersions.add(version);

      const upstreamUrl = assertSafeHttpsUrl(verSpec.upstream_url, `${name}@${version}.upstream_url`);
      if (!Array.isArray(verSpec.files) || verSpec.files.length === 0) {
        fail(`${name}@${version} must define at least one file`);
      }

      const seenFiles = new Set();
      const files = [];

      for (const fileSpec of verSpec.files) {
        if (!fileSpec || typeof fileSpec !== "object" || Array.isArray(fileSpec)) {
          fail(`${name}@${version} has invalid file entry`);
        }
        const filename = assertSafeSegment(fileSpec.name, FILE_RE, `${name}@${version} file.name`);
        if (seenFiles.has(filename)) {
          fail(`duplicate file ${filename} in ${name}@${version}`);
        }
        seenFiles.add(filename);

        if (typeof fileSpec.size !== "number" || !Number.isSafeInteger(fileSpec.size) || fileSpec.size < 0) {
          fail(`invalid size for ${name}@${version}/${filename}`);
        }
        if (typeof fileSpec.sha256 !== "string" || !SHA256_RE.test(fileSpec.sha256)) {
          fail(`invalid sha256 for ${name}@${version}/${filename}`);
        }

        const inferred = inferPlatform(filename);
        const os = fileSpec.os ?? inferred.os;
        const arch = fileSpec.arch ?? inferred.arch;

        const entry = {
          name: filename,
          size: fileSpec.size,
          sha256: fileSpec.sha256.toLowerCase(),
          download_url: `/artifacts/${name}/${version}/${filename}`,
        };

        if (os !== undefined) {
          entry.os = assertSafeSegment(os, PLATFORM_RE, `${filename}.os`);
        }
        if (arch !== undefined) {
          entry.arch = assertSafeSegment(arch, PLATFORM_RE, `${filename}.arch`);
        }
        if (fileSpec.uploaded !== undefined) {
          if (typeof fileSpec.uploaded !== "string" || Number.isNaN(Date.parse(fileSpec.uploaded))) {
            fail(`invalid uploaded timestamp for ${name}@${version}/${filename}`);
          }
          entry.uploaded = fileSpec.uploaded;
        }
        if (fileSpec.etag !== undefined) {
          if (typeof fileSpec.etag !== "string" || fileSpec.etag.length === 0) {
            fail(`invalid etag for ${name}@${version}/${filename}`);
          }
          entry.etag = fileSpec.etag;
        }

        files.push(entry);
      }

      versions.push({
        version,
        upstream_url: upstreamUrl,
        files,
      });
    }

    let artifactType;
    if (spec.type !== undefined && spec.type !== null) {
      if (spec.type !== "app" && spec.type !== "data") {
        fail(`invalid artifact type for ${name}: ${String(spec.type)}`);
      }
      artifactType = spec.type;
    }

    let latest = null;
    if (spec.latest !== undefined && spec.latest !== null) {
      latest = assertSafeSegment(spec.latest, VERSION_RE, `${name}.latest`);
      if (!seenVersions.has(latest)) {
        fail(`${name}.latest (${latest}) is not in versions`);
      }
    }

    const rootItem = {
      name,
      href: `/artifacts/${name}`,
    };
    if (latest !== null) {
      rootItem.latest = latest;
    }
    if (artifactType !== undefined) {
      rootItem.type = artifactType;
    }
    rootItems.push(rootItem);

    const detailManifest = {
      schema: 1,
      name,
      latest,
      versions,
    };
    if (artifactType !== undefined) {
      detailManifest.type = artifactType;
    }
    perArtifact.set(name, detailManifest);
  }

  rootItems.sort((a, b) => a.name.localeCompare(b.name, "en"));

  return {
    rootManifest: {
      schema: 1,
      items: rootItems,
    },
    perArtifact,
  };
}

function safeWriteOut(outDir, relKey, payload) {
  const resolvedBase = path.resolve(outDir);
  const target = path.resolve(resolvedBase, relKey);
  if (!target.startsWith(resolvedBase + path.sep)) {
    fail(`refusing to write outside output directory: ${target}`);
  }
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, `${JSON.stringify(payload, null, 2)}\n`, "utf8");
  return target;
}

function uploadObject(bucket, key, filePath) {
  console.log(`Uploading ${bucket}/${key} from ${path.relative(COORDINATOR_DIR, filePath)}...`);
  execFileSync(
    "npx",
    [
      "wrangler",
      "r2",
      "object",
      "put",
      `${bucket}/${key}`,
      "--file",
      filePath,
      "--content-type",
      "application/json; charset=utf-8",
      "--cache-control",
      "public, max-age=60",
      "--remote",
    ],
    { cwd: COORDINATOR_DIR, stdio: "inherit" },
  );
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const raw = JSON.parse(fs.readFileSync(opts.config, "utf8"));
  const { rootManifest, perArtifact } = buildManifests(raw);

  if (opts.only !== null && !perArtifact.has(opts.only)) {
    fail(`artifact "${opts.only}" not found in ${opts.config}`);
  }

  const outputs = [];
  if (opts.only === null) {
    outputs.push({
      key: "manifest.json",
      file: safeWriteOut(opts.out, "manifest.json", rootManifest),
    });
  }

  for (const [name, manifest] of perArtifact.entries()) {
    if (opts.only !== null && opts.only !== name) continue;
    const key = `${name}/manifest.json`;
    outputs.push({
      key,
      file: safeWriteOut(opts.out, key, manifest),
    });
  }

  for (const item of outputs) {
    console.log(`Generated ${item.key} -> ${item.file}`);
  }

  if (opts.upload) {
    for (const item of outputs) {
      uploadObject(opts.bucket, item.key, item.file);
    }
    console.log(`Uploaded ${outputs.length} manifest(s) to r2://${opts.bucket}.`);
  }
}

main();
