import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import vm from "node:vm";

function fail(message) {
  console.error(message);
  process.exitCode = 1;
}

const worker = readFileSync("src/index.js", "utf8");
const workerCheck = spawnSync(
  process.execPath,
  ["--input-type=module", "--check"],
  { input: worker, encoding: "utf8" }
);
if (workerCheck.status !== 0) {
  fail("Worker JavaScript syntax check failed:\n" + workerCheck.stderr);
} else {
  console.log("Worker JavaScript syntax: OK");
}

const html = readFileSync("public/index.html", "utf8");
const scriptTags = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];
let checked = 0;

for (let index = 0; index < scriptTags.length; index += 1) {
  const attributes = scriptTags[index][1];
  const source = scriptTags[index][2];
  if (/\bsrc\s*=/.test(attributes)) continue;
  if (/\btype\s*=\s*["']?(?:application\/json|importmap)/i.test(attributes)) continue;
  try {
    new vm.Script(source, { filename: "public/index.html:inline-script-" + (index + 1) });
    checked += 1;
  } catch (error) {
    fail("Frontend inline script " + (index + 1) + " syntax check failed: " + error.message);
  }
}

if (checked === 0) fail("No inline JavaScript blocks were found to validate.");
else if (!process.exitCode) console.log("Frontend inline JavaScript syntax: OK (" + checked + " blocks)");

const renderStart = html.indexOf("function renderMessages(){");
const renderEnd = html.indexOf("// Message actions:", renderStart);
if (renderStart < 0 || renderEnd < 0) {
  fail("Keyed chat renderer could not be located.");
} else {
  const renderer = html.slice(renderStart, renderEnd);
  if (/\\.innerHTML\\s*=/.test(renderer)) {
    fail("Chat renderer must not replace the entire message-list DOM.");
  } else if (!process.exitCode) {
    console.log("Keyed chat renderer contract: OK");
  }
}
const uploadStart = html.indexOf("async function uploadRemoteMedia");
const uploadEnd = html.indexOf("async function resolveRemoteUserContact", uploadStart);
if (uploadStart < 0 || uploadEnd < 0 ||
    !/for\\s*\\(let attempt=0;attempt<2;attempt\\+\\+\\)/.test(html.slice(uploadStart, uploadEnd)) ||
    !html.slice(uploadStart, uploadEnd).includes("uploaded=await uploadAttachment(conversationId)")) {
  fail("Media retry must upload the attachment again after conversation re-resolution.");
}
if (!html.includes("mediaRetryAfter:Number(existing.mediaRetryAfter)||0")) {
  fail("Media retry backoff state must survive server message merges.");
}
if (!html.includes("#chatScreen .messages{overflow-anchor:auto!important")) {
  fail("Chat viewport must keep browser scroll anchoring enabled.");
}
if (html.includes("function demoWav") || html.includes("addDemoVoice") ||
    html.includes("Call · simulated") || html.includes("Demo call interface") ||
    html.includes('id="pinBtn"') || html.includes('id="recoveryBtn"')) {
  fail("Misleading demo-only voice, call, or local security UI remains enabled.");
}
if (!process.exitCode) console.log("Media, scroll and no-demo UI contracts: OK");

const e2eeCheck = spawnSync(
  process.execPath,
  ["--check", "e2ee-poc/quickstart.mjs"],
  { encoding: "utf8" }
);
if (e2eeCheck.status !== 0) {
  fail("E2EE proof-of-concept JavaScript syntax check failed:\n" + e2eeCheck.stderr);
} else if (!process.exitCode) {
  console.log("E2EE proof-of-concept JavaScript syntax: OK");
}

const mediaTests = spawnSync(
  process.execPath,
  ["--test", "scripts/media-reference.test.mjs"],
  { encoding: "utf8" }
);
if (mediaTests.status !== 0) {
  fail("Media-reference regression tests failed:\n" + mediaTests.stdout + mediaTests.stderr);
} else if (!process.exitCode) {
  console.log("Media-reference regression tests: OK");
}

try {
  JSON.parse(readFileSync("e2ee-poc/package.json", "utf8"));
  if (!process.exitCode) console.log("E2EE proof-of-concept package manifest: OK");
} catch (error) {
  fail("E2EE proof-of-concept package.json is invalid: " + error.message);
}
