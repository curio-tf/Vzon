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

for (const file of [
  "public/e2ee/util.js",
  "public/e2ee/safety.js",
  "public/e2ee/attachments.js",
  "public/e2ee/idb-store.js",
  "public/e2ee/transport-http.js",
  "public/e2ee/engine.js",
  "public/e2ee/app-bridge.js",
  "public/e2ee/recovery-archive.js",
  "public/e2ee/recovery-store.js",
  "public/e2ee/recovery-attachments.js",
  "public/e2ee/pkg/vzon_olm_wasm.js"
]) {
  const result = spawnSync(process.execPath, ["--check", file], { encoding: "utf8" });
  if (result.status !== 0) fail("E2EE browser module syntax check failed (" + file + "):\\n" + result.stderr);
  else if (!process.exitCode) console.log("E2EE browser module syntax: OK (" + file + ")");
}

const relayCheck = spawnSync(process.execPath, ["--check", "src/e2ee.js"], { encoding: "utf8" });
if (relayCheck.status !== 0) fail("E2EE relay JavaScript syntax check failed:\n" + relayCheck.stderr);
else if (!process.exitCode) console.log("E2EE relay JavaScript syntax: OK");

const sessionAuthIntegration = spawnSync(process.execPath, ["--experimental-sqlite", "scripts/test-session-auth.mjs"], { encoding: "utf8" });
if (sessionAuthIntegration.status !== 0) {
  fail("Session authentication integration test failed:\\n" + sessionAuthIntegration.stderr + sessionAuthIntegration.stdout);
} else if (!process.exitCode) {
  console.log(sessionAuthIntegration.stdout.trim());
}

const relayIntegration = spawnSync(process.execPath, ["--experimental-sqlite", "scripts/test-e2ee-relay.mjs"], { encoding: "utf8" });
if (relayIntegration.status !== 0) {
  fail("E2EE D1 relay integration test failed:\n" + relayIntegration.stderr + relayIntegration.stdout);
} else if (!process.exitCode) {
  console.log(relayIntegration.stdout.trim());
}

const recoveryArchiveTest = spawnSync(process.execPath, ["scripts/test-e2ee-recovery-archive.mjs"], { encoding: "utf8" });
if (recoveryArchiveTest.status !== 0) {
  fail("E2EE recovery archive test failed:\\n" + recoveryArchiveTest.stderr + recoveryArchiveTest.stdout);
} else if (!process.exitCode) {
  console.log(recoveryArchiveTest.stdout.trim());
}

const recoveryStoreTest = spawnSync(process.execPath, ["scripts/test-e2ee-recovery-store.mjs"], { encoding: "utf8" });
if (recoveryStoreTest.status !== 0) {
  fail("E2EE recovery store test failed:\\n" + recoveryStoreTest.stderr + recoveryStoreTest.stdout);
} else if (!process.exitCode) {
  console.log(recoveryStoreTest.stdout.trim());
}

const recoveryAttachmentsTest = spawnSync(process.execPath, ["scripts/test-e2ee-recovery-attachments.mjs"], { encoding: "utf8" });
if (recoveryAttachmentsTest.status !== 0) {
  fail("E2EE recovery attachment test failed:\\n" + recoveryAttachmentsTest.stderr + recoveryAttachmentsTest.stdout);
} else if (!process.exitCode) {
  console.log(recoveryAttachmentsTest.stdout.trim());
}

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

try {
  JSON.parse(readFileSync("e2ee-poc/package.json", "utf8"));
  if (!process.exitCode) console.log("E2EE proof-of-concept package manifest: OK");
} catch (error) {
  fail("E2EE proof-of-concept package.json is invalid: " + error.message);
}
