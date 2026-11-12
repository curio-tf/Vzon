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

const e2eeClient = readFileSync("public/e2ee-client.js", "utf8");
const e2eeClientCheck = spawnSync(
  process.execPath,
  ["--input-type=module", "--check"],
  { input: e2eeClient, encoding: "utf8" }
);
if (e2eeClientCheck.status !== 0) {
  fail("E2EE browser client syntax check failed:\\n" + e2eeClientCheck.stderr);
} else if (!process.exitCode) {
  console.log("E2EE browser client syntax: OK");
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
