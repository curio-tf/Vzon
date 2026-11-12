import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import vm from "node:vm";

const target = process.argv[2] ?? "all";
const validTargets = new Set(["all", "worker", "frontend", "e2ee"]);
if (!validTargets.has(target)) {
  console.error("Unknown check target:", target);
  console.error("Use: all | worker | frontend | e2ee");
  process.exit(2);
}

let failed = false;
function fail(message) {
  failed = true;
  console.error(message);
}

if (target === "all" || target === "worker") {
  const worker = readFileSync("src/index.js", "utf8");
  const result = spawnSync(
    process.execPath,
    ["--input-type=module", "--check"],
    { input: worker, encoding: "utf8" }
  );
  if (result.status !== 0) {
    fail("Worker JavaScript syntax check failed:\n" + (result.stderr || result.stdout || "Node exited without diagnostic output."));
  } else {
    console.log("Worker JavaScript syntax: OK");
  }
}

if (target === "all" || target === "frontend") {
  const html = readFileSync("public/index.html", "utf8");
  const scriptTags = [...html.matchAll(/<script\\b([^>]*)>([\\s\\S]*?)<\\/script>/gi)];
  let checked = 0;

  for (let index = 0; index < scriptTags.length; index += 1) {
    const attributes = scriptTags[index][1];
    const source = scriptTags[index][2];
    if (/\\bsrc\\s*=/.test(attributes)) continue;
    if (/\\btype\\s*=\\s*["']?(?:application\\/json|importmap)/i.test(attributes)) continue;
    try {
      new vm.Script(source, { filename: "public/index.html:inline-script-" + (index + 1) });
      checked += 1;
    } catch (error) {
      fail("Frontend inline script " + (index + 1) + " syntax check failed: " + error.message);
    }
  }

  if (checked === 0) fail("No inline JavaScript blocks were found to validate.");
  else if (!failed) console.log("Frontend inline JavaScript syntax: OK (" + checked + " blocks)");
}

if (target === "all" || target === "e2ee") {
  const e2eeCheck = spawnSync(
    process.execPath,
    ["--check", "e2ee-poc/quickstart.mjs"],
    { encoding: "utf8" }
  );
  if (e2eeCheck.status !== 0) {
    fail("E2EE proof-of-concept JavaScript syntax check failed:\\n" + (e2eeCheck.stderr || e2eeCheck.stdout || "Node exited without diagnostic output."));
  } else {
    console.log("E2EE proof-of-concept JavaScript syntax: OK");
  }

  try {
    JSON.parse(readFileSync("e2ee-poc/package.json", "utf8"));
    console.log("E2EE proof-of-concept package manifest: OK");
  } catch (error) {
    fail("E2EE proof-of-concept package.json is invalid: " + error.message);
  }
}

if (failed) process.exitCode = 1;
