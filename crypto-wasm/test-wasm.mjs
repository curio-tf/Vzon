import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const pkg = path.resolve(here, "../public/crypto-wasm");
const wasm = fs.readFileSync(path.join(pkg, "vzon_crypto_wasm_bg.wasm"));
const mod = await import(pathToFileURL(path.join(pkg, "vzon_crypto_wasm.js")));
await mod.default({ module_or_path: wasm });

const alice = new mod.VzonCrypto();
const bob = new mod.VzonCrypto();
const aliceIdentity = JSON.parse(alice.public_identity());
const bobIdentity = JSON.parse(bob.public_identity());
const bundle = JSON.parse(bob.public_bundle(5));

if (bobIdentity.ed25519_identity_key !== bundle.ed25519_identity_key ||
    bobIdentity.curve25519_identity_key !== bundle.curve25519_identity_key) {
  throw new Error("Published bundle identity does not match the device identity.");
}

const key = bundle.one_time_keys[0];
const session = alice.start_session(
  bundle.ed25519_identity_key,
  bundle.curve25519_identity_key,
  key.key,
  key.id,
  key.signature
);

const plaintext = "VZON-WASM-ROUNDTRIP-TEST";
const envelope = alice.encrypt(session, plaintext);
if (envelope.includes(plaintext)) throw new Error("Plaintext leaked into ciphertext envelope.");

const tampered = JSON.parse(envelope);
const originalCiphertext = tampered.ciphertext;
tampered.ciphertext = (originalCiphertext[0] === "A" ? "B" : "A") + originalCiphertext.slice(1);

let tamperRejected = false;
try {
  bob.decrypt(session, aliceIdentity.curve25519_identity_key, JSON.stringify(tampered));
} catch {
  tamperRejected = true;
}
if (!tamperRejected) throw new Error("Tampered ciphertext was accepted.");

const opened = JSON.parse(bob.decrypt(
  session,
  aliceIdentity.curve25519_identity_key,
  envelope
));
if (opened.plaintext !== plaintext) throw new Error("Valid message failed after tamper attempt.");

const replyText = "VZON-WASM-REPLY-TEST";
const replyEnvelope = bob.encrypt(opened.session_id, replyText);
const reply = JSON.parse(alice.decrypt(
  opened.session_id,
  bobIdentity.curve25519_identity_key,
  replyEnvelope
));
if (reply.plaintext !== replyText) throw new Error("Reply decrypt failed.");

const restoredAlice = mod.VzonCrypto.import_state(alice.export_state());
const nextEnvelope = restoredAlice.encrypt(session, "VZON-WASM-RESTORE-TEST");
const next = JSON.parse(bob.decrypt(
  session,
  aliceIdentity.curve25519_identity_key,
  nextEnvelope
));
if (next.plaintext !== "VZON-WASM-RESTORE-TEST") throw new Error("Restored session failed.");

console.log("PASS: WASM runtime, identity binding, signed prekey, ciphertext secrecy, tamper rejection, post-tamper recovery, two-way exchange, and state restoration.");
