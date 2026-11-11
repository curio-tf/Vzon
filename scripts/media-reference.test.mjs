import test from "node:test";
import assert from "node:assert/strict";
import { decodeMediaReference } from "../src/media-reference.mjs";

const mediaId = "123e4567-e89b-12d3-a456-426614174000";

function encode(value) {
  const bytes = new TextEncoder().encode(value);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return "vzon-plain-v1:" + btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

test("decodes a current V.ZON media reference", () => {
  const envelope = "vzon-media-v1:" + JSON.stringify({ mediaId, type: "voice", duration: "4s" });
  assert.deepEqual(decodeMediaReference(encode(envelope)), { mediaId });
});

test("accepts the legacy unwrapped media envelope", () => {
  assert.deepEqual(
    decodeMediaReference("vzon-media-v1:" + JSON.stringify({ mediaId })),
    { mediaId }
  );
});

test("rejects text messages and unrelated prefixes", () => {
  assert.equal(decodeMediaReference(encode("ordinary message")), null);
  assert.equal(decodeMediaReference("other-prefix:" + mediaId), null);
});

test("rejects malformed base64, malformed JSON and invalid media IDs", () => {
  assert.equal(decodeMediaReference("vzon-plain-v1:%%%"), null);
  assert.equal(decodeMediaReference(encode("vzon-media-v1:{")), null);
  assert.equal(decodeMediaReference(encode("vzon-media-v1:" + JSON.stringify({ mediaId: "not-a-uuid" }))), null);
});
