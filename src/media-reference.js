const PLAIN_PREFIX = "vzon-plain-v1:";
const MEDIA_PREFIX = "vzon-media-v1:";

/**
 * Decode only the small, versioned media reference envelope used by V.ZON.
 * This does not decrypt message content and must not be treated as E2EE.
 */
export function decodeMediaReference(value) {
  if (typeof value !== "string") return null;

  let payload = value;
  if (payload.startsWith(PLAIN_PREFIX)) {
    try {
      let encoded = payload.slice(PLAIN_PREFIX.length).replace(/-/g, "+").replace(/_/g, "/");
      if (!/^[A-Za-z0-9+/]*={0,2}$/.test(encoded)) return null;
      encoded += "=".repeat((4 - encoded.length % 4) % 4);
      const binary = atob(encoded);
      const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
      payload = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    } catch {
      return null;
    }
  }

  if (!payload.startsWith(MEDIA_PREFIX)) return null;
  try {
    const metadata = JSON.parse(payload.slice(MEDIA_PREFIX.length));
    if (!metadata || typeof metadata.mediaId !== "string") return null;
    if (!/^[a-f0-9-]{36}$/i.test(metadata.mediaId)) return null;
    return { mediaId: metadata.mediaId };
  } catch {
    return null;
  }
}
