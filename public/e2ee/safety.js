import { te } from './util.js';
const sha512 = async (s) => new Uint8Array(await crypto.subtle.digest('SHA-512', te.encode(s)));
const hex = (u) => Array.from(u, (b) => b.toString(16).padStart(2, '0')).join('');
export async function userFingerprint(devices) {
  const lines = devices.map((d) => `${d.deviceId}|${d.ed25519}|${d.curve25519}`).sort();
  return hex(await sha512(`vzon-fp-v1\n${lines.join('\n')}`));
}
export async function safetyNumber(userA, fpA, userB, fpB) {
  const parts = [`${userA}|${fpA}`, `${userB}|${fpB}`].sort();
  const h = await sha512(`vzon-sn-v1\n${parts.join('\n')}`);
  const out = [];
  for (let i = 0; i < 12; i++) { let n = 0; for (let j = 0; j < 5; j++) n = n * 256 + h[i * 5 + j]; out.push(String(n % 100000).padStart(5, '0')); }
  return out.join(' ');
}
export const qrPayload = (number) => `vzon-sn1|${number.replace(/ /g, '')}`;
export const qrMatches = (scanned, number) => scanned === qrPayload(number);
