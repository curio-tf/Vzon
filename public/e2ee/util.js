export class VzonError extends Error {
  constructor(code, message, extra = {}) { super(message); this.code = code; Object.assign(this, extra); }
}
export const te = new TextEncoder();
export const td = new TextDecoder();
export const b64 = (u8) => { let s = ''; for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode(...u8.subarray(i, i + 0x8000)); return btoa(s).replace(/=+$/, ''); };
export const unb64 = (s) => { const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/')); const u = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i); return u; };
export const hex = (u8) => Array.from(u8, (b) => b.toString(16).padStart(2, '0')).join('');
export const randomHex = (n) => hex(crypto.getRandomValues(new Uint8Array(n)));
export const uuid = () => crypto.randomUUID();
export const identityMsg = (u, d, curve, ed) => `vzon-identity-v2|${u}|${d}|${curve}|${ed}`;
export const otkMsg = (u, d, curve, id, key) => `vzon-otk-v2|${u}|${d}|${curve}|${id}|${key}`;
export const fallbackMsg = (u, d, curve, id, key) => `vzon-fallback-v2|${u}|${d}|${curve}|${id}|${key}`;
