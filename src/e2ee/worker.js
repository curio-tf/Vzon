// V.ZON E2EE v2 Worker endpoints. Stores public keys and opaque ciphertext only.
const PREFIX = "/api/e2ee/";
export const E2EE_LIMITS = {
  maxOtksStored: 200, maxOtksPerUpload: 100, maxBodyBytes: 96 * 1024,
  maxEnvelopesPerSend: 64, maxQueuePerDevice: 5000,
  claimsPerHourBeforeFallback: 5, pendingPageMax: 200, devicesPerUser: 20
};
const B64 = /^[A-Za-z0-9+/]+$/;
const ID = /^[A-Za-z0-9._-]{1,128}$/;
const identityMsg = (u,d,c,e) => `vzon-identity-v2|${u}|${d}|${c}|${e}`;
const otkMsg = (u,d,c,i,k) => `vzon-otk-v2|${u}|${d}|${c}|${i}|${k}`;
const fallbackMsg = (u,d,c,i,k) => `vzon-fallback-v2|${u}|${d}|${c}|${i}|${k}`;
const response = (status, body) => new Response(JSON.stringify(body), {
  status, headers: { "content-type":"application/json", "cache-control":"no-store",
    "strict-transport-security":"max-age=63072000; includeSubDomains", "x-content-type-options":"nosniff" }
});
const fail = (status, error, message) => response(status,{error,message});
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));

async function verifyEd25519(pub, message, sig) {
  try {
    const key = await crypto.subtle.importKey("raw", unb64(pub), {name:"Ed25519"}, false, ["verify"]);
    return await crypto.subtle.verify({name:"Ed25519"}, key, unb64(sig), new TextEncoder().encode(message));
  } catch { return false; }
}
async function readJson(req) {
  const declared = Number(req.headers.get("content-length") || 0);
  if (declared > E2EE_LIMITS.maxBodyBytes * E2EE_LIMITS.maxEnvelopesPerSend) throw Object.assign(new Error("body too large"),{status:413});
  const raw = await req.text();
  if (new TextEncoder().encode(raw).byteLength > E2EE_LIMITS.maxBodyBytes * E2EE_LIMITS.maxEnvelopesPerSend) throw Object.assign(new Error("body too large"),{status:413});
  try { return raw ? JSON.parse(raw) : {}; } catch { throw Object.assign(new Error("invalid JSON"),{status:400}); }
}
async function verifyKeyMap(map, kind, me, curve, ed, max) {
  if (!map || typeof map !== "object" || Array.isArray(map)) return "missing keys";
  const entries = Object.entries(map);
  if (entries.length > max) return "too many keys";
  for (const [id,v] of entries) {
    if (!ID.test(id) || !v || typeof v.key !== "string" || !B64.test(v.key) || v.key.length > 64 || typeof v.sig !== "string" || !B64.test(v.sig)) return "malformed key entry";
    const signed = kind === "fallback" ? fallbackMsg(me.userId,me.deviceId,curve,id,v.key) : otkMsg(me.userId,me.deviceId,curve,id,v.key);
    if (!(await verifyEd25519(ed,signed,v.sig))) return "invalid " + kind + " key signature";
  }
  return null;
}
function keyStatements(DB, me, otks, fallback) {
  const statements = [];
  for (const [id,v] of Object.entries(otks || {}))
    statements.push(DB.prepare("INSERT OR IGNORE INTO e2ee_otks(user_id,device_id,key_id,key,sig) VALUES(?,?,?,?,?)").bind(me.userId,me.deviceId,id,v.key,v.sig));
  for (const [id,v] of Object.entries(fallback || {}))
    statements.push(DB.prepare("INSERT OR REPLACE INTO e2ee_fallback(user_id,device_id,key_id,key,sig) VALUES(?,?,?,?,?)").bind(me.userId,me.deviceId,id,v.key,v.sig));
  return statements;
}
async function otkCount(DB, me) {
  return (await DB.prepare("SELECT COUNT(*) AS n FROM e2ee_otks WHERE user_id=? AND device_id=?").bind(me.userId,me.deviceId).first()).n;
}

export async function handleE2EE(request, env, {auth, canMessage=async()=>true, now=()=>Date.now()}={}) {
  const url = new URL(request.url);
  if (!url.pathname.startsWith(PREFIX)) return null;
  if (url.protocol !== "https:" && env.ALLOW_INSECURE_E2EE !== "1") return fail(426,"HTTPS_REQUIRED","E2EE endpoints require HTTPS");
  let me;
  try { me = await auth?.(request,env); } catch { return fail(500,"AUTH_ERROR","authentication could not be verified"); }
  if (!me || !ID.test(me.userId || "") || !ID.test(me.deviceId || "")) return fail(401,"UNAUTHORIZED","authentication required");
  const DB = env.DB, path = url.pathname.slice(PREFIX.length-1), method = request.method;
  try {
    if (method === "POST" && path === "/devices/publish") {
      const b = await readJson(request);
      if (![b.ed25519,b.curve25519].every(k=>typeof k==="string" && B64.test(k) && k.length<=64)) return fail(400,"BAD_REQUEST","malformed identity keys");
      if (!(await verifyEd25519(b.ed25519,identityMsg(me.userId,me.deviceId,b.curve25519,b.ed25519),b.identitySig))) return fail(400,"BAD_SIGNATURE","invalid identity signature");
      let err = await verifyKeyMap(b.otks,"otk",me,b.curve25519,b.ed25519,E2EE_LIMITS.maxOtksPerUpload);
      if (!err) err = await verifyKeyMap(b.fallback,"fallback",me,b.curve25519,b.ed25519,1);
      if (err) return fail(400,"BAD_KEYS",err);
      const existing = await DB.prepare("SELECT ed25519,curve25519,revoked_at FROM e2ee_devices WHERE user_id=? AND device_id=?").bind(me.userId,me.deviceId).first();
      if (existing) {
        if (existing.revoked_at) return fail(403,"DEVICE_REVOKED","device revoked");
        if (existing.ed25519!==b.ed25519 || existing.curve25519!==b.curve25519) return fail(409,"IDENTITY_MISMATCH","device identity keys cannot be replaced");
      } else {
        // Enforce the per-account device cap in the INSERT itself. A separate
        // COUNT followed by INSERT can be raced by two simultaneous device enrollments.
        const inserted = await DB.prepare(`INSERT OR IGNORE INTO e2ee_devices
          (user_id,device_id,ed25519,curve25519,identity_sig,created_at)
          SELECT ?,?,?,?,?,? WHERE
            (SELECT COUNT(*) FROM e2ee_devices WHERE user_id=? AND revoked_at IS NULL) < ?`)
          .bind(me.userId,me.deviceId,b.ed25519,b.curve25519,b.identitySig,now(),me.userId,E2EE_LIMITS.devicesPerUser).run();
        if (!inserted.meta?.changes) return fail(429,"TOO_MANY_DEVICES","device limit reached or device enrollment raced; retry");
      }
      const stmts = [];
      stmts.push(...keyStatements(DB,me,b.otks,b.fallback));
      await DB.batch(stmts);
      return response(200,{otkCount:await otkCount(DB,me)});
    }

    const self = await DB.prepare("SELECT ed25519,curve25519,revoked_at FROM e2ee_devices WHERE user_id=? AND device_id=?").bind(me.userId,me.deviceId).first();
    if (!self) return fail(403,"DEVICE_NOT_REGISTERED","publish device keys first");
    if (self.revoked_at) return fail(403,"DEVICE_REVOKED","device revoked");

    if (method==="POST" && path==="/devices/keys") {
      const b=await readJson(request);
      if (b.otks) {
        const err=await verifyKeyMap(b.otks,"otk",me,self.curve25519,self.ed25519,E2EE_LIMITS.maxOtksPerUpload);
        if (err) return fail(400,"BAD_KEYS",err);
        if ((await otkCount(DB,me))+Object.keys(b.otks).length>E2EE_LIMITS.maxOtksStored) return fail(400,"BAD_KEYS","too many stored one-time keys");
      }
      if (b.fallback) {
        const err=await verifyKeyMap(b.fallback,"fallback",me,self.curve25519,self.ed25519,1);
        if (err) return fail(400,"BAD_KEYS",err);
      }
      await DB.batch(keyStatements(DB,me,b.otks||{},b.fallback));
      return response(200,{otkCount:await otkCount(DB,me)});
    }

    const devicesMatch=/^\/users\/([^/]+)\/devices$/.exec(path);
    if (method==="GET" && devicesMatch) {
      const uid=decodeURIComponent(devicesMatch[1]);
      if (!ID.test(uid)) return fail(400,"BAD_REQUEST","bad user id");
      if (uid!==me.userId && !(await canMessage(me.userId,uid,env))) return fail(403,"FORBIDDEN","not allowed");
      const result=await DB.prepare("SELECT device_id,ed25519,curve25519,identity_sig FROM e2ee_devices WHERE user_id=? AND revoked_at IS NULL ORDER BY created_at,device_id").bind(uid).all();
      return response(200,{devices:result.results.map(d=>({deviceId:d.device_id,ed25519:d.ed25519,curve25519:d.curve25519,identitySig:d.identity_sig}))});
    }

    if (method==="POST" && path==="/keys/claim") {
      const b=await readJson(request);
      if (!ID.test(b.userId||"") || !ID.test(b.deviceId||"")) return fail(400,"BAD_REQUEST","bad target");
      if (b.userId!==me.userId && !(await canMessage(me.userId,b.userId,env))) return fail(403,"FORBIDDEN","not allowed");
      const target=await DB.prepare("SELECT ed25519,curve25519 FROM e2ee_devices WHERE user_id=? AND device_id=? AND revoked_at IS NULL").bind(b.userId,b.deviceId).first();
      if (!target) return fail(404,"NO_SUCH_DEVICE","device not found");
      const ts=now();
      await DB.prepare("DELETE FROM e2ee_claims WHERE ts < ?").bind(ts-3600000).run();
      // Rate-limit reservation and count check are one SQLite write statement. Concurrent requests cannot race past the limit.
      const reservation=await DB.prepare(`INSERT INTO e2ee_claims(claimer_user,target_user,target_device,ts)
        SELECT ?,?,?,? WHERE (SELECT COUNT(*) FROM e2ee_claims
          WHERE claimer_user=? AND target_user=? AND target_device=? AND ts>=?) < ?
        RETURNING ts`).bind(me.userId,b.userId,b.deviceId,ts,me.userId,b.userId,b.deviceId,ts-3600000,E2EE_LIMITS.claimsPerHourBeforeFallback).first();
      let key=null,kind="otk";
      if (reservation) {
        const claimed=await DB.prepare("DELETE FROM e2ee_otks WHERE rowid=(SELECT rowid FROM e2ee_otks WHERE user_id=? AND device_id=? ORDER BY rowid LIMIT 1) RETURNING key_id,key,sig").bind(b.userId,b.deviceId).first();
        key=claimed||null;
      }
      if (!key) {
        kind="fallback";
        key=await DB.prepare("SELECT key_id,key,sig FROM e2ee_fallback WHERE user_id=? AND device_id=?").bind(b.userId,b.deviceId).first();
        if (!key) return fail(409,"NO_KEYS","target device has no keys available");
      }
      return response(200,{kind,key:{id:key.key_id,key:key.key,sig:key.sig},ed25519:target.ed25519,curve25519:target.curve25519});
    }

    if (method==="POST" && path==="/messages/send") {
      const b=await readJson(request);
      if (!ID.test(b.clientMsgId||"") || !Array.isArray(b.envelopes) || !b.envelopes.length || b.envelopes.length>E2EE_LIMITS.maxEnvelopesPerSend) return fail(400,"BAD_REQUEST","bad send request");
      const seen=new Set(), rows=[], stale=[];
      for (const e of b.envelopes) {
        if (!ID.test(e.toUserId||"") || !ID.test(e.toDeviceId||"") || ![0,1].includes(e.type) || typeof e.body!=="string" || !B64.test(e.body) || e.body.length>E2EE_LIMITS.maxBodyBytes) return fail(400,"BAD_REQUEST","malformed envelope");
        const k=e.toUserId+":"+e.toDeviceId;
        if (seen.has(k)) return fail(400,"BAD_REQUEST","duplicate recipient device");
        seen.add(k); rows.push(e);
      }
      for (const uid of new Set(rows.map(e=>e.toUserId))) {
        if (uid!==me.userId && !(await canMessage(me.userId,uid,env))) return fail(403,"FORBIDDEN","not allowed to message this user");
        const live=new Set((await DB.prepare("SELECT device_id FROM e2ee_devices WHERE user_id=? AND revoked_at IS NULL").bind(uid).all()).results.map(x=>x.device_id));
        for (const e of rows.filter(x=>x.toUserId===uid)) if (!live.has(e.toDeviceId)) stale.push({userId:uid,deviceId:e.toDeviceId,reason:"revoked_or_unknown"});
        for (const id of live) if (!(uid===me.userId && id===me.deviceId) && !seen.has(uid+":"+id)) stale.push({userId:uid,deviceId:id,reason:"missing"});
      }
      if (stale.length) return response(409,{error:"STALE_DEVICES",stale});
      for (const e of rows) {
        const q=await DB.prepare("SELECT COUNT(*) AS n FROM e2ee_envelopes WHERE to_user=? AND to_device=?").bind(e.toUserId,e.toDeviceId).first();
        if (q.n>=E2EE_LIMITS.maxQueuePerDevice) return fail(429,"QUEUE_FULL","recipient queue full");
      }
      const ts=now();
      await DB.batch(rows.map(e=>DB.prepare("INSERT OR IGNORE INTO e2ee_envelopes(id,from_user,from_device,to_user,to_device,client_msg_id,type,body,created_at) VALUES(?,?,?,?,?,?,?,?,?)").bind(crypto.randomUUID(),me.userId,me.deviceId,e.toUserId,e.toDeviceId,b.clientMsgId,e.type,e.body,ts)));
      return response(200,{accepted:rows.length});
    }

    if (method==="GET" && path==="/messages/pending") {
      const limit=Math.min(Math.max(Number(url.searchParams.get("limit"))||100,1),E2EE_LIMITS.pendingPageMax);
      const result=await DB.prepare("SELECT id,from_user,from_device,type,body,created_at FROM e2ee_envelopes WHERE to_user=? AND to_device=? ORDER BY created_at,rowid LIMIT ?").bind(me.userId,me.deviceId,limit).all();
      return response(200,{messages:result.results.map(x=>({id:x.id,fromUserId:x.from_user,fromDeviceId:x.from_device,type:x.type,body:x.body,ts:x.created_at})),otkCount:await otkCount(DB,me)});
    }

    if (method==="POST" && path==="/messages/ack") {
      const b=await readJson(request);
      if (!Array.isArray(b.ids) || b.ids.length>500 || !b.ids.every(x=>typeof x==="string"&&ID.test(x))) return fail(400,"BAD_REQUEST","bad ids");
      await DB.batch(b.ids.map(id=>DB.prepare("DELETE FROM e2ee_envelopes WHERE id=? AND to_user=? AND to_device=?").bind(id,me.userId,me.deviceId)));
      return response(200,{ok:true});
    }

    if (method==="POST" && path==="/devices/revoke") {
      const b=await readJson(request);
      if (!ID.test(b.deviceId||"")) return fail(400,"BAD_REQUEST","bad device id");
      const own=await DB.prepare("SELECT 1 AS x FROM e2ee_devices WHERE user_id=? AND device_id=?").bind(me.userId,b.deviceId).first();
      if (!own) return fail(404,"NO_SUCH_DEVICE","device not found");
      await DB.batch([
        DB.prepare("UPDATE e2ee_devices SET revoked_at=? WHERE user_id=? AND device_id=? AND revoked_at IS NULL").bind(now(),me.userId,b.deviceId),
        DB.prepare("DELETE FROM e2ee_otks WHERE user_id=? AND device_id=?").bind(me.userId,b.deviceId),
        DB.prepare("DELETE FROM e2ee_fallback WHERE user_id=? AND device_id=?").bind(me.userId,b.deviceId),
        DB.prepare("DELETE FROM e2ee_envelopes WHERE to_user=? AND to_device=?").bind(me.userId,b.deviceId)
      ]);
      return response(200,{ok:true});
    }
    return fail(404,"NOT_FOUND","unknown E2EE route");
  } catch (e) {
    return fail(e.status||500,e.status?"BAD_REQUEST":"SERVER_ERROR",e.status?e.message:"internal error");
  }
}
