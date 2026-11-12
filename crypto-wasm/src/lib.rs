use std::collections::BTreeMap;
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;
use vodozemac::{
    base64_decode, base64_encode, Curve25519PublicKey, Ed25519PublicKey,
    Ed25519Signature,
    olm::{Account, AccountPickle, OlmMessage, Session, SessionConfig, SessionPickle},
};

const BUNDLE_DOMAIN: &str = "VZON-OLM-OTK-v1";

#[derive(Serialize, Deserialize)]
struct PublicOneTimeKey {
    id: String,
    key: String,
    signature: String,
}

#[derive(Serialize, Deserialize)]
struct PublicBundle {
    protocol: String,
    ed25519_identity_key: String,
    curve25519_identity_key: String,
    one_time_keys: Vec<PublicOneTimeKey>,
}

#[derive(Serialize, Deserialize)]
struct PersistedState {
    account: AccountPickle,
    sessions: BTreeMap<String, SessionPickle>,
}

#[derive(Serialize, Deserialize)]
struct Decrypted {
    session_id: String,
    plaintext: String,
    was_prekey: bool,
}

#[wasm_bindgen]
pub struct VzonCrypto {
    account: Account,
    sessions: BTreeMap<String, Session>,
}

#[wasm_bindgen]
impl VzonCrypto {
    #[wasm_bindgen(constructor)]
    pub fn new() -> VzonCrypto {
        VzonCrypto { account: Account::new(), sessions: BTreeMap::new() }
    }

    /// Return this device's long-lived public identity keys without generating prekeys.
    pub fn public_identity(&self) -> Result<String, JsValue> {
        serde_json::to_string(&serde_json::json!({
            "ed25519_identity_key": self.account.ed25519_key().to_base64(),
            "curve25519_identity_key": self.account.curve25519_key().to_base64()
        })).map_err(js_err)
    }

    /// Public keys only. Private keys never leave this WASM object through this method.
    pub fn public_bundle(&mut self, one_time_key_count: usize) -> Result<String, JsValue> {
        if one_time_key_count == 0 || one_time_key_count > 100 {
            return Err(err("one_time_key_count must be between 1 and 100"));
        }
        self.account.generate_one_time_keys(one_time_key_count);

        let ed = self.account.ed25519_key().to_base64();
        let curve = self.account.curve25519_key().to_base64();
        let mut keys = Vec::new();

        for (id, key) in self.account.one_time_keys() {
            let id = id.to_base64();
            let key = key.to_base64();
            let signed = format!("{BUNDLE_DOMAIN}|{ed}|{curve}|{id}|{key}");
            let signature = self.account.sign(signed.as_bytes()).to_base64();
            keys.push(PublicOneTimeKey { id, key, signature });
        }
        keys.sort_by(|a, b| a.id.cmp(&b.id));

        serde_json::to_string(&PublicBundle {
            protocol: "vzon-olm-v1".to_owned(),
            ed25519_identity_key: ed,
            curve25519_identity_key: curve,
            one_time_keys: keys,
        }).map_err(js_err)
    }

    /// Call only after the server confirms that this device's public keys were stored.
    pub fn mark_public_keys_uploaded(&mut self) {
        self.account.mark_keys_as_published();
    }

    /// Verify the signed one-time key before creating a session.
    pub fn start_session(
        &mut self,
        remote_ed25519: &str,
        remote_curve25519: &str,
        remote_otk: &str,
        remote_otk_id: &str,
        remote_signature: &str,
    ) -> Result<String, JsValue> {
        let (curve, otk) = verify_remote_otk(
            remote_ed25519,
            remote_curve25519,
            remote_otk,
            remote_otk_id,
            remote_signature,
        ).map_err(|message| JsValue::from_str(&message))?;

        let session = self.account
            .create_outbound_session(SessionConfig::version_1(), curve, otk)
            .map_err(js_err)?;
        let id = session.session_id();
        self.sessions.insert(id.clone(), session);
        Ok(id)
    }

    /// Returns a JSON envelope containing only Olm ciphertext and routing metadata.
    pub fn encrypt(&mut self, session_id: &str, plaintext: &str) -> Result<String, JsValue> {
        let session = self.sessions.get_mut(session_id)
            .ok_or_else(|| err("unknown session"))?;
        let message = session.encrypt(plaintext.as_bytes()).map_err(js_err)?;
        let (message_type, ciphertext) = message.to_parts();
        let envelope = serde_json::json!({
            "version": 1,
            "algorithm": "vzon-olm-v1",
            "session_id": session_id,
            "message_type": message_type,
            "ciphertext": base64_encode(ciphertext)
        });
        serde_json::to_string(&envelope).map_err(js_err)
    }

    /// Decrypt a V.ZON Olm envelope. Pre-key messages establish the inbound session.
    pub fn decrypt(
        &mut self,
        expected_session_id: &str,
        sender_curve25519: &str,
        envelope_json: &str,
    ) -> Result<String, JsValue> {
        let envelope: serde_json::Value = serde_json::from_str(envelope_json).map_err(js_err)?;
        if envelope.get("version").and_then(|v| v.as_u64()) != Some(1)
            || envelope.get("algorithm").and_then(|v| v.as_str()) != Some("vzon-olm-v1") {
            return Err(err("unsupported E2EE envelope"));
        }
        let message_type = envelope.get("message_type").and_then(|v| v.as_u64())
            .ok_or_else(|| err("missing message type"))? as usize;
        let ciphertext = envelope.get("ciphertext").and_then(|v| v.as_str())
            .ok_or_else(|| err("missing ciphertext"))?;
        let bytes = base64_decode(ciphertext).map_err(js_err)?;
        let message = OlmMessage::from_parts(message_type, &bytes).map_err(js_err)?;

        let (session_id, plaintext, was_prekey) = match message {
            OlmMessage::PreKey(prekey) => {
                let sender = Curve25519PublicKey::from_base64(sender_curve25519).map_err(js_err)?;
                let result = self.account
                    .create_inbound_session(SessionConfig::version_1(), sender, &prekey)
                    .map_err(js_err)?;
                let id = result.session.session_id();
                if !expected_session_id.is_empty() && expected_session_id != id {
                    return Err(err("session identifier mismatch"));
                }
                self.sessions.insert(id.clone(), result.session);
                (id, result.plaintext, true)
            }
            normal @ OlmMessage::Normal(_) => {
                let session = self.sessions.get_mut(expected_session_id)
                    .ok_or_else(|| err("unknown inbound session"))?;
                let plaintext = session.decrypt(&normal).map_err(js_err)?;
                (expected_session_id.to_owned(), plaintext, false)
            }
        };

        let plaintext = String::from_utf8(plaintext).map_err(js_err)?;
        serde_json::to_string(&Decrypted { session_id, plaintext, was_prekey }).map_err(js_err)
    }

    /// Export protocol state. The caller MUST encrypt this string with WebCrypto
    /// before writing it to IndexedDB or any persistent storage.
    pub fn export_state(&self) -> Result<String, JsValue> {
        let sessions = self.sessions.iter()
            .map(|(id, session)| (id.clone(), session.pickle()))
            .collect();
        serde_json::to_string(&PersistedState {
            account: self.account.pickle(),
            sessions,
        }).map_err(js_err)
    }

    /// Restore only from state decrypted locally by the caller.
    pub fn import_state(serialized: &str) -> Result<VzonCrypto, JsValue> {
        let state: PersistedState = serde_json::from_str(serialized).map_err(js_err)?;
        let sessions = state.sessions.into_iter()
            .map(|(id, pickle)| (id, Session::from_pickle(pickle)))
            .collect();
        Ok(VzonCrypto {
            account: Account::from_pickle(state.account),
            sessions,
        })
    }
}

impl Default for VzonCrypto {
    fn default() -> Self { Self::new() }
}

fn verify_remote_otk(
    remote_ed25519: &str,
    remote_curve25519: &str,
    remote_otk: &str,
    remote_otk_id: &str,
    remote_signature: &str,
) -> Result<(Curve25519PublicKey, Curve25519PublicKey), String> {
    let ed = Ed25519PublicKey::from_base64(remote_ed25519).map_err(|e| e.to_string())?;
    let curve = Curve25519PublicKey::from_base64(remote_curve25519).map_err(|e| e.to_string())?;
    let otk = Curve25519PublicKey::from_base64(remote_otk).map_err(|e| e.to_string())?;
    let signature = Ed25519Signature::from_base64(remote_signature).map_err(|e| e.to_string())?;
    let signed = format!("{BUNDLE_DOMAIN}|{remote_ed25519}|{remote_curve25519}|{remote_otk_id}|{remote_otk}");
    ed.verify(signed.as_bytes(), &signature).map_err(|e| e.to_string())?;
    Ok((curve, otk))
}

fn err(message: &str) -> JsValue { JsValue::from_str(message) }
fn js_err<E: std::fmt::Display>(error: E) -> JsValue { JsValue::from_str(&error.to_string()) }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_independent_accounts_exchange_encrypted_messages() {
        let mut alice = VzonCrypto::new();
        let mut bob = VzonCrypto::new();
        let bundle: PublicBundle = serde_json::from_str(&bob.public_bundle(10).unwrap()).unwrap();
        let key = &bundle.one_time_keys[0];

        let alice_session = alice.start_session(
            &bundle.ed25519_identity_key,
            &bundle.curve25519_identity_key,
            &key.key,
            &key.id,
            &key.signature,
        ).unwrap();

        let clear = "VZON-PLAINTEXT-TEST-9f1a";
        let envelope = alice.encrypt(&alice_session, clear).unwrap();
        assert!(!envelope.contains(clear));

        let opened: Decrypted = serde_json::from_str(&bob.decrypt(
            &alice_session,
            &alice.account.curve25519_key().to_base64(),
            &envelope,
        ).unwrap()).unwrap();
        assert_eq!(opened.plaintext, clear);
        assert!(opened.was_prekey);

        let reply = "reply-after-session-establishment";
        let reply_envelope = bob.encrypt(&opened.session_id, reply).unwrap();
        let reply_opened: Decrypted = serde_json::from_str(&alice.decrypt(
            &opened.session_id,
            &bob.account.curve25519_key().to_base64(),
            &reply_envelope,
        ).unwrap()).unwrap();
        assert_eq!(reply_opened.plaintext, reply);
        assert!(!reply_opened.was_prekey);
    }

    #[test]
    fn rejects_a_tampered_one_time_key_signature() {
        let mut bob = VzonCrypto::new();
        let bundle: PublicBundle = serde_json::from_str(&bob.public_bundle(1).unwrap()).unwrap();
        let key = &bundle.one_time_keys[0];
        let result = verify_remote_otk(
            &bundle.ed25519_identity_key,
            &bundle.curve25519_identity_key,
            &key.key,
            &key.id,
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        );
        assert!(result.is_err());
    }

    #[test]
    fn tampered_ciphertext_is_rejected_without_consuming_valid_message() {
        let mut alice = VzonCrypto::new();
        let mut bob = VzonCrypto::new();
        let bundle: PublicBundle = serde_json::from_str(&bob.public_bundle(1).unwrap()).unwrap();
        let key = &bundle.one_time_keys[0];
        let session = alice.start_session(
            &bundle.ed25519_identity_key,
            &bundle.curve25519_identity_key,
            &key.key,
            &key.id,
            &key.signature,
        ).unwrap();

        let clear = "authenticated-ciphertext-must-not-be-tampered";
        let envelope = alice.encrypt(&session, clear).unwrap();
        let mut tampered: serde_json::Value = serde_json::from_str(&envelope).unwrap();
        let ciphertext = tampered["ciphertext"].as_str().unwrap().to_owned();
        let replacement = if ciphertext.starts_with('A') { "B" } else { "A" };
        tampered["ciphertext"] = serde_json::Value::String(
            replacement.to_owned() + &ciphertext[1..]
        );

        let sender_curve = alice.account.curve25519_key().to_base64();
        assert!(bob.decrypt(
            &session,
            &sender_curve,
            &serde_json::to_string(&tampered).unwrap(),
        ).is_err());

        let opened: Decrypted = serde_json::from_str(
            &bob.decrypt(&session, &sender_curve, &envelope).unwrap()
        ).unwrap();
        assert_eq!(opened.plaintext, clear);
    }

    #[test]
    fn exported_state_restores_sessions() {
        let mut alice = VzonCrypto::new();
        let mut bob = VzonCrypto::new();
        let bundle: PublicBundle = serde_json::from_str(&bob.public_bundle(1).unwrap()).unwrap();
        let key = &bundle.one_time_keys[0];
        let session = alice.start_session(
            &bundle.ed25519_identity_key,
            &bundle.curve25519_identity_key,
            &key.key,
            &key.id,
            &key.signature,
        ).unwrap();
        let state = alice.export_state().unwrap();
        let mut restored = VzonCrypto::import_state(&state).unwrap();
        let payload = restored.encrypt(&session, "persisted-session").unwrap();
        let opened: Decrypted = serde_json::from_str(&bob.decrypt(
            &session,
            &restored.account.curve25519_key().to_base64(),
            &payload,
        ).unwrap()).unwrap();
        assert_eq!(opened.plaintext, "persisted-session");
    }
}
