//! Thin wasm-bindgen wrapper over vodozemac's Olm implementation.
//! No cryptography is implemented here; all primitives are provided by vodozemac.

use serde::Serialize;
use vodozemac::olm::{Account as VAccount, OlmMessage, PreKeyMessage, Session as VSession, SessionConfig};
use vodozemac::{Curve25519PublicKey, Ed25519PublicKey, Ed25519Signature};
use wasm_bindgen::prelude::*;

fn err<E: std::fmt::Display>(e: E) -> JsError { JsError::new(&e.to_string()) }

fn parse_key32(hex: &str) -> Result<[u8; 32], JsError> {
    if hex.len() != 64 { return Err(JsError::new("pickle key must be 64 hex characters (32 bytes)")); }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16)
            .map_err(|_| JsError::new("pickle key is not valid hex"))?;
    }
    Ok(out)
}

fn to_json<T: Serialize>(v: &T) -> Result<String, JsError> {
    serde_json::to_string(v).map_err(err)
}

#[derive(Serialize)]
struct IdentityKeysOut { ed25519: String, curve25519: String }

#[derive(Serialize)]
struct EncryptedOut {
    #[serde(rename = "type")]
    message_type: usize,
    body: String,
}

#[wasm_bindgen]
pub struct Account { inner: VAccount }

#[wasm_bindgen]
impl Account {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Account { Account { inner: VAccount::new() } }

    pub fn from_pickle(pickle: &str, key_hex: &str) -> Result<Account, JsError> {
        let key = parse_key32(key_hex)?;
        let p = vodozemac::olm::AccountPickle::from_encrypted(pickle, &key).map_err(err)?;
        Ok(Account { inner: VAccount::from_pickle(p) })
    }

    pub fn pickle(&self, key_hex: &str) -> Result<String, JsError> {
        let key = parse_key32(key_hex)?;
        Ok(self.inner.pickle().encrypt(&key))
    }

    pub fn identity_keys(&self) -> Result<String, JsError> {
        let k = self.inner.identity_keys();
        to_json(&IdentityKeysOut { ed25519: k.ed25519.to_base64(), curve25519: k.curve25519.to_base64() })
    }

    pub fn sign(&self, message: &str) -> String { self.inner.sign(message).to_base64() }
    pub fn stored_one_time_key_count(&self) -> usize { self.inner.stored_one_time_key_count() }
    pub fn max_one_time_keys(&self) -> usize { self.inner.max_number_of_one_time_keys() }
    pub fn generate_one_time_keys(&mut self, count: usize) { self.inner.generate_one_time_keys(count); }

    pub fn unpublished_one_time_keys(&self) -> Result<String, JsError> {
        let m: std::collections::BTreeMap<String, String> = self.inner.one_time_keys().into_iter()
            .map(|(id, k)| (id.to_base64(), k.to_base64())).collect();
        to_json(&m)
    }

    pub fn generate_fallback_key(&mut self) { self.inner.generate_fallback_key(); }

    pub fn unpublished_fallback_key(&self) -> Result<String, JsError> {
        let m: std::collections::BTreeMap<String, String> = self.inner.fallback_key().into_iter()
            .map(|(id, k)| (id.to_base64(), k.to_base64())).collect();
        to_json(&m)
    }

    pub fn mark_keys_as_published(&mut self) { self.inner.mark_keys_as_published(); }

    pub fn create_outbound_session(&self, their_identity_key: &str, their_one_time_key: &str) -> Result<Session, JsError> {
        let ik = Curve25519PublicKey::from_base64(their_identity_key).map_err(err)?;
        let otk = Curve25519PublicKey::from_base64(their_one_time_key).map_err(err)?;
        let s = self.inner.create_outbound_session(SessionConfig::version_1(), ik, otk).map_err(err)?;
        Ok(Session { inner: s })
    }

    pub fn create_inbound_session(&mut self, their_identity_key: &str, prekey_body_b64: &str) -> Result<InboundResult, JsError> {
        let ik = Curve25519PublicKey::from_base64(their_identity_key).map_err(err)?;
        let pk = PreKeyMessage::from_base64(prekey_body_b64).map_err(err)?;
        let r = self.inner.create_inbound_session(SessionConfig::version_1(), ik, &pk).map_err(err)?;
        Ok(InboundResult { session: Some(Session { inner: r.session }), plaintext: Some(r.plaintext) })
    }
}

#[wasm_bindgen]
pub struct InboundResult { session: Option<Session>, plaintext: Option<Vec<u8>> }

#[wasm_bindgen]
impl InboundResult {
    pub fn take_session(&mut self) -> Result<Session, JsError> {
        self.session.take().ok_or_else(|| JsError::new("session already taken"))
    }
    pub fn take_plaintext(&mut self) -> Result<Vec<u8>, JsError> {
        self.plaintext.take().ok_or_else(|| JsError::new("plaintext already taken"))
    }
}

#[wasm_bindgen]
pub struct Session { inner: VSession }

#[wasm_bindgen]
impl Session {
    pub fn from_pickle(pickle: &str, key_hex: &str) -> Result<Session, JsError> {
        let key = parse_key32(key_hex)?;
        let p = vodozemac::olm::SessionPickle::from_encrypted(pickle, &key).map_err(err)?;
        Ok(Session { inner: VSession::from_pickle(p) })
    }

    pub fn pickle(&self, key_hex: &str) -> Result<String, JsError> {
        let key = parse_key32(key_hex)?;
        Ok(self.inner.pickle().encrypt(&key))
    }

    pub fn session_id(&self) -> String { self.inner.session_id() }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<String, JsError> {
        let m = self.inner.encrypt(plaintext).map_err(err)?;
        let (t, bytes) = m.to_parts();
        to_json(&EncryptedOut { message_type: t, body: vodozemac::base64_encode(bytes) })
    }

    pub fn decrypt(&mut self, message_type: usize, body_b64: &str) -> Result<Vec<u8>, JsError> {
        let bytes = vodozemac::base64_decode(body_b64).map_err(err)?;
        let m = OlmMessage::from_parts(message_type, &bytes).map_err(err)?;
        self.inner.decrypt(&m).map_err(err)
    }
}

#[wasm_bindgen]
pub fn verify_ed25519(public_key_b64: &str, message: &str, signature_b64: &str) -> Result<bool, JsError> {
    let pk = Ed25519PublicKey::from_base64(public_key_b64).map_err(err)?;
    let sig = Ed25519Signature::from_base64(signature_b64).map_err(err)?;
    Ok(pk.verify(message.as_bytes(), &sig).is_ok())
}

#[wasm_bindgen]
pub fn prekey_session_id(body_b64: &str) -> Result<String, JsError> {
    Ok(PreKeyMessage::from_base64(body_b64).map_err(err)?.session_id())
}

#[wasm_bindgen]
pub fn vodozemac_version() -> String { "0.11.2".to_string() }
