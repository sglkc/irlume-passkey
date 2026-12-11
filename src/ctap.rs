//! CTAP 2.0/2.1 commands a browser sends to a passkey authenticator.
//!
//! Supported: `authenticatorGetInfo`, `authenticatorMakeCredential`,
//! `authenticatorGetAssertion`, `authenticatorGetNextAssertion`, and
//! `authenticatorReset`. User verification is the Irlume IR camera. There is
//! no PIN. Attestation is `none`.

use std::collections::VecDeque;
use std::time::{SystemTime, UNIX_EPOCH};

use ciborium::value::Value;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use sha2::{Digest, Sha256};

use crate::cbor::{self, Cbor};
use crate::credentials::{self, Credential, Store, StoreError};
use crate::verify::{GateDeny, UserGate};

const MAKE_CREDENTIAL: u8 = 0x01;
const GET_ASSERTION: u8 = 0x02;
const GET_INFO: u8 = 0x04;
const GET_NEXT_ASSERTION: u8 = 0x08;
const RESET: u8 = 0x07;
const CLIENT_PIN: u8 = 0x06;

const CTAP2_OK: u8 = 0x00;
const CTAP1_ERR_INVALID_COMMAND: u8 = 0x01;
const CTAP1_ERR_INVALID_PARAMETER: u8 = 0x02;
const CTAP1_ERR_INVALID_LENGTH: u8 = 0x03;
const CTAP2_ERR_INVALID_CBOR: u8 = 0x12;
const CTAP2_ERR_MISSING_PARAMETER: u8 = 0x14;
const CTAP2_ERR_LIMIT_EXCEEDED: u8 = 0x15;
const CTAP2_ERR_CREDENTIAL_EXCLUDED: u8 = 0x19;
const CTAP2_ERR_PROCESSING: u8 = 0x21;
const CTAP2_ERR_UNSUPPORTED_ALGORITHM: u8 = 0x26;
const CTAP2_ERR_OPERATION_DENIED: u8 = 0x27;
const CTAP2_ERR_INVALID_OPTION: u8 = 0x2c;
const CTAP2_ERR_KEEPALIVE_CANCEL: u8 = 0x2d;
const CTAP2_ERR_NO_CREDENTIALS: u8 = 0x2e;
const CTAP2_ERR_NOT_ALLOWED: u8 = 0x30;
const CTAP2_ERR_PIN_NOT_SET: u8 = 0x35;

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_AT: u8 = 0x40;
const ES256: i64 = -7;
const MAX_LIST: usize = 64;

/// Stable AAGUID for this software authenticator.
pub const AAGUID: [u8; 16] = [
    0x7f, 0x3a, 0x9c, 0x21, 0x4e, 0x18, 0x4b, 0x6d, 0x9a, 0x55, 0x1c, 0x0e, 0x8d, 0x4f, 0x2b, 0x17,
];

struct Options {
    rk: Option<bool>,
    up: Option<bool>,
    uv: Option<bool>,
}

struct Descriptor {
    id: Vec<u8>,
}

struct Assertion {
    id: Vec<u8>,
    auth_data: Vec<u8>,
    signature: Vec<u8>,
    user_handle: Vec<u8>,
    user_name: String,
    user_display_name: String,
    discoverable: bool,
}

pub struct Authenticator<G> {
    store: Store,
    gate: G,
    pending: VecDeque<Assertion>,
}

impl<G: UserGate> Authenticator<G> {
    pub fn new(store: Store, gate: G) -> Self {
        Self {
            store,
            gate,
            pending: VecDeque::new(),
        }
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    pub fn gate_mut(&mut self) -> &mut G {
        &mut self.gate
    }

    pub fn handle(&mut self, message: &[u8], pulse: &mut dyn FnMut() -> bool) -> Vec<u8> {
        if message.is_empty() {
            return err(CTAP1_ERR_INVALID_LENGTH);
        }
        let command = message[0];
        if command != GET_NEXT_ASSERTION {
            self.pending.clear();
        }
        match command {
            GET_INFO => self.get_info(),
            MAKE_CREDENTIAL => self.make_credential(&message[1..], pulse),
            GET_ASSERTION => self.get_assertion(&message[1..], pulse),
            GET_NEXT_ASSERTION => self.get_next(),
            RESET => self.reset(pulse),
            CLIENT_PIN => err(CTAP2_ERR_PIN_NOT_SET),
            _ => err(CTAP1_ERR_INVALID_COMMAND),
        }
    }

    fn get_info(&self) -> Vec<u8> {
        let info = Cbor::Map(vec![
            (
                Cbor::Uint(0x01),
                Cbor::Array(vec![Cbor::text("FIDO_2_0"), Cbor::text("FIDO_2_1")]),
            ),
            (Cbor::Uint(0x03), Cbor::bytes(AAGUID)),
            (
                Cbor::Uint(0x04),
                Cbor::Map(vec![
                    (Cbor::text("rk"), Cbor::Bool(true)),
                    (Cbor::text("up"), Cbor::Bool(true)),
                    (Cbor::text("uv"), Cbor::Bool(true)),
                ]),
            ),
            (Cbor::Uint(0x05), Cbor::Uint(4096)),
            (Cbor::Uint(0x07), Cbor::Uint(MAX_LIST as u64)),
            (Cbor::Uint(0x08), Cbor::Uint(128)),
            (Cbor::Uint(0x09), Cbor::Array(vec![Cbor::text("usb")])),
            (
                Cbor::Uint(0x0a),
                Cbor::Array(vec![Cbor::Map(vec![
                    (Cbor::text("alg"), Cbor::Neg(ES256)),
                    (Cbor::text("type"), Cbor::text("public-key")),
                ])]),
            ),
        ]);
        ok(info)
    }

    fn make_credential(&mut self, params: &[u8], pulse: &mut dyn FnMut() -> bool) -> Vec<u8> {
        let map = match parse_map(params) {
            Ok(map) => map,
            Err(code) => return err(code),
        };
        if cbor::get_int(&map, 0x08).is_some() {
            return err(CTAP2_ERR_PIN_NOT_SET);
        }
        let Some(client_data_hash) = cbor::get_int(&map, 0x01).and_then(cbor::bytes_of) else {
            return err(CTAP2_ERR_MISSING_PARAMETER);
        };
        if client_data_hash.len() != 32 {
            return err(CTAP1_ERR_INVALID_LENGTH);
        }
        let Some(rp) = cbor::get_int(&map, 0x02).and_then(cbor::map_pairs) else {
            return err(CTAP2_ERR_MISSING_PARAMETER);
        };
        let Some(rp_id) = cbor::get_text(rp, "id").and_then(cbor::text_of) else {
            return err(CTAP2_ERR_MISSING_PARAMETER);
        };
        if rp_id.is_empty() || rp_id.len() > 253 {
            return err(CTAP1_ERR_INVALID_PARAMETER);
        }
        let rp_id = rp_id.to_owned();
        let Some(user) = cbor::get_int(&map, 0x03).and_then(cbor::map_pairs) else {
            return err(CTAP2_ERR_MISSING_PARAMETER);
        };
        let Some(user_handle) = cbor::get_text(user, "id").and_then(cbor::bytes_of) else {
            return err(CTAP2_ERR_MISSING_PARAMETER);
        };
        if user_handle.is_empty() {
            return err(CTAP2_ERR_MISSING_PARAMETER);
        }
        if user_handle.len() > 64 {
            return err(CTAP2_ERR_LIMIT_EXCEEDED);
        }
        let user_handle = user_handle.to_vec();
        let user_name = cbor::get_text(user, "name")
            .and_then(cbor::text_of)
            .unwrap_or("")
            .to_owned();
        let user_display_name = cbor::get_text(user, "displayName")
            .and_then(cbor::text_of)
            .unwrap_or("")
            .to_owned();
        if !offers_es256(cbor::get_int(&map, 0x04)) {
            return err(CTAP2_ERR_UNSUPPORTED_ALGORITHM);
        }
        let options = match options_of(cbor::get_int(&map, 0x07)) {
            Ok(options) => options,
            Err(code) => return err(code),
        };
        if options.up == Some(false) {
            return err(CTAP2_ERR_INVALID_OPTION);
        }
        let exclude = match descriptors(cbor::get_int(&map, 0x05)) {
            Ok(list) => list.unwrap_or_default(),
            Err(code) => return err(code),
        };
        match self.excluded(&exclude) {
            Ok(true) => {
                if let Some(denied) = self.confirm(pulse) {
                    return denied;
                }
                return err(CTAP2_ERR_CREDENTIAL_EXCLUDED);
            }
            Ok(false) => {}
            Err(store_err) => {
                tracing::error!(error = %store_err, "credential store");
                return err(CTAP2_ERR_PROCESSING);
            }
        }
        if let Some(denied) = self.confirm(pulse) {
            return denied;
        }

        let key = SigningKey::random(&mut rand_core::OsRng);
        let private_key = scalar_bytes(&key);
        let id = credentials::random_bytes(16);
        let credential = Credential {
            id: id.clone(),
            rp_id: rp_id.clone(),
            user_handle,
            user_name,
            user_display_name,
            private_key,
            sign_count: 0,
            discoverable: options.rk.unwrap_or(false),
            created_unix: unix_now(),
        };
        let cose = cose_key(&key);
        let auth_data =
            authenticator_data(&rp_id, FLAG_UP | FLAG_UV | FLAG_AT, 0, Some((&id, &cose)));
        if let Err(store_err) = self.store.insert(credential) {
            tracing::error!(error = %store_err, "failed to store passkey");
            return err(CTAP2_ERR_PROCESSING);
        }
        tracing::info!(rp = %rp_id, discoverable = options.rk.unwrap_or(false), "passkey created");
        ok(Cbor::Map(vec![
            (Cbor::Uint(0x01), Cbor::text("none")),
            (Cbor::Uint(0x02), Cbor::bytes(auth_data)),
            (Cbor::Uint(0x03), Cbor::Map(vec![])),
        ]))
    }

    fn get_assertion(&mut self, params: &[u8], pulse: &mut dyn FnMut() -> bool) -> Vec<u8> {
        let map = match parse_map(params) {
            Ok(map) => map,
            Err(code) => return err(code),
        };
        if cbor::get_int(&map, 0x06).is_some() {
            return err(CTAP2_ERR_PIN_NOT_SET);
        }
        let Some(rp_id) = cbor::get_int(&map, 0x01).and_then(cbor::text_of) else {
            return err(CTAP2_ERR_MISSING_PARAMETER);
        };
        if rp_id.is_empty() {
            return err(CTAP1_ERR_INVALID_PARAMETER);
        }
        let rp_id = rp_id.to_owned();
        let Some(client_data_hash) = cbor::get_int(&map, 0x02).and_then(cbor::bytes_of) else {
            return err(CTAP2_ERR_MISSING_PARAMETER);
        };
        if client_data_hash.len() != 32 {
            return err(CTAP1_ERR_INVALID_LENGTH);
        }
        let client_data_hash = client_data_hash.to_vec();
        let allow = match descriptors(cbor::get_int(&map, 0x03)) {
            Ok(list) => list,
            Err(code) => return err(code),
        };
        let options = match options_of(cbor::get_int(&map, 0x05)) {
            Ok(options) => options,
            Err(code) => return err(code),
        };
        let mut creds = match self.select_for(&rp_id, allow.as_deref()) {
            Ok(creds) => creds,
            Err(store_err) => {
                tracing::error!(error = %store_err, "credential store");
                return err(CTAP2_ERR_PROCESSING);
            }
        };
        if creds.is_empty() {
            return err(CTAP2_ERR_NO_CREDENTIALS);
        }
        // Newest first. Reverse first so equal timestamps keep the later entry.
        creds.reverse();
        creds.sort_by_key(|cred| std::cmp::Reverse(cred.created_unix));
        let presence = options.up.unwrap_or(true) || options.uv.unwrap_or(false);
        if presence {
            if let Some(denied) = self.confirm(pulse) {
                return denied;
            }
        }
        let flags = if presence { FLAG_UP | FLAG_UV } else { 0 };
        let mut assertions = Vec::new();
        for cred in creds {
            let sign_count = if presence {
                match self.store.bump(&cred.id) {
                    Ok(count) => count,
                    Err(store_err) => {
                        tracing::error!(error = %store_err, "credential store");
                        return err(CTAP2_ERR_PROCESSING);
                    }
                }
            } else {
                cred.sign_count
            };
            let auth_data = authenticator_data(&rp_id, flags, sign_count, None);
            let key = match signing_key(&cred.private_key) {
                Ok(key) => key,
                Err(_) => return err(CTAP2_ERR_PROCESSING),
            };
            let mut message = auth_data.clone();
            message.extend_from_slice(&client_data_hash);
            let signature: Signature = key.sign(&message);
            assertions.push(Assertion {
                id: cred.id,
                auth_data,
                signature: signature.to_der().as_bytes().to_vec(),
                user_handle: cred.user_handle,
                user_name: cred.user_name,
                user_display_name: cred.user_display_name,
                discoverable: cred.discoverable,
            });
        }
        tracing::info!(rp = %rp_id, count = assertions.len(), presence, "passkey assertion");
        let total = assertions.len();
        let first = assertions.remove(0);
        self.pending.extend(assertions);
        ok(assertion_cbor(&first, (total > 1).then_some(total as u64)))
    }

    fn get_next(&mut self) -> Vec<u8> {
        match self.pending.pop_front() {
            Some(assertion) => ok(assertion_cbor(&assertion, None)),
            None => err(CTAP2_ERR_NOT_ALLOWED),
        }
    }

    fn reset(&mut self, pulse: &mut dyn FnMut() -> bool) -> Vec<u8> {
        if let Some(denied) = self.confirm(pulse) {
            return denied;
        }
        if let Err(store_err) = self.store.wipe() {
            tracing::error!(error = %store_err, "credential wipe");
            return err(CTAP2_ERR_PROCESSING);
        }
        tracing::info!("passkey store wiped");
        vec![CTAP2_OK]
    }

    fn confirm(&mut self, pulse: &mut dyn FnMut() -> bool) -> Option<Vec<u8>> {
        match self.gate.confirm(pulse) {
            Ok(()) => None,
            Err(GateDeny::Cancelled) => Some(err(CTAP2_ERR_KEEPALIVE_CANCEL)),
            Err(GateDeny::Denied(why)) => {
                tracing::info!(reason = %why, "passkey ceremony denied");
                Some(err(CTAP2_ERR_OPERATION_DENIED))
            }
            Err(GateDeny::Unavailable(why)) => {
                tracing::warn!(reason = %why, "passkey ceremony unavailable");
                Some(err(CTAP2_ERR_OPERATION_DENIED))
            }
        }
    }

    fn excluded(&self, exclude: &[Descriptor]) -> Result<bool, StoreError> {
        if exclude.is_empty() {
            return Ok(false);
        }
        let creds = self.store.list()?;
        Ok(creds
            .iter()
            .any(|cred| exclude.iter().any(|item| item.id == cred.id)))
    }

    fn select_for(
        &self,
        rp_id: &str,
        allow: Option<&[Descriptor]>,
    ) -> Result<Vec<Credential>, StoreError> {
        let creds = self.store.list()?;
        Ok(match allow {
            None => creds
                .into_iter()
                .filter(|cred| cred.rp_id == rp_id && cred.discoverable)
                .collect(),
            Some([]) => Vec::new(),
            Some(list) => creds
                .into_iter()
                .filter(|cred| cred.rp_id == rp_id && list.iter().any(|item| item.id == cred.id))
                .collect(),
        })
    }
}

#[allow(deprecated)]
fn scalar_bytes(key: &SigningKey) -> Vec<u8> {
    key.to_bytes().as_slice().to_vec()
}

fn signing_key(bytes: &[u8]) -> Result<SigningKey, p256::ecdsa::Error> {
    // from_slice zero-pads inputs shorter than 32 bytes.
    if bytes.len() != 32 {
        return Err(p256::ecdsa::Error::new());
    }
    SigningKey::from_slice(bytes)
}

fn offers_es256(params: Option<&Value>) -> bool {
    let Some(Value::Array(items)) = params else {
        return false;
    };
    items.iter().any(|item| {
        let Some(map) = cbor::map_pairs(item) else {
            return false;
        };
        let alg = cbor::get_text(map, "alg").and_then(cbor::as_i128);
        let kind = cbor::get_text(map, "type").and_then(cbor::text_of);
        alg == Some(i128::from(ES256)) && (kind == Some("public-key") || kind.is_none())
    })
}

fn options_of(value: Option<&Value>) -> Result<Options, u8> {
    let Some(value) = value else {
        return Ok(Options {
            rk: None,
            up: None,
            uv: None,
        });
    };
    let Some(map) = cbor::map_pairs(value) else {
        return Err(CTAP2_ERR_INVALID_CBOR);
    };
    let flag = |name| -> Result<Option<bool>, u8> {
        match cbor::get_text(map, name) {
            None => Ok(None),
            Some(value) => cbor::bool_of(value)
                .map(Some)
                .ok_or(CTAP1_ERR_INVALID_PARAMETER),
        }
    };
    Ok(Options {
        rk: flag("rk")?,
        up: flag("up")?,
        uv: flag("uv")?,
    })
}

fn descriptors(value: Option<&Value>) -> Result<Option<Vec<Descriptor>>, u8> {
    let Some(value) = value else {
        return Ok(None);
    };
    let Value::Array(items) = value else {
        return Err(CTAP2_ERR_INVALID_CBOR);
    };
    if items.len() > MAX_LIST {
        return Err(CTAP2_ERR_LIMIT_EXCEEDED);
    }
    let mut out = Vec::new();
    for item in items {
        let Some(map) = cbor::map_pairs(item) else {
            return Err(CTAP2_ERR_INVALID_CBOR);
        };
        let kind = cbor::get_text(map, "type").and_then(cbor::text_of);
        if kind.is_some() && kind != Some("public-key") {
            continue;
        }
        let Some(id) = cbor::get_text(map, "id").and_then(cbor::bytes_of) else {
            return Err(CTAP2_ERR_MISSING_PARAMETER);
        };
        if id.len() > 128 {
            continue;
        }
        out.push(Descriptor { id: id.to_vec() });
    }
    Ok(Some(out))
}

fn parse_map(params: &[u8]) -> Result<Vec<(Value, Value)>, u8> {
    if params.is_empty() {
        return Err(CTAP2_ERR_MISSING_PARAMETER);
    }
    let value: Value = ciborium::from_reader(params).map_err(|_| CTAP2_ERR_INVALID_CBOR)?;
    match value {
        Value::Map(pairs) => Ok(pairs),
        _ => Err(CTAP2_ERR_INVALID_CBOR),
    }
}

fn authenticator_data(
    rp_id: &str,
    flags: u8,
    sign_count: u32,
    attested: Option<(&[u8], &[u8])>,
) -> Vec<u8> {
    let mut out = Sha256::digest(rp_id.as_bytes()).to_vec();
    out.push(flags);
    out.extend_from_slice(&sign_count.to_be_bytes());
    if let Some((id, cose)) = attested {
        out.extend_from_slice(&AAGUID);
        let len = u16::try_from(id.len()).expect("credential id fits in u16");
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(id);
        out.extend_from_slice(cose);
    }
    out
}

fn cose_key(key: &SigningKey) -> Vec<u8> {
    let point = key.verifying_key().to_encoded_point(false);
    Cbor::Map(vec![
        (Cbor::Uint(1), Cbor::Uint(2)),
        (Cbor::Uint(3), Cbor::Neg(ES256)),
        (Cbor::Neg(-1), Cbor::Uint(1)),
        (Cbor::Neg(-2), Cbor::bytes(point.x().expect("x"))),
        (Cbor::Neg(-3), Cbor::bytes(point.y().expect("y"))),
    ])
    .encode()
}

fn assertion_cbor(assertion: &Assertion, total: Option<u64>) -> Cbor {
    let mut fields = vec![
        (
            Cbor::Uint(0x01),
            Cbor::Map(vec![
                (Cbor::text("id"), Cbor::bytes(&assertion.id)),
                (Cbor::text("type"), Cbor::text("public-key")),
            ]),
        ),
        (Cbor::Uint(0x02), Cbor::bytes(&assertion.auth_data)),
        (Cbor::Uint(0x03), Cbor::bytes(&assertion.signature)),
    ];
    if assertion.discoverable {
        let mut user = vec![(Cbor::text("id"), Cbor::bytes(&assertion.user_handle))];
        if !assertion.user_name.is_empty() {
            user.push((Cbor::text("name"), Cbor::text(&assertion.user_name)));
        }
        if !assertion.user_display_name.is_empty() {
            user.push((
                Cbor::text("displayName"),
                Cbor::text(&assertion.user_display_name),
            ));
        }
        fields.push((Cbor::Uint(0x04), Cbor::Map(user)));
    }
    if let Some(total) = total {
        fields.push((Cbor::Uint(0x05), Cbor::Uint(total)));
    }
    Cbor::Map(fields)
}

fn ok(body: Cbor) -> Vec<u8> {
    let mut out = vec![CTAP2_OK];
    out.extend(body.encode());
    out
}

fn err(code: u8) -> Vec<u8> {
    vec![code]
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::ScriptedGate;
    use p256::ecdsa::signature::Verifier;
    use p256::ecdsa::VerifyingKey;

    fn gate_ok() -> ScriptedGate {
        let mut gate = ScriptedGate::default();
        gate.results.push_back(Ok(()));
        gate
    }

    fn authenticator(gate: ScriptedGate) -> Authenticator<ScriptedGate> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("credentials.json");
        // Leak the temp dir for the test process. The store owns the path.
        std::mem::forget(dir);
        let store = Store::open(path).unwrap();
        Authenticator::new(store, gate)
    }

    fn make_params(rp: &str, exclude: Option<Vec<u8>>, rk: bool) -> Vec<u8> {
        let mut map = vec![
            (Cbor::Uint(1), Cbor::bytes([0x11; 32])),
            (
                Cbor::Uint(2),
                Cbor::Map(vec![(Cbor::text("id"), Cbor::text(rp))]),
            ),
            (
                Cbor::Uint(3),
                Cbor::Map(vec![
                    (Cbor::text("id"), Cbor::bytes(b"user-1")),
                    (Cbor::text("name"), Cbor::text("ada")),
                    (Cbor::text("displayName"), Cbor::text("Ada Lovelace")),
                ]),
            ),
            (
                Cbor::Uint(4),
                Cbor::Array(vec![Cbor::Map(vec![
                    (Cbor::text("type"), Cbor::text("public-key")),
                    (Cbor::text("alg"), Cbor::Neg(-7)),
                ])]),
            ),
            (
                Cbor::Uint(7),
                Cbor::Map(vec![
                    (Cbor::text("rk"), Cbor::Bool(rk)),
                    (Cbor::text("uv"), Cbor::Bool(true)),
                ]),
            ),
        ];
        if let Some(id) = exclude {
            map.push((
                Cbor::Uint(5),
                Cbor::Array(vec![Cbor::Map(vec![
                    (Cbor::text("type"), Cbor::text("public-key")),
                    (Cbor::text("id"), Cbor::bytes(id)),
                ])]),
            ));
        }
        Cbor::Map(map).encode()
    }

    fn get_params(rp: &str, up: Option<bool>, allow: Option<Vec<u8>>) -> Vec<u8> {
        let mut options = Vec::new();
        if let Some(up) = up {
            options.push((Cbor::text("up"), Cbor::Bool(up)));
        }
        options.push((Cbor::text("uv"), Cbor::Bool(up.unwrap_or(true))));
        let mut map = vec![
            (Cbor::Uint(1), Cbor::text(rp)),
            (Cbor::Uint(2), Cbor::bytes([0x22; 32])),
            (Cbor::Uint(5), Cbor::Map(options)),
        ];
        if let Some(id) = allow {
            map.push((
                Cbor::Uint(3),
                Cbor::Array(vec![Cbor::Map(vec![
                    (Cbor::text("type"), Cbor::text("public-key")),
                    (Cbor::text("id"), Cbor::bytes(id)),
                ])]),
            ));
        }
        Cbor::Map(map).encode()
    }

    #[test]
    fn info_advertises_built_in_uv_and_resident_keys() {
        let mut auth = authenticator(ScriptedGate::default());
        let response = auth.handle(&[GET_INFO], &mut || false);
        assert_eq!(response[0], 0);
        let value: Value = ciborium::from_reader(&response[1..]).unwrap();
        let map = cbor::map_pairs(&value).unwrap();
        let options = cbor::map_pairs(cbor::get_int(map, 0x04).unwrap()).unwrap();
        assert_eq!(
            cbor::bool_of(cbor::get_text(options, "uv").unwrap()),
            Some(true)
        );
        assert_eq!(
            cbor::bool_of(cbor::get_text(options, "rk").unwrap()),
            Some(true)
        );
        assert!(cbor::get_int(map, 0x06).is_none());
    }

    #[test]
    fn make_and_get_round_trip_verifies() {
        let mut auth = authenticator(gate_ok());
        auth.gate_mut().results.push_back(Ok(()));
        let mut message = vec![MAKE_CREDENTIAL];
        message.extend(make_params("example.com", None, true));
        let created = auth.handle(&message, &mut || false);
        assert_eq!(created[0], 0, "make status");
        let created_v: Value = ciborium::from_reader(&created[1..]).unwrap();
        let created_map = cbor::map_pairs(&created_v).unwrap();
        assert_eq!(
            cbor::text_of(cbor::get_int(created_map, 1).unwrap()),
            Some("none")
        );
        let auth_data = cbor::bytes_of(cbor::get_int(created_map, 2).unwrap()).unwrap();
        assert_eq!(auth_data[32], FLAG_UP | FLAG_UV | FLAG_AT);
        let cred_len = u16::from_be_bytes(auth_data[53..55].try_into().unwrap()) as usize;
        let cred_id = auth_data[55..55 + cred_len].to_vec();
        let cose = &auth_data[55 + cred_len..];
        let public = verifying_key(cose);

        let mut message = vec![GET_ASSERTION];
        message.extend(get_params("example.com", None, None));
        let asserted = auth.handle(&message, &mut || false);
        assert_eq!(asserted[0], 0, "get status");
        let asserted_v: Value = ciborium::from_reader(&asserted[1..]).unwrap();
        let asserted_map = cbor::map_pairs(&asserted_v).unwrap();
        let assertion_auth = cbor::bytes_of(cbor::get_int(asserted_map, 2).unwrap()).unwrap();
        let signature = cbor::bytes_of(cbor::get_int(asserted_map, 3).unwrap()).unwrap();
        assert_eq!(assertion_auth[32], FLAG_UP | FLAG_UV);
        assert_eq!(&assertion_auth[33..37], &1u32.to_be_bytes());
        let mut signed = assertion_auth.to_vec();
        signed.extend_from_slice(&[0x22; 32]);
        let parsed = Signature::from_der(signature).unwrap();
        public.verify(&signed, &parsed).unwrap();

        let user = cbor::map_pairs(cbor::get_int(asserted_map, 4).unwrap()).unwrap();
        assert_eq!(
            cbor::text_of(cbor::get_text(user, "name").unwrap()),
            Some("ada")
        );
        let _ = cred_id;
    }

    #[test]
    fn silent_discovery_does_not_ask_for_a_face() {
        let mut auth = authenticator(gate_ok());
        let mut message = vec![MAKE_CREDENTIAL];
        message.extend(make_params("example.com", None, true));
        assert_eq!(auth.handle(&message, &mut || false)[0], 0);
        let calls_after_make = auth.gate_mut().calls;
        let mut message = vec![GET_ASSERTION];
        message.extend(get_params("example.com", Some(false), None));
        // uv follows up in the helper when up is Some(false): uv false.
        let response = auth.handle(&message, &mut || false);
        assert_eq!(response[0], 0);
        assert_eq!(auth.gate_mut().calls, calls_after_make);
        assert_eq!(auth.store().list().unwrap()[0].sign_count, 0);
        let value: Value = ciborium::from_reader(&response[1..]).unwrap();
        let map = cbor::map_pairs(&value).unwrap();
        let auth_data = cbor::bytes_of(cbor::get_int(map, 2).unwrap()).unwrap();
        assert_eq!(auth_data[32] & FLAG_UP, 0);
    }

    #[test]
    fn exclude_list_requires_a_face_and_then_refuses() {
        let mut auth = authenticator(gate_ok());
        auth.gate_mut().results.push_back(Ok(()));
        let mut message = vec![MAKE_CREDENTIAL];
        message.extend(make_params("example.com", None, true));
        let created = auth.handle(&message, &mut || false);
        let value: Value = ciborium::from_reader(&created[1..]).unwrap();
        let map = cbor::map_pairs(&value).unwrap();
        let auth_data = cbor::bytes_of(cbor::get_int(map, 2).unwrap()).unwrap();
        let cred_len = u16::from_be_bytes(auth_data[53..55].try_into().unwrap()) as usize;
        let cred_id = auth_data[55..55 + cred_len].to_vec();
        let mut message = vec![MAKE_CREDENTIAL];
        message.extend(make_params("example.com", Some(cred_id), true));
        let response = auth.handle(&message, &mut || false);
        assert_eq!(response, vec![CTAP2_ERR_CREDENTIAL_EXCLUDED]);
        assert_eq!(auth.gate_mut().calls, 2);
    }

    #[test]
    fn two_passkeys_offer_the_newest_and_the_count() {
        let mut auth = authenticator(gate_ok());
        auth.gate_mut().results.push_back(Ok(()));
        auth.gate_mut().results.push_back(Ok(()));
        for _ in 0..2 {
            let mut message = vec![MAKE_CREDENTIAL];
            message.extend(make_params("example.com", None, true));
            assert_eq!(auth.handle(&message, &mut || false)[0], 0);
        }
        let stored = auth.store().list().unwrap();
        let older = stored[0].id.clone();
        let newer = stored[1].id.clone();

        let mut message = vec![GET_ASSERTION];
        message.extend(get_params("example.com", None, None));
        let response = auth.handle(&message, &mut || false);
        assert_eq!(response[0], 0);
        let value: Value = ciborium::from_reader(&response[1..]).unwrap();
        let map = cbor::map_pairs(&value).unwrap();
        assert_eq!(credential_id(cbor::get_int(map, 1).unwrap()), newer);
        assert_eq!(cbor::as_i128(cbor::get_int(map, 5).unwrap()), Some(2));

        let next = auth.handle(&[GET_NEXT_ASSERTION], &mut || false);
        assert_eq!(next[0], 0);
        let next_value: Value = ciborium::from_reader(&next[1..]).unwrap();
        let next_map = cbor::map_pairs(&next_value).unwrap();
        assert_eq!(credential_id(cbor::get_int(next_map, 1).unwrap()), older);
        assert!(cbor::get_int(next_map, 5).is_none());
        assert_eq!(
            auth.handle(&[GET_NEXT_ASSERTION], &mut || false),
            vec![CTAP2_ERR_NOT_ALLOWED]
        );
    }

    #[test]
    fn a_denied_face_does_not_create_a_passkey() {
        let mut gate = ScriptedGate::default();
        gate.results
            .push_back(Err(GateDeny::Denied("not a live face".into())));
        let mut auth = authenticator(gate);
        let mut message = vec![MAKE_CREDENTIAL];
        message.extend(make_params("example.com", None, true));
        assert_eq!(
            auth.handle(&message, &mut || false),
            vec![CTAP2_ERR_OPERATION_DENIED]
        );
        assert!(auth.store().list().unwrap().is_empty());
    }

    fn credential_id(value: &Value) -> Vec<u8> {
        let map = cbor::map_pairs(value).unwrap();
        cbor::bytes_of(cbor::get_text(map, "id").unwrap())
            .unwrap()
            .to_vec()
    }

    fn verifying_key(cose: &[u8]) -> VerifyingKey {
        let value: Value = ciborium::from_reader(cose).unwrap();
        let map = cbor::map_pairs(&value).unwrap();
        let x = cbor::bytes_of(cbor::get_int(map, -2).unwrap()).unwrap();
        let y = cbor::bytes_of(cbor::get_int(map, -3).unwrap()).unwrap();
        let mut sec1 = vec![0x04];
        sec1.extend_from_slice(x);
        sec1.extend_from_slice(y);
        VerifyingKey::from_sec1_bytes(&sec1).unwrap()
    }
}
