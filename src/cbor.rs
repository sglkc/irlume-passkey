//! Canonical CBOR for the subset CTAP2 responses use.
//!
//! Map keys are ordered by the CTAP rule: shorter canonical encoding first,
//! then bytewise. Incoming messages are parsed with ciborium.

use ciborium::value::Value;

#[derive(Clone, Debug)]
pub enum Cbor {
    Uint(u64),
    /// Negative integer. `-7` is stored as `-7`, not as the CBOR argument.
    Neg(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Cbor>),
    Map(Vec<(Cbor, Cbor)>),
    Bool(bool),
}

impl Cbor {
    pub fn text(s: impl Into<String>) -> Self {
        Cbor::Text(s.into())
    }

    pub fn bytes(b: impl AsRef<[u8]>) -> Self {
        Cbor::Bytes(b.as_ref().to_vec())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write(&mut out);
        out
    }

    fn write(&self, out: &mut Vec<u8>) {
        match self {
            Cbor::Uint(n) => write_uint(0, *n, out),
            Cbor::Neg(n) => {
                let arg = (-1 - *n) as u64;
                write_uint(1, arg, out);
            }
            Cbor::Bytes(b) => {
                write_uint(2, b.len() as u64, out);
                out.extend_from_slice(b);
            }
            Cbor::Text(s) => {
                write_uint(3, s.len() as u64, out);
                out.extend_from_slice(s.as_bytes());
            }
            Cbor::Array(items) => {
                write_uint(4, items.len() as u64, out);
                for item in items {
                    item.write(out);
                }
            }
            Cbor::Map(entries) => {
                let mut keyed: Vec<(Vec<u8>, Vec<u8>)> = entries
                    .iter()
                    .map(|(k, v)| (k.encode(), v.encode()))
                    .collect();
                keyed.sort_by(|a, b| match a.0.len().cmp(&b.0.len()) {
                    std::cmp::Ordering::Equal => a.0.cmp(&b.0),
                    other => other,
                });
                write_uint(5, keyed.len() as u64, out);
                for (k, v) in keyed {
                    out.extend_from_slice(&k);
                    out.extend_from_slice(&v);
                }
            }
            Cbor::Bool(true) => out.push(0xf5),
            Cbor::Bool(false) => out.push(0xf4),
        }
    }
}

fn write_uint(major: u8, n: u64, out: &mut Vec<u8>) {
    let major = major << 5;
    if n < 24 {
        out.push(major | n as u8);
    } else if n <= u64::from(u8::MAX) {
        out.push(major | 24);
        out.push(n as u8);
    } else if n <= u64::from(u16::MAX) {
        out.push(major | 25);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else if n <= u64::from(u32::MAX) {
        out.push(major | 26);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    } else {
        out.push(major | 27);
        out.extend_from_slice(&n.to_be_bytes());
    }
}

pub fn as_i128(value: &Value) -> Option<i128> {
    match value {
        Value::Integer(n) => Some(i128::from(*n)),
        Value::Tag(_, inner) => as_i128(inner),
        _ => None,
    }
}

pub fn map_pairs(value: &Value) -> Option<&Vec<(Value, Value)>> {
    match value {
        Value::Map(pairs) => Some(pairs),
        _ => None,
    }
}

pub fn get_int(map: &[(Value, Value)], key: i128) -> Option<&Value> {
    map.iter()
        .find(|(k, _)| as_i128(k) == Some(key))
        .map(|(_, v)| v)
}

pub fn get_text<'a>(map: &'a [(Value, Value)], key: &str) -> Option<&'a Value> {
    map.iter()
        .find(|(k, _)| matches!(k, Value::Text(s) if s == key))
        .map(|(_, v)| v)
}

pub fn text_of(value: &Value) -> Option<&str> {
    match value {
        Value::Text(s) => Some(s),
        _ => None,
    }
}

pub fn bytes_of(value: &Value) -> Option<&[u8]> {
    match value {
        Value::Bytes(b) => Some(b),
        _ => None,
    }
}

pub fn bool_of(value: &Value) -> Option<bool> {
    match value {
        Value::Bool(b) => Some(*b),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_keys_follow_ctap_order() {
        let encoded = Cbor::Map(vec![
            (Cbor::Uint(3), Cbor::Bool(false)),
            (Cbor::Uint(1), Cbor::Bool(true)),
        ])
        .encode();
        assert_eq!(encoded, vec![0xa2, 0x01, 0xf5, 0x03, 0xf4]);
    }

    #[test]
    fn es256_cose_integers() {
        let encoded = Cbor::Map(vec![
            (Cbor::Neg(-1), Cbor::Uint(1)),
            (Cbor::Uint(1), Cbor::Uint(2)),
            (Cbor::Uint(3), Cbor::Neg(-7)),
        ])
        .encode();
        let decoded: Value = ciborium::from_reader(encoded.as_slice()).unwrap();
        let map = map_pairs(&decoded).unwrap();
        assert_eq!(as_i128(get_int(map, 1).unwrap()), Some(2));
        assert_eq!(as_i128(get_int(map, 3).unwrap()), Some(-7));
        assert_eq!(as_i128(get_int(map, -1).unwrap()), Some(1));
    }
}
