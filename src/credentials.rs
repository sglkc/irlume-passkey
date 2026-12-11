//! Discoverable passkeys on disk.
//!
//! The private key is a P-256 scalar. File mode is `0600` and the directory
//! mode is `0700`. Holding the file is enough to sign: the bridge refuses to
//! sign unless Irlume grants a live match, and that check is not enforced by
//! the file itself.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use p256::ecdsa::SigningKey;
use serde::{Deserialize, Serialize};

const VERSION: u32 = 1;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("credential store: {0}")]
    Io(#[from] io::Error),
    #[error("credential store: {0}")]
    Format(String),
    #[error("credential private key is unusable")]
    Key,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct FileBody {
    version: u32,
    credentials: Vec<Record>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Record {
    id_b64: String,
    rp_id: String,
    user_handle_b64: String,
    user_name: String,
    user_display_name: String,
    private_key_b64: String,
    sign_count: u32,
    discoverable: bool,
    created_unix: u64,
}

#[derive(Clone, Debug)]
pub struct Credential {
    pub id: Vec<u8>,
    pub rp_id: String,
    pub user_handle: Vec<u8>,
    pub user_name: String,
    pub user_display_name: String,
    pub private_key: Vec<u8>,
    pub sign_count: u32,
    pub discoverable: bool,
    pub created_unix: u64,
}

pub struct Store {
    path: PathBuf,
}

impl Store {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let path = path.into();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
            }
        }
        let store = Self { path };
        store.with_body(|_| Ok(()))?;
        Ok(store)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn list(&self) -> Result<Vec<Credential>, StoreError> {
        let body = self.with_body(|body| Ok(body.clone()))?;
        body.credentials.into_iter().map(decode_record).collect()
    }

    pub fn insert(&self, credential: Credential) -> Result<(), StoreError> {
        let record = encode_record(&credential)?;
        self.with_body(|body| {
            body.credentials.push(record);
            Ok(())
        })
    }

    pub fn bump(&self, id: &[u8]) -> Result<u32, StoreError> {
        let wanted = URL_SAFE_NO_PAD.encode(id);
        self.with_body(|body| {
            let record = body
                .credentials
                .iter_mut()
                .find(|record| record.id_b64 == wanted)
                .ok_or_else(|| {
                    StoreError::Format("credential disappeared before the signature".into())
                })?;
            record.sign_count = record.sign_count.saturating_add(1);
            Ok(record.sign_count)
        })
    }

    pub fn remove_rp(&self, rp_id: &str) -> Result<usize, StoreError> {
        self.with_body(|body| {
            let before = body.credentials.len();
            body.credentials.retain(|record| record.rp_id != rp_id);
            Ok(before - body.credentials.len())
        })
    }

    pub fn remove_id(&self, id: &[u8]) -> Result<bool, StoreError> {
        let wanted = URL_SAFE_NO_PAD.encode(id);
        self.with_body(|body| {
            let before = body.credentials.len();
            body.credentials.retain(|record| record.id_b64 != wanted);
            Ok(body.credentials.len() != before)
        })
    }

    pub fn wipe(&self) -> Result<(), StoreError> {
        self.with_body(|body| {
            body.credentials.clear();
            Ok(())
        })
    }

    fn with_body<T>(
        &self,
        change: impl FnOnce(&mut FileBody) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let mut file = self.lock()?;
        let mut text = String::new();
        file.read_to_string(&mut text)?;
        let mut body = if text.trim().is_empty() {
            FileBody {
                version: VERSION,
                credentials: Vec::new(),
            }
        } else {
            serde_json::from_str(&text).map_err(|err| StoreError::Format(err.to_string()))?
        };
        if body.version != VERSION {
            return Err(StoreError::Format(format!(
                "unsupported store version {}",
                body.version
            )));
        }
        let result = change(&mut body)?;
        let encoded =
            serde_json::to_vec_pretty(&body).map_err(|err| StoreError::Format(err.to_string()))?;
        file.seek(SeekFrom::Start(0))?;
        file.set_len(0)?;
        file.write_all(&encoded)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        Ok(result)
    }

    fn lock(&self) -> Result<File, StoreError> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&self.path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            use std::os::unix::io::AsRawFd;
            fs::set_permissions(&self.path, fs::Permissions::from_mode(0o600))?;
            let rc = unsafe { libc_lock::flock(file.as_raw_fd(), libc_lock::LOCK_EX) };
            if rc != 0 {
                return Err(StoreError::Io(io::Error::last_os_error()));
            }
        }
        Ok(file)
    }
}

#[allow(deprecated)]
fn field_bytes(bytes: &[u8]) -> Result<&p256::FieldBytes, StoreError> {
    if bytes.len() != 32 {
        return Err(StoreError::Key);
    }
    Ok(p256::FieldBytes::from_slice(bytes))
}

fn encode_record(credential: &Credential) -> Result<Record, StoreError> {
    SigningKey::from_bytes(field_bytes(&credential.private_key)?).map_err(|_| StoreError::Key)?;
    Ok(Record {
        id_b64: URL_SAFE_NO_PAD.encode(&credential.id),
        rp_id: credential.rp_id.clone(),
        user_handle_b64: URL_SAFE_NO_PAD.encode(&credential.user_handle),
        user_name: credential.user_name.clone(),
        user_display_name: credential.user_display_name.clone(),
        private_key_b64: URL_SAFE_NO_PAD.encode(&credential.private_key),
        sign_count: credential.sign_count,
        discoverable: credential.discoverable,
        created_unix: credential.created_unix,
    })
}

fn decode_record(record: Record) -> Result<Credential, StoreError> {
    Ok(Credential {
        id: URL_SAFE_NO_PAD
            .decode(&record.id_b64)
            .map_err(|err| StoreError::Format(err.to_string()))?,
        rp_id: record.rp_id,
        user_handle: URL_SAFE_NO_PAD
            .decode(&record.user_handle_b64)
            .map_err(|err| StoreError::Format(err.to_string()))?,
        user_name: record.user_name,
        user_display_name: record.user_display_name,
        private_key: URL_SAFE_NO_PAD
            .decode(&record.private_key_b64)
            .map_err(|err| StoreError::Format(err.to_string()))?,
        sign_count: record.sign_count,
        discoverable: record.discoverable,
        created_unix: record.created_unix,
    })
}

#[cfg(unix)]
mod libc_lock {
    pub const LOCK_EX: i32 = 2;

    extern "C" {
        pub fn flock(fd: i32, op: i32) -> i32;
    }
}

pub fn random_bytes(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    getrandom::getrandom(&mut buf).expect("random bytes");
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_counter() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("credentials.json")).unwrap();
        let credential = Credential {
            id: b"cred-id-16bytes".to_vec(),
            rp_id: "example.com".into(),
            user_handle: b"user".to_vec(),
            user_name: "ada".into(),
            user_display_name: "Ada".into(),
            private_key: SigningKey::random(&mut rand_core::OsRng)
                .to_bytes()
                .to_vec(),
            sign_count: 0,
            discoverable: true,
            created_unix: 1,
        };
        store.insert(credential.clone()).unwrap();
        assert_eq!(store.bump(&credential.id).unwrap(), 1);
        let listed = store.list().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].sign_count, 1);
        assert_eq!(listed[0].rp_id, "example.com");
        assert!(store.remove_rp("example.com").unwrap() == 1);
        assert!(store.list().unwrap().is_empty());
    }
}
