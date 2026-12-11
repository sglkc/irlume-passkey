//! Client for the `irlumed` Unix socket.
//!
//! The bridge sends `Health` and `Authenticate` only. It never sends
//! `UnsealPassword`, so a face match cannot release the login secret.
//!
//! `service` is `login`, a greeter name. On an IR camera that is the secure
//! tier and the request is allowed. On an RGB-only camera Irlume refuses
//! greeter authentication and limits the face to the lock screen.

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{json, Value};

pub const DEFAULT_SOCKET: &str = "/run/irlume.sock";
/// Greeter class: IR secure tier accepts it, RGB convenience does not.
pub const PASSKEY_SERVICE: &str = "login";

const MAX_RESPONSE: usize = 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum IrlumeError {
    #[error("irlumed: {0}")]
    Io(#[from] io::Error),
    #[error("irlumed: {0}")]
    Protocol(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Health {
    pub tier: String,
    pub ir_dev: Option<String>,
    pub ir_pad: Option<String>,
    pub version: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Decision {
    pub granted: bool,
    pub live: bool,
    pub reason: String,
    pub refused_by_policy: bool,
    pub situation: String,
}

pub fn socket_path() -> PathBuf {
    std::env::var_os("IRLUME_SOCKET")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET))
}

pub fn transact(socket: &Path, request: &Value, timeout: Duration) -> Result<Value, IrlumeError> {
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    let mut line =
        serde_json::to_vec(request).map_err(|err| IrlumeError::Protocol(err.to_string()))?;
    line.push(b'\n');
    stream.write_all(&line)?;
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        if buf.len() >= MAX_RESPONSE {
            return Err(IrlumeError::Protocol("response exceeded 1 MiB".into()));
        }
        match stream.read(&mut byte)? {
            0 => {
                return Err(IrlumeError::Protocol(
                    "irlumed closed the socket before a full line".into(),
                ))
            }
            _ if byte[0] == b'\n' => break,
            _ => buf.push(byte[0]),
        }
    }
    serde_json::from_slice(&buf).map_err(|err| IrlumeError::Protocol(err.to_string()))
}

pub fn health(socket: &Path) -> Result<Health, IrlumeError> {
    let value = transact(socket, &json!({"Health": null}), Duration::from_secs(5))?;
    let body = value.get("Health").ok_or_else(|| {
        IrlumeError::Protocol(format!("expected Health, got {}", truncate(&value)))
    })?;
    Ok(Health {
        tier: body
            .get("tier")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        ir_dev: body
            .get("ir_dev")
            .and_then(Value::as_str)
            .filter(|dev| !dev.is_empty())
            .map(str::to_owned),
        ir_pad: match body.get("ir_pad") {
            None | Some(Value::Null) => None,
            Some(Value::String(state)) => Some(state.clone()),
            Some(other) => Some(other.to_string()),
        },
        version: body
            .get("version")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
    })
}

pub fn authenticate(socket: &Path, user: &str, service: &str) -> Result<Decision, IrlumeError> {
    let request = json!({
        "Authenticate": {
            "structured_errors": true,
            "user": user,
            "service": service,
        }
    });
    let value = transact(socket, &request, Duration::from_secs(30))?;
    if let Some(body) = value.get("AuthResult") {
        return Ok(Decision {
            granted: body
                .get("granted")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            live: body.get("live").and_then(Value::as_bool).unwrap_or(false),
            reason: body
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            refused_by_policy: body
                .get("refused_by_policy")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            situation: body
                .get("situation")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
        });
    }
    if let Some(message) = value.get("Error").and_then(Value::as_str) {
        return Ok(Decision {
            granted: false,
            live: false,
            reason: message.to_owned(),
            refused_by_policy: false,
            situation: String::new(),
        });
    }
    if let Some(body) = value.get("OperationError") {
        return Ok(Decision {
            granted: false,
            live: false,
            reason: body.to_string(),
            refused_by_policy: true,
            situation: String::new(),
        });
    }
    Err(IrlumeError::Protocol(format!(
        "expected AuthResult, got {}",
        truncate(&value)
    )))
}

fn truncate(value: &Value) -> String {
    let text = value.to_string();
    if text.len() > 180 {
        format!("{}…", &text[..180])
    } else {
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::thread;

    fn serve(lines: Vec<Vec<u8>>) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("irlume.sock");
        let listener = UnixListener::bind(&path).unwrap();
        thread::spawn(move || {
            for response in lines {
                let (mut stream, _) = listener.accept().unwrap();
                let mut got = Vec::new();
                let mut byte = [0u8; 1];
                loop {
                    stream.read_exact(&mut byte).unwrap();
                    if byte[0] == b'\n' {
                        break;
                    }
                    got.push(byte[0]);
                }
                let request: Value = serde_json::from_slice(&got).unwrap();
                assert!(
                    request.get("UnsealPassword").is_none(),
                    "bridge must not ask for the login secret"
                );
                stream.write_all(&response).unwrap();
            }
        });
        (dir, path)
    }

    #[test]
    fn health_and_authenticate_round_trip() {
        let (_dir, path) = serve(vec![
            b"{\"Health\":{\"tier\":\"secure\",\"ir_dev\":\"/dev/video2\",\"ir_pad\":\"loaded\",\"version\":\"0.17.0\"}}\n"
                .to_vec(),
            b"{\"AuthResult\":{\"granted\":true,\"score\":0.9,\"live\":true,\"reason\":\"matched\",\"refused_by_policy\":false,\"situation\":\"\"}}\n"
                .to_vec(),
        ]);
        // The accept thread needs the socket to exist, which bind already did.
        let health = health(&path).unwrap();
        assert_eq!(health.tier, "secure");
        assert_eq!(health.ir_pad.as_deref(), Some("loaded"));
        let decision = authenticate(&path, "ada", PASSKEY_SERVICE).unwrap();
        assert!(decision.granted && decision.live);
    }

    #[test]
    fn policy_refusal_is_not_a_grant() {
        let (_dir, path) = serve(vec![
            b"{\"AuthResult\":{\"granted\":false,\"score\":0.0,\"live\":false,\"reason\":\"convenience tier\",\"refused_by_policy\":true,\"situation\":\"\"}}\n"
                .to_vec(),
        ]);
        let decision = authenticate(&path, "ada", PASSKEY_SERVICE).unwrap();
        assert!(!decision.granted);
        assert!(decision.refused_by_policy);
    }
}
