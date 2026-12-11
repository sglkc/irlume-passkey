//! User verification. A passkey ceremony calls [`UserGate::confirm`] once,
//! and the production gate asks `irlumed` for a live IR match.

use std::path::PathBuf;
use std::sync::mpsc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::irlume::{self, Decision, IrlumeError};

#[derive(Debug)]
pub enum GateDeny {
    Cancelled,
    Denied(String),
    Unavailable(String),
}

pub trait UserGate {
    /// Block until the person at the IR camera is accepted.
    ///
    /// `pulse` runs about every 200 ms. It sends the CTAP keepalive and
    /// returns true when the browser cancelled the ceremony.
    fn confirm(&mut self, pulse: &mut dyn FnMut() -> bool) -> Result<(), GateDeny>;
}

/// Test double. Each `confirm` pops one scripted result.
#[derive(Debug, Default)]
pub struct ScriptedGate {
    pub results: std::collections::VecDeque<Result<(), GateDeny>>,
    pub calls: usize,
}

impl UserGate for ScriptedGate {
    fn confirm(&mut self, pulse: &mut dyn FnMut() -> bool) -> Result<(), GateDeny> {
        self.calls += 1;
        if pulse() {
            return Err(GateDeny::Cancelled);
        }
        self.results
            .pop_front()
            .unwrap_or_else(|| Err(GateDeny::Denied("no scripted face result".into())))
    }
}

pub struct IrlumeGate {
    socket: PathBuf,
    user: String,
    service: String,
    worker: Option<JoinHandle<()>>,
}

impl IrlumeGate {
    pub fn new(socket: PathBuf, user: String, service: String) -> Self {
        Self {
            socket,
            user,
            service,
            worker: None,
        }
    }

    fn wait_idle(&mut self, pulse: &mut dyn FnMut() -> bool) -> Result<(), GateDeny> {
        loop {
            let finished = self
                .worker
                .as_ref()
                .map(|handle| handle.is_finished())
                .unwrap_or(true);
            if finished {
                if let Some(handle) = self.worker.take() {
                    let _ = handle.join();
                }
                return Ok(());
            }
            if pulse() {
                return Err(GateDeny::Cancelled);
            }
            thread::sleep(Duration::from_millis(50));
        }
    }
}

impl UserGate for IrlumeGate {
    fn confirm(&mut self, pulse: &mut dyn FnMut() -> bool) -> Result<(), GateDeny> {
        self.wait_idle(pulse)?;
        let health =
            irlume::health(&self.socket).map_err(|err| GateDeny::Unavailable(err.to_string()))?;
        if health.tier != "secure" {
            return Err(GateDeny::Unavailable(format!(
                "irlume tier is '{}'; an IR camera secure tier is required",
                if health.tier.is_empty() {
                    "unknown"
                } else {
                    health.tier.as_str()
                }
            )));
        }
        if health.ir_dev.is_none() {
            return Err(GateDeny::Unavailable(
                "irlume did not report an IR camera".into(),
            ));
        }
        if let Some(pad) = &health.ir_pad {
            if pad != "loaded" {
                return Err(GateDeny::Unavailable(format!(
                    "IR presentation-attack detection is {pad}"
                )));
            }
        }

        let (tx, rx) = mpsc::channel();
        let socket = self.socket.clone();
        let user = self.user.clone();
        let service = self.service.clone();
        self.worker = Some(thread::spawn(move || {
            let result = irlume::authenticate(&socket, &user, &service);
            let _ = tx.send(result);
        }));
        notify(
            "Look at the camera",
            "The browser says to touch a key. Look at the camera above the screen until this closes.",
        );
        loop {
            if pulse() {
                return Err(GateDeny::Cancelled);
            }
            match rx.recv_timeout(Duration::from_millis(200)) {
                Ok(result) => return map_decision(result),
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(GateDeny::Unavailable(
                        "face check ended without a result".into(),
                    ));
                }
            }
        }
    }
}

fn map_decision(result: Result<Decision, IrlumeError>) -> Result<(), GateDeny> {
    let decision = result.map_err(|err| GateDeny::Unavailable(err.to_string()))?;
    if decision.granted && decision.live && !decision.refused_by_policy {
        tracing::info!("face verification granted");
        return Ok(());
    }
    let why = if !decision.reason.is_empty() {
        decision.reason.clone()
    } else if !decision.situation.is_empty() {
        decision.situation.clone()
    } else {
        "face did not match".to_owned()
    };
    if decision.refused_by_policy {
        tracing::info!(situation = %decision.situation, reason = %why, "face verification refused by policy");
        notify("Passkey face check refused", &why);
        Err(GateDeny::Unavailable(why))
    } else {
        tracing::info!(situation = %decision.situation, reason = %why, "face verification denied");
        notify("Passkey face check refused", &why);
        Err(GateDeny::Denied(why))
    }
}

fn notify(title: &str, body: &str) {
    let _ = std::process::Command::new("notify-send")
        .args(["-a", "Irlume Passkey", "-t", "20000", title, body])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::sync::{Arc, Mutex};

    #[test]
    fn convenience_tier_never_opens_the_camera() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("irlume.sock");
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_thread = Arc::clone(&seen);
        let listener = UnixListener::bind(&path).unwrap();
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut got = Vec::new();
            let mut byte = [0u8; 1];
            loop {
                use std::io::Read;
                stream.read_exact(&mut byte).unwrap();
                if byte[0] == b'\n' {
                    break;
                }
                got.push(byte[0]);
            }
            let request: serde_json::Value = serde_json::from_slice(&got).unwrap();
            seen_thread.lock().unwrap().push(request.to_string());
            use std::io::Write;
            stream
                .write_all(br#"{"Health":{"tier":"convenience","ir_dev":null,"ir_pad":"missing","version":"0.17.0"}}"#)
                .unwrap();
            stream.write_all(b"\n").unwrap();
        });
        let mut gate = IrlumeGate::new(path, "ada".into(), "login".into());
        let err = gate.confirm(&mut || false).unwrap_err();
        assert!(matches!(err, GateDeny::Unavailable(ref why) if why.contains("convenience")));
        let requests = seen.lock().unwrap().clone();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].contains("Health"));
        assert!(!requests[0].contains("Authenticate"));
    }
}
