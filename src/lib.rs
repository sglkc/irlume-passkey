//! Irlume IR camera authentication as a browser passkey.
//!
//! The process is a CTAP2 HID authenticator. Browsers speak to it as a USB
//! security key. Creating or using a passkey asks `irlumed` for a live IR
//! face match.

use std::collections::VecDeque;
use std::env;
use std::io;
use std::path::PathBuf;
use std::time::Duration;

pub mod cbor;
pub mod credentials;
pub mod ctap;
pub mod hid;
pub mod irlume;
pub mod uhid;
pub mod user;
pub mod verify;

use credentials::Credential;
use ctap::Authenticator;
use hid::Session;
use irlume::Health;
use uhid::{Device, HostEvent};
use verify::{IrlumeGate, UserGate};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Store(#[from] credentials::StoreError),
    #[error("{0}")]
    Message(String),
}

pub fn data_dir() -> PathBuf {
    if let Some(dir) = env::var_os("IRLUME_PASSKEY_DIR") {
        return PathBuf::from(dir);
    }
    let base = env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/share")))
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    base.join("irlume-passkey")
}

pub fn store_path() -> PathBuf {
    data_dir().join("credentials.json")
}

pub fn service_name() -> String {
    env::var("IRLUME_PASSKEY_SERVICE").unwrap_or_else(|_| irlume::PASSKEY_SERVICE.to_owned())
}

pub struct BridgeStatus {
    pub user: String,
    pub service: String,
    pub socket: PathBuf,
    pub health: Result<Health, String>,
    pub uhid: Result<(), String>,
    pub credentials: Result<usize, String>,
    pub store_path: PathBuf,
}

pub fn status() -> Result<BridgeStatus, Error> {
    let socket = irlume::socket_path();
    let health = irlume::health(&socket).map_err(|err| err.to_string());
    let credentials = credentials::Store::open(store_path())
        .and_then(|store| store.list())
        .map(|list| list.len())
        .map_err(|err| err.to_string());
    Ok(BridgeStatus {
        user: user::current_username()?,
        service: service_name(),
        socket,
        health,
        uhid: Device::probe_access(),
        credentials,
        store_path: store_path(),
    })
}

pub fn list_credentials() -> Result<Vec<Credential>, Error> {
    Ok(credentials::Store::open(store_path())?.list()?)
}

pub fn remove_rp(rp_id: &str) -> Result<usize, Error> {
    Ok(credentials::Store::open(store_path())?.remove_rp(rp_id)?)
}

pub fn remove_id(id: &[u8]) -> Result<bool, Error> {
    Ok(credentials::Store::open(store_path())?.remove_id(id)?)
}

pub fn run() -> Result<(), Error> {
    let user = user::current_username()?;
    let service = service_name();
    let socket = irlume::socket_path();
    match irlume::health(&socket) {
        Ok(health) => {
            tracing::info!(
                tier = %health.tier,
                ir = health.ir_dev.as_deref().unwrap_or("none"),
                version = %health.version,
                "irlumed"
            );
            if health.tier != "secure" {
                tracing::warn!(
                    "irlume is not on the IR secure tier; passkey ceremonies will be refused"
                );
            }
        }
        Err(err) => tracing::warn!(error = %err, "irlumed is not answering yet"),
    }
    let store = credentials::Store::open(store_path())?;
    tracing::info!(
        user = %user,
        service = %service,
        store = %store_path().display(),
        "irlume passkey bridge starting"
    );
    let gate = IrlumeGate::new(socket, user, service);
    let mut auth = Authenticator::new(store, gate);
    let mut device = Device::create()?;
    tracing::info!("virtual FIDO authenticator is waiting for a browser");
    run_loop(&mut device, &mut auth)?;
    Ok(())
}

fn run_loop<G: UserGate>(device: &mut Device, auth: &mut Authenticator<G>) -> io::Result<()> {
    let mut session = Session::new();
    let mut stash = VecDeque::new();
    loop {
        let event = if let Some(report) = stash.pop_front() {
            HostEvent::Output(report)
        } else {
            device.read_host()?
        };
        match event {
            HostEvent::Opened => tracing::debug!("browser opened the authenticator"),
            HostEvent::Closed => tracing::debug!("browser closed the authenticator"),
            HostEvent::Output(report) => dispatch(device, &mut session, auth, &report, &mut stash)?,
        }
    }
}

fn dispatch<G: UserGate>(
    device: &mut Device,
    session: &mut Session,
    auth: &mut Authenticator<G>,
    report: &[u8],
    stash: &mut VecDeque<Vec<u8>>,
) -> io::Result<()> {
    match session.ingest(report) {
        hid::Ingest::Ignore | hid::Ingest::Cancel { .. } => Ok(()),
        hid::Ingest::Reply(packets) => write_all(device, &packets),
        hid::Ingest::Cbor { cid, data } => {
            let body = auth.handle(&data, &mut || {
                let packet = hid::keepalive(cid, hid::KEEPALIVE_UP_NEEDED);
                let _ = device.write_report(&packet);
                cancelled(device, cid, stash)
            });
            write_all(device, &hid::packets(cid, hid::CMD_CBOR, &body))
        }
    }
}

fn cancelled(device: &mut Device, cid: u32, stash: &mut VecDeque<Vec<u8>>) -> bool {
    loop {
        match device.poll_host(Duration::ZERO) {
            Ok(Some(HostEvent::Output(report))) => {
                if hid::is_cancel(&report, cid) {
                    return true;
                }
                stash.push_back(report);
            }
            Ok(Some(HostEvent::Closed)) => return true,
            Ok(Some(HostEvent::Opened)) => {}
            Ok(None) => return false,
            Err(err) => {
                tracing::debug!(error = %err, "uhid poll during face check");
                return false;
            }
        }
    }
}

fn write_all(device: &mut Device, packets: &[[u8; hid::PACKET_LEN]]) -> io::Result<()> {
    for packet in packets {
        device.write_report(packet)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::ScriptedGate;

    #[test]
    fn hid_get_info_survives_packetization() {
        let dir = tempfile::tempdir().unwrap();
        let store = credentials::Store::open(dir.path().join("credentials.json")).unwrap();
        let mut auth = Authenticator::new(store, ScriptedGate::default());
        let mut session = Session::new();
        let init = hid::packets(hid::BROADCAST, hid::CMD_INIT, b"01234567");
        let reply = session.ingest(&init[0]);
        let hid::Ingest::Reply(packets) = reply else {
            panic!("init");
        };
        let (_, _, payload) = hid::reassemble(&packets);
        let channel = u32::from_be_bytes(payload[8..12].try_into().unwrap());
        let request = hid::packets(channel, hid::CMD_CBOR, &[0x04]);
        let hid::Ingest::Cbor { data, .. } = session.ingest(&request[0]) else {
            panic!("cbor");
        };
        let body = auth.handle(&data, &mut || false);
        assert_eq!(body[0], 0x00);
        let framed = hid::packets(channel, hid::CMD_CBOR, &body);
        let (_, cmd, payload) = hid::reassemble(&framed);
        assert_eq!(cmd, hid::CMD_CBOR);
        assert_eq!(payload[0], 0x00);
        let value: ciborium::value::Value = ciborium::from_reader(&payload[1..]).unwrap();
        assert!(cbor::map_pairs(&value).is_some());
    }
}
