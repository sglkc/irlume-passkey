//! Virtual USB HID FIDO authenticator on `/dev/uhid`.
//!
//! Browsers already speak CTAP to any hidraw device whose report descriptor
//! uses the FIDO usage page. Closing the file removes the device.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::io::AsRawFd;
use std::time::Duration;

#[allow(dead_code)]
mod layout {
    include!(concat!(env!("OUT_DIR"), "/uhid_layout.rs"));
}
use layout::*;

const FIDO_DESCRIPTOR: &[u8] = &[
    0x06, 0xd0, 0xf1, 0x09, 0x01, 0xa1, 0x01, 0x09, 0x20, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08,
    0x95, 0x40, 0x81, 0x02, 0x09, 0x21, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x40, 0x91,
    0x02, 0xc0,
];

#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

const POLLIN: i16 = 0x001;

extern "C" {
    fn poll(fds: *mut PollFd, nfds: usize, timeout: i32) -> i32;
}

fn open_uhid() -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/uhid")
        .map_err(|err| io::Error::new(err.kind(), explain_open_error(&err)))
}

fn explain_open_error(err: &io::Error) -> String {
    let module_loaded = std::path::Path::new("/sys/module/uhid").is_dir();
    if err.raw_os_error() == Some(13) && !module_loaded {
        format!(
            "{err}. The uhid module is not loaded, so /dev/uhid is a root-only placeholder and udev has no device to grant. Install packaging/70-irlume-passkey.rules and packaging/irlume-passkey.conf, then run `sudo modprobe uhid`"
        )
    } else if err.raw_os_error() == Some(13) {
        format!(
            "{err}. This seat cannot open /dev/uhid. Install packaging/70-irlume-passkey.rules, reload udev, and log in again"
        )
    } else if !module_loaded {
        format!("{err}. Load the uhid kernel module with `sudo modprobe uhid`")
    } else {
        err.to_string()
    }
}

pub struct Device {
    file: File,
}

pub enum HostEvent {
    Output(Vec<u8>),
    Opened,
    Closed,
}

impl Device {
    pub fn create() -> io::Result<Self> {
        let file = open_uhid()?;
        let mut device = Self { file };
        device.write_event(&create_event())?;
        Ok(device)
    }

    pub fn probe_access() -> Result<(), String> {
        open_uhid().map(|_| ()).map_err(|err| err.to_string())
    }

    pub fn read_host(&mut self) -> io::Result<HostEvent> {
        loop {
            if let Some(event) = self.read_one()? {
                return Ok(event);
            }
        }
    }

    pub fn poll_host(&mut self, timeout: Duration) -> io::Result<Option<HostEvent>> {
        if !self.wait(timeout)? {
            return Ok(None);
        }
        self.read_one()
    }

    pub fn write_report(&mut self, report: &[u8]) -> io::Result<()> {
        if report.len() > 64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "HID report is longer than 64 bytes",
            ));
        }
        let mut event = vec![0u8; UHID_EVENT_SIZE];
        put_u32(&mut event, 0, UHID_INPUT2 as u32);
        put_u16(&mut event, OFF_INPUT_SIZE, report.len() as u16);
        event[OFF_INPUT_DATA..OFF_INPUT_DATA + report.len()].copy_from_slice(report);
        self.write_event(&event)
    }

    fn read_one(&mut self) -> io::Result<Option<HostEvent>> {
        let mut buf = vec![0u8; UHID_EVENT_SIZE];
        let n = self.file.read(&mut buf)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "uhid closed"));
        }
        if n < 4 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "short uhid event",
            ));
        }
        let kind = u32::from_le_bytes(buf[0..4].try_into().expect("4 bytes"));
        if kind == UHID_OUTPUT as u32 {
            if n < OFF_OUTPUT_SIZE + 2 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "short uhid output event",
                ));
            }
            let size = u16::from_le_bytes(
                buf[OFF_OUTPUT_SIZE..OFF_OUTPUT_SIZE + 2]
                    .try_into()
                    .expect("2 bytes"),
            ) as usize;
            let available = (n - OFF_OUTPUT_DATA).min(UHID_DATA_MAX);
            let size = size.min(available);
            return Ok(Some(HostEvent::Output(normalize_report(
                &buf[OFF_OUTPUT_DATA..OFF_OUTPUT_DATA + size],
            ))));
        }
        if kind == UHID_GET_REPORT as u32 && n >= OFF_GET_ID + 4 {
            let id = u32::from_le_bytes(buf[OFF_GET_ID..OFF_GET_ID + 4].try_into().expect("4"));
            self.reply_get(id)?;
            return Ok(None);
        }
        if kind == UHID_SET_REPORT as u32 && n >= OFF_SET_ID + 4 {
            let id = u32::from_le_bytes(buf[OFF_SET_ID..OFF_SET_ID + 4].try_into().expect("4"));
            self.reply_set(id)?;
            return Ok(None);
        }
        if kind == UHID_OPEN as u32 {
            return Ok(Some(HostEvent::Opened));
        }
        if kind == UHID_CLOSE as u32 {
            return Ok(Some(HostEvent::Closed));
        }
        Ok(None)
    }

    fn reply_get(&mut self, id: u32) -> io::Result<()> {
        let mut event = vec![0u8; UHID_EVENT_SIZE];
        put_u32(&mut event, 0, UHID_GET_REPORT_REPLY as u32);
        put_u32(&mut event, OFF_GET_REPLY_ID, id);
        put_u16(&mut event, OFF_GET_REPLY_ERR, 5);
        self.write_event(&event)
    }

    fn reply_set(&mut self, id: u32) -> io::Result<()> {
        let mut event = vec![0u8; UHID_EVENT_SIZE];
        put_u32(&mut event, 0, UHID_SET_REPORT_REPLY as u32);
        put_u32(&mut event, OFF_SET_REPLY_ID, id);
        put_u16(&mut event, OFF_SET_REPLY_ERR, 5);
        self.write_event(&event)
    }

    fn wait(&mut self, timeout: Duration) -> io::Result<bool> {
        let mut pfd = PollFd {
            fd: self.file.as_raw_fd(),
            events: POLLIN,
            revents: 0,
        };
        let millis = i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX);
        let rc = unsafe { poll(&mut pfd, 1, millis) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(rc > 0)
    }

    fn write_event(&mut self, event: &[u8]) -> io::Result<()> {
        self.file.write_all(event)?;
        Ok(())
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        let mut event = vec![0u8; 4];
        put_u32(&mut event, 0, UHID_DESTROY as u32);
        let _ = self.file.write_all(&event);
    }
}

fn create_event() -> Vec<u8> {
    let mut event = vec![0u8; UHID_EVENT_SIZE];
    put_u32(&mut event, 0, UHID_CREATE2 as u32);
    write_cstr(&mut event[OFF_NAME..OFF_NAME + 128], b"Irlume IR Passkey");
    write_cstr(&mut event[OFF_PHYS..OFF_PHYS + 64], b"irlume-passkey");
    if let Ok(id) = fs::read_to_string("/etc/machine-id") {
        write_cstr(&mut event[OFF_UNIQ..OFF_UNIQ + 64], id.trim().as_bytes());
    }
    put_u16(&mut event, OFF_RD_SIZE, FIDO_DESCRIPTOR.len() as u16);
    put_u16(&mut event, OFF_BUS, BUS_USB as u16);
    put_u32(&mut event, OFF_VENDOR, 0x1209);
    put_u32(&mut event, OFF_PRODUCT, 0xb01a);
    put_u32(&mut event, OFF_VERSION, 1);
    event[OFF_RD_DATA..OFF_RD_DATA + FIDO_DESCRIPTOR.len()].copy_from_slice(FIDO_DESCRIPTOR);
    event
}

fn normalize_report(bytes: &[u8]) -> Vec<u8> {
    if bytes.len() == 65 && bytes[0] == 0 {
        bytes[1..].to_vec()
    } else if bytes.len() > 64 {
        bytes[..64].to_vec()
    } else {
        bytes.to_vec()
    }
}

fn write_cstr(dest: &mut [u8], text: &[u8]) {
    let n = text.len().min(dest.len().saturating_sub(1));
    dest[..n].copy_from_slice(&text[..n]);
}

fn put_u16(buf: &mut [u8], offset: usize, value: u16) {
    buf[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(buf: &mut [u8], offset: usize, value: u32) {
    buf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_accepts_the_virtual_key() {
        if std::env::var_os("IRLUME_PASSKEY_UHID_TEST").is_none() {
            return;
        }
        let dev = Device::create().expect("uhid create");
        let mut found = false;
        for _ in 0..50 {
            if let Ok(entries) = fs::read_dir("/sys/class/hidraw") {
                for entry in entries.flatten() {
                    let uevent = entry.path().join("device/uevent");
                    if fs::read_to_string(uevent)
                        .unwrap_or_default()
                        .contains("Irlume IR Passkey")
                    {
                        found = true;
                        break;
                    }
                }
            }
            if found {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        drop(dev);
        assert!(
            found,
            "kernel did not publish the virtual FIDO hidraw device"
        );
    }
}
