//! The account Irlume should match. The daemon checks this name against the
//! socket peer, so it has to be the name of the uid running the bridge.

use std::ffi::CStr;
use std::io;
use std::mem::MaybeUninit;

#[repr(C)]
struct Passwd {
    pw_name: *mut LibcChar,
    pw_passwd: *mut LibcChar,
    pw_uid: u32,
    pw_gid: u32,
    pw_gecos: *mut LibcChar,
    pw_dir: *mut LibcChar,
    pw_shell: *mut LibcChar,
}

type LibcChar = i8;

extern "C" {
    fn getuid() -> u32;
    fn getpwuid_r(
        uid: u32,
        pwd: *mut Passwd,
        buf: *mut LibcChar,
        buflen: usize,
        result: *mut *mut Passwd,
    ) -> i32;
}

pub fn current_username() -> io::Result<String> {
    let uid = unsafe { getuid() };
    let mut cap = 16 * 1024;
    loop {
        let mut buf = vec![0u8; cap];
        let mut pwd = MaybeUninit::<Passwd>::zeroed();
        let mut result = std::ptr::null_mut();
        let rc = unsafe {
            getpwuid_r(
                uid,
                pwd.as_mut_ptr(),
                buf.as_mut_ptr() as *mut LibcChar,
                buf.len(),
                &mut result,
            )
        };
        if rc == 34 {
            cap = cap.saturating_mul(2);
            if cap > 1024 * 1024 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "passwd entry is too large",
                ));
            }
            continue;
        }
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
        if result.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("no passwd entry for uid {uid}"),
            ));
        }
        let pwd = unsafe { pwd.assume_init() };
        let name = unsafe { CStr::from_ptr(pwd.pw_name) };
        return name
            .to_str()
            .map(str::to_owned)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err));
    }
}
