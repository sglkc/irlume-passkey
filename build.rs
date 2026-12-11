use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=/usr/include/linux/uhid.h");

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let c_path = out_dir.join("uhid_layout.c");
    let bin_path = out_dir.join("uhid_layout");
    let rs_path = out_dir.join("uhid_layout.rs");

    fs::write(&c_path, C_SOURCE).expect("write uhid layout probe");
    let compile = Command::new("gcc")
        .args(["-O2", "-o"])
        .arg(&bin_path)
        .arg(&c_path)
        .output()
        .expect("run gcc for the uhid layout probe");
    if !compile.status.success() {
        panic!(
            "gcc failed to compile the uhid layout probe:\n{}",
            String::from_utf8_lossy(&compile.stderr)
        );
    }
    let printed = Command::new(&bin_path)
        .output()
        .expect("run uhid layout probe");
    if !printed.status.success() {
        panic!(
            "uhid layout probe failed:\n{}",
            String::from_utf8_lossy(&printed.stderr)
        );
    }
    fs::write(&rs_path, &printed.stdout).expect("write uhid_layout.rs");
}

const C_SOURCE: &str = r#"
#include <linux/uhid.h>
#include <linux/hid.h>
#include <linux/input.h>
#include <stddef.h>
#include <stdio.h>

#define P(name, expr) printf("pub const " name ": usize = %zu;\n", (size_t)(expr))

int main(void) {
    P("UHID_EVENT_SIZE", sizeof(struct uhid_event));
    P("UHID_CREATE2", UHID_CREATE2);
    P("UHID_DESTROY", UHID_DESTROY);
    P("UHID_START", UHID_START);
    P("UHID_STOP", UHID_STOP);
    P("UHID_OPEN", UHID_OPEN);
    P("UHID_CLOSE", UHID_CLOSE);
    P("UHID_OUTPUT", UHID_OUTPUT);
    P("UHID_GET_REPORT", UHID_GET_REPORT);
    P("UHID_GET_REPORT_REPLY", UHID_GET_REPORT_REPLY);
    P("UHID_INPUT2", UHID_INPUT2);
    P("UHID_SET_REPORT", UHID_SET_REPORT);
    P("UHID_SET_REPORT_REPLY", UHID_SET_REPORT_REPLY);
    P("BUS_USB", BUS_USB);
    P("UHID_DATA_MAX", UHID_DATA_MAX);
    P("HID_MAX_DESCRIPTOR_SIZE", HID_MAX_DESCRIPTOR_SIZE);
    P("OFF_NAME", offsetof(struct uhid_event, u.create2.name));
    P("OFF_PHYS", offsetof(struct uhid_event, u.create2.phys));
    P("OFF_UNIQ", offsetof(struct uhid_event, u.create2.uniq));
    P("OFF_RD_SIZE", offsetof(struct uhid_event, u.create2.rd_size));
    P("OFF_BUS", offsetof(struct uhid_event, u.create2.bus));
    P("OFF_VENDOR", offsetof(struct uhid_event, u.create2.vendor));
    P("OFF_PRODUCT", offsetof(struct uhid_event, u.create2.product));
    P("OFF_VERSION", offsetof(struct uhid_event, u.create2.version));
    P("OFF_COUNTRY", offsetof(struct uhid_event, u.create2.country));
    P("OFF_RD_DATA", offsetof(struct uhid_event, u.create2.rd_data));
    P("OFF_INPUT_SIZE", offsetof(struct uhid_event, u.input2.size));
    P("OFF_INPUT_DATA", offsetof(struct uhid_event, u.input2.data));
    P("OFF_OUTPUT_DATA", offsetof(struct uhid_event, u.output.data));
    P("OFF_OUTPUT_SIZE", offsetof(struct uhid_event, u.output.size));
    P("OFF_OUTPUT_RTYPE", offsetof(struct uhid_event, u.output.rtype));
    P("OFF_GET_ID", offsetof(struct uhid_event, u.get_report.id));
    P("OFF_GET_REPLY_ID", offsetof(struct uhid_event, u.get_report_reply.id));
    P("OFF_GET_REPLY_ERR", offsetof(struct uhid_event, u.get_report_reply.err));
    P("OFF_GET_REPLY_SIZE", offsetof(struct uhid_event, u.get_report_reply.size));
    P("OFF_SET_ID", offsetof(struct uhid_event, u.set_report.id));
    P("OFF_SET_REPLY_ID", offsetof(struct uhid_event, u.set_report_reply.id));
    P("OFF_SET_REPLY_ERR", offsetof(struct uhid_event, u.set_report_reply.err));
    P("UHID_OUTPUT_REPORT", UHID_OUTPUT_REPORT);
    return 0;
}
"#;
