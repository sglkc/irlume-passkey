use std::process::ExitCode;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "irlume_passkey=info".into()),
        )
        .init();
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("irlume-passkey: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), irlume_passkey::Error> {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        None | Some("run") => irlume_passkey::run(),
        Some("status") => print_status(),
        Some("list") => print_list(),
        Some("remove") => remove(&mut args),
        Some("help") | Some("-h") | Some("--help") => {
            print_help();
            Ok(())
        }
        Some(other) => Err(irlume_passkey::Error::Message(format!(
            "unknown command {other}. Try `irlume-passkey help`"
        ))),
    }
}

fn print_status() -> Result<(), irlume_passkey::Error> {
    let status = irlume_passkey::status()?;
    println!("user         {}", status.user);
    println!("service      {}", status.service);
    println!("socket       {}", status.socket.display());
    match &status.health {
        Ok(health) => println!(
            "irlume       tier={} ir={} pad={} version={}",
            health.tier,
            health.ir_dev.as_deref().unwrap_or("none"),
            health.ir_pad.as_deref().unwrap_or("unreported"),
            health.version
        ),
        Err(err) => println!("irlume       unavailable: {err}"),
    }
    match &status.uhid {
        Ok(()) => println!("uhid         writable"),
        Err(err) => println!("uhid         {err}"),
    }
    match &status.credentials {
        Ok(count) => println!("passkeys     {count} in {}", status.store_path.display()),
        Err(err) => println!("passkeys     {err}"),
    }
    Ok(())
}

fn print_list() -> Result<(), irlume_passkey::Error> {
    let creds = irlume_passkey::list_credentials()?;
    if creds.is_empty() {
        println!("no passkeys stored");
        return Ok(());
    }
    for cred in creds {
        let id = URL_SAFE_NO_PAD.encode(&cred.id);
        println!(
            "{}\t{}\t{}\tsign_count={}\t{}",
            cred.rp_id,
            if cred.user_name.is_empty() {
                &id
            } else {
                &cred.user_name
            },
            if cred.discoverable {
                "discoverable"
            } else {
                "server-side"
            },
            cred.sign_count,
            id
        );
    }
    Ok(())
}

fn remove(args: &mut impl Iterator<Item = String>) -> Result<(), irlume_passkey::Error> {
    let mut rp = None;
    let mut id = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--rp" => {
                rp = Some(args.next().ok_or_else(|| {
                    irlume_passkey::Error::Message(
                        "--rp needs a site, for example github.com".into(),
                    )
                })?);
            }
            "--id" => {
                id = Some(args.next().ok_or_else(|| {
                    irlume_passkey::Error::Message("--id needs the credential id from list".into())
                })?);
            }
            other => {
                return Err(irlume_passkey::Error::Message(format!(
                    "unknown option {other}"
                )))
            }
        }
    }
    match (rp, id) {
        (Some(rp), None) => {
            let removed = irlume_passkey::remove_rp(&rp)?;
            println!("removed {removed} passkey(s) for {rp}");
            Ok(())
        }
        (None, Some(id)) => {
            let bytes = URL_SAFE_NO_PAD.decode(id.as_bytes()).map_err(|err| {
                irlume_passkey::Error::Message(format!("credential id is not base64url: {err}"))
            })?;
            if irlume_passkey::remove_id(&bytes)? {
                println!("removed passkey");
            } else {
                println!("no passkey with that id");
            }
            Ok(())
        }
        _ => Err(irlume_passkey::Error::Message(
            "use `remove --rp example.com` or `remove --id <id>`".into(),
        )),
    }
}

fn print_help() {
    println!(
        "\
irlume-passkey — IR camera user verification for browser passkeys

  irlume-passkey run       present the virtual authenticator (default)
  irlume-passkey status    irlume tier, /dev/uhid access, stored passkeys
  irlume-passkey list      list stored passkeys
  irlume-passkey remove --rp <site>
  irlume-passkey remove --id <credential-id>

The browser shows this as a security key named \"Irlume IR Passkey\".
When it asks you to touch the key, look at the IR camera."
    );
}
