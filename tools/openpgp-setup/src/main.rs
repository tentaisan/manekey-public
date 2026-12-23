// SPDX-License-Identifier: Apache-2.0

use std::error::Error;
use std::io::IsTerminal;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use rusb::{DeviceHandle, GlobalContext};
use zeroize::Zeroizing;

const USB_TIMEOUT: Duration = Duration::from_secs(5);
const STATUS: [&str; 6] = [
    "idle",
    "queued",
    "awaiting physical confirmation",
    "complete",
    "denied",
    "failed",
];

fn status(device: &DeviceHandle<GlobalContext>) -> Result<usize, Box<dyn Error>> {
    let mut response = [0; 2];
    let count = device.read_control(0xc0, 0x51, 2, 0, &mut response, USB_TIMEOUT)?;
    let state = usize::from(response[1]);
    if count != response.len() || response[0] != 1 || state >= STATUS.len() {
        return Err("invalid OpenPGP setup response".into());
    }
    Ok(state)
}

fn read_pin(label: &str, minimum: usize) -> Result<Zeroizing<String>, Box<dyn Error>> {
    let pin = Zeroizing::new(rpassword::prompt_password(format!("{label}: "))?);
    let confirmation = Zeroizing::new(rpassword::prompt_password(format!("Confirm {label}: "))?);
    if *pin != *confirmation {
        return Err(format!("{label} entries differ").into());
    }
    if !(minimum..=127).contains(&pin.len()) {
        return Err(format!("{label} must be {minimum} to 127 bytes").into());
    }
    Ok(pin)
}

fn initialize(device: &DeviceHandle<GlobalContext>) -> Result<(), Box<dyn Error>> {
    if !std::io::stdin().is_terminal() {
        return Err("PIN entry requires an interactive terminal".into());
    }
    if matches!(status(device)?, 1 | 2) {
        return Err("an OpenPGP setup request is already pending".into());
    }
    {
        let user_pin = read_pin("User PIN", 6)?;
        let admin_pin = read_pin("Admin PIN", 8)?;
        if *user_pin == *admin_pin {
            return Err("use different User and Admin PINs".into());
        }
        if matches!(status(device)?, 1 | 2) {
            return Err("an OpenPGP setup request is already pending".into());
        }

        // Both lengths are checked before encoding them as bytes.
        let mut payload = Zeroizing::new(Vec::with_capacity(2 + user_pin.len() + admin_pin.len()));
        payload.extend([user_pin.len() as u8, admin_pin.len() as u8]);
        payload.extend(user_pin.bytes());
        payload.extend(admin_pin.bytes());
        let sent = device.write_control(0x40, 0x50, 0x0201, 0, &payload, USB_TIMEOUT)?;
        if sent != payload.len() {
            return Err("short OpenPGP setup request".into());
        }
    }

    let deadline = Instant::now() + Duration::from_secs(70);
    let mut prompted = false;
    while Instant::now() < deadline {
        match status(device)? {
            1 => {}
            2 => {
                if !prompted {
                    println!("Confirm on the device when it signals a pending request.");
                    prompted = true;
                }
            }
            3 => {
                println!("OpenPGP PIN setup complete.");
                return Ok(());
            }
            state => return Err(format!("OpenPGP PIN setup ended: {}", STATUS[state]).into()),
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err("OpenPGP setup confirmation timed out".into())
}

fn run() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let initialize_requested = match args.as_slice() {
        [] => false,
        [flag] if flag == "--initialize" => true,
        [flag] if flag == "--help" || flag == "-h" => {
            println!("Usage: manekey-openpgp-setup [--initialize]");
            println!("Set PINs after physical confirmation with --initialize.");
            return Ok(());
        }
        _ => return Err("usage: manekey-openpgp-setup [--initialize]".into()),
    };

    let devices = rusb::devices()?;
    let mut matching = devices.iter().filter(|device| {
        device
            .device_descriptor()
            .is_ok_and(|d| d.vendor_id() == 0xcafe && d.product_id() == 0x4014)
    });
    let (Some(device), None) = (matching.next(), matching.next()) else {
        return Err("connect exactly one ManeKey Composite device (cafe:4014)".into());
    };
    let handle = device.open()?;
    if initialize_requested {
        initialize(&handle)
    } else {
        println!("OpenPGP setup request: {}", STATUS[status(&handle)?]);
        Ok(())
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
