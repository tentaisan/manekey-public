use std::{
    path::{Path, PathBuf},
    process::Command,
};

fn main() {
    println!("cargo:rerun-if-changed=memory.x");
    println!("cargo:rerun-if-changed=pmp-user.x");
    if std::env::var_os("CARGO_FEATURE_PMP_USER").is_some() {
        println!(
            "cargo:rustc-link-arg-bin=ch582m-pmp-user=-T{}/pmp-user.x",
            std::env::var("CARGO_MANIFEST_DIR").unwrap()
        );
        println!("cargo:rustc-link-arg-bin=ch582m-pmp-user=--nmagic");
        return;
    }
    println!("cargo:rerun-if-env-changed=MANEKEY_CH582_SDK_LIB");
    let lib = PathBuf::from(
        std::env::var_os("MANEKEY_CH582_SDK_LIB")
            .expect("set MANEKEY_CH582_SDK_LIB to the pinned libISP583.a"),
    )
    .canonicalize()
    .expect("read SDK library");
    assert_eq!(lib.file_name().unwrap(), "libISP583.a");
    println!("cargo:rerun-if-changed={}", lib.display());
    println!(
        "cargo:rustc-link-search=native={}",
        lib.parent().unwrap().display()
    );
    println!("cargo:rustc-link-lib=static=ISP583");
    let ble = std::env::var_os("CARGO_FEATURE_BLE").is_some();
    let pmp = std::env::var_os("CARGO_FEATURE_PMP").is_some();
    println!(
        "cargo:rustc-link-arg=--defsym=__app_limit={}",
        if ble { 0x59000 } else { 204 * 1024 }
    );
    if pmp {
        println!("cargo:rerun-if-env-changed=MANEKEY_CH582_PMP_USER_BIN");
        let user = PathBuf::from(
            std::env::var_os("MANEKEY_CH582_PMP_USER_BIN")
                .expect("build the CH582M user image first"),
        )
        .canonicalize()
        .expect("read the user image");
        assert!(std::fs::metadata(&user).unwrap().len() <= 16 * 1024);
        println!("cargo:rerun-if-changed={}", user.display());
        println!(
            "cargo:rustc-env=MANEKEY_CH582_PMP_USER_BIN={}",
            user.display()
        );
        println!("cargo:rustc-link-arg=--defsym=__pmp_layout=1");
    }
    if ble {
        build_ble();
    }
    println!(
        "cargo:rustc-link-arg=-T{}/memory.x",
        std::env::var("CARGO_MANIFEST_DIR").unwrap()
    );
    println!("cargo:rustc-link-arg=--nmagic");
}

fn build_ble() {
    println!("cargo:rerun-if-changed=src/ble_radio.c");
    for name in ["MANEKEY_CH582_BLE_SDK", "MANEKEY_CH582_BLE_CC"] {
        println!("cargo:rerun-if-env-changed={name}");
    }
    let sdk =
        PathBuf::from(std::env::var_os("MANEKEY_CH582_BLE_SDK").expect("supply WCH EVT/EXAM path"));
    let cc = std::env::var_os("MANEKEY_CH582_BLE_CC").expect("supply a RISC-V bare-metal GCC");
    let out = PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    let archive = sdk.join("BLE/LIB/LIBCH58xBLE.a");
    for (file, hash) in [
        (
            "BLE/LIB/LIBCH58xBLE.a",
            "13bd910bc647ce7ba2bc9a36de2fa5bed987ef83b9dacf5045f653bb062c67ce",
        ),
        (
            "BLE/LIB/CH58xBLE_LIB.h",
            "214079c8c143b9a3eaf32f796afa9a43f29779ed8f453dcc02eb7d9e643077b2",
        ),
        (
            "SRC/StdPeriphDriver/CH58x_clk.c",
            "db74b520d7f8c64d5ee20b4a33b7946da049cf14ca58a214a65884085252f332",
        ),
        (
            "SRC/StdPeriphDriver/CH58x_sys.c",
            "97b6f058daa31a5b274983ade5a5755168b0a1157f99db1ad90be52e6fdaa3ea",
        ),
    ] {
        let result = Command::new("sha256sum")
            .arg(sdk.join(file))
            .output()
            .expect("inspect WCH SDK");
        assert!(
            result.status.success() && result.stdout.starts_with(format!("{hash} ").as_bytes()),
            "unexpected WCH SDK file {file}"
        );
    }

    let radio = Path::new("src/ble_radio.c");
    let drivers = sdk.join("SRC/StdPeriphDriver");
    let clock = drivers.join("CH58x_clk.c");
    let system = drivers.join("CH58x_sys.c");
    for (source, object) in [
        (radio, "ble_radio.o"),
        (&clock, "ble_clock.o"),
        (&system, "ble_system.o"),
    ] {
        println!("cargo:rerun-if-changed={}", source.display());
        let mut command = Command::new(&cc);
        command.args([
            "-march=rv32imc_zicsr_zifencei",
            "-mabi=ilp32",
            "-Os",
            "-ffreestanding",
            "-fno-builtin",
            "-fdata-sections",
            "-ffunction-sections",
            "-MMD",
        ]);
        for headers in ["BLE/LIB", "SRC/StdPeriphDriver/inc", "SRC/RVMSIS"] {
            command.arg("-I").arg(sdk.join(headers));
        }
        if source == radio
            && (std::env::var_os("CARGO_FEATURE_TASK").is_some()
                || std::env::var_os("CARGO_FEATURE_PMP").is_some())
        {


            command.args([
                "-DMANEKEY_CH582_RADIO_HEAP_BYTES=4864",
                "-DMANEKEY_CH582_FIDO_FRAGMENT_BYTES=64",
            ]);
        }
        if source == radio && std::env::var_os("CARGO_FEATURE_PMP").is_some() {


            command.arg("-DMANEKEY_CH582_RADIO_TX_PER_EVENT=3");
        }
        let object = out.join(object);
        assert!(
            command
                .arg("-c")
                .arg(source)
                .arg("-o")
                .arg(&object)
                .status()
                .unwrap()
                .success(),
            "BLE C compilation failed"
        );
        for dependency in std::fs::read_to_string(object.with_extension("d"))
            .unwrap()
            .split_once(':')
            .unwrap()
            .1
            .split_whitespace()
            .filter(|item| *item != "\\")
        {
            println!("cargo:rerun-if-changed={dependency}");
        }
        println!("cargo:rustc-link-arg={}", object.display());
    }
    println!("cargo:rerun-if-changed={}", archive.display());



    let objcopy = Command::new(&cc)
        .arg("-print-prog-name=objcopy")
        .output()
        .expect("locate the compiler's objcopy");
    assert!(objcopy.status.success(), "RISC-V objcopy lookup failed");
    let objcopy = str::from_utf8(&objcopy.stdout).unwrap().trim();
    let rebound = out.join("libch58x_ble_wrapped.a");
    let status = Command::new(objcopy)
        .args([
            "--weaken-symbol=BB_IRQLibFunction",
            "--weaken-symbol=LLE_IRQLibFunction",
        ])
        .arg(archive)
        .arg(&rebound)
        .status()
        .expect("bind vendor interrupt entry symbols");
    assert!(status.success(), "BLE interrupt symbol rebinding failed");
    let ar = Command::new(&cc)
        .arg("-print-prog-name=ar")
        .output()
        .expect("locate the compiler's ar");
    assert!(ar.status.success(), "RISC-V ar lookup failed");
    let ar = str::from_utf8(&ar.stdout).unwrap().trim();



    let mut members = vec!["tmos.o", "memory.o", "ll_resolvinglist.o", "ll_whitelist.o"];
    if std::env::var_os("CARGO_FEATURE_PMP").is_some() {


        members.extend(["ll_hop.o", "ll_connect.o", "ip.o"]);
    } else if std::env::var_os("CARGO_FEATURE_TASK").is_some() {


        members.extend(["ll_hop.o", "ll_connect.o"]);
    }
    let status = Command::new(ar)
        .current_dir(&out)
        .arg("x")
        .arg(&rebound)
        .args(&members)
        .status()
        .expect("extract pinned TMOS members");
    assert!(status.success(), "BLE object extraction failed");
    for member in &members {
        let status = Command::new(objcopy)
            .current_dir(&out)
            .args([
                "--rename-section=.highcode=.text.ble_tmos",
                "--rename-section=.highcode_lp=.text.ble_sleep",
                member,
            ])
            .status()
            .expect("place the TMOS member in CodeFlash");
        assert!(status.success(), "BLE object section placement failed");
    }
    let status = Command::new(ar)
        .current_dir(&out)
        .arg("r")
        .arg(&rebound)
        .args(members)
        .status()
        .expect("replace the pinned TMOS members");
    assert!(status.success(), "BLE archive update failed");
    println!("cargo:rustc-link-arg={}", rebound.display());
}
