fn main() {
    let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    for name in ["memory.x", "qualified-layout.x", "split.x", "pmp-user.x"] {
        std::fs::copy(name, out.join(name)).unwrap();
        println!("cargo:rerun-if-changed={name}");
    }
    let app_bytes = if std::env::var_os("CARGO_FEATURE_CARD_MEDIA_LAYOUT").is_some() {
        112 * 1024
    } else {
        120 * 1024
    };
    println!("cargo:rustc-link-search={}", out.display());
    if std::env::var_os("CARGO_FEATURE_PMP_USER_IMAGE").is_some() {
        println!("cargo:rustc-link-arg-bin=ch32v305_pmp_user=-Tpmp-user.x");
        return;
    }
    println!("cargo:rustc-link-arg-bins=--defsym=__ch32v305_app_bytes={app_bytes}");
    if std::env::var_os("CARGO_FEATURE_USB_3AP_ES256").is_some() {
        println!("cargo:rustc-link-arg-bin=ch32v305_usb_3ap=-Tsplit.x");
        println!("cargo:rustc-link-arg-bin=ch32v305_usb_3ap=--defsym=__ch32v305_split=1");
        if std::env::var_os("CARGO_FEATURE_USB_3AP_PMP").is_some() {
            println!("cargo:rerun-if-env-changed=MANEKEY_CH32V305_USER_BIN");
            let user = std::env::var_os("MANEKEY_CH32V305_USER_BIN")
                .expect("build the PMP image with the two-stage port build script");
            println!(
                "cargo:rerun-if-changed={}",
                std::path::Path::new(&user).display()
            );
            std::fs::copy(user, out.join("pmp-user.bin")).unwrap();
            println!("cargo:rustc-link-arg-bin=ch32v305_usb_3ap=--defsym=__ch32v305_pmp=1");
        }
    } else {
        println!("cargo:rustc-link-arg-bins=-Tlink.x");
    }
    println!("cargo:rustc-link-arg-bins=-Tqualified-layout.x");
}
