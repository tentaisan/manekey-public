fn main() {
    let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    if std::env::var_os("CARGO_FEATURE_PMP_USER").is_some() {
        let linker = "pmp-user.x";
        std::fs::copy(linker, out.join(linker)).unwrap();
        println!("cargo:rerun-if-changed={linker}");
        println!("cargo:rustc-link-search={}", out.display());
        println!("cargo:rustc-link-arg-bin=ch32x035_pmp_user=-T{linker}");
        return;
    }
    if std::env::var_os("CARGO_FEATURE_PMP_MONITOR").is_some() {
        let image = std::env::var_os("MANEKEY_X035_PMP_USER_BIN")
            .expect("build the PMP image with scripts/build_pmp.sh");
        let image = std::path::Path::new(&image);
        let size = std::fs::metadata(image).unwrap().len();
        assert!(
            (4..=4096).contains(&size),
            "PMP user image exceeds its RX region"
        );
        std::fs::copy(image, out.join("x035-pmp-user.bin")).unwrap();
        println!("cargo:rerun-if-changed={}", image.display());
        println!("cargo:rerun-if-env-changed=MANEKEY_X035_PMP_USER_BIN");
        println!("cargo:rustc-link-arg-bins=--defsym=__manekey_small_card_media=1");
        println!("cargo:rustc-link-arg-bins=--defsym=__manekey_pmp=1");
        if std::env::var_os("CARGO_FEATURE_CARD_OPENPGP").is_some() {
            println!("cargo:rustc-link-arg-bins=--defsym=__manekey_pmp_openpgp=1");
        }
        std::fs::copy("pmp-machine.x", out.join("pmp-machine.x")).unwrap();
        println!("cargo:rerun-if-changed=pmp-machine.x");
        println!("cargo:rustc-link-arg-bins=-Tpmp-machine.x");
    } else if std::env::var_os("CARGO_FEATURE_FIDO_CARD_MEDIA").is_some() {
        println!("cargo:rustc-link-arg-bins=--defsym=__manekey_small_card_media=1");
    } else if std::env::var_os("CARGO_FEATURE_CARD_CCID").is_some() {
        if std::env::var_os("CARGO_FEATURE_PAGE_512").is_some() {
            println!("cargo:rustc-link-arg-bins=--defsym=__manekey_small_card_media=1");
        } else {
            println!("cargo:rustc-link-arg-bins=--defsym=__manekey_card_media=1");
        }
    } else if std::env::var_os("CARGO_FEATURE_FIDO").is_some()
        && std::env::var_os("CARGO_FEATURE_FIDO_SE").is_none()
    {
        if std::env::var_os("CARGO_FEATURE_FIDO_RECORD_KEYS").is_some()
            && std::env::var_os("CARGO_FEATURE_PAGE_512").is_some()
        {
            println!("cargo:rustc-link-arg-bins=--defsym=__manekey_media_1k=1");
        } else if std::env::var_os("CARGO_FEATURE_PAGE_512").is_some()
            || std::env::var_os("CARGO_FEATURE_FIDO_RECORD_KEYS").is_some()
        {
            println!("cargo:rustc-link-arg-bins=--defsym=__manekey_media_2k=1");
        } else {
            println!("cargo:rustc-link-arg-bins=--defsym=__manekey_media_4k=1");
        }
    }
    std::fs::copy("memory.x", out.join("memory.x")).unwrap();
    std::fs::copy("qualified-layout.x", out.join("qualified-layout.x")).unwrap();
    for file in ["memory.x", "qualified-layout.x"] {
        println!("cargo:rerun-if-changed={file}");
    }
    println!("cargo:rustc-link-search={}", out.display());
    println!("cargo:rustc-link-arg-bins=-Tlink.x");
    println!("cargo:rustc-link-arg-bins=-Tqualified-layout.x");
}
