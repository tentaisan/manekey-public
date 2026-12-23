fn main() {
    let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    let composite = std::env::var_os("CARGO_FEATURE_ADC_3AP").is_some();
    let fido = std::env::var_os("CARGO_FEATURE_FIDO_CORE").is_some();
    if fido {
        let atecc = std::env::var_os("CARGO_FEATURE_FIDO").is_some();
        let adc = std::env::var_os("CARGO_FEATURE_FIDO_ADC").is_some();
        assert!(atecc ^ adc, "select exactly one FIDO entropy provider");
    }
    if composite {
        assert!(
            std::env::var_os("CARGO_FEATURE_ADC_3AP_TASK").is_none()
                || std::env::var_os("CARGO_FEATURE_ADC_3AP_SETUP").is_none(),
            "Task runtime and 3AP setup are separate images"
        );
        assert!(
            std::env::var_os("CARGO_FEATURE_FIDO_INITIALIZE_ROOT").is_none(),
            "use the scoped 3AP provisioning path"
        );
    }
    std::fs::copy(
        if composite {
            "memory-3ap.x"
        } else {
            "memory-fido.x"
        },
        out.join("memory.x"),
    )
    .unwrap();
    std::fs::copy("qualified-layout.x", out.join("qualified-layout.x")).unwrap();
    if composite {
        println!("cargo:rustc-link-arg-bin=samd21_usb_3ap=-Tcomposite-layout.x");
        std::fs::copy("composite-layout.x", out.join("composite-layout.x")).unwrap();
    }
    for name in [
        "memory-fido.x",
        "memory-3ap.x",
        "qualified-layout.x",
        "composite-layout.x",
    ] {
        println!("cargo:rerun-if-changed={name}");
    }
    println!("cargo:rustc-link-search={}", out.display());
}
