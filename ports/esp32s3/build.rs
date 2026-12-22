fn main() {
    println!("cargo:rerun-if-env-changed=ESP_HAL_CONFIG_CLEAR_CRYPTO_SECRETS");
    if std::env::var_os("CARGO_FEATURE_AP_RSA_HW_BASE").is_some() {
        let clear = std::env::var("ESP_HAL_CONFIG_CLEAR_CRYPTO_SECRETS");
        assert!(
            clear.is_err() || clear.as_deref() == Ok("true"),
            "hardware RSA requires esp-hal secret register clearing"
        );
        assert!(
            std::env::var_os("CARGO_FEATURE_CRYPTO_RSA_DIAGNOSTICS").is_none(),
            "RSA peripheral cannot have two owners"
        );
    }

    println!("cargo:rerun-if-changed=rwtext.x");
    println!("cargo:rustc-link-search={}", env!("CARGO_MANIFEST_DIR"));
    println!("cargo:rustc-link-arg-bins=-Tlinkall.x");
}
