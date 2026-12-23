fn main() {
    println!("cargo:rerun-if-env-changed=ESP_HAL_CONFIG_CLEAR_CRYPTO_SECRETS");
    if std::env::var_os("CARGO_FEATURE_AP_SINGLE_HW_ECC").is_some()
        && std::env::var("ESP_HAL_CONFIG_CLEAR_CRYPTO_SECRETS")
            .is_ok_and(|value| !value.eq_ignore_ascii_case("true"))
    {
        panic!("ap-single-hw-ecc requires ESP_HAL_CONFIG_CLEAR_CRYPTO_SECRETS=true");
    }
    println!("cargo:rustc-link-arg-bins=-Tlinkall.x");
}
