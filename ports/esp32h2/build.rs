fn main() {
    if std::env::var_os("CARGO_FEATURE_H2_PMP_THREE_APP").is_some() {
        println!(
            "cargo:rustc-link-arg-bin=esp32h2_pmp_three_app=-Tlinker/linkall-pmp-experimental.x"
        );
        println!("cargo:rerun-if-changed=linker/linkall-pmp-experimental.x");
        println!("cargo:rerun-if-changed=linker/linkall-no-memory.x");
    } else {
        println!("cargo:rustc-link-arg-bins=-Tlinkall.x");
    }
}
