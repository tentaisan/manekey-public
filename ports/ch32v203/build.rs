fn main() {


    println!("cargo:rerun-if-changed=linker/experimental-low-flash.x");
    println!("cargo:rerun-if-changed=linker/card-media.x");
    if std::env::var_os("CARGO_FEATURE_CARD_CCID").is_some() {
        let linker = std::path::PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap())
            .join("linker");
        for script in ["experimental-low-flash.x", "card-media.x"] {
            println!(
                "cargo:rustc-link-arg-bin=ch32v203_card=-T{}",
                linker.join(script).display()
            );
        }
    }
    if std::env::var_os("CARGO_FEATURE_EXPERIMENTAL_LOW_FLASH").is_some() {
        let script = std::path::PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap())
            .join("linker/experimental-low-flash.x");
        println!(
            "cargo:rustc-link-arg-bin=ch32v203_multi_fido=-T{}",
            script.display()
        );
    }
    println!("cargo:rustc-link-arg-bins=-Tlink.x");









}
