fn main() {
    let out_dir = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    let layout = if std::env::var_os("CARGO_FEATURE_DIRECT").is_some() {
        "memory-3ap.x"
    } else {
        "memory.x"
    };
    std::fs::copy(layout, out_dir.join("memory.x")).unwrap();
    println!("cargo:rerun-if-changed={layout}");
    println!("cargo:rustc-link-search={}", out_dir.display());
}
