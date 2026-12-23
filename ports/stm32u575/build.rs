fn main() {
    let secure = std::env::var_os("CARGO_FEATURE_TRUSTZONE_SECURE_LAYOUT").is_some();
    let nonsecure = std::env::var_os("CARGO_FEATURE_TRUSTZONE_NONSECURE_IMAGE").is_some();
    assert!(!(secure && nonsecure), "Select one TrustZone image layout");
    let managed = std::env::var_os("CARGO_FEATURE_FLASH_MANAGED_KEYS").is_some();
    let composite = std::env::var_os("CARGO_FEATURE_COMPOSITE_LAYOUT_CANDIDATE").is_some();
    let shared_candidate = std::env::var_os("CARGO_FEATURE_COMPOSITE_SHARED_CANDIDATE").is_some();
    assert!(!(managed && nonsecure), "managed storage belongs to Secure");
    assert!(
        !composite || (secure && managed),
        "composite layout requires managed Secure image"
    );
    assert!(
        !shared_candidate || secure || nonsecure,
        "shared candidate requires a TrustZone image"
    );
    let memory = if composite {
        include_bytes!("linker/trustzone/secure-composite-candidate.x").as_slice()
    } else if managed && secure {
        include_bytes!("linker/trustzone/secure-managed.x").as_slice()
    } else if managed {
        include_bytes!("linker/default-managed.x").as_slice()
    } else if secure {
        include_bytes!("linker/trustzone/secure.x").as_slice()
    } else if nonsecure && shared_candidate {
        include_bytes!("linker/trustzone/nonsecure-composite-candidate.x").as_slice()
    } else if nonsecure {
        include_bytes!("linker/trustzone/nonsecure.x").as_slice()
    } else {
        include_bytes!("linker/default.x").as_slice()
    };
    let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    if secure && shared_candidate {
        println!("cargo:rustc-link-arg=--defsym=__composite_shared_start=0x200bc000");
    }
    std::fs::write(out.join("memory.x"), memory).unwrap();
    println!("cargo:rustc-link-search={}", out.display());
    println!("cargo:rerun-if-changed=linker/default.x");
    println!("cargo:rerun-if-changed=linker/trustzone/secure.x");
    println!("cargo:rerun-if-changed=linker/trustzone/nonsecure.x");
    println!("cargo:rerun-if-changed=linker/trustzone/nonsecure-composite-candidate.x");
    println!("cargo:rerun-if-changed=linker/trustzone/secure-managed.x");
    println!("cargo:rerun-if-changed=linker/trustzone/secure-composite-candidate.x");
    println!("cargo:rerun-if-changed=linker/default-managed.x");
}
