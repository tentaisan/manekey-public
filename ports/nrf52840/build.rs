use sha2::{Digest, Sha256};
use std::{
    env, fs,
    path::PathBuf,
    process::{Command, Stdio},
};

fn main() {
    check_product_features();
    install_memory_layout();
    println!("cargo:rerun-if-changed=boards/xiao/linker/softdevice-s140.x");
    println!("cargo:rerun-if-changed=boards/xiao/linker/usb-full-ram.x");
    println!("cargo:rerun-if-env-changed=NRF5_SDK_ROOT");

    if env::var_os("CARGO_FEATURE_NRF_CRYPTOCELL_P256").is_some() {
        build_cc310_p256_shim();
    }
    if env::var_os("CARGO_FEATURE_NRF_CRYPTOCELL_RSA_PROBE").is_some() {
        build_cc310_rsa_probe();
    }
    if env::var_os("CARGO_FEATURE_NRF_CC310_RSA_KEYGEN").is_some() {
        build_cc310_rsa_keygen();
    }
}

fn check_product_features() {
    if env::var_os("CARGO_FEATURE_NRF_3AP_PRODUCT").is_none() {
        return;
    }
    let common = [
        "BLE_BONDED_ONLY",
        "BLE_SECURITY",
        "CLIENT_PIN_FLASH_STORAGE",
        "CLIENT_PIN_VOLATILE",
        "NRF_3AP_PRODUCT",
        "NRF_CCID_EXPERIMENTAL",
        "NRF_COMPOSITE_ECC_EXISTING_EXPERIMENTAL",
        "NRF_CRYPTOCELL_SHA256",
        "NRF_FLASH_MANAGED_KEYS",
        "NRF_FLASH_STORAGE",
        "NRF_INTERNAL_UART",
        "NRF_MULTI_TRANSPORT",
        "NRF_OBJECT_MEDIA_EXPERIMENTAL",


        "NRF_USB_CCID",
    ];
    let variants: [(&str, &[&str]); 4] = [
        (
            "NRF_3AP_TASK_PRODUCT",
            &[
                "EXPERIMENTAL_ML_DSA_FIPS204",
                "EXPERIMENTAL_ML_DSA_MLDSA_NATIVE",
                "NRF_3AP_CC310_RSA_KEYGEN_TRIAL",
                "NRF_3AP_HARDWARE_TRIAL",
                "NRF_3AP_MLDSA_HEAP_TRIAL",
                "NRF_3AP_RSA_HARDWARE_TRIAL",
                "NRF_3AP_RSA_PROVIDER",
                "NRF_3AP_TASK_EXPERIMENTAL",
                "NRF_3AP_TASK_PRODUCT",
                "NRF_COMPOSITE_EXISTING_EXPERIMENTAL",
                "NRF_CC310_RSA_KEYGEN",
                "NRF_DUAL_TASK",
            ],
        ),
        (
            "NRF_3AP_DIRECT_PRODUCT",
            &[
                "EXPERIMENTAL_ML_DSA_FIPS204",
                "EXPERIMENTAL_ML_DSA_MLDSA_NATIVE",
                "NRF_3AP_DIRECT_CC310_RSA_TRIAL",
                "NRF_3AP_DIRECT_MLDSA_HEAP_TRIAL",
                "NRF_3AP_DIRECT_PRODUCT",
                "NRF_3AP_DIRECT_TRIAL",
                "NRF_3AP_RSA_PROVIDER",
                "NRF_CC310_RSA_KEYGEN",
                "NRF_COMPOSITE_EXISTING_EXPERIMENTAL",
            ],
        ),
        (
            "NRF_3AP_MPU_PRODUCT",
            &[
                "NRF_3AP_MPU_CORE",
                "NRF_3AP_MPU_ECC_TRIAL",
                "NRF_3AP_MPU_PRODUCT",
                "NRF_BLE_MPU_PRODUCT",
            ],
        ),
        (
            "NRF_3AP_SETUP_PRODUCT",
            &[
                "NRF_3AP_HARDWARE_TRIAL",
                "NRF_3AP_SETUP_EXPERIMENTAL",
                "NRF_3AP_SETUP_PRODUCT",
                "NRF_3AP_TASK_EXPERIMENTAL",
                "NRF_DUAL_TASK",
            ],
        ),
    ];
    let selected: Vec<_> = variants
        .iter()
        .filter(|(name, _)| env::var_os(format!("CARGO_FEATURE_{name}")).is_some())
        .collect();
    assert_eq!(
        selected.len(),
        1,
        "select exactly one nRF 3AP product preset"
    );
    let (_, extra) = selected[0];
    let active: std::collections::BTreeSet<_> = env::vars_os()
        .filter_map(|(key, _)| key.into_string().ok())
        .filter_map(|key| key.strip_prefix("CARGO_FEATURE_").map(str::to_owned))
        .filter(|name| name != "DEFAULT")
        .collect();
    let expected: std::collections::BTreeSet<_> = common
        .iter()
        .chain(extra.iter())
        .map(|name| (*name).to_owned())
        .collect();
    assert_eq!(
        active, expected,
        "nRF 3AP product features differ from the qualified preset"
    );
}

fn build_cc310_rsa_keygen() {
    let sdk =
        PathBuf::from(env::var_os("NRF5_SDK_ROOT").expect("CC310 RSA requires NRF5_SDK_ROOT"));
    let include = sdk.join("external/nrf_cc310/include");
    let library = sdk.join("external/nrf_cc310/lib/cortex-m4/hard-float/no-interrupts");
    assert!(
        include.join("crys_rsa_kg.h").is_file() && library.join("libnrf_cc310_0.9.13.a").is_file()
    );

    for (path, expected) in [
        (
            include.join("crys_rsa_types.h"),
            "53849af19baf8a15b194e427743b3fa9d302685657c5464e8a6245d62eaeb7e3",
        ),
        (
            include.join("crys_rsa_kg.h"),
            "b66db9d1436a00f92f348ef97bd671255af3b73ff4f7f06e660a85b06d907a1a",
        ),
        (
            library.join("libnrf_cc310_0.9.13.a"),
            "97dc648d44520e47252f62c402a71f976e36d7b3aef99235bbdc4de79a928577",
        ),
    ] {
        println!("cargo:rerun-if-changed={}", path.display());
        let digest = Sha256::digest(fs::read(&path).expect("read CC310 SDK file"));
        let actual = digest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        assert_eq!(
            actual,
            expected,
            "unreviewed CC310 RSA SDK ABI: {}",
            path.display()
        );
    }
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let object = out.join("cc310_rsa_keygen.o");
    let archive = out.join("libmanekey_cc310_rsa_keygen.a");
    run(Command::new("arm-none-eabi-gcc").args([
        "-c",
        "src/cc310_rsa_keygen.c",
        "-o",
        object.to_str().unwrap(),
        "-mcpu=cortex-m4",
        "-mthumb",
        "-mabi=aapcs",
        "-mfloat-abi=hard",
        "-mfpu=fpv4-sp-d16",
        "-O2",
        "-std=c11",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-ffunction-sections",
        "-fdata-sections",
        "-fshort-enums",
        "-DDX_CC_TEE",
        "-DFLOAT_ABI_HARD",
        "-I",
        include.to_str().unwrap(),
    ]));
    run(Command::new("arm-none-eabi-ar").args([
        "crs",
        archive.to_str().unwrap(),
        object.to_str().unwrap(),
    ]));
    println!("cargo:rerun-if-changed=src/cc310_rsa_keygen.c");
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=manekey_cc310_rsa_keygen");
    println!("cargo:rustc-link-search=native={}", library.display());
    println!("cargo:rustc-link-lib=static=nrf_cc310_0.9.13");
}

fn build_cc310_rsa_probe() {
    let sdk =
        PathBuf::from(env::var_os("NRF5_SDK_ROOT").expect("RSA probe requires NRF5_SDK_ROOT"));
    let include = sdk.join("external/nrf_cc310/include");
    let library = sdk.join("external/nrf_cc310/lib/cortex-m4/hard-float/no-interrupts");
    assert!(
        include.join("crys_rsa_kg.h").is_file() && library.join("libnrf_cc310_0.9.13.a").is_file()
    );
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let object = out.join("cc310_rsa_probe.o");
    let archive = out.join("libmanekey_cc310_rsa_probe.a");
    run(Command::new("arm-none-eabi-gcc").args([
        "-c",
        "src/cc310_rsa_probe.c",
        "-o",
        object.to_str().unwrap(),
        "-mcpu=cortex-m4",
        "-mthumb",
        "-mabi=aapcs",
        "-mfloat-abi=hard",
        "-mfpu=fpv4-sp-d16",
        "-O2",
        "-std=c11",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-ffunction-sections",
        "-fdata-sections",
        "-fshort-enums",
        "-DDX_CC_TEE",
        "-DFLOAT_ABI_HARD",
        "-I",
        include.to_str().unwrap(),
    ]));
    run(Command::new("arm-none-eabi-ar").args([
        "crs",
        archive.to_str().unwrap(),
        object.to_str().unwrap(),
    ]));
    println!("cargo:rerun-if-changed=src/cc310_rsa_probe.c");
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=manekey_cc310_rsa_probe");
    println!("cargo:rustc-link-search=native={}", library.display());
    println!("cargo:rustc-link-lib=static=nrf_cc310_0.9.13");
}

fn install_memory_layout() {
    assert!(
        !(env::var_os("CARGO_FEATURE_NRF_USB_FULL_RAM").is_some()
            && env::var_os("CARGO_FEATURE_NRF_OBJECT_MEDIA_EXPERIMENTAL").is_some()),
        "nrf-object-media-experimental requires S140 and cannot use USB-only full RAM"
    );
    assert!(
        !(env::var_os("CARGO_FEATURE_NRF_BLE_MPU_PROBE").is_some()
            && env::var_os("CARGO_FEATURE_NRF_OBJECT_MEDIA_EXPERIMENTAL").is_some()),
        "nrf-ble-mpu-probe does not protect the candidate object-media range"
    );
    assert!(
        !(env::var_os("CARGO_FEATURE_NRF_USB_FULL_RAM").is_some()
            && env::var_os("CARGO_FEATURE_NRF_MULTI_TRANSPORT").is_some()),
        "nrf-usb-full-ram cannot be combined with nrf-multi-transport: S140 RAM is reserved"
    );
    let source = if env::var_os("CARGO_FEATURE_NRF_USB_FULL_RAM").is_some() {
        "boards/xiao/linker/usb-full-ram.x"
    } else {
        "boards/xiao/linker/softdevice-s140.x"
    };
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo sets OUT_DIR"));
    fs::copy(source, out.join("memory.x")).expect("copy selected nRF52840 memory layout");
    println!("cargo:rustc-link-search={}", out.display());
}

fn build_cc310_p256_shim() {
    let sdk = PathBuf::from(
        env::var_os("NRF5_SDK_ROOT")
            .expect("nrf-cryptocell-p256 requires NRF5_SDK_ROOT pointing to nRF5 SDK 17.1.0"),
    );
    let include = sdk.join("external/nrf_cc310/include");
    let library = sdk.join("external/nrf_cc310/lib/cortex-m4/hard-float/no-interrupts");
    let archive = library.join("libnrf_cc310_0.9.13.a");
    assert!(
        include.join("crys_ecpki_kg.h").is_file() && archive.is_file(),
        "NRF5_SDK_ROOT does not contain the expected CC310 0.9.13 files"
    );

    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo sets OUT_DIR"));
    let object = out.join("cc310_p256_shim.o");
    let shim_archive = out.join("libmanekey_cc310_p256_shim.a");
    run(Command::new("arm-none-eabi-gcc").args([
        "-c",
        "src/cc310_p256_shim.c",
        "-o",
        object.to_str().unwrap(),
        "-mcpu=cortex-m4",
        "-mthumb",
        "-mabi=aapcs",
        "-mfloat-abi=hard",
        "-mfpu=fpv4-sp-d16",
        "-O2",
        "-std=c11",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-ffunction-sections",
        "-fdata-sections",
        "-fshort-enums",
        "-DDX_CC_TEE",
        "-DFLOAT_ABI_HARD",
        "-I",
        include.to_str().unwrap(),
    ]));
    run(Command::new("arm-none-eabi-ar").args([
        "crs",
        shim_archive.to_str().unwrap(),
        object.to_str().unwrap(),
    ]));

    println!("cargo:rerun-if-changed=src/cc310_p256_shim.c");
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=manekey_cc310_p256_shim");
    println!("cargo:rustc-link-search=native={}", library.display());
    println!("cargo:rustc-link-lib=static=nrf_cc310_0.9.13");
}

fn run(command: &mut Command) {
    let status = command
        .stdin(Stdio::null())
        .status()
        .expect("run CC310 shim build tool");
    assert!(status.success(), "CC310 shim build tool failed");
}
