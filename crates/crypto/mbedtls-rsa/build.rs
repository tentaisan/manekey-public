use sha2::{Digest, Sha256};
use std::{env, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-env-changed=MANEKEY_MBEDTLS_SOURCE");
    let source = PathBuf::from(
        env::var_os("MANEKEY_MBEDTLS_SOURCE")
            .expect("set MANEKEY_MBEDTLS_SOURCE to checksum-verified Mbed TLS 3.6.7 source"),
    );
    let version = std::fs::read_to_string(source.join("include/mbedtls/build_info.h")).unwrap();
    assert!(version.contains("0x03060700"), "Mbed TLS 3.6.7 required");
    let experimental_core = env::var_os("CARGO_FEATURE_EXPERIMENTAL_EXP_MOD_CORE").is_some();
    let external_modexp = env::var_os("CARGO_FEATURE_EXPERIMENTAL_EXTERNAL_MODEXP").is_some();
    let external_keygen = env::var_os("CARGO_FEATURE_EXPERIMENTAL_EXTERNAL_KEYGEN").is_some();
    let restartable_exp = env::var_os("CARGO_FEATURE_EXPERIMENTAL_RESTARTABLE_EXP").is_some();
    let embedded_private = env::var_os("CARGO_FEATURE_EXPERIMENTAL_PRIVATE_EMBEDDED").is_some();
    assert!(
        !external_keygen
            || !(restartable_exp
                || env::var_os("CARGO_FEATURE_COOPERATIVE_PROVIDER").is_some()
                || env::var_os("CARGO_FEATURE_COOPERATIVE_KEYGEN").is_some()),
        "external keygen cannot be combined with a separate cooperative keygen path"
    );
    assert!(
        !external_modexp
            || !(experimental_core
                || restartable_exp
                || embedded_private),
        "external modexp cannot be combined with alternate exponentiation or private-operation patches"
    );
    if embedded_private {
        assert_eq!(
            env::var("CARGO_CFG_TARGET_OS").as_deref(),
            Ok("none"),
            "embedded private experiment requires a bare-metal target"
        );
        assert!(
            !experimental_core,
            "embedded private experiment cannot combine with the callback patch"
        );
    }
    if env::var_os("CARGO_FEATURE_COOPERATIVE_PROVIDER").is_some()
        || experimental_core
        || restartable_exp
        || external_modexp
    {
        for (name, expected) in [
            (
                "bignum.c",
                "8aead491e4f7756e4e112e4731cb74f43b3fd736d08e5009443436b7c15f431d",
            ),
            (
                "bignum_core.c",
                "0881aacce52499184aa33641c24ca6075bf533b31f61c5358923a655490bcfa6",
            ),
        ] {
            let path = source.join("library").join(name);
            println!("cargo:rerun-if-changed={}", path.display());
            let bytes = std::fs::read(&path).expect("read Mbed TLS source for verification");
            let actual: String = Sha256::digest(&bytes)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            assert_eq!(
                actual, expected,
                "unexpected Mbed TLS {name}; refusing cooperative build"
            );
        }
    }
    if experimental_core || external_modexp || embedded_private {
        let path = source.join("library/rsa.c");
        println!("cargo:rerun-if-changed={}", path.display());
        let bytes = std::fs::read(&path).expect("read Mbed TLS rsa.c for verification");
        let actual: String = Sha256::digest(&bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(
            actual, "4856d43dc23d7ab702b003112f9d624b8b0fba303f311f0e852f2100e5ad8e4b",
            "unexpected Mbed TLS rsa.c; refusing experimental build"
        );
    }
    if embedded_private {
        for (name, expected) in [
            (
                "rsa_alt_helpers.c",
                "ab9e5af60e571f85e49fdd7ab9ca57f8cd3c6f9017ff326f45276aa9a596df3d",
            ),
            (
                "rsa_alt_helpers.h",
                "ca0e1ff5c83c7c527ad9ff957ccefd99ea300206ef1140b6472bbbc6dd45e917",
            ),
        ] {
            let path = source.join("library").join(name);
            println!("cargo:rerun-if-changed={}", path.display());
            let actual: String =
                Sha256::digest(std::fs::read(&path).expect("read RSA validation helper"))
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect();
            assert_eq!(
                actual, expected,
                "unexpected Mbed TLS {name}; refusing experimental build"
            );
        }
    }
    let mut build = cc::Build::new();
    if env::var_os("CARGO_FEATURE_NAMESPACE_PLATFORM_MEMORY").is_some() {
        build.define("mbedtls_platform_zeroize", "manekey_rsa_platform_zeroize");
        build.define("mbedtls_zeroize_and_free", "manekey_rsa_zeroize_and_free");
    }
    build
        .inherit_rustflags(false)
        .include("c")
        .include(source.join("include"))
        .include(source.join("library"))
        .define("MBEDTLS_CONFIG_FILE", "\"manekey_config.h\"")
        .flag_if_supported("-ffunction-sections")
        .flag_if_supported("-fdata-sections")
        .file("c/shim.c");
    if external_keygen {
        build.define("MANEKEY_EXPERIMENTAL_EXTERNAL_KEYGEN", None);
    }
    if external_modexp {
        println!("cargo:rerun-if-changed=c/experimental-external-modexp.c");
        build.file("c/experimental-external-modexp.c");
        if env::var_os("CARGO_FEATURE_LIMIT_RSA_2048").is_some() {
            build.define("MANEKEY_EXTERNAL_MAX_2048", None);
        }
    }
    if env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("xtensa") {
        // Rust and ESP ROM functions can be outside Xtensa's short-call range.
        build.flag("-mlongcalls");
    }
    if restartable_exp {
        build.define("MANEKEY_EXPERIMENTAL_RESTARTABLE_EXP", None);
        println!("cargo:rerun-if-changed=c/experimental-restartable-exp.c");
        println!("cargo:rerun-if-changed=c/experimental-restartable-exp.h");
        println!("cargo:rerun-if-changed=c/experimental-restartable-prime.c");
        println!("cargo:rerun-if-changed=c/experimental-restartable-prime.h");
        println!("cargo:rerun-if-changed=c/experimental-restartable-keygen.c");
        build.file("c/experimental-restartable-exp.c");
        build.file("c/experimental-restartable-prime.c");
        build.file("c/experimental-restartable-keygen.c");
    }
    if embedded_private {
        build.define("MANEKEY_HOST_CRT_EXPERIMENT", None);
        build.define("MANEKEY_PRIVATE_EMBEDDED_EXPERIMENT", None);
        for file in [
            "experimental-restartable-crt.c",
            "experimental-restartable-crt.h",
            "experimental-restartable-private.c",
            "experimental-restartable-private.h",
            "experimental-restartable-inverse.c",
            "experimental-restartable-inverse.h",
            "experimental-host-private.c",
            "experimental-host-private.h",
        ] {
            println!("cargo:rerun-if-changed=c/{file}");
        }
        build.file("c/experimental-restartable-crt.c");
        build.file("c/experimental-restartable-private.c");
        build.file("c/experimental-restartable-inverse.c");
        build.file("c/experimental-host-private.c");
    }
    let size_optimized = env::var_os("CARGO_FEATURE_SIZE_OPTIMIZED").is_some();
    let speed_optimized = env::var_os("CARGO_FEATURE_SPEED_OPTIMIZED").is_some();
    let speed_core_optimized = env::var_os("CARGO_FEATURE_SPEED_CORE_OPTIMIZED").is_some();
    assert!(!(size_optimized && speed_optimized), "RSA size and speed optimizations are mutually exclusive");
    assert!(!(speed_core_optimized && (size_optimized || speed_optimized || experimental_core)),
            "RSA core speed comparison cannot be combined with other optimization modes");
    if size_optimized {
        build.opt_level_str("s");
    } else if speed_optimized {
        build.opt_level(3);
    } else {
        build.opt_level(2);
    }
    if env::var_os("CARGO_FEATURE_EXPERIMENTAL_CORTEX_M33_DSP").is_some() {
        assert_eq!(env::var("TARGET").as_deref(), Ok("thumbv8m.main-none-eabihf"),
                   "M33 DSP comparison requires the hard-float Armv8-M target");
        let compiler = build.get_compiler();
        assert!(compiler.is_like_gnu() && !compiler.is_like_clang(),
                "M33 DSP comparison requires GCC");
        // This only selects compiler code generation; the platform must prove
        // the target implements the optional DSP instructions before use.
        build.flag("-march=armv8-m.main+dsp");
    }
    if env::var_os("CARGO_FEATURE_ARM_GENERAL_REGISTERS_ONLY").is_some() {
        assert_eq!(env::var("TARGET").as_deref(), Ok("thumbv7em-none-eabihf"));
        // Fail the build if the compiler cannot enforce this; a silent fallback
        // would violate the caller's non-FP context-switch precondition.
        build.flag("-mgeneral-regs-only");
    }
    // Thumb-1's Mbed TLS multiply assembly needs r7, which GCC otherwise
    // reserves for the frame pointer in debug-info builds.
    if env::var("TARGET").as_deref() == Ok("thumbv6m-none-eabi") {
        build.flag_if_supported("-fomit-frame-pointer");
    }
    let variable_sieve = cfg!(any()                                );
    if env::var_os("CARGO_FEATURE_COOPERATIVE_KEYGEN").is_some() {
        build.define("MANEKEY_COOPERATIVE_KEYGEN", None);
    }
    if experimental_core {
        build.define("MANEKEY_EXPERIMENTAL_EXP_MOD_CORE", None);
    }
    for name in [
        "asn1parse",
        "asn1write",
        "bignum",
        "bignum_core",
        "bignum_mod",
        "bignum_mod_raw",
        "constant_time",
        "md",
        "oid",
        "pk",
        "pk_wrap",
        "pkparse",
        "pkwrite",
        "platform",
        "platform_util",
        "rsa",
        "rsa_alt_helpers",
        "sha256",
    ] {
        let file = source.join(format!("library/{name}.c"));
        println!("cargo:rerun-if-changed={}", file.display());
        if name == "bignum_core" && speed_core_optimized {
            let compiler = build.get_compiler();
            assert!(compiler.is_like_gnu() && !compiler.is_like_clang(), "RSA core speed comparison requires GCC");
            let original = std::fs::read_to_string(&file).expect("read verified bignum_core.c");
            let output = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("speed-bignum-core.c");
            std::fs::write(&output, format!("#pragma GCC optimize (\"O3\")\n{original}"))
                .expect("write RSA core speed comparison");
            build.file(output);
        } else if name == "bignum_core" && experimental_core {
            let output_dir = PathBuf::from(env::var_os("OUT_DIR").unwrap());
            let library = output_dir.join("library");
            std::fs::create_dir_all(&library).unwrap();
            let output = library.join("bignum_core.c");
            std::fs::copy(&file, &output).unwrap();
            let patch = std::fs::canonicalize("c/experimental-exp-mod-core.patch").unwrap();
            println!("cargo:rerun-if-changed={}", patch.display());
            let status = std::process::Command::new("patch")
                .current_dir(&output_dir)
                .args(["--batch", "--fuzz=0", "-p1", "-i"])
                .arg(patch)
                .status()
                .expect("run patch for experimental exponentiation");
            assert!(status.success(), "experimental exponentiation patch failed");
            let patch = std::fs::canonicalize("c/experimental-explicit-progress.patch").unwrap();
            println!("cargo:rerun-if-changed={}", patch.display());
            let status = std::process::Command::new("patch")
                .current_dir(&output_dir)
                .args(["--batch", "--fuzz=0", "-p1", "-i"])
                .arg(patch)
                .status()
                .expect("run patch for explicit progress");
            assert!(status.success(), "explicit progress patch failed");
            build.file(output);
        } else if name == "rsa" && (embedded_private) {
            let original = std::fs::read_to_string(&file).expect("read verified rsa.c");
            let mut modified = original;
            for (old, new) in [
                (
                    "MBEDTLS_STATIC_TESTABLE int mbedtls_ct_rsaes_pkcs1_v15_unpadding(",
                    "int mbedtls_ct_rsaes_pkcs1_v15_unpadding(",
                ),
                (
                    "static int rsa_rsassa_pkcs1_v15_encode(",
                    "int rsa_rsassa_pkcs1_v15_encode(",
                ),
                (
                    "static int rsa_check_context(mbedtls_rsa_context const *ctx, int is_priv,",
                    "int rsa_check_context(mbedtls_rsa_context const *ctx, int is_priv,",
                ),
            ] {
                assert_eq!(
                    modified.matches(old).count(),
                    1,
                    "unexpected RSA helper declaration"
                );
                modified = modified.replacen(old, new, 1);
            }
            let output = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("host-private-rsa.c");
            std::fs::write(&output, modified).expect("write host-only RSA helper exports");
            build.file(output);
        } else if name == "rsa" && experimental_core {
            let output_dir = PathBuf::from(env::var_os("OUT_DIR").unwrap());
            let library = output_dir.join("library");
            std::fs::create_dir_all(&library).unwrap();
            let output = library.join("rsa.c");
            std::fs::copy(&file, &output).unwrap();
            let patch = std::fs::canonicalize("c/experimental-rsa-private-progress.patch").unwrap();
            println!("cargo:rerun-if-changed={}", patch.display());
            let status = std::process::Command::new("patch")
                .current_dir(&output_dir)
                .args(["--batch", "--fuzz=0", "-p1", "-i"])
                .arg(patch)
                .status()
                .expect("run RSA private progress patch");
            assert!(status.success(), "RSA private progress patch failed");
            let patch = std::fs::canonicalize("c/experimental-rsa-v15-progress.patch").unwrap();
            println!("cargo:rerun-if-changed={}", patch.display());
            let status = std::process::Command::new("patch")
                .current_dir(&output_dir)
                .args(["--batch", "--fuzz=0", "-p1", "-i"])
                .arg(patch)
                .status()
                .expect("run RSA v1.5 progress patch");
            assert!(status.success(), "RSA v1.5 progress patch failed");
            let patch = std::fs::canonicalize("c/experimental-rsa-pss-progress.patch").unwrap();
            println!("cargo:rerun-if-changed={}", patch.display());
            let status = std::process::Command::new("patch")
                .current_dir(&output_dir)
                .args(["--batch", "--fuzz=0", "-p1", "-i"])
                .arg(patch)
                .status()
                .expect("run RSA PSS progress patch");
            assert!(status.success(), "RSA PSS progress patch failed");
            build.file(output);
        } else if name == "bignum"
            && (variable_sieve || experimental_core || restartable_exp || external_modexp)
        {
            let mut patched = std::fs::read_to_string(&file).expect("read Mbed TLS bignum.c");










            if external_modexp {
                let signature = "int mbedtls_mpi_exp_mod(mbedtls_mpi *X, const mbedtls_mpi *A,";
                assert_eq!(
                    patched.matches(signature).count(),
                    1,
                    "unexpected MPI exp_mod definition"
                );
                patched = patched.replacen(
                    signature,
                    "int manekey_mpi_exp_mod_software(mbedtls_mpi *X, const mbedtls_mpi *A,",
                    1,
                );
            }
            let output_dir = PathBuf::from(env::var_os("OUT_DIR").unwrap());
            let library = output_dir.join("library");
            std::fs::create_dir_all(&library).unwrap();
            let output = library.join("bignum.c");
            std::fs::write(&output, patched).expect("write patched bignum.c");
            if experimental_core {
                let patch = std::fs::canonicalize("c/experimental-mpi-progress.patch").unwrap();
                println!("cargo:rerun-if-changed={}", patch.display());
                let status = std::process::Command::new("patch")
                    .current_dir(&output_dir)
                    .args(["--batch", "--fuzz=0", "-p1", "-i"])
                    .arg(patch)
                    .status()
                    .expect("run MPI progress patch");
                assert!(status.success(), "MPI progress patch failed");
                let patch =
                    std::fs::canonicalize("c/experimental-primality-progress.patch").unwrap();
                println!("cargo:rerun-if-changed={}", patch.display());
                let status = std::process::Command::new("patch")
                    .current_dir(&output_dir)
                    .args(["--batch", "--fuzz=0", "-p1", "-i"])
                    .arg(patch)
                    .status()
                    .expect("run primality progress patch");
                assert!(status.success(), "primality progress patch failed");
            }
            if restartable_exp {
                let patch = std::fs::canonicalize("c/experimental-small-factors.patch").unwrap();
                println!("cargo:rerun-if-changed={}", patch.display());
                let status = std::process::Command::new("patch")
                    .current_dir(&output_dir)
                    .args(["--batch", "--fuzz=0", "-p1", "-i"])
                    .arg(patch)
                    .status()
                    .expect("run small-factor export patch");
                assert!(status.success(), "small-factor export patch failed");
            }
            build.file(output);
        } else {
            build.file(file);
        }
    }
    println!("cargo:rerun-if-changed=c");
    build.compile("manekey_mbedtls_rsa");
}
