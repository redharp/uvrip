use std::{env, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=src/macos.c");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let arch = match env::var("CARGO_CFG_TARGET_ARCH").unwrap().as_str() {
        "aarch64" => "arm64",
        "x86_64" => "x86_64",
        other => panic!("unsupported macOS architecture {other}"),
    };
    let object = out.join("macos.o");
    let archive = out.join("libuvrip_mmc.a");
    println!("cargo:rerun-if-env-changed=SDKROOT");
    println!("cargo:rerun-if-env-changed=MACOSX_DEPLOYMENT_TARGET");
    println!("cargo:rerun-if-env-changed=CC");
    println!("cargo:rerun-if-env-changed=AR");
    let cc = env::var_os("CC")
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "clang".into());
    let ar = env::var_os("AR")
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "ar".into());
    let compiled = Command::new(&cc)
        .args([
            "-arch",
            arch,
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-c",
            "src/macos.c",
            "-o",
        ])
        .arg(&object)
        .status()
        .expect("run C compiler for macOS MMC adapter");
    assert!(compiled.success(), "compiling the macOS MMC adapter failed");
    let archived = Command::new(&ar)
        .arg("crs")
        .arg(&archive)
        .arg(&object)
        .status()
        .expect("run archiver for macOS MMC adapter");
    assert!(archived.success(), "archiving the macOS MMC adapter failed");
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=uvrip_mmc");
    println!("cargo:rustc-link-lib=framework=IOKit");
    println!("cargo:rustc-link-lib=framework=DiskArbitration");
    println!("cargo:rustc-link-lib=framework=CoreFoundation");
}
