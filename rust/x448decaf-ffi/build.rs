use std::env;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

struct ZigSources {
    x448_src_dir: PathBuf,
    include_dir: PathBuf,
    decaf448_src_dir: PathBuf,
}

fn locate_sources(manifest_dir: &Path) -> Option<ZigSources> {
    // Support packaged/vendored layout (`<crate>/zig/{src,include,decaf448_src}`) first,
    // then in-repository layout (`<repo>/{src,include,deps/decaf448/src}`).
    let vendored = manifest_dir.join("zig");
    let vendored_src = vendored.join("src");
    let vendored_decaf = vendored.join("decaf448_src");
    if vendored_src.join("c_api.zig").is_file() && vendored_decaf.join("root.zig").is_file() {
        return Some(ZigSources {
            x448_src_dir: vendored_src,
            include_dir: vendored.join("include"),
            decaf448_src_dir: vendored_decaf,
        });
    }

    let repo_root = manifest_dir.parent().and_then(Path::parent)?;
    let repo_src = repo_root.join("src");
    let repo_decaf = repo_root.join("deps/decaf448/src");
    if repo_src.join("c_api.zig").is_file() && repo_decaf.join("root.zig").is_file() {
        return Some(ZigSources {
            x448_src_dir: repo_src,
            include_dir: repo_root.join("include"),
            decaf448_src_dir: repo_decaf,
        });
    }

    None
}

fn zig_target_triple() -> String {
    let target = env::var("TARGET").expect("TARGET not set by Cargo");
    let arch_cfg = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let os_cfg = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let env_cfg = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let abi_cfg = env::var("CARGO_CFG_TARGET_ABI").unwrap_or_default();

    let zig_arch = match arch_cfg.as_str() {
        "arm" if target.starts_with("thumb") => "thumb",
        other => other,
    };

    let macos_os;
    let zig_os = match os_cfg.as_str() {
        "macos" => {
            if let Ok(min_ver) = env::var("MACOSX_DEPLOYMENT_TARGET") {
                let trimmed = min_ver.trim();
                if !trimmed.is_empty() {
                    macos_os = format!("macos.{trimmed}");
                    macos_os.as_str()
                } else {
                    "macos"
                }
            } else {
                "macos"
            }
        }
        "none" | "unknown" => "freestanding",
        other => other,
    };

    let zig_abi = match os_cfg.as_str() {
        "macos" | "ios" | "tvos" | "watchos" | "visionos" | "freebsd" | "netbsd" | "openbsd" => {
            "none"
        }
        "none" | "unknown" => {
            if target.ends_with("eabihf") || abi_cfg == "eabihf" {
                "eabihf"
            } else if target.ends_with("eabi") || abi_cfg == "eabi" {
                "eabi"
            } else {
                "none"
            }
        }
        "windows" => {
            if env_cfg == "gnu" {
                "gnu"
            } else {
                "msvc"
            }
        }
        "linux" => {
            if !env_cfg.is_empty() {
                if abi_cfg == "eabihf" && !env_cfg.ends_with("eabihf") {
                    if env_cfg == "musl" {
                        "musleabihf"
                    } else {
                        "gnueabihf"
                    }
                } else {
                    env_cfg.as_str()
                }
            } else {
                "gnu"
            }
        }
        "android" => {
            if target.ends_with("androideabi") {
                "androideabi"
            } else {
                "android"
            }
        }
        "wasi" => "musl",
        _ => {
            if env_cfg.is_empty() {
                "none"
            } else {
                env_cfg.as_str()
            }
        }
    };

    format!("{zig_arch}-{zig_os}-{zig_abi}")
}

fn flag_with_path(prefix: &str, path: &Path) -> OsString {
    let mut arg = OsString::from(prefix);
    arg.push(path);
    arg
}

fn main() {
    println!("cargo:rerun-if-env-changed=X448DECAF_LIB_DIR");
    println!("cargo:rerun-if-env-changed=ZIG");
    println!("cargo:rerun-if-env-changed=MACOSX_DEPLOYMENT_TARGET");

    let manifest_dir =
        PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR not set"));
    let sources = locate_sources(&manifest_dir);
    if let Some(ref src) = sources {
        if src.include_dir.is_dir() {
            println!("cargo:include={}", src.include_dir.display());
        }
    }

    // Allow linking against a prebuilt static library when X448DECAF_LIB_DIR is provided.
    if let Ok(lib_dir) = env::var("X448DECAF_LIB_DIR") {
        let trimmed = lib_dir.trim();
        if !trimmed.is_empty() {
            println!("cargo:rustc-link-search=native={trimmed}");
            println!("cargo:rustc-link-lib=static=x448decaf");
            return;
        }
    }

    let sources = sources.unwrap_or_else(|| {
        panic!(
            "unable to locate x448decaf `src/c_api.zig` and `decaf448` `src/root.zig` relative to {}",
            manifest_dir.display()
        )
    });

    for file in ["c_api.zig", "root.zig", "x448.zig"] {
        let path = sources.x448_src_dir.join(file);
        if path.exists() {
            println!("cargo:rerun-if-changed={}", path.display());
        }
    }
    let header = sources.include_dir.join("x448decaf.h");
    if header.exists() {
        println!("cargo:rerun-if-changed={}", header.display());
    }
    for file in [
        "root.zig",
        "keys.zig",
        "decaf448.zig",
        "scalar.zig",
        "field.zig",
    ] {
        let path = sources.decaf448_src_dir.join(file);
        if path.exists() {
            println!("cargo:rerun-if-changed={}", path.display());
        }
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    let zig_cache = out_dir.join("zig-cache");
    let zig_global_cache = out_dir.join("zig-global-cache");

    let os_cfg = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let env_cfg = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let lib_filename = if os_cfg == "windows" && env_cfg == "msvc" {
        "x448decaf.lib"
    } else {
        "libx448decaf.a"
    };
    let lib_path = out_dir.join(lib_filename);

    let opt_level = env::var("OPT_LEVEL").unwrap_or_else(|_| "2".to_owned());
    let zig_opt = match opt_level.as_str() {
        "0" => "safe",
        "s" | "z" => "small",
        _ => "fast",
    };

    let zig_bin = env::var("ZIG").unwrap_or_else(|_| "zig".to_owned());
    let zig_target = zig_target_triple();
    let use_pic = os_cfg != "windows" && os_cfg != "none" && os_cfg != "unknown";

    let c_api_src = sources.x448_src_dir.join("c_api.zig");
    let decaf448_root_src = sources.decaf448_src_dir.join("root.zig");

    let mut cmd = Command::new(&zig_bin);
    cmd.arg("build-lib")
        .arg("--name")
        .arg("x448decaf")
        .arg("--cache-dir")
        .arg(&zig_cache)
        .arg("--global-cache-dir")
        .arg(&zig_global_cache)
        .arg(flag_with_path("-femit-bin=", &lib_path));

    // Per-module flags for the root module (`src/c_api.zig`) importing `decaf448`.
    cmd.arg("--dep")
        .arg("decaf448")
        .arg("-target")
        .arg(&zig_target)
        .arg("-O")
        .arg(zig_opt);
    if use_pic {
        cmd.arg("-fPIC");
    }
    cmd.arg(flag_with_path("-Mroot=", &c_api_src));

    // Zig resets per-module options after each `-M`, so repeat `-target`, `-O`,
    // and `-fPIC` for the pure-Zig `decaf448` dependency module (`src/root.zig`).
    cmd.arg("-target").arg(&zig_target).arg("-O").arg(zig_opt);
    if use_pic {
        cmd.arg("-fPIC");
    }
    cmd.arg(flag_with_path("-Mdecaf448=", &decaf448_root_src));

    let output = cmd.output().unwrap_or_else(|err| {
        panic!("failed to invoke Zig compiler `{zig_bin}` (set ZIG or X448DECAF_LIB_DIR): {err}")
    });

    if !output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        panic!(
            "zig build-lib failed for target `{zig_target}` (status: {}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
            output.status
        );
    }

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=x448decaf");
}
