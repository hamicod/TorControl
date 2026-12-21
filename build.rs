//! Copies the bundled runtime components (Mihomo, Tor, Psiphon) and their license files next to
//! the built binary so a build directory can be copied as a self-contained portable folder.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn copy_file(src: &Path, dst: &Path) {
    if !src.is_file() {
        println!("cargo:warning=missing bundled file {}", src.display());
        return;
    }
    if let Some(parent) = dst.parent() {
        if let Err(err) = fs::create_dir_all(parent) {
            println!(
                "cargo:warning=could not create {}: {err}",
                parent.display()
            );
            return;
        }
    }
    if let Err(err) = fs::copy(src, dst) {
        println!(
            "cargo:warning=could not copy {} to {}: {err}",
            src.display(),
            dst.display()
        );
    }
}

fn copy_dir_files(src: &Path, dst: &Path) {
    let entries = match fs::read_dir(src) {
        Ok(entries) => entries,
        Err(err) => {
            println!("cargo:warning=could not read {}: {err}", src.display());
            return;
        }
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file() {
            copy_file(&path, &dst.join(entry.file_name()));
        }
    }
}

/// Locates the Windows SDK resource compiler (rc.exe).
fn find_rc_exe() -> Option<PathBuf> {
    if let Ok(explicit) = env::var("RC_EXE") {
        let path = PathBuf::from(explicit);
        if path.is_file() {
            return Some(path);
        }
    }
    let kits_root = env::var_os("WindowsSdkDir")
        .map(PathBuf::from)
        .map(|p| p.join("bin"))
        .unwrap_or_else(|| {
            PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10\bin")
        });
    let mut versions: Vec<PathBuf> = fs::read_dir(&kits_root)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    versions.sort();
    for version in versions.into_iter().rev() {
        for arch in ["x64", "x86"] {
            let candidate = version.join(arch).join("rc.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Compiles the application icon resource and links it into the main binary.
fn embed_icon(out_dir: &Path) {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let icon = manifest_dir.join("assets").join("app.ico");
    if !icon.is_file() {
        println!("cargo:warning=assets/app.ico is missing; the exe will have no embedded icon");
        return;
    }
    let Some(rc_exe) = find_rc_exe() else {
        println!("cargo:warning=rc.exe was not found; the exe will have no embedded icon");
        return;
    };
    let icon_escaped = icon.to_string_lossy().replace('\\', "\\\\");
    let rc_file = out_dir.join("app-icon.rc");
    let res_file = out_dir.join("app-icon.res");
    if let Err(err) = fs::write(&rc_file, format!("1 ICON \"{icon_escaped}\"\n")) {
        println!("cargo:warning=could not write app-icon.rc: {err}");
        return;
    }
    let output = Command::new(&rc_exe)
        .arg("/nologo")
        .arg("/fo")
        .arg(&res_file)
        .arg(&rc_file)
        .output();
    match output {
        Ok(out) if out.status.success() && res_file.is_file() => {
            println!("cargo:rustc-link-arg-bin=tor-control={}", res_file.display());
        }
        Ok(out) => println!(
            "cargo:warning=rc.exe failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ),
        Err(err) => println!("cargo:warning=could not run rc.exe: {err}"),
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    if !src.is_dir() {
        println!("cargo:warning=missing bundled directory {}", src.display());
        return;
    }
    if let Err(err) = fs::create_dir_all(dst) {
        println!("cargo:warning=could not create {}: {err}", dst.display());
        return;
    }
    let entries = match fs::read_dir(src) {
        Ok(entries) => entries,
        Err(err) => {
            println!("cargo:warning=could not read {}: {err}", src.display());
            return;
        }
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let target = dst.join(entry.file_name());
        if path.is_dir() {
            copy_dir_recursive(&path, &target);
        } else if path.is_file() {
            copy_file(&path, &target);
        }
    }
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=vendor/mihomo/mihomo.exe");
    println!("cargo:rerun-if-changed=vendor/mihomo/licenses");
    println!("cargo:rerun-if-changed=vendor/tor/tor.exe");
    println!("cargo:rerun-if-changed=vendor/tor/geoip");
    println!("cargo:rerun-if-changed=vendor/tor/geoip6");
    println!("cargo:rerun-if-changed=vendor/tor/pluggable_transports");
    println!("cargo:rerun-if-changed=vendor/tor/licenses");
    println!("cargo:rerun-if-changed=vendor/psiphon/psiphon-windows-amd64.exe");
    println!("cargo:rerun-if-changed=vendor/psiphon/licenses");
    println!("cargo:rerun-if-changed=THIRD_PARTY_NOTICES.md");
    println!("cargo:rerun-if-changed=README-PORTABLE.md");
    println!("cargo:rerun-if-changed=LICENSE");
    println!("cargo:rerun-if-changed=assets/app.ico");

    let out = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    // OUT_DIR is target/<profile>/build/<pkg>-<hash>/out; the exe lives in target/<profile>.
    let profile_dir = out
        .ancestors()
        .find(|p| p.file_name().map_or(false, |n| n == "build"))
        .and_then(|p| p.parent())
        .map(|p| p.to_path_buf());
    let Some(profile_dir) = profile_dir else {
        return;
    };

    // Mihomo engine + licenses (licenses/ also holds the Mihomo dependency texts).
    copy_file(
        &PathBuf::from("vendor/mihomo/mihomo.exe"),
        &profile_dir.join("mihomo.exe"),
    );
    copy_dir_files(
        &PathBuf::from("vendor/mihomo/licenses"),
        &profile_dir.join("licenses"),
    );

    // Bundled Tor runtime (executable + GeoIP databases used by the generated torrc).
    let tor_dir = profile_dir.join("tor");
    copy_file(&PathBuf::from("vendor/tor/tor.exe"), &tor_dir.join("tor.exe"));
    copy_file(&PathBuf::from("vendor/tor/geoip"), &tor_dir.join("geoip"));
    copy_file(&PathBuf::from("vendor/tor/geoip6"), &tor_dir.join("geoip6"));
    copy_dir_recursive(
        &PathBuf::from("vendor/tor/pluggable_transports"),
        &tor_dir.join("pluggable_transports"),
    );
    copy_dir_files(
        &PathBuf::from("vendor/tor/licenses"),
        &profile_dir.join("licenses").join("tor"),
    );

    // Bundled Psiphon console client (tunneled over the bundled Tor).
    let psiphon_dir = profile_dir.join("psiphon");
    copy_file(
        &PathBuf::from("vendor/psiphon/psiphon-windows-amd64.exe"),
        &psiphon_dir.join("psiphon-windows-amd64.exe"),
    );
    copy_dir_files(
        &PathBuf::from("vendor/psiphon/licenses"),
        &profile_dir.join("licenses").join("psiphon"),
    );

    // Documentation and license notices copied next to the executable.
    copy_file(
        &PathBuf::from("THIRD_PARTY_NOTICES.md"),
        &profile_dir.join("THIRD_PARTY_NOTICES.md"),
    );
    copy_file(
        &PathBuf::from("README-PORTABLE.md"),
        &profile_dir.join("README-PORTABLE.md"),
    );
    copy_file(&PathBuf::from("LICENSE"), &profile_dir.join("LICENSE"));

    // Windows executable icon (resource id 1) linked into the main binary.
    embed_icon(&out);
}
