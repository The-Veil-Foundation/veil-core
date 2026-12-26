mod winres;

use std::path::Path;

fn version() -> String {
    println!("cargo:rerun-if-env-changed=RYNET_VERSION");
    std::env::var("RYNET_VERSION").unwrap_or_else(|_| {
        let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../desktop/Cargo.toml");
        if let Ok(text) = std::fs::read_to_string(&file) {
            println!("cargo:rerun-if-changed={}", file.display());
            if let Some(v) = text.lines().find_map(|l| l.strip_prefix("version = \"")?.strip_suffix('"')) {
                return v.to_string();
            }
        }
        env!("CARGO_PKG_VERSION").to_string()
    })
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let version = version();
    println!("cargo:rustc-env=RYNET_APP_VERSION={version}");
    if std::env::var_os("CARGO_CFG_WINDOWS").is_none() {
        return;
    }
    for (name, about) in [("rynet-core", "ryNet VPN core"), ("rynet-cli", "ryNet CLI"), ("veil-core", "Veil VPN core")] {
        if let Some(res) = winres::build(name, about, &version) {
            println!("cargo:rustc-link-arg-bin={name}={res}");
        }
    }
}
