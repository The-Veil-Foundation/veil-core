use std::path::{Path, PathBuf};
use std::process::Command;

pub fn pack() -> Option<PathBuf> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .map(|d| d.join("desktop/packaging/windows"))
        .find(|d| d.exists())
}

pub fn build(name: &str, about: &str, version: &str) -> Option<String> {
    let pack = pack()?;
    let rc_src = std::fs::read_to_string(pack.join("rynet.rc")).ok()?;
    let out = PathBuf::from(std::env::var_os("OUT_DIR")?);
    let numbers = version.split('.').chain(std::iter::repeat("0")).take(3).collect::<Vec<_>>().join(", ");
    let text = rc_src
        .replace("#include <winver.h>\n#include \"rynet_version.h\"\n", "")
        .replace("RYNET_VERSION_MAJOR, RYNET_VERSION_MINOR, RYNET_VERSION_PATCH", &numbers)
        .replace("RYNET_VERSION_STR", &format!("{version:?}"))
        .replace("VS_VERSION_INFO", "1")
        .replace("VS_FFI_FILEFLAGSMASK", "0x3f")
        .replace("VOS_NT_WINDOWS32", "0x40004")
        .replace("VFT_APP", "1")
        .replace("VFT2_UNKNOWN", "0")
        .replace("IDI_ICON1", "101")
        .replace("\"FileDescription\", \"ryNet\"", &format!("\"FileDescription\", {about:?}"))
        .replace("\"rynet\"", &format!("{name:?}"))
        .replace("\"rynet.exe\"", &format!("\"{name}.exe\""));
    let (rc, res) = (out.join(format!("{name}.rc")), out.join(format!("{name}.res")));
    std::fs::write(&rc, text).ok()?;
    for file in ["rynet.rc", "rynet.manifest", "rynet.ico"] {
        println!("cargo:rerun-if-changed={}", pack.join(file).display());
    }
    let done = Command::new("zig").args(["rc", "/i"]).arg(&pack).arg("--").arg(&rc).arg(&res).status().ok()?;
    if !done.success() {
        return None;
    }
    Some(res.display().to_string())
}
