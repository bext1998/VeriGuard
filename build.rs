use std::env;
use std::path::Path;

fn main() {
    println!("cargo:rustc-check-cfg=cfg(veriguard_embedded_bin)");
    println!("cargo:rerun-if-env-changed=VERIGUARD_EMBED_BIN");

    if let Ok(path) = env::var("VERIGUARD_EMBED_BIN") {
        let trimmed = path.trim();
        if !trimmed.is_empty() && Path::new(trimmed).is_file() {
            println!("cargo:rerun-if-changed={trimmed}");
            println!("cargo:rustc-cfg=veriguard_embedded_bin");
            println!("cargo:rustc-env=VERIGUARD_EMBED_BIN_PATH={trimmed}");
        }
    }
}
