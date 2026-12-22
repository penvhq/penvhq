//! Embeds every folder under `providers/`, so supporting a vendor is adding its
//! folder.

use std::fmt::Write;
use std::fs;
use std::path::{Path, PathBuf};

fn main() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("providers");
    println!("cargo:rerun-if-changed={}", root.display());
    let mut out = String::from("[");
    for (slug, dir) in sorted(&root) {
        if !dir.is_dir() {
            continue;
        }
        write!(out, "BuiltIn {{ slug: {slug:?}, files: &[").unwrap();
        files(&dir, "", &mut out);
        out.push_str("] },");
    }
    out.push(']');
    let dest = Path::new(&std::env::var("OUT_DIR").unwrap()).join("built_in.rs");
    fs::write(dest, out).unwrap();
}

fn files(dir: &Path, prefix: &str, out: &mut String) {
    for (name, path) in sorted(dir) {
        let name = format!("{prefix}{name}");
        if path.is_dir() {
            files(&path, &format!("{name}/"), out);
        } else {
            let path = path.display().to_string();
            write!(out, "({name:?}, include_str!({path:?})),").unwrap();
        }
    }
}

fn sorted(dir: &Path) -> Vec<(String, PathBuf)> {
    let mut found: Vec<_> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|entry| entry.unwrap().path())
        .filter_map(|path| {
            let name = path.file_name()?.to_str()?.to_string();
            (!name.starts_with('.')).then_some((name, path))
        })
        .collect();
    found.sort();
    found
}
