//! SHA-256 rule-pack manifest verification (sha256sum format) before loading or
//! reloading external rule packs. Fail closed on mismatch or uncovered pack files.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

fn sha256_hex(data: &[u8]) -> String {
    let h = Sha256::digest(data);
    let mut s = String::with_capacity(64);
    for b in h {
        use std::fmt::Write;
        let _ = write!(s, "{:02x}", b);
    }
    s
}

pub fn parse_manifest(text: &str, base_dir: &Path) -> Result<HashMap<PathBuf, String>, String> {
    let mut out = HashMap::new();
    for (lineno, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut it = line.splitn(2, char::is_whitespace);
        let hex = it.next().unwrap_or("").trim().to_ascii_lowercase();
        let rest = it.next().unwrap_or("").trim();
        let rel = rest.strip_prefix('*').unwrap_or(rest).trim();
        if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) || rel.is_empty() {
            return Err(format!("invalid manifest line {}: expected '<64-hex>  <path>'", lineno + 1));
        }
        let p = Path::new(rel);
        let full = if p.is_absolute() { p.to_path_buf() } else { base_dir.join(p) };
        out.insert(normalize_path(&full), hex);
    }
    if out.is_empty() {
        return Err("integrity manifest lists no files".to_string());
    }
    Ok(out)
}

fn normalize_path(p: &Path) -> PathBuf {
    fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

fn collect_conf_files(dir: &Path, out: &mut Vec<PathBuf>, budget: &mut usize) {
    if *budget == 0 {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        if *budget == 0 {
            return;
        }
        *budget -= 1;
        let p = e.path();
        if p.is_dir() {
            collect_conf_files(&p, out, budget);
        } else if p.extension().map(|x| x == "conf").unwrap_or(false) {
            out.push(p);
        }
    }
}

/// Verifies every file in the manifest and confirms all active `.conf` pack
/// files are covered by the manifest. Only called when integrity is enabled.
pub fn verify_manifest_file(manifest_path: &str, pack_path: &str) -> Result<(), String> {
    if manifest_path.trim().is_empty() {
        return Err("integrity.enabled is true but manifest_path is empty".to_string());
    }
    let mpath = Path::new(manifest_path);
    let text = fs::read_to_string(mpath).map_err(|e| format!("cannot read manifest {}: {}", manifest_path, e))?;
    let base_dir = mpath.parent().unwrap_or_else(|| Path::new("."));
    let expected = parse_manifest(&text, base_dir)?;

    let mut required = Vec::new();
    if !pack_path.trim().is_empty() {
        let pp = Path::new(pack_path);
        if pp.is_file() {
            required.push(pp.to_path_buf());
        } else if pp.is_dir() {
            let mut budget = 512usize;
            collect_conf_files(pp, &mut required, &mut budget);
            if required.is_empty() {
                return Err(format!("integrity: no .conf rules found in pack dir {}", pack_path));
            }
        } else {
            return Err(format!("integrity: rule_pack path {} does not exist", pack_path));
        }
    }

    for req in &required {
        let key = normalize_path(req);
        if !expected.contains_key(&key) {
            return Err(format!("integrity: pack file {} is not covered by manifest", req.display()));
        }
    }

    for (path, want_hex) in &expected {
        let data = fs::read(path).map_err(|e| format!("integrity: cannot read {}: {}", path.display(), e))?;
        let got = sha256_hex(&data);
        if got != *want_hex {
            return Err(format!("integrity: SHA-256 mismatch for {}", path.display()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_verifies_hashes_and_coverage_and_detects_tamper() {
        let dir = std::env::temp_dir().join(format!("phylax-integ-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let pack = dir.join("pack.conf");
        fs::write(&pack, "SecRule ARGS \"@rx x\" \"id:1\"\n").unwrap();
        let hex = sha256_hex(&fs::read(&pack).unwrap());
        let manifest = dir.join("SHA256SUMS");
        fs::write(&manifest, format!("{}  pack.conf\n", hex)).unwrap();

        assert!(verify_manifest_file(manifest.to_str().unwrap(), pack.to_str().unwrap()).is_ok());

        fs::write(&pack, "SecRule ARGS \"@rx y\" \"id:1\"\n").unwrap();
        assert!(verify_manifest_file(manifest.to_str().unwrap(), pack.to_str().unwrap()).is_err());

        fs::write(&pack, "SecRule ARGS \"@rx x\" \"id:1\"\n").unwrap();
        let other = dir.join("other.conf");
        fs::write(&other, "SecRule ARGS \"@rx z\" \"id:2\"\n").unwrap();
        let dir_str = dir.to_str().unwrap();
        assert!(verify_manifest_file(manifest.to_str().unwrap(), dir_str).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
