use crate::config::YaraConfig;

#[cfg(feature = "yara")]
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YaraHit {
    pub rule: String,
}

pub struct YaraEngine {
    // Rules must outlive any Scanner borrowing them, so store Rules and build a
    // Scanner per scan (Scanner::new(&Rules) is cheap; self-referential struct avoided).
    #[cfg(feature = "yara")]
    rules: Option<yara_x::Rules>,
    max_scan_bytes: usize,
}

impl YaraEngine {
    pub fn empty() -> Self {
        YaraEngine {
            #[cfg(feature = "yara")]
            rules: None,
            max_scan_bytes: 131_072,
        }
    }

    /// Load all *.yar / *.yara files recursively under cfg.rules_dir and compile into one ruleset.
    #[cfg(feature = "yara")]
    pub fn from_config(cfg: &YaraConfig) -> Result<Self, String> {
        let dir = Path::new(&cfg.rules_dir);
        if !dir.is_dir() {
            return Err(format!("yara rules dir not found: {}", dir.display()));
        }
        let mut files = Vec::new();
        collect_rules(dir, &mut files)?;
        files.sort();
        if files.is_empty() {
            return Ok(YaraEngine {
                rules: None,
                max_scan_bytes: cfg.max_scan_bytes,
            });
        }

        let mut compiler = yara_x::Compiler::new();
        for path in &files {
            let src = std::fs::read_to_string(path)
                .map_err(|e| format!("{}: {}", path.display(), e))?;
            compiler
                .add_source(src.as_str())
                .map_err(|e| format!("{}: {}", path.display(), e))?;
        }
        if let Some(e) = compiler.errors().first() {
            return Err(format!("yara compile error: {}", e));
        }
        let rules = compiler.build();
        Ok(YaraEngine {
            rules: Some(rules),
            max_scan_bytes: cfg.max_scan_bytes,
        })
    }

    #[cfg(not(feature = "yara"))]
    pub fn from_config(_cfg: &YaraConfig) -> Result<Self, String> {
        eprintln!("phylax: built without yara feature");
        Ok(Self::empty())
    }

    /// Scan data (truncated to max_scan_bytes). Never panics; scanner errors => eprintln + empty vec.
    pub fn scan(&mut self, data: &[u8]) -> Vec<YaraHit> {
        #[cfg(feature = "yara")]
        {
            let rules = match &self.rules {
                Some(r) => r,
                None => return Vec::new(),
            };
            let data = if data.len() > self.max_scan_bytes {
                &data[..self.max_scan_bytes]
            } else {
                data
            };
            let mut scanner = yara_x::Scanner::new(rules);
            match scanner.scan(data) {
                Ok(results) => results
                    .matching_rules()
                    .map(|r| YaraHit {
                        rule: r.identifier().to_string(),
                    })
                    .collect(),
                Err(e) => {
                    eprintln!("phylax: yara scan error: {}", e);
                    Vec::new()
                }
            }
        }
        #[cfg(not(feature = "yara"))]
        {
            let _ = (data, self.max_scan_bytes);
            Vec::new()
        }
    }

    pub fn rule_count(&self) -> usize {
        #[cfg(feature = "yara")]
        {
            self.rules.as_ref().map_or(0, |r| r.iter().count())
        }
        #[cfg(not(feature = "yara"))]
        {
            0
        }
    }

    pub fn is_empty(&self) -> bool {
        self.rule_count() == 0
    }
}

#[cfg(feature = "yara")]
fn collect_rules(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries =
        std::fs::read_dir(dir).map_err(|e| format!("{}: {}", dir.display(), e))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("{}: {}", dir.display(), e))?;
        let path = entry.path();
        let ft = entry
            .file_type()
            .map_err(|e| format!("{}: {}", path.display(), e))?;
        if ft.is_dir() {
            collect_rules(&path, out)?;
        } else if ft.is_file() {
            let is_rule = path
                .extension()
                .and_then(|e| e.to_str())
                .map_or(false, |e| e.eq_ignore_ascii_case("yar") || e.eq_ignore_ascii_case("yara"));
            if is_rule {
                out.push(path);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_engine_returns_no_hits() {
        let mut eng = YaraEngine::empty();
        assert!(eng.is_empty());
        assert_eq!(eng.rule_count(), 0);
        assert!(eng.scan(b"anything at all").is_empty());
    }

    #[cfg(feature = "yara")]
    #[test]
    fn compiles_and_scans_rules_with_truncation() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "phylax-yara-test-{}-{}",
            std::process::id(),
            nanos
        ));
        let sub = dir.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(
            sub.join("demo.yar"),
            r#"rule demo { strings: $a = "evil-payload" condition: $a }"#,
        )
        .unwrap();

        let mut cfg = YaraConfig::default();
        cfg.rules_dir = dir.to_string_lossy().into_owned();

        let mut eng = YaraEngine::from_config(&cfg).expect("compile rules");
        assert!(!eng.is_empty());
        assert_eq!(eng.rule_count(), 1);

        let hits = eng.scan(b"xx evil-payload yy");
        assert_eq!(
            hits,
            vec![YaraHit {
                rule: "demo".to_string()
            }]
        );
        assert!(eng.scan(b"clean").is_empty());

        // Truncation: marker starts at byte 3 and ends at 15; cap at 10 cuts it off.
        let mut cfg2 = cfg.clone();
        cfg2.max_scan_bytes = 10;
        let mut eng2 = YaraEngine::from_config(&cfg2).expect("compile rules");
        assert!(eng2.scan(b"xx evil-payload yy").is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
