//! Simple key=value configuration stored in ~/.sentinel-av/config.txt.
//! Editable from the GUI "Настройки" page or by hand. Unknown keys are kept.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Default)]
pub struct Config {
    map: HashMap<String, String>,
}

impl Config {
    pub fn load() -> Self {
        let path = config_path();
        let mut map = HashMap::new();
        if let Ok(text) = fs::read_to_string(&path) {
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                if let Some(eq) = line.find('=') {
                    let (k, v) = line.split_at(eq);
                    map.insert(k.trim().to_string(), v[1..].trim().to_string());
                }
            }
        }
        Config { map }
    }

    pub fn get(&self, key: &str, default: &str) -> String {
        self.map.get(key).cloned().unwrap_or_else(|| default.to_string())
    }

    pub fn set(&mut self, key: &str, value: &str) -> Result<(), String> {
        self.map.insert(key.to_string(), value.to_string());
        self.save()
    }

    pub fn save(&self) -> Result<(), String> {
        let dir = crate::data_dir();
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let mut lines: Vec<String> = vec![
            "# Sentinel AV configuration".to_string(),
            "# key=value, one per line. Editable via the GUI or by hand.".to_string(),
        ];
        let mut keys: Vec<&String> = self.map.keys().collect();
        keys.sort();
        for k in keys {
            lines.push(format!("{}={}", k, self.map[k]));
        }
        lines.push(String::new());
        fs::write(config_path(), lines.join("\n")).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(
                config_path(),
                fs::Permissions::from_mode(0o600),
            );
        }
        Ok(())
    }

    pub fn all_sorted(&self) -> Vec<(String, String)> {
        let mut v: Vec<(String, String)> =
            self.map.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        v.sort();
        v
    }
}

pub fn config_path() -> PathBuf {
    crate::data_dir().join("config.txt")
}
