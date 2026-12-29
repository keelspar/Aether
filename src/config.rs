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

/* ---------------- user preference toggles (Settings screens) ---------------- */

#[derive(Debug, Clone)]
pub struct SettingDef {
    pub key: &'static str,
    pub default_on: bool,
    pub group: &'static str,
    pub label: &'static str,
    pub desc: &'static str,
}

pub static SETTINGS: &[SettingDef] = &[
    SettingDef { key: "realtime_watch", default_on: true, group: "Защита в реальном времени",
        label: "Мониторинг папок при запуске",
        desc: "Фоновый watch за Downloads/Desktop при старте из трея/автозагрузки" },
    SettingDef { key: "heuristics", default_on: true, group: "Защита в реальном времени",
        label: "Эвристический анализ",
        desc: "Поведенческие эвристики PE/скриптов поверх сигнатур" },
    SettingDef { key: "scan_archives", default_on: true, group: "Защита в реальном времени",
        label: "Сканировать внутри архивов",
        desc: "Распаковывать и проверять файлы внутри ZIP/RAR/7z и вложений почты" },
    SettingDef { key: "deep_pe", default_on: false, group: "Защита в реальном времени",
        label: "Глубокий PE-анализ по умолчанию",
        desc: "Структурный анализ PE (импорты, секции, TLS, карвинг) в каждом скане" },
    SettingDef { key: "neural", default_on: true, group: "Дополнительные движки",
        label: "Нейросеть (ML-классификатор)",
        desc: "ML-оценка файлов встроенной/пользовательской моделью nn" },
    SettingDef { key: "yara_engine", default_on: true, group: "Дополнительные движки",
        label: "Движок YARA",
        desc: "Правила YARA (встроенные + из папки правил пользователя)" },
    SettingDef { key: "clam_engine", default_on: true, group: "Дополнительные движки",
        label: "Движок ClamAV (hdb/ndb)",
        desc: "Хэш-базы и hex-сигнатуры формата ClamAV из папки engines/clamav" },
    SettingDef { key: "dns_filter", default_on: false, group: "Сеть и облако",
        label: "DNS-фильтр при запуске",
        desc: "Локальный DNS с блоклистом фишинга при старте приложения" },
    SettingDef { key: "vt_cloud", default_on: false, group: "Сеть и облако",
        label: "Облачная проверка VirusTotal",
        desc: "Отправлять хэши в VirusTotal при сканировании (нужен API-ключ)" },
    SettingDef { key: "db_autoupdate", default_on: false, group: "Сеть и облако",
        label: "Автообновление баз сигнатур",
        desc: "Периодически скачивать свежие сигнатуры по расписанию" },
    SettingDef { key: "self_update_check", default_on: true, group: "Сеть и облако",
        label: "Проверка подписанных обновлений",
        desc: "Проверять релизы Aether на GitHub с верификацией подписи" },
    SettingDef { key: "usb_guard", default_on: false, group: "Устройства и приватность",
        label: "USB Guard при запуске",
        desc: "Автосканирование подключённых USB-носителей" },
    SettingDef { key: "mail_scan", default_on: true, group: "Устройства и приватность",
        label: "Сканирование почты и вложений",
        desc: "Разбирать .eml/.mbox и проверять вложения" },
    SettingDef { key: "cam_guard", default_on: false, group: "Устройства и приватность",
        label: "Контроль камеры/микрофона",
        desc: "Аудит доступа приложений к камере и микрофону при запуске" },
    SettingDef { key: "kids_profile", default_on: false, group: "Устройства и приватность",
        label: "Родительский DNS-профиль",
        desc: "Временное окно блокировки социальных/игровых доменов" },
    SettingDef { key: "sandbox_enabled", default_on: true, group: "Прочее",
        label: "Песочница (детонация)",
        desc: "Разрешить поведенческий запуск подозрительных файлов в изоляции" },
    SettingDef { key: "tray_autostart", default_on: true, group: "Прочее",
        label: "Автозагрузка с треем",
        desc: "Запускать Aether в трее при входе в систему" },
    SettingDef { key: "bloom_filter", default_on: true, group: "Дополнительные движки",
        label: "Bloom-фильтр хэшей", desc: "Быстрый предварительный фильтр SHA-256: мгновенно отсекает заведомо чистые файлы" },
    SettingDef { key: "script_guard", default_on: true, group: "Дополнительные движки",
        label: "Детектор обфусцированных скриптов", desc: "PowerShell/VBS/JS: кодирование, загрузка пейлоада, сокрытие; на Windows дополнительно AMSI" },
    SettingDef { key: "amsi_scan", default_on: true, group: "Дополнительные движки",
        label: "AMSI для скриптов (Windows)", desc: "Проверять скриптовый контент через Windows Antimalware Scan Interface, если доступен" },
    SettingDef { key: "prompt_guard", default_on: true, group: "Дополнительные движки",
        label: "Защита от Prompt Injection", desc: "Ищет инъекции инструкций в текстовых файлах и буфере обмена" },
    SettingDef { key: "clipboard_guard", default_on: true, group: "Защита в реальном времени",
        label: "Мониторинг буфера обмена", desc: "Проверка скопированного текста: фишинг-ссылки, prompt-инъекции, подмена криптоадресов" },
    SettingDef { key: "lolbin_guard", default_on: true, group: "Защита в реальном времени",
        label: "Контроль LOLBins", desc: "Предупреждения о certutil/mshta/rundll32 и др., запущенных из Office и браузеров" },
    SettingDef { key: "game_mode", default_on: false, group: "Защита в реальном времени",
        label: "Игровой режим", desc: "Пауза фонового мониторинга в полноэкранных играх" },
];

pub fn setting_def(key: &str) -> Option<&'static SettingDef> {
    SETTINGS.iter().find(|s| s.key == key)
}

/// Current value of a preference toggle (config file wins over default).
pub fn pref(key: &str) -> bool {
    let default = setting_def(key).map(|d| d.default_on).unwrap_or(true);
    let v = Config::load().get(key, if default { "on" } else { "off" });
    matches!(v.trim().to_lowercase().as_str(), "on" | "1" | "true" | "yes")
}

pub fn set_pref(key: &str, on: bool) -> Result<(), String> {
    if setting_def(key).is_none() {
        return Err(format!("неизвестная настройка: {}", key));
    }
    Config::load().set(key, if on { "on" } else { "off" })
}

/// (def, current value) for every registered setting, in registry order.
pub fn prefs_snapshot() -> Vec<(&'static SettingDef, bool)> {
    SETTINGS.iter().map(|d| (d, pref(d.key))).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_sane() {
        assert!(SETTINGS.len() >= 15);
        let mut keys: Vec<&str> = SETTINGS.iter().map(|s| s.key).collect();
        let n = keys.len();
        keys.sort();
        keys.dedup();
        assert_eq!(n, keys.len(), "duplicate setting keys");
        assert!(setting_def("neural").is_some());
        assert!(setting_def("nope_xyz").is_none());
    }
}
