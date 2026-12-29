//! Local verdict explainer: turns raw detection strings from every engine
//! into a plain-language explanation (what it is, why it fired, what to do).
//! Rule-based on purpose — no network, no LLM dependency, fully offline and
//! deterministic. Used by `aether explain`.

pub fn explain_detection(d: &str) -> String {
    let low = d.to_lowercase();
    if d.starts_with("Yara(") {
        format!(
            "YARA-правило: {}\n  Что это: файл совпал с поведенческим правилом YARA (набор байтовых строк/условий под известную малварь).\n  Что делать: не запускайте файл; поместите в карантин или удалите, проверьте источник файла.",
            d
        )
    } else if d.starts_with("ClamAV(") {
        format!(
            "ClamAV-совместимая база: {}\n  Что это: хэш или hex-сигнатура из ClamAV-формата (.hdb/.hsb/.ndb) совпала с файлом.\n  Что делать: файл опознан по известной сигнатуре — удалить/карантин.",
            d
        )
    } else if d.starts_with("NeuralNet(") {
        format!(
            "Нейросеть: {}\n  Что это: ML-классификатор по 48 признакам (энтропия, PE-структура, строки) оценил файл как подозрительный. Это дополнительный сигнал поверх сигнатур, а не замена им.\n  Что делать: если файл не скачивали сами или не понимаете источник — карантин; если это свой/известный софт — проверьте дополнительно на VirusTotal.",
            d
        )
    } else if d.starts_with("Heuristic") {
        format!(
            "Эвристика: {}\n  Что это: файл содержит комбинации признаков, типичные для малвари (инжекция, загрузчик, упаковка), без точного совпадения с сигнатурой.\n  Что делать: не запускайте; карантин или проверка в облаке репутации.",
            d
        )
    } else if d.starts_with("DeepPE(") {
        format!(
            "Глубокий PE-анализ: {}\n  Что это: аномалии в PE-структуре (RWX-секции, рискованные импорты, отсутствие ASLR/NX, оверлей, встроенный PE).\n  Что делать: для непроверенных бинарей — карантин; для своих сборок аномалии могут быть легальными.",
            d
        )
    } else if d.starts_with("ScriptGuard(") {
        format!(
            "ScriptGuard: {}\n  Что это: скрипт использует техники обфускации/загрузки пейлоада (кодирование, download+exec, сокрытие окна). Так работают почти все «бесфайловые» атаки.\n  Что делать: не запускайте скрипт; проверьте, кто и зачем его создал.",
            d
        )
    } else if d.starts_with("PromptGuard") {
        format!(
            "PromptGuard: {}\n  Что это: в тексте найдены инструкции-атаки на ИИ (попытка заставить модель игнорировать правила, выдать системный промпт и т.п.).\n  Что делать: не вставляйте этот текст в ИИ-ассистенты и не передавайте его дальше — это может быть социальная инженерия.",
            d
        )
    } else if low.contains("eicar") {
        format!(
            "Тестовый файл EICAR: {}\n  Что это: стандартный безобидный тест всех антивирусов — любая защита обязана его ловить.\n  Что делать: ничего, это проверка работоспособности.",
            d
        )
    } else if low.contains("autorun.inf") {
        format!(
            "Autorun: {}\n  Что это: autorun.inf на съёмном носителе с командой запуска — классический USB-червь.\n  Что делать: удалить autorun.inf и целевой файл, проверить носитель целиком.",
            d
        )
    } else if d.ends_with("(sha256)") || d.ends_with("(md5)") || d.ends_with("(sha1)") {
        format!(
            "Сигнатура по хэшу: {}\n  Что это: SHA-256/MD5 файла точно совпал с записью в базе известных вредоносов.\n  Что делать: удалить или в карантин, источник файла не доверять.",
            d
        )
    } else if d.ends_with("(pattern)") || d.ends_with("(signature)") {
        format!(
            "Сигнатура по содержимому: {}\n  Что это: внутри файла найдены байтовые паттерны/строки известной малвари (могли остаться после упаковки или полиморфизма).\n  Что делать: карантин; не запускать.",
            d
        )
    } else {
        format!(
            "Детект: {}\n  Что это: срабатывание одного из движков Aether (сигнатуры/эвристика/YARA/ClamAV/ML).\n  Что делать: не запускайте файл до выяснения; карантин или облачная проверка.",
            d
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explains_each_engine() {
        for d in [
            "Yara(Mimikatz): critical",
            "ClamAV(Evil): hash match",
            "NeuralNet(score 91): ML-классификатор",
            "Heuristic.Suspicious (score 40): x",
            "DeepPE(score 60): RWX",
            "ScriptGuard(score 9): encoded/base64 command payload",
            "PromptGuard: prompt-injection patterns (jailbreak)",
            "Test.EICAR (sha256)",
            "SomethingElse (signature)",
        ] {
            let e = explain_detection(d);
            assert!(e.contains("Что делать"), "no advice for {}", d);
        }
    }
}
