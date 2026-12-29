//! Event journal: append-only JSONL log of detections and notable events
//! (scan / watch / kernel driver / scheduler / canary / mail / proc-scan).
//! Powers the GUI "Threat history" page and the dashboard statistics.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct Event {
    pub ts: i64,
    pub kind: String,
    pub path: String,
    pub detail: String,
    pub action: String, // alert | blocked | quarantined | noted
}

pub fn history_path() -> PathBuf {
    crate::data_dir().join("history.jsonl")
}

pub fn event_json(ev: &Event) -> String {
    format!(
        "{{\"ts\":{},\"iso\":\"{}\",\"kind\":\"{}\",\"path\":\"{}\",\"detail\":\"{}\",\"action\":\"{}\"}}",
        ev.ts,
        crate::timeutil::format_iso(ev.ts),
        crate::json::escape(&ev.kind),
        crate::json::escape(&ev.path),
        crate::json::escape(&ev.detail),
        crate::json::escape(&ev.action)
    )
}

pub fn append_to(p: &Path, ev: &Event) -> std::io::Result<()> {
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut f = fs::OpenOptions::new().create(true).append(true).open(p)?;
    writeln!(f, "{}", event_json(ev))
}

/// Record an event in the default journal (best effort, never fatal).
pub fn record(kind: &str, path: &str, detail: &str, action: &str) {
    let _ = append_to(
        &history_path(),
        &Event {
            ts: crate::timeutil::now_unix(),
            kind: kind.to_string(),
            path: path.to_string(),
            detail: detail.to_string(),
            action: action.to_string(),
        },
    );
}

pub fn read_all() -> Vec<Event> {
    read_from(&history_path())
}

pub fn read_from(p: &Path) -> Vec<Event> {
    let text = match fs::read_to_string(p) {
        Ok(t) => t,
        Err(_) => return Vec::new(),
    };
    let mut out = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if let Ok(v) = crate::json::parse(line) {
            let ts = v.get("ts").and_then(|x| x.as_f64()).unwrap_or(0.0) as i64;
            let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
            out.push(Event {
                ts,
                kind: s("kind"),
                path: s("path"),
                detail: s("detail"),
                action: s("action"),
            });
        }
    }
    out
}

#[derive(Debug, Default)]
pub struct Stats {
    pub total: u64,
    pub today: u64,
    pub quarantined: u64,
    pub blocked: u64,
    pub by_day: BTreeMap<i64, u64>,
}

pub fn stats(events: &[Event], now: i64) -> Stats {
    let today = now.div_euclid(86400);
    let mut st = Stats::default();
    for e in events {
        // Only real detections count toward threat statistics; "noted"
        // bookkeeping events (schedule summaries, VT suspicions...) don't.
        if !matches!(e.action.as_str(), "alert" | "blocked" | "quarantined") {
            continue;
        }
        st.total += 1;
        let d = e.ts.div_euclid(86400);
        *st.by_day.entry(d).or_insert(0) += 1;
        if d == today {
            st.today += 1;
        }
        if e.action == "quarantined" {
            st.quarantined += 1;
        }
        if e.action == "blocked" {
            st.blocked += 1;
        }
    }
    st
}

/// Most recent `limit` events, chronological order.
pub fn recent(events: &[Event], limit: usize) -> Vec<Event> {
    let mut v = events.to_vec();
    v.sort_by_key(|e| e.ts);
    let n = v.len();
    if n > limit {
        v.drain(..n - limit);
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_stats() {
        let p = std::env::temp_dir().join(format!(
            "sentinel-history-test-{}.jsonl",
            std::process::id()
        ));
        let _ = fs::remove_file(&p);
        let day = 86400;
        for i in 0..3 {
            append_to(
                &p,
                &Event {
                    ts: 1_700_000_000 + i * day,
                    kind: "scan".into(),
                    path: "/tmp/x".into(),
                    detail: "Trojan.X".into(),
                    action: if i == 0 { "quarantined" } else { "alert" }.into(),
                },
            )
            .unwrap();
        }
        let evs = read_from(&p);
        assert_eq!(evs.len(), 3);
        assert_eq!(evs[1].detail, "Trojan.X");
        let st = stats(&evs, 1_700_000_000 + 2 * day + 100);
        assert_eq!(st.total, 3);
        assert_eq!(st.today, 1);
        assert_eq!(st.quarantined, 1);
        assert_eq!(st.by_day.len(), 3);
        let _ = fs::remove_file(&p);
    }
}
