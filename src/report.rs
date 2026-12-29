//! Human-readable scan reporting.

use crate::scanner::{ScanResult, ScanStatus};

pub fn print_results(results: &[ScanResult]) {
    let (mut clean, mut infected, mut suspicious, mut errors, mut skipped) =
        (0, 0, 0, 0, 0);
    for r in results {
        match r.status {
            ScanStatus::Clean => {
                clean += 1;
                println!("[OK]         {}", r.path.display());
            }
            ScanStatus::Infected => {
                infected += 1;
                println!(
                    "[INFECTED]   {} -> {}",
                    r.path.display(),
                    r.detections.join(", ")
                );
            }
            ScanStatus::Suspicious => {
                suspicious += 1;
                println!(
                    "[SUSPICIOUS] {} -> {}",
                    r.path.display(),
                    r.detections.join(", ")
                );
            }
            ScanStatus::Error => {
                errors += 1;
                println!(
                    "[ERROR]      {} ({})",
                    r.path.display(),
                    r.detections.join(", ")
                );
            }
            ScanStatus::Skipped => {
                skipped += 1;
            }
        }
    }
    println!();
    println!(
        "Scan summary: {} scanned, {} clean, {} infected, {} suspicious, {} errors, {} skipped",
        results.len(),
        clean,
        infected,
        suspicious,
        errors,
        skipped
    );
}
