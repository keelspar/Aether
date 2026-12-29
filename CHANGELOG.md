# Changelog

## 0.12.1 — 2026-12-29 (hotfix: installer, tray, native app)

- Installer: self-elevates via UAC (decline = per-user install without services, said out loud), registers `AetherSensor`/`AetherService` through the SCM Win32 API instead of fragile `sc.exe` quoting, stops a running Aether before overwriting, verifies the extracted `aether.exe` size, launches the tray detached from the installer console and checks it stays alive.
- Tray app: detaches from the parent console (closing the installer/terminal window no longer kills the tray), single-instance guard (second launch activates the existing window), panic-proof window procedure (a fault in paint/timer handling can no longer abort the process), poison-tolerant locks, tray icon add with retry + first-run balloon, visible MessageBox instead of a silent flash-exit when window creation fails, correct application-icon fallback.
- The native window/tray app is the primary UI now; the web console stays available explicitly via `aether.exe gui`.

## 0.12.0 — 2026-12-29

- Bloom pre-filter over SHA-256 signature hashes (instant clean-file reject).
- ScriptGuard: obfuscated PowerShell/VBS/JS detection; Windows AMSI client (`AmsiScanString`) when available.
- PromptGuard: prompt-injection patterns in text files and clipboard (EN/RU).
- Native realtime folder monitor (`ReadDirectoryChangesW`) in tray app and Windows service; Clipboard Guard (crypto-address swapper, phishing links); LOLBin watch; game mode.
- Windows service mode: `aether service install|start|stop|status|remove` (AetherService, auto-start).
- Installer deep registration: AetherSensor kernel service (auto-start) + AetherService; honest unsigned-driver guidance (test-signing / EV cert), never silently weakens enforcement.
- Kernel Ob callbacks made anti-cheat-safe: strip VM access only from a small protected set (lsass/browsers…), never touch anti-cheat processes or games.
- `aether explain` — offline plain-language verdict explanations from every engine.
- Abuse.ch URLhaus feed added to `aether update` sources.
- Anti-cheat compatibility contract documented in `installer/INSTALL_NOTES.txt`.

## 0.11.0 — 2026-12-29

- Native Windows application (`aether app`): tray icon, flat black/blue UI without gradients, animated sidebar, settings screen in-app; closing hides to tray.
- Installer: drops `aether.ico`, enables tray autostart, launches into tray.
- 17-component settings registry (`aether settings`, GUI, native app) — disable neural/YARA/ClamAV/DNS/VT/USB/mail/kids/sandbox/etc.
- YARA rules engine (14 built-in rules; user rules in data dir) and ClamAV-format engine (.hdb/.hsb/.ndb).
- Neural network retrained on a larger open corpus (theZoo extracts + clean set; holdout 95.2%).
- `aether engines` / `aether standards` inventory & standards-alignment commands.
- Binary renamed to `aether.exe`; new shield icon.

## 0.10.0

- Neural-network classifier layer (MLP over generic + deep-PE features), `nn` CLI, GUI card/toggle.
- Deep PE scanning (`--deep`), parallel scans (`--jobs`), driver signature audit, sandbox detonation, persistence hunt, browser extension audit, USB audit.
- Published on GitHub; signed self-update from GitHub Releases.
