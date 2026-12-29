# Aether

**Aether** — open-source antivirus written from scratch in **Rust**, zero external crates. Layers that run together on every file:

- **Signatures** (SHA-256/MD5/SHA-1/hex patterns) with a **Bloom pre-filter**, multi-source feeds (ThreatDefence, botvrij.eu, ClamAV, Abuse.ch URLhaus)
- **Heuristics + deep PE analysis** (sections, imports, TLS, mitigations, embedded-PE carving)
- **Neural-network classifier** (`nn`, MLP over 48 features) — an additional layer, never a replacement
- **YARA rules engine** (14 built-in rules + user rules) and **ClamAV-format databases** (.hdb/.hsb/.ndb)
- **ScriptGuard** — obfuscated PowerShell/VBS/JS detection, on Windows also via **AMSI**
- **PromptGuard** — prompt-injection patterns in files and clipboard
- Sandbox detonation, driver-signature audit, persistence hunt, browser-extension and USB audits, DNS filtering, encrypted vault

On Windows it ships as a **native tray application** (`aether app` / just `aether.exe`) with a flat black/blue UI, plus a watchdog **Windows service** and an optional **kernel sensor** — all registered by the installer. A web console (`aether gui`) is included too. Every component can be switched off individually (`aether settings`, GUI Settings page, or the tray app).

The detection engine (archive unpacker, MD5/SHA-1/SHA-256/SHA-512,
Ed25519 signature verification) is memory-safe and has no supply-chain
attack surface. Built-in **self-protection**: executable-integrity manifest,
checksummed signature database, anti-tamper guard during scans, locked-down
data directory (mode 0700) holding the quarantine.

## Screenshots

<p align="center"><img src="docs/screenshots/01-overview.png" alt="Aether overview: protection score, stats and 14-day detection chart" width="920"></p>

| Threat journal | Component toggles |
|---|---|
| <img src="docs/screenshots/03-journal.png" alt="Threat journal" width="440"> | <img src="docs/screenshots/05b-components.png" alt="Component toggles" width="440"> |

| Scan | Quarantine |
|---|---|
| <img src="docs/screenshots/02-scan.png" alt="Scan page" width="440"> | <img src="docs/screenshots/04-quarantine.png" alt="Quarantine" width="440"> |

<p align="center"><img src="docs/screenshots/06-network.png" alt="Network page" width="760"></p>

(The web console is shown; the native Windows app uses the same flat black/blue design.)

## Commands

```
aether init                      create DB + integrity manifest + test samples
aether update                    download fresh signatures from several feeds (+ DNS blocklist)
aether scan <path> [options]     scan a file or directory
    --quarantine                      move infected files to quarantine
    --no-heuristics                   disable heuristic analysis
    --no-archive                      do not unpack/scan inside archives
    --deep                            deep PE analysis (sections/imports/TLS/entropy/carving)
    --jobs N                          parallel scan worker threads (default: all cores)
    --no-neural                       disable the neural-network classifier layer
aether gui [--port N]            web GUI dashboard (default http://127.0.0.1:8765)
aether watch <paths> [options]   background auto-check of new/changed files
    --interval S                      polling interval in seconds (default 5)
    --quarantine                      auto-quarantine infected finds
aether cve-scan [--ecosystem X]  check installed packages & settings against CVE DB
aether dns-filter [--port 5353] [--upstream ip:53]   run AdGuard-style DNS filter
aether dns-check <url|domain>    vet a link/domain (blocklist + live DNS resolution)
aether self-update [--check]     signed self-update from GitHub Releases
aether drivers                     kernel driver + signature audit (BYOVD watchlist)
aether sandbox <file> [--seconds N] detonation sandbox (run ONLY in a VM/lab!)
aether persist                     persistence hunt (Run keys, tasks, services, WMI, IFEO)
aether extaudit                    browser extension audit
aether usbaudit                    USB device audit (BadUSB heuristics)
aether nn predict <files...>       neural-network scoring of files (ML layer)
aether nn train --malware <dir> --clean <dir> [--epochs N] [--out <file>]
                                        train the NN classifier on your own labeled samples
aether nn info                     current model info (user-trained vs bundled)
aether selfcheck                 run self-protection checks
aether quarantine-list           list quarantined files
aether quarantine-restore <id>   restore a quarantined file
aether version
```

Settings live in `~/.sentinel-av/config.txt` (`key=value`): `gui_port`,
`dns_port`, `dns_upstream`, `watch_interval`, `github_repo` — half of them are
also editable from the GUI.

## Windows installation (installer, service, kernel sensor)

`Aether-Setup.exe` installs `aether.exe` + `aether.ico` + `sentinel.sys`, creates Start Menu/Desktop shortcuts, enables tray autostart, and registers two auto-start services (best effort, admin rights):

- **AetherService** (userspace, `aether service install|start|stop|status|remove`) — realtime folder monitoring, Clipboard Guard and LOLBin watch without a window.
- **AetherSensor** (kernel, `sentinel.sys`) — file-system minifilter (altitude 321000, standard AV band), process/registry/WFP callbacks. **This build's driver is unsigned**: stock Windows (Secure Boot/HVCI) refuses to load it. The service entry is created anyway; enable test-signing (`bcdedit /set testsigning on`, reboot) for development, or ship an EV-signed `.sys` for production. The installer never weakens signature enforcement silently.

Anti-cheat compatibility is a design rule for the sensor: VM-access stripping applies **only** to a small protected set (lsass, browsers, …); if either side of a handle open is a known anti-cheat component (EAC/BattlEye/Vanguard/Ricochet/FACEIT), the driver does nothing; game processes are never touched, nothing is injected or killed. Details in `installer/INSTALL_NOTES.txt`.

New-ish commands: `aether explain <path>` / `aether explain --text ...` (offline plain-language verdict explanations), `aether settings`, `aether engines`, `aether standards`, `aether service ...`.

## Web GUI (`gui`)

Zero-dependency HTTP server (binds 0.0.0.0) serving a single-page dashboard
(no external assets): **Обзор** (DB status/self-protection), **Сканирование**
(archives included) + watch journal, **Карантин**, **Уязвимости CVE** with
one-click fixes, **DNS-фильтр** controls and live query log, **Проверка
ссылок**, **Настройки** (incl. DB update and signed self-update buttons).

> There is no authentication — keep the GUI port on a trusted network.

## Auto-check (`watch`)

Polling monitor: new/changed files in the watched trees are scanned
immediately (signatures + heuristics + archives), alerts go to stdout and
`~/.sentinel-av/watch.log`; the signature DB is hot-reloaded after `update`.
Run it under systemd/tmux for permanent on-access-ish protection.

## CVE & settings audit (`cve-scan`)

Enumerates installed packages (dpkg/rpm), queries the keyless **OSV**
database server-side per package, then — per affected package — fetches one
full advisory to learn the fixed version (only suggesting it when it is
genuinely newer than the installed one, compared with `dpkg
--compare-versions`). Output is grouped per package with the exact
remediation command, e.g.:

```
• curl 8.14.1-2+deb13u7 — CVE затронуто: 91
  исправлено в версии 8.16.0-1
  >>> Рекомендуемое исправление: sudo apt-get install --only-upgrade curl=8.16.0-1
```

It also audits settings (DB freshness, data-dir/quarantine permissions,
integrity manifest, `PermitRootLogin yes` in sshd_config, system resolver not
pointing at the DNS filter…) and the safe ones can be auto-fixed from the GUI
**«Исправить»** buttons (`cve::apply_fix`).

## DNS filtering & link checking (`dns-filter`, `dns-check`)

AdGuard-style local DNS server: domains from the blocklist
(`0.0.0.0`/`||domain^`/plain formats; www-independent suffix matching) get
`NXDOMAIN`, everything else is forwarded to the upstream resolver
(`/etc/resolv.conf` first nameserver, fallback 8.8.8.8). The blocklist
(≈86k domains, StevenBlack hosts) is refreshed by `aether update`.

To enable system-wide: run `aether dns-filter --port 53` (root) and put
`nameserver 127.0.0.1` in `/etc/resolv.conf`; or point a browser's DOH/DNS
settings at 127.0.0.1:5353.

`dns-check https://suspicious.example/path` extracts the domain, checks the
blocklist and performs a live A/AAAA/CNAME resolution — verdict + addresses.

## Signature DB & `update`

Matched by **SHA-256, MD5, SHA-1 and content strings**; integrity-checksummed:

```
H|<sha256>|<name>   M|<md5>|<name>   1|<sha1>|<name>   S|<string>|<name>
# sha256: <checksum of all lines above>
```

`update` aggregates ThreatDefence (SHA-256/MD5), botvrij.eu/NCSC (with family
names) and ClamAV `daily.cvd` (`.hdb`/`.hsb`, millions of signatures) plus the
DNS blocklist. Network access goes through the system's `curl`/`wget`;
unreachable feeds are skipped and reported in `db_sources.json`.

## Archive scanning

ZIP (stored + DEFLATE) and gzip are unpacked **in memory** by magic bytes and
scanned recursively (depth ≤ 8, ≤256 MB uncompressed, ≤4096 entries — zip-bomb
protections). Detections carry the member path (`a.zip/inner.zip/x.bin`).
A member inside an archive can't be quarantined separately — quarantine the
outer file. `--no-archive` disables unpacking. The from-scratch DEFLATE code
is regression-tested against real zlib streams (`src/fixtures/`).

## Signed self-update from GitHub (`self-update`)

Free (self-generated) signature scheme — no paid code-signing certificate:

1. Publish a GitHub Release containing `release.json`
   (`{"version","binary","sha256","notes"}`), the `aether-linux-x64`
   binary, and `release.json.sig` — the Ed25519 signature of the exact
   manifest bytes, made **offline** with `tools/sign_release.py sign`.
2. `aether self-update` downloads manifest + signature from
   `github.com/<repo>/releases/latest/download`, verifies the signature with
   the public key embedded in the binary (`EMBEDDED_PUBKEY_HEX` in
   `src/self_update.rs`), checks the binary's SHA-256 against the signed
   manifest, backs up the current binary to `aether.bak` and atomically
   renames the new one into place. `--check` only reports availability.

Set your repo via `github_repo` in config.txt or `SENTINEL_AV_REPO`
(`SENTINEL_AV_UPDATE_BASE` overrides the whole base URL).

> ⚠️ **Private key**: `release-keys/signing_key.hex` was generated for this
> workspace. Move it somewhere safe/offline (it's the only secret — anyone
> holding it can sign malicious "updates"), and never commit it to git.
> To rotate: `python3 tools/sign_release.py keygen <newfile>`, paste the new
> public key into `src/self_update.rs`, rebuild, re-publish.

Ed25519 verification is implemented from scratch in `src/ed25519.rs`
(radix-2⁵¹ field arithmetic + SHA-512) and tested against RFC 8032 vectors
and a vector signed by the project key.

## Quick start

```bash
cargo build --release
./target/release/aether init
./target/release/aether update
./target/release/aether scan test_samples
./target/release/aether scan test_archives    # EICAR hidden inside zip/gzip
./target/release/aether gui                   # open http://127.0.0.1:8765
./target/release/aether watch ~/Downloads     # background auto-check
./target/release/aether cve-scan              # CVE audit with fix proposals
./target/release/aether dns-filter --port 5353
./target/release/aether dns-check https://example.com
./target/release/aether selfcheck
```

Exit codes: `0` clean/OK · `1` infections/CVE findings/blocked link ·
`2` usage error.

## Layout

- `src/main.rs` — CLI dispatch and commands
- `src/gui.rs` — web GUI (HTTP server + embedded dashboard)
- `src/watch.rs` — background file monitor
- `src/cve.rs` — CVE (OSV) checking + settings audit/auto-fix
- `src/dns_filter.rs` — AdGuard-style DNS filter + link checker
- `src/self_update.rs` — signed GitHub self-update
- `src/ed25519.rs`, `src/sha512.rs`, `src/md5.rs`, `src/sha1.rs`, `src/sha256.rs` — crypto from scratch
- `src/scanner.rs` — walking, hashing, recursion into archives
- `src/archive.rs` — DEFLATE/ZIP/gzip from scratch (+ zlib fixtures/tests)
- `src/signatures.rs` — database format + checksum-verified load
- `src/heuristics.rs` — heuristic scoring
- `src/self_protection.rs` — integrity manifest, tamper guard, lock
- `src/quarantine.rs`, `src/report.rs` — quarantine storage, reporting
- `src/update.rs` — multi-source signature updater; `src/net.rs` — curl/wget client; `src/json.rs` — JSON parser; `src/config.rs`, `src/timeutil.rs`
- `tools/sign_release.py` — maintainer release signer (pure Python Ed25519)


---

## Что нового в 0.2.0 (wave-3)

**Оптимизированное сканирование**
- Параллельный пул потоков (до 8) + персистентный кэш чистых файлов
  (`~/.sentinel-av/scan_cache.txt`, ключ: путь+размер+mtime → SHA-256).
  Бенчмарк (420 файлов): 5.4 c → 3.0 c холодный старт (2 ядра), 0.04 c с тёплым кэшем.
- Детект `autorun.inf` с шелл-исполнением (`open=`/`action=`/`shellexecute` → `Trojan.AutoRun`).

**Hex-паттерны сигнатур (как YARA/ClamAV .ndb)**
- Тип `P|` в базе: байты, `??` (любой байт), `{n}`/`{lo-hi}` разрывы, `*` = 0..4096.
- Импорт ClamAV `.ndb` hex-сигнатур (альтернации/негации пропускаются, а не мискомпилируются).
- Анкерный префильтр + fuel-лимит на паттерн — время сканирования ограничено даже на злых паттернах.

**Сильнее PE-эвристика**
- Структурный анализ PE32/PE32+: RWX-секции (+3), энтропия секции > 7.2 (+2),
  точка входа вне исполняемой секции, скоринг подозрительных импортов (инжекция, хуки, криптор-окружение).

**Работа офлайн**
- Подписанные офлайн-паки сигнатур: `tools/make_pack.py` собирает zip
  (`signatures.db` + `dns_blocklist.txt` + `manifest.json` + Ed25519-подпись манифеста).
- `aether update --offline pack.zip` — проверка подписи и SHA-256 файлов пака,
  атомарная установка с `.bak`, сброс кэша сканирования. Подделка отклоняется, старая БД не трогается.

**Постоянная проверка USB (`usb-guard`)**
- Новые съёмные носители автоматически ставятся на скан при подключении
  (Linux: `/proc/mounts` — `/media`, `/run/media`, `/mnt`; Windows: перебор логических дисков, тип REMOVABLE).
- `--quarantine` — сразу убирать заражённое в карантин.

**Мониторинг сети и MITM (`net-scan` / `netwatch`)**
- Бейзлайн шлюза (IP+MAC) и DNS-серверов как trust anchor (`~/.sentinel-av/net_baseline.txt`).
- Алерты: смена MAC шлюза (классический ARP-spoofing), смена IP шлюза, смена DNS-сервера,
  новые устройства в ARP-таблице. Лог: `netwatch.log`, алерты также в GUI.

**Сборка под Windows + установщик .exe**
- Кросс-сборка `x86_64-pc-windows-gnu` (rustc + zig cc; release с `panic = "abort"`).
- Установщик на чистом Rust (`installer/stub.rs`): встраивает `aether.exe`,
  ставит в `%ProgramFiles%\Sentinel AV` (фолбэк — `%LOCALAPPDATA%`), создаёт ярлыки,
  пишет README. Итог: `SentinelAV-Setup.exe` (~2.4 МБ).

### Честные ограничения
- Это userspace-антивирус уровня ClamAV: без кернел-драйвера он не перехватывает
  процессы как Касперский/Defender. Используйте как вторую линию защиты.
- GUI без аутентификации и биндится на все интерфейсы — только доверенная сеть/localhost.
- Бинарь не подписан EV-сертификатом: SmartScreen может показать предупреждение.
