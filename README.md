# Aether

**Aether** (engine/binary name: `sentinel-av`) — open-source antivirus written from scratch in **Rust**, zero external crates. Includes signature/heuristic/deep-PE detection, a **neural-network classifier** (`nn`), sandbox detonation, driver-signature audit, persistence hunt, browser-extension and USB audits, DNS filtering, encrypted vault, and a web GUI.

The detection engine (archive unpacker, MD5/SHA-1/SHA-256/SHA-512,
Ed25519 signature verification) is memory-safe and has no supply-chain
attack surface. Built-in **self-protection**: executable-integrity manifest,
checksummed signature database, anti-tamper guard during scans, locked-down
data directory (mode 0700) holding the quarantine.

## Commands

```
sentinel-av init                      create DB + integrity manifest + test samples
sentinel-av update                    download fresh signatures from several feeds (+ DNS blocklist)
sentinel-av scan <path> [options]     scan a file or directory
    --quarantine                      move infected files to quarantine
    --no-heuristics                   disable heuristic analysis
    --no-archive                      do not unpack/scan inside archives
    --deep                            deep PE analysis (sections/imports/TLS/entropy/carving)
    --jobs N                          parallel scan worker threads (default: all cores)
    --no-neural                       disable the neural-network classifier layer
sentinel-av gui [--port N]            web GUI dashboard (default http://127.0.0.1:8765)
sentinel-av watch <paths> [options]   background auto-check of new/changed files
    --interval S                      polling interval in seconds (default 5)
    --quarantine                      auto-quarantine infected finds
sentinel-av cve-scan [--ecosystem X]  check installed packages & settings against CVE DB
sentinel-av dns-filter [--port 5353] [--upstream ip:53]   run AdGuard-style DNS filter
sentinel-av dns-check <url|domain>    vet a link/domain (blocklist + live DNS resolution)
sentinel-av self-update [--check]     signed self-update from GitHub Releases
sentinel-av drivers                     kernel driver + signature audit (BYOVD watchlist)
sentinel-av sandbox <file> [--seconds N] detonation sandbox (run ONLY in a VM/lab!)
sentinel-av persist                     persistence hunt (Run keys, tasks, services, WMI, IFEO)
sentinel-av extaudit                    browser extension audit
sentinel-av usbaudit                    USB device audit (BadUSB heuristics)
sentinel-av nn predict <files...>       neural-network scoring of files (ML layer)
sentinel-av nn train --malware <dir> --clean <dir> [--epochs N] [--out <file>]
                                        train the NN classifier on your own labeled samples
sentinel-av nn info                     current model info (user-trained vs bundled)
sentinel-av selfcheck                 run self-protection checks
sentinel-av quarantine-list           list quarantined files
sentinel-av quarantine-restore <id>   restore a quarantined file
sentinel-av version
```

Settings live in `~/.sentinel-av/config.txt` (`key=value`): `gui_port`,
`dns_port`, `dns_upstream`, `watch_interval`, `github_repo` — half of them are
also editable from the GUI.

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
(≈86k domains, StevenBlack hosts) is refreshed by `sentinel-av update`.

To enable system-wide: run `sentinel-av dns-filter --port 53` (root) and put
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
   (`{"version","binary","sha256","notes"}`), the `sentinel-av-linux-x64`
   binary, and `release.json.sig` — the Ed25519 signature of the exact
   manifest bytes, made **offline** with `tools/sign_release.py sign`.
2. `sentinel-av self-update` downloads manifest + signature from
   `github.com/<repo>/releases/latest/download`, verifies the signature with
   the public key embedded in the binary (`EMBEDDED_PUBKEY_HEX` in
   `src/self_update.rs`), checks the binary's SHA-256 against the signed
   manifest, backs up the current binary to `sentinel-av.bak` and atomically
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
./target/release/sentinel-av init
./target/release/sentinel-av update
./target/release/sentinel-av scan test_samples
./target/release/sentinel-av scan test_archives    # EICAR hidden inside zip/gzip
./target/release/sentinel-av gui                   # open http://127.0.0.1:8765
./target/release/sentinel-av watch ~/Downloads     # background auto-check
./target/release/sentinel-av cve-scan              # CVE audit with fix proposals
./target/release/sentinel-av dns-filter --port 5353
./target/release/sentinel-av dns-check https://example.com
./target/release/sentinel-av selfcheck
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
- `sentinel-av update --offline pack.zip` — проверка подписи и SHA-256 файлов пака,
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
- Установщик на чистом Rust (`installer/stub.rs`): встраивает `sentinel-av.exe`,
  ставит в `%ProgramFiles%\Sentinel AV` (фолбэк — `%LOCALAPPDATA%`), создаёт ярлыки,
  пишет README. Итог: `SentinelAV-Setup.exe` (~2.4 МБ).

### Честные ограничения
- Это userspace-антивирус уровня ClamAV: без кернел-драйвера он не перехватывает
  процессы как Касперский/Defender. Используйте как вторую линию защиты.
- GUI без аутентификации и биндится на все интерфейсы — только доверенная сеть/localhost.
- Бинарь не подписан EV-сертификатом: SmartScreen может показать предупреждение.
