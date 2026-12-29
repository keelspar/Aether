# Sentinel AV kernel driver

Two native kernel components that turn Sentinel AV from a pure userspace
scanner into a real-time protection product:

| Component | File | Role |
|---|---|---|
| Windows driver | `sentinel.c` → `sentinel.sys` | Minifilter (file exec/write blocking), process notify, registry autostart guard, Ob handle stripping, WFP IPv4 blocking |
| Linux module | `linux/sentinel_lkm.c` → `sentinel_lkm.ko` | kretprobe on `do_sys_openat2` (exec-open verdicts), `sched_process_exec` tracepoint, netfilter LOCAL_OUT IP blocking |
| Userspace agent | `../src/driver.rs` (`sentinel-av driver`) | Receives kernel events, scans with the engine, answers allow/block/quarantine; manages install/start/stop and IP blocklists |

## Windows: build (no WDK required)

```sh
driver/build.sh        # needs ~/wintoolchain (LLVM-MinGW), see ../tools/fetch-toolchains.sh
# produces driver/build/sentinel.sys (PE32+ native, imports ntoskrnl/FLTMGR/fwpkclnt)
```

Headers: MinGW `ddk/ntddk.h` + `ddk/ntifs.h`, a copy of ReactOS'
`fltkernel.h` patched to WDK layouts/values (`fltmgr.h`), and hand-written
WFP declarations (`fwpsk_lite.h`, self-contained because MinGW's
`fwptypes.h` pulls in `windows.h`). Import libraries for FLTMGR.SYS and
fwpkclnt.sys are generated from `.def` files with `llvm-dlltool`.

## Windows: load & test

The `.sys` produced here is **unsigned** — Windows x64 will refuse it
outside test-signing mode:

```
bcdedit /set testsigning on        (elevated, reboot)
sentinel-av.exe driver install     (elevated cmd; sentinel.sys sits next to the exe)
sentinel-av.exe driver start
sentinel-av.exe driver             (verdict agent — keep running, elevated)
sentinel-av.exe driver status
```

Unload: `sentinel-av.exe driver stop`, `... driver remove`,
`bcdedit /set testsigning off`.

For production: sign with an EV code-signing certificate and submit for
Microsoft attestation signing (`inf2cat` + `signtool`); see `sentinel.inf`.

## Linux: build & load

```sh
sudo apt install linux-headers-$(uname -r)   # Debian/Ubuntu
make -C linux                                  # or kbuild: make -C /lib/modules/$(uname -r)/build M=$PWD/linux modules
sudo insmod linux/sentinel_lkm.ko
sentinel-av driver                             # agent (netlink unit 31)
sentinel-av driver push-ips blocked_ips.txt
```

The Linux module source is **not compiled in the dev sandbox** (no matching
kernel headers there) — expect small API adjustments on your kernel;
the Windows driver above *is* cross-compiled and verified as a PE image.

## Behaviour / fail policy

- **No agent connected** → driver is transparent (everything allowed,
  events counted as dropped). Safe default: a dead agent never bricks the box.
- **Agent connected, verdict timeout (3 s)** → file exec/write and registry
  autostart writes fail *closed* (blocked); process events fail open
  (the process is already running; the agent kills it instead).
- **Our own data dir** (`...\.sentinel-av\...`) and the agent process are
  exempt from file events, avoiding recursion and self-blocking.
- **Ob stripping** removes VM read/write/operation from process handles
  for non-system, non-agent requestors (anti-injection / anti-tamper);
  disable with policy flag `SA_POL_OB` if it interferes with debuggers.

## Known limitations (v1)

- Windows build is unsigned; needs test-signing or proper signing to load.
- WFP GUID constants (`fwpsk_lite.h`) are the published values — verify
  against WDK `fwpmk.h` when building with the real WDK. The userspace
  agent also mirrors IPs into Windows Firewall rules, so IP blocking works
  even if a GUID mismatches (filter-add failures are logged, never fatal).
- File-write verdicts judge path + writer reputation; content hashing
  inside the kernel (FltReadFile + BCrypt) is the planned next step.
- Linux verdict waits are serialized (one at a time) in v1; IPv6 filtering
  and `O_PATH` handling are TODOs.
