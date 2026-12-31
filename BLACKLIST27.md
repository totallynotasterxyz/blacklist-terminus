# BLACKLIST//27 — Omega's wipe, reborn on iOS 27

An on-device successor to two dead tools:

| ancestor | mechanism | died |
| --- | --- | --- |
| **Whitelist** ("Blacklist") — jailed app, MacDirtyCow CVE-2022-46689 | un-blacklisted enterprise-signed apps | iOS 15.0–16.1.2 only |
| **Omega** (jailbreak.party) — Python + `pymobiledevice3` | sparse-restore replaces the revoke databases with directories, so `misagent`/`installd`/`trustd` fail every write | explicitly refuses iOS ≥ 27 |
| **BLACKLIST//27** (this app) | Terminus kernel R/W → RemoteCall into each owning daemon → `unlink` + `mkdir` in that daemon's own context | iOS 27.0–27.2.1 (Terminus range; fixed upstream in 27.3) |

For ≤ 26.x keep using Omega. For 27.0–27.2.1 on a validated Terminus
machine/build row, use this. For 27.3+, wait for the next primitive.

## The ledger

Exactly Omega's target list, mapped to the daemon that owns each database:

| path | owner tested first | fallbacks |
| --- | --- | --- |
| `/var/db/MobileIdentityData/Rejections.plist` | `misagent` | `installd`, `SpringBoard` |
| `/var/db/MobileIdentityData/AuthListBannedUpps.plist` | `misagent` | `installd`, `SpringBoard` |
| `/var/db/MobileIdentityData/AuthListBannedCdHashes.plist` | `misagent` | `installd`, `SpringBoard` |
| `/var/protected/trustd/valid.sqlite3` | `trustd` | `installd`, `SpringBoard` |
| `/var/protected/trustd/valid.sqlite3-wal` | `trustd` | `installd`, `SpringBoard` |
| `/var/protected/trustd/valid.sqlite3-shm` | `trustd` | `installd`, `SpringBoard` |

A target is **DEAD** only when `mkdir` succeeds inside a target process —
a directory now occupies the path and the owner daemon gets `EISDIR` on
every later create/write, which is Omega's persistence trick without a
backup restore. Anything else is reported as `DENIED`/`FAILED` with the
remote return codes in the ledger row; the app never claims a tombstone
it did not verify.

## How a wipe runs (`app/revokewipe/wipe_engine.m`)

1. **OS gate** — rejects anything but 27.0–27.2.1 before touching the kernel.
2. **Jailed attempt** — `unlink`/`mkdir` from the app itself. Expected to be
   `EPERM` under the sandbox; the codes go straight into the ledger so the
   escalation below is never theatre.
3. **Terminus session** — `krw_init` + `RCDemoResolveTarget`, identical to
   upstream `DemoRun`.
4. **Primary: APFS inode path** (`app/revokewipe/apfs_wipe.m`, after
   Cyanide's `terminus_sbx` method) — sandbox-token escape (clear our own
   extension record's path length, get real `/` + `/private/var` tokens),
   then verified APFS fsnode chown/chmod of each file and its parent
   (fsnode matched against `lstat` ino/uid/gid/mode, or proven by a
   namecache walk from the root vnode when DAC blocks even `lstat`), then
   per-target replacement, transactionally (a failure restores the file's
   original owner/mode — a half-chowned regular file is what makes trustd
   surface `SQLITE_READONLY`): plists become directories; `valid.sqlite3`
   becomes a sanitized copy of itself (real schema, every row deleted,
   VACUUM, WAL header) installed mode `0444` owned by this app — trustd
   reads it cleanly (zero rows) but can neither write revocations into it
   nor chmod it back, and its `-wal`/`-shm` sidecars are removed so they
   recreate fresh beside it. A v1 directory tombstone on the sqlite file
   converts to an empty WAL-header DB (schema already gone). Parent
   ownership/mode restored after. Kernel R/W only — no code executes in
   any daemon. Tokens cached per boot in `NSUserDefaults`.
   Why not a directory or `/dev/null` symlink for the sqlite file?
   Measured SQLite unix-VFS semantics: directory → `CANTOPEN`/`IOERR_READ`
   even on reads; `/dev/null` symlink canonicalizes sidecars into `/dev`
   and every write fails `SQLITE_READONLY_DIRECTORY` — same user-visible
   string. The 0444 WAL DB is the strongest static tombstone: clean reads,
   revokes never persist, only background ingest writes log READONLY.
5. **Fallback: per-target RemoteCall** — `krw_duo_wipe_remote` (new in
   `app/remotecall/duo_milestone.m`) reuses the proven exception-port
   executor, drops the SpringBoard-only overlay stage, and instead
   remote-calls `unlink`, `mkdir(path, 0755)`, `access(path, F_OK)` inside
   the owning daemon. Session-teardown/quarantine semantics are unchanged:
   a quarantined session stops the run and demands a reboot.
6. **Teardown** — `krw_deinit`, unless quarantined (carrier kept intact
   until reboot, as upstream does).

## iPhone 17 / MIE notes (A19, iPhone18,*)

MIE = synchronous EMTE allocation tagging (4-bit tag per 16-byte granule in
pointer bits 59:56) in the kernel and 70+ userland processes on A19/A19 Pro,
with tag storage SPTM-protected even under kernel compromise. Terminus
ships iPhone18,1/2/3/4 rows (42-bit, `KRWRemote448`; 18,1 has builds
`24A446` + `24B156` only).

Evidence found (Dec 2026, upstream PRs): multiple contributors claim
physical iPhone18 KASLR + mapped R/W + RemoteCall `getpid`/`overlay=PASS`
— PR#26 iPhone18,1/24B156, PR#8 iPhone18,2/24B156, PR#34 iPhone18,3/24B156
(two boots). All single-run, screenshot-free, closed-unmerged; the
maintainer's own documented validation is iPhone12,5 (A13). Nobody
mentions MIE anywhere. Open PR#65 (M1 iPad, also 42-bit) argues the
opposite of upstream on pointer-tag preservation: re-merging the tag
nibble rebuilds non-canonical `0xf4fffe…` addresses that fault, and
dropping the re-merge made their full chain pass. The downstream
synthesis (kolbicz/Cyanide main, `gKernelUsesMTE` gate; ClutchKickin's
iPhone18,2 MTE-fix fork) resolves it: **preserve the tag only on MTE
kernels, canonicalize on non-MTE 42-bit** — this fork now does exactly
that in `krw_access_pointer`/`RCDecodeSMRPointer`
(`krw_kernel_uses_mte()`, gated on iPhone18,*/19,*). Known adjacent
failure: Cyanide issue #140 — kernel R/W fine on iPhone18,2 but
SpringBoard tweak-apply panics `Kernel tag check fault`; and a
lara-f2-air RemoteCall variant panics the same way on iPhone18,4 while
a pure Cyanide probe passes `getpid` on the same device. Executor
behavior is variant- and process-sensitive, which is why the probe
ladder below rehearses the actual wipe primitives, not just `getpid`.

Adaptations in this fork for the MIE tier:

- **KRW-only primary path:** the APFS stage (step 4 above) needs no
  RemoteCall at all, sidestepping executor/MIE fragility in daemons;
  RemoteCall remains fallback. Its offsets are the xnu-13432 baseline
  Cyanide runs on iPhone18,2 (`proc_ro.p_ucred=0x30` invariant across
  their records; `cr_label=0x78`, label/extension/fsnode constants as in
  `terminus_sbx.m`) — every write is still proven by readback + `lstat`
  before being believed, and +layout checks (proc_ro backref) fail closed.
- **Ladder, not leap:** on iPhone18,*/19,* the RemoteCall fallback first
  runs a rehearsal probe session (`krw_duo_probe_remote`: getpid + remote
  malloc/setjmp-copy/access) inside each candidate daemon. Only a clean
  probe proceeds to the wipe session there. A probe death localizes the
  fault to the executor contract (NO_PTRAUTH state delivery, TRO dance)
  instead of mid-payload inside trustd.
- **Buffer slack (real bug fixed):** the wipe payload's `setjmp` chunk
  copies spill a full jmp_buf per chunk; the remote allocation now carries
  0x400 bytes of granule-rounded slack so the last chunk cannot write into
  the adjacent tagged granule on EMTE.
- **Tag-tolerant state validation:** PC/SP checks mask tag/PAC bits before
  range validation (raw values logged on rejection), and EMTE tag faults
  (EXC_BAD_ACCESS subcodes 0x106/0x107) restore the original thread state
  instead of replaying the faulting instruction.
- The wipe payload itself needs no ObjC class/selector translation (libc
  only: `malloc`/`setjmp`/`unlink`/`mkdir`/`access`), avoiding the
  host-slide-translated class/SEL hazard the overlay path carries.

## Honest limits

- **Not device-verified here.** This was written and statically checked in a
  Linux/Termux environment with no iOS 27 hardware or Xcode 27. The
  RemoteCall executor, teardown, and quarantine paths are upstream's proven
  code with only the payload stage swapped; the daemon-mapping and the
  `misagent` process name are the parts to validate first on hardware.
- **Open-fd caveat (same as Omega):** a daemon already holding `valid.sqlite3`
  open keeps writing to the orphaned inode after `unlink`. The tombstone
  stops *recreation*, and a reboot after the wipe seals it —
  which is why the app says "reboot to seal persistence and prove it," and
  why upstream asks for a full reboot before each RemoteCall run.
- **Residual ingest log line:** with no static tombstone can writes both
  succeed silently and never persist (silent writes need a writable
  regular file beside its sidecars, which by definition retains rows).
  The 0444 WAL tombstone accepts a background `SQLITE_READONLY` log_only
  if trustd tries to ingest a *new* revocation; launch-check reads are
  clean. RemoteCall fallback still directory-tombstones the sqlite file
  (older semantics) if the APFS path fails.
- **No SPTM/PPL/TXM bypass.** Terminus is kernel R/W only; this app does not
  permasign, install tweaks, or escape to root. It makes the *existing*
  daemons delete their own revoke records.
- **Sideloading still needs a signer** (SideStore/Feather/AltStore/a cert).
  BLACKLIST//27 removes revokes; it does not sign IPAs.

## Device test checklist

1. Full reboot. Launch, confirm the gate badge says `27.x COVERED` and
   (on iPhone 17) `A19 · MIE`. Note the exact build in the device line —
   iPhone18,1 rows exist only for `24A446`/`24B156`.
2. `KRW POC` passes; `REMOTECALL` proves the SpringBoard path on this boot.
   On the MIE tier a tag-check panic here (cf. Cyanide #140) means the
   executor contract, not the ledger — reboot and stop there.
3. ANNIHILATE → confirm. On the MIE tier the engine probes each daemon
   (rehearsal session) before wiping inside it; watch for `probe pass`
   then codes per row (`unlink=0 mkdir=0` in `trustd`/`misagent` is the
   good shape).
4. Reboot. Relaunch: jailed attempt should now report the tombstone state,
   and a previously revoked sideloaded app should launch again.
5. If a row reads `DENIED`, the console keeps every candidate's codes —
   that is the datum needed to fix the daemon mapping for your build.

## Build

Requires Xcode 27 / iPhoneOS27 SDK (the Terminus ANE sources do not compile
under Xcode 26) and a self-hosted `terminus-ios` runner for CI, same as
upstream:

```sh
xcodebuild -project Terminus.xcodeproj -scheme Terminus \
  -configuration Release -sdk iphoneos \
  -destination 'generic/platform=iOS' \
  CODE_SIGNING_ALLOWED=NO clean build
# -> BLACKLIST27.ipa via the Payload packaging step in .github/workflows/build.yml
```

New code: `app/revokewipe/wipe_engine.{h,m}` (engine + ledger),
`app/revokewipe/apfs_wipe.{h,m}` (token escape + APFS inode wipe, after
Cyanide's GPL-3.0 `terminus_sbx` / FilzaJailed27 sandbox_token method),
`krw_duo_wipe_remote` + `RCDuoRunWipe` + `krw_duo_probe_remote` in
`app/remotecall/duo_milestone.{h,m}` (executor payload + MIE probe),
MTE-gated tag policy in `sources/krw/krw_util.{h,m}`, rewritten
`app/content_view.swift` (ledger UI). Everything else is upstream
Terminus, GPL-3.0.
