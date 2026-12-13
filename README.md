# Amr's ATM Assessment

Offline, single-file PowerShell collector for **authorised** security assessments of
Windows-based ATMs — NCR Personas / APTRA in particular, but most checks apply to any
XFS terminal (Diebold, Wincor, KAL).

You copy one `.ps1` onto the terminal, run it, and walk away with a verbose log, a
machine-readable findings file, a scored security-baseline benchmark, a complete host
inventory, a self-contained HTML report, and the evidence you need to write the report.

With `-WindowsOnly` the same script assesses any Windows host, with every ATM check
switched off.

**Read-only by design.** The script never dispenses cash, never writes to an XFS device,
and never changes system configuration.

```powershell
.\Amrs-ATM-Automate-Script.ps1
```

---

## What it looks at

Seventeen phases, each isolated so one failing check cannot abort the run.

| # | Phase | Why it matters on an ATM |
|---|-------|--------------------------|
| 1 | Host context & software inventory | OS support status, patch currency, NCR/APTRA footprint, ATM application process identity, third-party remote-access agents |
| 2 | Local users & administrators | Blank-password flags, excessive local admins, built-in Administrator state |
| 3 | ATM service accounts & auto-logon | The `sstauto` family, group membership, cleartext `DefaultPassword` |
| 4 | UAC / elevation | `EnableLUA`, `AlwaysInstallElevated`, remote token filtering |
| 5 | Credential hunting | Registry, config files, Credential Manager, Wi-Fi PSKs, provisioning leftovers |
| 6 | eJournal & camera archives | Luhn-validated PAN and track-2 detection, archive ACLs, exposing SMB shares |
| 7 | Radmin hash extraction | Radmin 2.x MD5 **and** 3.x SRP verifier, hashcat-ready, full blobs preserved |
| 8 | XFS registry & SP integrity | Service-provider DLL bitness, signature and ACL; XFS tracing left enabled |
| 9 | XFS API direct interaction | `WFSOpen` from a non-ATM process, live cassette inventory, optional safe lock proof |
| 10 | Whitelisting & endpoint security | Solidcore mode and **updater list**, AppLocker enforcement, WDAC, PowerShell posture |
| 11 | **Kiosk / lockdown breakout posture** | Shell replacement, keyboard filter coverage, accessibility backdoors, safe-mode reachability, AutoPlay, browser surfaces |
| 12 | Local privilege escalation | Unquoted paths, weak service and task binary ACLs, writable PATH, WDigest, hive backups |
| 13 | Disk encryption & boot integrity | BitLocker, TPM, Secure Boot, hibernation — the offline-attack chain |
| 14 | Removable media & device control | USB storage policy, device-install restrictions, co-driver download, attached HID inventory |
| 15 | Network exposure | Listening services, firewall, RDP/NLA, SMB signing, named pipes, egress segmentation |
| 16 | **Security baseline benchmark** | About 300 PASS/FAIL controls with expected vs actual values and remediation, scored per section and per profile |
| 17 | **Host enumeration** | Complete inventory: accounts, software, services, drivers, processes, tasks, autoruns, ports, shares, firewall rules, certificates, devices |

### The two findings that carry an ATM report

Everything else supports these:

- **Phase 9** proves an arbitrary local process can reach the cash dispenser through the
  XFS Manager and read live cassette currency and note counts. CEN XFS performs no caller
  authentication, so this is the precondition every cash-out malware family depends on.
- **Phases 8 and 13** close the loop: a writable service-provider DLL, or an unencrypted
  disk in a top box opened with a common key, is a persistent implant in the device layer.

---

## Usage

```powershell
# Full assessment, secrets masked
.\Amrs-ATM-Automate-Script.ps1

# Radmin + XFS only, in 32-bit PowerShell so msxfs.dll actually loads
.\Amrs-ATM-Automate-Script.ps1 -Phases 7,8,9 -Relaunch32

# What a kiosk-level attacker sees, no admin needed
.\Amrs-ATM-Automate-Script.ps1 -AllowNonAdmin -Phases 11,12

# In-service terminal: never touch the device layer, skip the slow disk walks
.\Amrs-ATM-Automate-Script.ps1 -SkipXfsApi -Fast

# Baseline benchmark only, open the HTML report when done
.\Amrs-ATM-Automate-Script.ps1 -Phases 16 -OpenReport

# Full host inventory only
.\Amrs-ATM-Automate-Script.ps1 -AllowNonAdmin -Phases 17

# Any Windows machine, no ATM content: baseline + enumeration
.\Amrs-ATM-Automate-Script.ps1 -WindowsOnly
```

### Parameters

| Parameter | Effect |
|-----------|--------|
| `-OutputDir <path>` | Results location. Defaults to `.\Amrs Output`, falling back to `%TEMP%` if that is read-only (e.g. a write-protected USB stick) |
| `-Phases 1,2,9` | Run a subset. Default is all seventeen |
| `-WindowsOnly` | Assess a plain Windows host: phases 16 and 17 by default, ATM-only phases (1,3,6,7,8,9,10,11,14) and ATM-profile controls dropped even if requested |
| `-NoHtml` | Do not write the HTML report |
| `-OpenReport` | Open the HTML report in the default browser at the end |
| `-NoRedact` | Write PANs and secrets **unmasked**. Off by default |
| `-Fast` | Skip the deep recursive filesystem scans in phases 5 and 6 |
| `-SkipXfsApi` | Registry-only XFS assessment; no `Add-Type`, no device calls |
| `-ProveCdmLock` | Safe impact proof: `WFSLock` the dispenser, log, `WFSUnlock`. Asks for a typed confirmation unless `-Force` |
| `-Relaunch32` | Re-execute under 32-bit PowerShell for XFS compatibility |
| `-AllowNonAdmin` | Run unelevated to assess the low-privilege view |
| `-MaxScanSeconds` / `-MaxScanFiles` | Budgets for the filesystem walks (default 180s / 20000 files) |

### Requirements

- PowerShell 2.0 or later. WMI fallbacks are in place for WES7 / POSReady images where
  `Get-LocalUser`, `Get-NetTCPConnection` and friends do not exist.
- Local Administrator for full coverage. `-AllowNonAdmin` is supported and useful.
- Run **on** the terminal, not remotely.

---

## Output

```
Amrs Output/Run_2026-10-04_12-37-07/
├── ATM-Assessment.log           # full verbose log, UTF-8
├── ATM-Assessment-Report.html   # self-contained report (Windows-Baseline-Report.html with -WindowsOnly)
├── findings.json                # structured findings + benchmark summary + every control
├── findings.csv                 # findings, spreadsheet-friendly
├── controls.csv                 # every baseline control: expected, actual, status, remediation
├── enumeration.json             # the full host inventory, one object per table
├── enumeration.txt              # the same inventory as readable fixed-width tables
├── enumeration/                 # one CSV per inventory table
├── Radmin-Registry.reg          # registry export
├── Radmin-hashes.txt            # hashcat-ready candidate lines
└── blobs/                       # complete binary evidence, never truncated
```

The run directory ACL is set to the current user and Administrators, with inheritance
broken, because this output can contain credential material.

Exit code reflects the worst severity found: `10` critical, `11` high, `12` medium,
`0` clean, `2` a phase errored. Useful when wrapping the script in fleet tooling.

### Redaction

Masking is **on by default**. PANs are Luhn-validated before being masked to
`123456******3456[PAN-MASKED]`; track 2 is replaced wholesale; recovered passwords are
logged as `<REDACTED len=14 sha1=…>` so the same credential can be correlated across a
fleet without the plaintext ever reaching disk.

This matters: without it the assessment output is itself cardholder data sitting on a
production terminal. Use `-NoRedact` only when you have somewhere safe to put the result.

---

## Security baseline benchmark (phase 16)

Phase 16 checks the host against a hardening baseline, one control at a time. Every
control records what was **expected**, what was **actually** found, a **status** and the
**remediation**. The checks are read-only: policy is read with `secedit /export` and
`auditpol /backup` into temporary files, and from the registry, WMI and service state.

| Section | Covers |
|---|---|
| 1 Account policies | Password and lockout policy |
| 2 User rights | Every privilege that matters: who holds it vs who should |
| 3 Security options | LSA, SMB signing, NTLM, UAC, anonymous access, logon UI |
| 4 Services | Remote and legacy services that should be off |
| 5 Firewall | Profile state, default actions, logging |
| 6 Audit policy | Advanced audit subcategories |
| 7 Network | LLMNR, mDNS, NetBIOS node type, source routing, ICMP redirects, insecure SMB guest logons, SMBv1, hardened UNC paths |
| 8 System & logon | WDigest, LSA protection, Credential Guard, SEHOP, AutoPlay/AutoRun, installer elevation, logon UI, Print Spooler, DEP, event log sizes |
| 9 Components | Remote Assistance, Remote Desktop, WinRM, PowerShell logging, Microsoft Defender, Windows Update |
| 10 Endpoint hardening | Support lifecycle, patch age, disk encryption, TPM, Secure Boot, DMA protection, accessibility-binary hijacks, remote-access agents, PowerShell 2.0, unquoted and writable service paths, writable PATH |
| 11 ATM platform | Whitelisting, USB and device-install control, RDP, shell replacement, egress, hibernation, pagefile and crash dumps, Bluetooth/WLAN (skipped with `-WindowsOnly`) |
| 12 ATM physical & manual | Items a person must verify: BIOS password, boot order, dispenser protection, top-box lock, EPP, host-link encryption, anti-skimming, sealed ports (skipped with `-WindowsOnly`) |

**Statuses.** `PASS`, `FAIL`, `WARN` (partially met), `MANUAL` (verify by hand), `N/A`
(does not apply to this host) and `ERROR` (could not be read, usually because the run was
not elevated).

**Profiles.** `L1` is the baseline every host should meet, `L2` is defence in depth and
`ATM` is the ATM profile (PCI ATM Security Guidelines and vendor hardening practice).

**Scoring.** `Score = (PASS + 0.5 x WARN) / (PASS + FAIL + WARN)`. MANUAL, N/A and ERROR
are reported but never scored. The weighted score weights each control by severity
(Critical x10, High x5, Medium x3, Low x1). The risk level is driven by what failed: any
failed Critical control or Critical finding makes it `CRITICAL`, whatever the percentage.

This is a self-assessment against widely used Windows hardening guidance. It is not a
certification, and the control IDs are this tool's own numbering.

## Host enumeration (phase 17)

Phase 17 records the whole host, with nothing sampled or truncated, as tables in the HTML
report (collapsible, with a filter box) and as `enumeration.json`, `enumeration.txt` and
one CSV per table:

- **System:** host summary (OS, build, firmware, Secure Boot, VBS, WDAC, RDP, Defender),
  volumes with BitLocker state, hotfixes, installed software (64-bit, 32-bit and per-user),
  optional features, PowerShell and .NET runtimes, applied GPOs
- **Accounts:** local users with flags, last logon and password age; every local group and
  its members; user profiles; Credential Manager targets
- **Network:** adapters, listening ports and TCP connections mapped to processes, routes,
  ARP, hosts file, shares, mapped drives, known networks, proxy settings, enabled firewall rules
- **Services & processes:** services and kernel drivers with binary paths and publisher,
  running processes with command lines, every scheduled task with its action and account
- **Persistence:** Run keys, Winlogon, AppInit, IFEO, SilentProcessExit, LSA packages,
  BootExecute, print monitors, time providers, netsh helpers, cmd AutoRun, Active Setup,
  Startup folders, WMI event subscriptions
- **Security:** security products and EDR/logging agents, Defender exclusions,
  certificates, event log sizes
- **Devices:** every Plug and Play device, USB storage history, shadow copies
- **Files & environment:** PATH directories and who can write them, environment variables,
  credential stores and secret-bearing files

Command lines, environment values and task arguments go through the same redaction as the
rest of the output. Credential stores (unattend files, saved sessions, browser login
databases, SSH keys, cloud CLI credentials) are reported by **presence and size only**:
their contents are never read into the output.

## Windows-only mode

`-WindowsOnly` turns the script into a general Windows assessment. With no `-Phases` it
runs phases 16 and 17. ATM-only phases and ATM-profile controls are dropped even if you
list them; the generic phases (2, 4, 5, 12, 13, 15) can still be added with `-Phases`.
The report is titled for a Windows host and written as `Windows-Baseline-Report.html`.

## Severity colours

The console and the HTML report use one scale: **Critical** dark red, **High** red,
**Medium** dark yellow, **Low** light yellow, **Info** blue. On a VT-capable console the
exact colours are used; elsewhere the nearest console colour is.

---

## Kiosk breakout (phase 11)

An ATM is a kiosk, and the fascia is where most real engagements start. Phase 11 assesses
from inside the OS the controls an operator would be probing from the outside, so the two
halves of the test corroborate each other:

| At the fascia | What phase 11 checks |
|---|---|
| `Win+R`, `Win+E`, `Ctrl+Shift+Esc` | Keyboard Filter coverage, `DisableTaskMgr` / `NoRun` / `NoWinKeys`, whether Explorer is the shell |
| Shift ×5 sticky keys, `utilman` at the logon screen | Accessibility hotkey flags, ACLs and IFEO debugger hijacks on `sethc.exe` / `utilman.exe` / `osk.exe` |
| Two hard power cycles → safe mode | `bootstatuspolicy`, `recoveryenabled` |
| USB stick → AutoPlay or repair dialog | `NoDriveTypeAutoRun`, USBSTOR policy, device-install restrictions |
| USB keyboard or emulated mouse-as-keyboard | Device-class allowlisting, attached HID inventory |
| Plug in a consumer mouse → vendor software popup | Driver and device-metadata download policy |
| Links, print and save dialogs, developer tools | Browser and Chromium-embedded runtimes present on the image |

For the attacker-side technique catalogue — the shortcut tables, the Facedancer and
Flipper Zero recipes, URI handlers, the Android notes — use
[**ikarus23/kiosk-mode-breakout**](https://github.com/ikarus23/kiosk-mode-breakout).
This script is the defender-side mirror of that list: it tells you which of those
techniques the terminal is actually exposed to, and gives you the registry evidence to
put in the report. Run both.

ATM-specific additions worth trying at the fascia that are not OS-observable:
the operator-menu key sequence (**Enter → Clear → Cancel → 1 → 2 → 3** reaches the
operator menu on several brands; default master passwords are published in vendor
quick-reference guides), and the service keyboard in the top box.

---

## Notes on accuracy

A few things that trip people up, handled explicitly:

- **XFS is 32-bit.** A 64-bit PowerShell cannot P/Invoke a 32-bit `msxfs.dll`; it fails
  with `BadImageFormatException`. The script reads the PE machine type, tells you, and
  offers `-Relaunch32`.
- **`WFSStartUp` takes a version *range*.** Low word is the lowest acceptable version,
  high word the highest, each as `(minor << 8) | major`. An inverted range fails on a
  conforming manager.
- **The XFS registry `class` value may be a name or a number.** `"CDM"` and `3` both occur;
  assuming one silently skips every dispenser check on terminals using the other.
- **`Add-Type` invokes a compiler**, which application whitelisting usually blocks — and
  which generates an alert. Use `-SkipXfsApi` if you need to stay quiet.
- **`UF_PASSWD_NOTREQD` is not proof of a blank password.** It is reported as such and
  flagged for manual confirmation.

---

## Disclaimer

For authorised penetration testing only. Unauthorised access to an ATM is a criminal
offence in every jurisdiction that has them. Operate under a signed scope of work with
written permission from the ATM owner, and agree a maintenance window before touching
`-ProveCdmLock` on anything in service.

**Author:** Amr Kadry
