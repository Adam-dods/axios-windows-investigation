<div align="center">

<h1><picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/arxir-wordmark-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/images/arxir-wordmark-light.svg">
  <img src="docs/images/arxir-wordmark-light.svg" alt="Arxir" width="440">
</picture></h1>

### Windows Investigation Platform

> **Renamed project:** AXIOS (`axios-windows-investigation`) is now Arxir (`arxir`). The current published v2026.12.04 package still uses the AXIOS filenames and commands. Arxir commands below apply to a newly built Arxir candidate after its Windows checks pass. Existing report schemas and collector identifiers remain compatible.

**Evidence first. Honest about what it can't see.**

[![Release](https://img.shields.io/badge/Arxir-rename_candidate-blue?style=for-the-badge)](#release)
[![Windows](https://img.shields.io/badge/Windows-0078D6?style=for-the-badge&logo=windows&logoColor=white)](#quick-start)
[![Rust](https://img.shields.io/badge/Rust-000000?style=for-the-badge&logo=rust&logoColor=white)](#why-rust)
[![PowerShell](https://img.shields.io/badge/PowerShell-5391FE?style=for-the-badge&logo=powershell&logoColor=white)](#public-commands)
[![License](https://img.shields.io/badge/License-Source_Available-orange?style=for-the-badge)](#license)

> *A missing signal is not a clean system. An unverified observation is not a confirmed threat.*
> *ARXIR is built around that distinction.*

[Overview](#what-is-arxir) · [Quick start](#quick-start) · [Commands](#public-commands) · [Results](#reading-the-results) · [Architecture](#architecture) · [Validation](#validated-runtime) · [Build](#building-from-source) · [FAQ](#faq) · [Security](#security)

</div>

---

## What is ARXIR

ARXIR is a Windows security investigation, evidence-correlation, and forensic-reasoning platform built with **Rust** and **PowerShell**.

It does not just scan and print a verdict. It collects evidence across many layers of the operating system, correlates those layers against each other, and reports each conclusion together with how well it is supported. Where it couldn't see something, it says so.

The first stable release followed two months and 700+ hours of independent engineering and validation.

### What ARXIR is not

| Boundary | What ARXIR does |
| :--- | :--- |
| **Not an antivirus** | Investigates and reports; does not quarantine or clean. |
| **Not a remediation tool** | Does not kill processes, delete artifacts, or change security settings. |
| **No automatic malware verdict** | An unusual observation alone does not establish a threat. |
| **Not a black box** | Findings cite their evidence; collectors report their status. |

### By the numbers

Physical lines in tracked Rust, PowerShell, Shell and CMD files at commit `05c8d31`, including blank and comment lines. The encoded payload of the single-file CMD asset is excluded.

| Measurement | Value |
|---|---|
| Total implementation and test code | **53,077** lines |
| Production Rust (`src/`) / Rust tests (`tests/`) | 38,331 / 3,819 lines |
| Total Rust / PowerShell / Shell / CMD | 42,150 / 10,624 / 242 / 61 lines |
| Rust source / test files | 134 / 71 |
| PowerShell / Shell / CMD files | 16 / 2 / 2 |
| Packaged Windows executables / Administrator stages | 46 / 42 |
| Reports / failed reports in original final validation | 59 / 0 |

Rust collects and correlates Windows evidence, verifies integrity, and structures findings; tests cover behavior, precision, and contracts. PowerShell coordinates native collectors and exposes the public interface. Shell builds packages; CMD launches them on Windows.

---

## Quick start

Download `arxir.cmd` and its `.sha256` file from the [v2026.12.13 pre-release](https://github.com/Adam-dods/arxir/releases/tag/v2026.12.13) into Downloads. The published [v2026.12.04 package](https://github.com/Adam-dods/axios-windows-investigation/releases/tag/v2026.12.04) still uses the AXIOS filenames. To verify the candidate first, see [Verify the download](#verify-the-download). In a standard PowerShell window:

```powershell
cd ~/Downloads
.\arxir.cmd
cd .\ARXIR\arxir
.\arxir.cmd -Mode User
```

The CMD extracts the package once; `-Mode User` then shows its assessment directly in the terminal. For another assessment, choose one command from [Commands.md](Commands.md). `-Mode Results` is optional for reopening the latest assessment. Administrator mode requires an elevated terminal. The GitHub source ZIP does not contain the packaged executables.

### Verify the download

```powershell
(Get-FileHash "$env:USERPROFILE\Downloads\arxir.cmd" -Algorithm SHA256).Hash
```

Compare this hash with the [release checksum file](https://github.com/Adam-dods/arxir/releases/download/v2026.12.13/arxir.cmd.sha256). The old v2026.12.04 AXIOS checksum does not apply to Arxir. A matching checksum confirms that the download matches the build digest; it does not prove the program is safe.


| Document | Contents |
|---|---|
| [Commands.md](Commands.md) | Complete command guide for every ARXIR mode |
| [Windows.md](Windows.md) | Windows requirements, privileges, and visibility |
| [Changelog.md](Changelog.md) | Release history and validation record |
| [Architecture.md](Architecture.md) | Full technical design |

---

## Investigation philosophy

1. **Evidence before conclusions.** Every security conclusion must connect to collected evidence. Observations, contextual conditions, and confirmed findings are always kept separate.
2. **Bounded execution.** Collectors run under explicit limits for time, files, events, memory regions, output size, and evidence volume. When a limit is reached, ARXIR reports partial visibility instead of presenting incomplete evidence as complete.
3. **Truthful uncertainty.** ARXIR distinguishes between verified findings, review items, contextual observations, collection gaps, and unsupported conclusions. A failed or unavailable collector never becomes clean evidence.
4. **Independent corroboration.** Evidence from processes, services, persistence, network state, memory, boot integrity, security controls, software, and event logs is correlated before a higher-confidence conclusion is created.
5. **Non-destructive investigation.** Public commands collect and assess. They do not modify security controls, delete artifacts, terminate processes, or remediate the system.

## What ARXIR investigates

| Area | Coverage |
|---|---|
| Persistence | Registry and extended persistence, services, scheduled tasks, startup folders, WMI permanent event subscriptions |
| Execution | Processes, runtime activity, CPU and memory behavior |
| Privilege | User and administrator exposure, privileged execution surfaces |
| Platform trust | Hardware and firmware identity, Secure Boot, boot-chain posture |
| Kernel | Kernel posture, runtime integrity, loaded driver trust, native Authenticode verification, Code Integrity evidence |
| Network | Adapters, DNS, routing, firewall, Wi-Fi, listeners, connections, services |
| Defenses | Security controls and Microsoft Defender evidence |
| Software | Inventory and update exposure, browser extensions |
| Identity | Credential-access posture, access-control exposure |
| Isolation | Virtualization boundaries |
| Correlation | Event correlation, file and artifact investigation, cross-source observation integrity |
| Reasoning | Persistent investigation state, bounded reasoning, response planning |

## Why Rust

Security software processes untrusted, incomplete evidence. Rust provides memory safety without a garbage collector, native Windows API access, strong evidence types, explicit errors, predictable resource use, and standalone executables. PowerShell remains a transparent operator interface; compiled Rust components perform native collection and analysis.

Rust's ownership and lifetime checks help prevent memory errors in collectors handling malformed input. Typed evidence models and explicit `Result` paths make missing data and failures easier to keep distinct from verified observations. The native executables can run without installing a separate Rust runtime on the investigated Windows machine.

## Architecture

```text
CMD / PowerShell -> parameter, privilege and package validation
    -> bounded runner -> isolated Rust collectors -> structured evidence
    -> integrity and contradiction review -> cross-source correlation
    -> Reasoning Web -> response plan and Results renderer
```

Every layer reports findings, observations, status, errors, and limits. Correlation and reasoning preserve provenance and run after collection. See [Architecture.md](Architecture.md).

## Validated runtime

The original complete Administrator validation run on Windows reported:

```text
Completion state       : completed
Reports observed       : 59
Reports failed         : 0
Reports partial        : 1
High-priority findings : 2
Medium findings        : 3
Contradictions         : 0
Unresolved facts       : 0
```

The partial report was a bounded file-audit candidate limit, recorded as incomplete visibility.

- PR #6's final head passed two CI checks (Windows PowerShell/CMD smoke tests and Rust checks).
- An earlier Windows 11 candidate passed **27/27** nonsecret command cases, including both Administrator audit modes at 42/42 stages.
- After the final TCP display change, the CMD built on Kali was tested on Windows for Network connections and services; both finished with zero collection errors and correct process-name/PID and IPv6 display.
- The 27-case matrix was **not** rerun on the final CMD.
- The maintainer reports successful use on multiple Windows 11 PCs with different versions; machine-by-machine logs are not published here. These results do not establish universal compatibility.

The CLI distinguishes a completed run from complete visibility: bounded limits and protected Windows surfaces can still produce partial or unavailable reports. Results on one PC describe that PC's observed state, not every installation.

---

## Public commands

The main `arxir.cmd` interface works in CMD and PowerShell. Only Administrator requires elevation; other modes can still report protected evidence as unavailable.

| Mode | Example | Purpose |
|---|---|---|
| Help | `.\arxir.cmd -Mode Help` | Command reference |
| User | `.\arxir.cmd -Mode User` | Evidence available to the current user |
| Administrator | `.\arxir.cmd -Mode Administrator` | Complete 42-stage investigation |
| System | `.\arxir.ps1 -Mode System` | Hardware, boot, kernel, health *(legacy)* |
| Network | `.\arxir.cmd -Mode Network` | Network state and exposure |
| Persistence | `.\arxir.ps1 -Mode Persistence` | Startup and persistence *(legacy)* |
| Software | `.\arxir.ps1 -Mode Software` | Inventory and updates *(legacy)* |
| Results | `.\arxir.cmd -Mode Results` | Latest completed assessment |

Focused User views use `-Focus System`, `SystemQuick`, `SystemContext`, `Persistence`, or `Software`. Legacy PowerShell System uses `-SystemFocus overview`, `quick`, or `context`. PowerShell Network uses `-NetworkFocus overview`, `services`, `connections`, `routing`, `dns`, `firewall`, `wifi`, or `full`.

```powershell
.\arxir.cmd -Mode User -Focus SystemQuick
.\arxir.ps1 -Mode Network -NetworkFocus connections
.\arxir.ps1 -Mode Network -NetworkFocus connections -Target 192.0.2.10 -Ports 80,443
.\arxir.ps1 -Mode Administrator -AuditMode smart -MaxFiles 5000
```

Target checks accept only explicit, authorized hostnames or IPs, not CIDR ranges, wildcards, whitespace, or command-like input. See [Commands.md](Commands.md) for all modes and parameters.

<details>
<summary><b>Help and User</b></summary>

Help lists supported parameters and examples. User reviews processes, startup entries, tasks, accessible network configuration, and exposure available to the current security token. Focused views keep the request narrow:

```powershell
.\arxir.cmd -Mode User -Focus System
.\arxir.cmd -Mode User -Focus SystemQuick
.\arxir.cmd -Mode User -Focus SystemContext
.\arxir.cmd -Mode User -Focus Persistence
.\arxir.cmd -Mode User -Focus Software
```
</details>

<details>
<summary><b>Administrator</b></summary>

Run in an elevated terminal. The 42 stages combine primary collectors, collection-integrity checks, cross-source correlation, investigation state, Reasoning Web, and response planning. The optional smart file audit bounds its candidate count:

```powershell
.\arxir.cmd -Mode Administrator
.\arxir.ps1 -Mode Administrator -AuditMode smart -MaxFiles 5000
```
</details>

<details>
<summary><b>System and Network</b></summary>

Legacy System views cover broad security posture (`overview`), important controls (`quick`), and contextual evidence (`context`). Network views are available through PowerShell:

| Network focus | Evidence |
|---|---|
| `overview` | Concise security overview |
| `services` | Listening services and related process context |
| `connections` | TCP connections and UDP endpoints |
| `routing` | Routes, gateways, interfaces, neighbors |
| `dns` | DNS configuration and related evidence |
| `firewall` | Profiles and available rule evidence |
| `wifi` | Active wireless profile and connection properties |
| `full` | Complete bounded Network view |

```powershell
.\arxir.ps1 -Mode System -SystemFocus quick
.\arxir.ps1 -Mode Network -NetworkFocus services
.\arxir.ps1 -Mode Network -NetworkFocus full
```
</details>

<details>
<summary><b>Persistence, Software and Results</b></summary>

Legacy Persistence inspects Registry Run entries, startup commands and folders, services, scheduled tasks, extended persistence, and WMI permanent subscriptions. Software reviews installed applications and update exposure. Results reopens the latest completed assessment and separates findings, review items, context, and collection gaps.

```powershell
.\arxir.ps1 -Mode Persistence
.\arxir.ps1 -Mode Software
.\arxir.cmd -Mode Results
```
</details>

## Developer commands

These tools are isolated from normal collection and omitted from public Help output.

| Command | Purpose |
|---|---|
| `.\arxir.cmd -Mode DeveloperExposure` | Advanced exposure assessment |
| `.\arxir.cmd -Mode DeveloperCredential` | Current Wi-Fi credential in the terminal, with optional encrypted export |
| `.\arxir.cmd -Mode DeveloperCredential -Decrypt` | Decrypt an authenticated archive in the terminal |

Legacy `DeveloperArchive` remains available through `arxir.ps1`. Export uses AES-256-GCM, password-based key derivation, and a random archive identity. Authentication is verified before decrypt display; no plaintext output file is created. **Never publish credentials or machine reports.**

The credential display stays in the terminal. If the optional archive is saved, it is encrypted and requires the password to decrypt. Normal User, Network, and Administrator result files do not include the credential view.

---

## Reading the results

### Collection status

| Status | Meaning |
|---|---|
| `complete` | Bounded collection finished with no reported gap |
| `partial` | Useful evidence collected, but a limit or unavailable capability reduced visibility |
| `failed` | The collector did not produce a valid result |
| `not_attempted` | Not requested, or prerequisites were unavailable |
| `unknown` | Available evidence can't support a truthful status |

A partial result is not necessarily a software failure. It can mean an access restriction, a bounded evidence limit, an unavailable Windows capability, or a collector that truthfully preserved incomplete visibility.

Review the coverage and collection-error sections before interpreting any finding. A missing protected event log, for example, limits the investigation; it does not establish that the event never occurred.

### Findings model

| Tier | Meaning |
|---|---|
| High-priority | Verified conditions requiring urgent review |
| Medium | Verified weaknesses with meaningful exposure |
| Review items | Observed evidence needing operator validation |
| Context observations | Relevant state that is not itself proof of compromise |
| Visibility limitations | Evidence that couldn't be collected completely |
| Collection errors | Explicit collector or capability failures |

## Saving artifacts

Without `-Save`, PowerShell keeps evidence for the current session. The CMD launcher caches the latest result in the current user profile and removes entries older than one day. Add `-Save` to retain artifacts:

```powershell
.\arxir.ps1 -Mode System -Save
.\arxir.ps1 -Mode Network -NetworkFocus full -Save
.\arxir.ps1 -Mode User -Save
```

`Results` reads the latest completed command available to the session.

---

## Building from source

**Requirements:** Rust toolchain and Cargo · PowerShell · MinGW-w64 toolchain for the Windows GNU target · `x86_64-pc-windows-gnu` Rust target · ZIP and standard Unix build utilities

**Verify**

```bash
cargo fmt --check
cargo test --all-targets
cargo clippy --all-targets --all-features -- -D warnings
```

**Build the Windows distribution**

```bash
./scripts/build-windows-complete-investigation.sh
```

The release builder compiles the executables, assembles the package, generates the SHA-256 manifest, and validates the packaged interface.

**Repository layout**

```text
src/         Rust collectors, analysis, evidence models, and binaries
tests/       Integration, runtime, precision, privacy, and contract tests
installer/   Windows PowerShell orchestration and package assets
scripts/     Build, packaging, and public launcher tooling
docs/        Documentation images and visual assets
.github/     Issue and pull-request templates
```

Build directories, investigation results, credentials, dumps, packet captures, keys, and local machine artifacts are excluded from the repository.

## FAQ

**Does ARXIR fix problems it finds?** No. It's strictly non-destructive. It reports; you decide.

**Why does my run show a partial report?** A limit (like the file-audit candidate cap) or an unavailable capability reduced visibility. ARXIR is telling you exactly where its view ends instead of hiding it.

**Do I need Administrator?** Only for the full 42-stage investigation. User mode works from a standard session.

**Does a finding mean I'm compromised?** Not by itself. Findings are tiered, and context observations are explicitly not proof of compromise.

**Can I scan a whole subnet?** No. Targeted checks accept only explicit hostnames or IPs, by design.

## Release

Arxir uses calendar releases. Its first [v2026.12.13 candidate](https://github.com/Adam-dods/arxir/releases/tag/v2026.12.13) is a pre-release; the 27-case Windows matrix has not been rerun on that exact CMD, so it is not yet a stable validation claim. The last AXIOS stable [v2026.12.04](https://github.com/Adam-dods/axios-windows-investigation/releases/tag/v2026.12.04) was published 4 December 2026 as `axios-windows-investigation.cmd` plus a `.sha256` file. Its checksum and test results apply only to that package. A new Arxir release needs a new hash and Windows validation.

### GitHub-built candidate provenance

The [manual Windows CMD workflow](https://github.com/Adam-dods/arxir/actions/workflows/windows-release-build.yml) builds a separate candidate, checks its SHA-256, extracts it and runs `Help` on a Windows runner, then attests the exact CMD. After downloading and extracting a successful run's artifact, verify that candidate with:

```powershell
gh attestation verify .\arxir.cmd --repo Adam-dods/arxir
```

This attestation describes the specific GitHub-built candidate; it does **not** apply to AXIOS stable `v2026.12.04`, whose uploaded CMD was built on Kali and tested on Windows 11. It does not prove safety or replace testing on the environment where you rely on Arxir.

## Security

If Code Integrity blocks an unsigned component, report the limit instead of disabling protections. Please do not report suspected vulnerabilities in a public issue. Follow the private process in [SECURITY.md](SECURITY.md).

ARXIR is intended only for authorized investigation of systems you own or are permitted to assess.

## Contributing

See [Contributing.md](Contributing.md) for requirements, validation commands, commit expectations, and pull-request standards. Any change affecting evidence interpretation must preserve:

- Evidence provenance
- Bounded execution
- Explicit error handling
- Truthful collection status
- Separation of findings and context
- Privacy and source-hygiene guarantees

## License

The current release uses Apache 2.0 with Commons Clause v1.0; see [LICENSE](LICENSE). Releases through v2026.11.28 remain Apache 2.0.

Copyright © 2026 Adam-dods.
