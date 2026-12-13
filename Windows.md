# Windows Requirements and Privileges

Setup, privileges, visibility, and common runtime problems for ARXIR on Windows. For every mode and parameter, see [Commands.md](Commands.md).

> **More privilege can increase visibility. It never makes incomplete evidence complete.**

## At a glance

| Question | Answer |
|---|---|
| Installation required? | No. Extract the release CMD into Downloads, then run `arxir.cmd`. |
| Administrator required? | Only for `Administrator` mode and options that explicitly say so. |
| Works as a standard user? | Yes. Protected evidence is reported as unavailable. |
| Elevation guarantees full visibility? | No. Windows protections, missing APIs, and collection limits still apply. |

---

## Setup

Download `arxir.cmd` from the [v2026.12.13 pre-release](https://github.com/Adam-dods/arxir/releases/tag/v2026.12.13) into Downloads. The published v2026.12.04 package still uses the AXIOS name. The GitHub source ZIP does not contain the packaged executables. To verify the file first, see [Verify the download](#verify-the-download). In a standard PowerShell window:

```powershell
cd ~/Downloads
.\arxir.cmd
cd .\ARXIR\arxir
.\arxir.cmd -Mode User
```

The CMD extracts once without starting an investigation. `-Mode User` then displays its result directly in the terminal. The extracted folder contains `arxir.cmd` and `arxir.ps1`; keep it intact. For later sessions, enter the extracted folder and run the mode you want.

### Verify the download

```powershell
(Get-FileHash "$env:USERPROFILE\Downloads\arxir.cmd" -Algorithm SHA256).Hash
```

Compare this hash with the [release checksum file](https://github.com/Adam-dods/arxir/releases/download/v2026.12.13/arxir.cmd.sha256) before running the CMD. The old AXIOS release checksum does not apply to Arxir. A matching checksum confirms the download matches the build digest; it does not prove the program is safe.

---

## Privileges and visibility

Running a command and collecting every source are different things. A standard user can run most modes, but Windows may deny access to protected processes, firewall rules, system locations, or security configuration. ARXIR reports that limit instead of treating missing evidence as clean.

| Mode | Standard | Elevated | Purpose |
|---|:---:|:---:|---|
| `Help` | ✅ | ✅ | Commands and parameters |
| `User` | ✅ | ✅ | Evidence available to the current token |
| `System` | ✅ | ✅ | System and security posture |
| `Network` | ✅ | ✅ | Network state and exposure |
| `Persistence` | ✅ | ✅ | Accessible persistence evidence |
| `Software` | ✅ | ✅ | Inventory and updates |
| `Results` | ✅ | ✅ | Latest available assessment |
| `DeveloperExposure` | ✅ | ✅ | Advanced exposure assessment |
| `DeveloperCredential` | ✅ | ✅ | Wi-Fi credential view or archive decryption |
| `DeveloperArchive` | ✅ | ✅ | Legacy archive decryption |
| `Administrator` | ❌ | ✅ | Complete 42-stage investigation |

Some Network options need elevation even though plain `Network` mode doesn't; check [Commands.md](Commands.md) for the option you choose. Credential data appears only via an explicit developer command. Never share its output or encrypted archive publicly.

### What elevation adds

`Administrator` mode runs 42 bounded stages and can reach more system-wide persistence, processes, services, security controls, event evidence, drivers, and boot posture. Protected processes, endpoint products, missing APIs, and collection limits can still reduce coverage.

---

## Running an investigation

**Standard user** (from the extracted folder):

```powershell
.\arxir.cmd -Mode User
```

**Network instead:**

```powershell
.\arxir.cmd -Mode Network
```

**Narrower system review, no elevation:**

```powershell
.\arxir.cmd -Mode User -Focus SystemQuick
```

**Complete investigation:** open **PowerShell as Administrator**, then:

```powershell
cd ~/Downloads/ARXIR/arxir
.\arxir.cmd -Mode Administrator
```

---

## Reading collection status

| Status | Meaning |
|---|---|
| `complete` | Bounded collection finished with no reported gap |
| `partial` | Useful evidence, but visibility was limited |
| `failed` | No valid result |
| `not_attempted` | Not requested, or a prerequisite was unavailable |
| `unknown` | Evidence can't support a truthful status |

Example: firewall-rule evidence may show `not_attempted` with `administrator_required`. A `partial` report can come from denied access, a protected resource, an unavailable capability, or a time, file, or evidence limit. Read the visibility limitations and collection errors **before** interpreting findings.

A completed command means its bounded workflow finished. It does **not** mean every artifact was visible, or that the system is clean.

---

## Results and saved evidence

- `arxir.cmd` caches the latest result per user across CMD sessions and deletes entries older than one day.
- `arxir.ps1` keeps unsaved evidence in the current PowerShell session only; run `Results` in that same session.
- Running another assessment changes what `Results` opens.
- Add `-Save` to keep and compare evidence. Saved reports can contain sensitive machine data.

```powershell
.\arxir.cmd -Mode User -Save
.\arxir.cmd -Mode Results
```

---

## Compatibility and troubleshooting

Evidence varies by Windows version, edition, configuration, privilege level, security products, and available APIs. Validate a collector on the environment where you intend to rely on it. Unavailable capabilities stay visible as limitations.

| Problem | What to check |
|---|---|
| `Administrator` rejected | Open an elevated PowerShell and run it from the extracted folder. |
| Package validation fails | Compare the CMD hash, then extract the official package again into a clean folder. |
| Report is `partial` | Read its limits and collection errors. Partial is not automatically a software failure. |
| `Results` finds nothing | Run an assessment first. Use the same session for `arxir.ps1`, or the `arxir.cmd` cache. |
| Code Integrity or policy blocks a component | Record the exact error and component. **Do not disable Windows protections** to force execution. |

---

Use ARXIR only on systems you own or are authorized to investigate. Read [SECURITY.md](SECURITY.md) before sharing a vulnerability or investigation evidence.
