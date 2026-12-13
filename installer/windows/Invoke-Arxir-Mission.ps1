[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet(
        "help",
        "fast-complete",
        "smart-complete",
        "fast-triage",
        "downloads-audit",
        "appdata-audit",
        "persistence",
        "live",
        "processes",
        "network",
        "hardware",
        "kernel",
        "memory",
        "drivers",
        "boot",
        "code-integrity",
        "browser",
        "security",
        "updates",
        "baseline",
        "score",
        "advisories",
        "defender",
        "persistence-execution",
        "applications",
        "correlate",
        "review",
        "show-last"
    )]
    [string]$Mission = "help",

    [ValidateRange(1, 25000)]
    [int]$MaxFiles = 1500,

    [string]$OutputDirectory
)

$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
$Bin = Join-Path $Root "bin"
$Runner = Join-Path $PSScriptRoot "Run-Arxir-Complete-Investigation.ps1"
$Core = Join-Path $Bin "arxir-core.exe"
$Audit = Join-Path $Bin "arxir-file-audit.exe"
$Applications = Join-Path $Bin "arxir-application-investigation.exe"
$Correlate = Join-Path $Bin "arxir-audit-correlate.exe"
$ProcessIntegrity = Join-Path $Bin "arxir-process-integrity.exe"
$MemoryExecutionReview = Join-Path $Bin "arxir-memory-execution-review.exe"
$NetworkExposure = Join-Path $Bin "arxir-network-exposure.exe"
$NetworkService = Join-Path $Bin "arxir-network-service-review.exe"
$DriverTrust = Join-Path $Bin "arxir-driver-trust.exe"
$BootReview = Join-Path $Bin "arxir-boot-chain-review.exe"
$CodeIntegrity = Join-Path $Bin "arxir-code-integrity-investigation.exe"
$EvidenceReview = Join-Path $Bin "arxir-evidence-review.exe"
$Baseline = Join-Path $Bin "arxir-sensitive-baseline.exe"
$CorrelationScore = Join-Path $Bin "arxir-correlation-score.exe"
$HardwareAdvisory = Join-Path $Bin "arxir-hardware-advisory.exe"
$PersistenceExecution = Join-Path $Bin "arxir-persistence-execution-review.exe"
$DefenderEvidence = Join-Path $Bin "arxir-defender-evidence.exe"
$DefenderTamperReview = Join-Path $Bin "arxir-defender-tamper-review.exe"

if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    $OutputDirectory = Join-Path $Root ("manual-missions\" + (Get-Date -Format "yyyyMMdd-HHmmss"))
}

New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null

function Invoke-ArxirJson {
    param(
        [string]$Executable,
        [string]$Name,
        [string[]]$Arguments
    )

    $Path = Join-Path $OutputDirectory "$Name.json"

    $JsonLines = @(& $Executable @Arguments)
    $ExitCode = $LASTEXITCODE

    if ($ExitCode -ne 0) {
        throw "ARXIR mission command failed: $Name (exit code $ExitCode)"
    }

    $JsonText = $JsonLines -join [Environment]::NewLine

    if ([string]::IsNullOrWhiteSpace($JsonText)) {
        throw "ARXIR mission returned an empty report: $Name"
    }

    try {
        $Report = $JsonText | ConvertFrom-Json -ErrorAction Stop
    }
    catch {
        throw "ARXIR mission returned invalid JSON: $Name ($($_.Exception.Message))"
    }

    $SuccessProperty = $Report.PSObject.Properties["success"]

    if ($null -eq $SuccessProperty) {
        throw "ARXIR mission report is missing success: $Name"
    }

    if ($SuccessProperty.Value -isnot [bool]) {
        throw "ARXIR mission report has a non-boolean success value: $Name"
    }

    if ($SuccessProperty.Value -ne $true) {
        $Detail = @($Report.error, $Report.reason) |
            Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) }

        throw "ARXIR mission report indicates failure: $Name ($($Detail -join '; '))"
    }

    $Utf8WithoutBom = [System.Text.UTF8Encoding]::new($false)
    [System.IO.File]::WriteAllText(
        $Path,
        $JsonText,
        $Utf8WithoutBom
    )

    return $Path
}

function Show-FastPass {
    param([string]$Path)

    $Report = Get-Content -Encoding UTF8 -LiteralPath $Path -Raw | ConvertFrom-Json
    $Pass = $Report.success -eq $true -and $Report.summary.errors -eq 0

    "ARXIR_MISSION=$Mission"
    "ARXIR_MISSION_EXECUTION_PASS=$Pass"
    "ARXIR_NEEDS_REVIEW=$($Report.summary.needs_review)"
    "OUTPUT=$Path"
    $Report.summary | Format-List
}

function Show-LastComplete {
    $LatestRunFile = Join-Path $Root "output\latest-run.txt"

    if (-not (Test-Path -LiteralPath $LatestRunFile -PathType Leaf)) {
        throw "No complete-investigation run exists in this package."
    }

    $LatestRun = [System.IO.File]::ReadAllText($LatestRunFile).Trim()
    $Summary = Get-Content -Encoding UTF8 -LiteralPath (Join-Path $LatestRun "summary.json") -Raw |
        ConvertFrom-Json

    $Audit = Get-Content -Encoding UTF8 -LiteralPath (Join-Path $LatestRun "universal-file-audit.json") -Raw |
        ConvertFrom-Json

    $Pass = (
        $Summary.success -eq $true -and
        $Summary.completion_state -eq "completed" -and
        $Audit.summary.errors -eq 0
    )

    "ARXIR_MISSION=$Mission"
    "ARXIR_MISSION_EXECUTION_PASS=$Pass"
    "ARXIR_NEEDS_REVIEW=$($Audit.summary.needs_review)"
    "OUTPUT=$LatestRun"

    $Summary |
        Select-Object success, completion_state, run_id, max_files, audit_mode |
        Format-List

    $Audit.summary | Format-List
}

switch ($Mission) {
    "help" {
        @'
ARXIR short missions:

  fast-complete      Full 23-stage bounded investigation
  smart-complete     Broader 23-stage investigation
  fast-triage        Fast file triage
  downloads-audit    Targeted Downloads audit
  appdata-audit      Targeted AppData audit
  persistence        Registry and extended persistence
  live               Live process and connection data
  processes          Process integrity and signatures
  network            Live + process + network + firewall review
  hardware           TPM, Secure Boot, BitLocker, VBS
  kernel             Kernel posture and Code Integrity source data
  drivers            Kernel posture + driver trust
  boot               Hardware + kernel + boot-chain review
  code-integrity     Kernel + drivers + Code Integrity event review
  browser            Browser extension inventory
  security           Windows security posture and review
  updates            Windows Update, reboot, hotfix, and Defender exposure data
  baseline           Trusted temporal baseline from the latest complete run
  score              Cross-layer correlation score from the latest complete run
  advisories          BIOS, firmware, driver, and Windows advisory evidence
  defender            Defender threats, actions, and sensitive configuration changes
  persistence-execution  Persistent startup items verified against process and runtime evidence
  applications       Fast audit + application grouping
  correlate          Fast audit + persistence + live correlation
  review             Exact evidence from the last complete investigation
  show-last          Final flags and summary of last complete mission

Examples:
  .\Invoke-Arxir-Mission.ps1 fast-complete
  .\Invoke-Arxir-Mission.ps1 network
  .\Invoke-Arxir-Mission.ps1 show-last
'@
    }

    "fast-complete" {
        $null = & $Runner -MaxFiles $MaxFiles -AuditMode fast
        Show-LastComplete
    }

    "smart-complete" {
        $null = & $Runner -MaxFiles $MaxFiles -AuditMode smart
        Show-LastComplete
    }

    "fast-triage" {
        $Path = Invoke-ArxirJson $Audit "fast-triage" @(
            "--mode", "fast", "--max-files", "3000", "--recent-days", "365"
        )
        Show-FastPass $Path
    }

    "downloads-audit" {
        $Path = Invoke-ArxirJson $Audit "downloads-audit" @(
            "--mode", "targeted", "--root", (Join-Path $env:USERPROFILE "Downloads"),
            "--max-files", "$MaxFiles", "--recent-days", "365"
        )
        Show-FastPass $Path
    }

    "appdata-audit" {
        $Path = Invoke-ArxirJson $Audit "appdata-audit" @(
            "--mode", "targeted", "--root", $env:APPDATA,
            "--root", $env:LOCALAPPDATA,
            "--max-files", "$MaxFiles", "--recent-days", "90"
        )
        Show-FastPass $Path
    }

    "persistence" {
        Invoke-ArxirJson $Core "registry-persistence" @("registry-persistence") | Out-Null
        Invoke-ArxirJson $Core "extended-persistence" @("extended-persistence") | Out-Null
        "ARXIR_MISSION=persistence"
        "ARXIR_MISSION_EXECUTION_PASS=True"
        "OUTPUT=$OutputDirectory"
    }

    "live" {
        Invoke-ArxirJson $Core "live-activity" @("live-activity") | Out-Null
        "ARXIR_MISSION=live"
        "ARXIR_MISSION_EXECUTION_PASS=True"
        "OUTPUT=$OutputDirectory"
    }

    "processes" {
        Invoke-ArxirJson $ProcessIntegrity "process-integrity" @() | Out-Null
        "ARXIR_MISSION=processes"
        "ARXIR_MISSION_EXECUTION_PASS=True"
        "OUTPUT=$OutputDirectory"
    }

    "network" {
        $Live = Invoke-ArxirJson $Core "live-activity" @("live-activity")
        $Processes = Invoke-ArxirJson $ProcessIntegrity "process-integrity" @()
        $Exposure = Invoke-ArxirJson $NetworkExposure "network-exposure" @(
            "--live-activity", $Live, "--process-integrity", $Processes
        )
        Invoke-ArxirJson $NetworkService "network-service-review" @(
            "--network-exposure", $Exposure
        ) | Out-Null
        "ARXIR_MISSION=network"
        "ARXIR_MISSION_EXECUTION_PASS=True"
        "OUTPUT=$OutputDirectory"
    }

    "hardware" {
        Invoke-ArxirJson $Core "hardware-trust" @("hardware-trust") | Out-Null
        "ARXIR_MISSION=hardware"
        "ARXIR_MISSION_EXECUTION_PASS=True"
        "OUTPUT=$OutputDirectory"
    }

    "kernel" {
        Invoke-ArxirJson $Core "kernel-posture" @("kernel-posture") | Out-Null
        "ARXIR_MISSION=kernel"
        "ARXIR_MISSION_EXECUTION_PASS=True"
        "OUTPUT=$OutputDirectory"
    }

    "memory" {
        $LatestRunFile = Join-Path $Root "output\latest-run.txt"

        if (-not (Test-Path -LiteralPath $LatestRunFile -PathType Leaf)) {
            throw "No complete-investigation run exists in this package."
        }

        $LatestRun = [System.IO.File]::ReadAllText($LatestRunFile).Trim()

        Invoke-ArxirJson $MemoryExecutionReview "memory-execution-review" @(
            "--processes", (Join-Path $LatestRun "process-integrity.json"),
            "--persistence", (Join-Path $LatestRun "persistence-combined.json"),
            "--network", (Join-Path $LatestRun "network-service-review.json"),
            "--max-processes", "256",
            "--max-regions", "4096"
        ) | Out-Null

        "ARXIR_MISSION=memory"
        "ARXIR_MISSION_EXECUTION_PASS=True"
        "OUTPUT=$OutputDirectory"
    }

    "drivers" {
        $Kernel = Invoke-ArxirJson $Core "kernel-posture" @("kernel-posture")
        Invoke-ArxirJson $DriverTrust "driver-trust" @("--kernel-posture", $Kernel) | Out-Null
        "ARXIR_MISSION=drivers"
        "ARXIR_MISSION_EXECUTION_PASS=True"
        "OUTPUT=$OutputDirectory"
    }

    "boot" {
        $Hardware = Invoke-ArxirJson $Core "hardware-trust" @("hardware-trust")
        $Kernel = Invoke-ArxirJson $Core "kernel-posture" @("kernel-posture")
        Invoke-ArxirJson $BootReview "boot-chain-review" @(
            "--hardware-trust", $Hardware, "--kernel-posture", $Kernel
        ) | Out-Null
        "ARXIR_MISSION=boot"
        "ARXIR_MISSION_EXECUTION_PASS=True"
        "OUTPUT=$OutputDirectory"
    }

    "code-integrity" {
        $Kernel = Invoke-ArxirJson $Core "kernel-posture" @("kernel-posture")
        $Drivers = Invoke-ArxirJson $DriverTrust "driver-trust" @("--kernel-posture", $Kernel)
        Invoke-ArxirJson $CodeIntegrity "code-integrity-investigation" @(
            "--kernel-posture", $Kernel, "--driver-trust", $Drivers
        ) | Out-Null
        "ARXIR_MISSION=code-integrity"
        "ARXIR_MISSION_EXECUTION_PASS=True"
        "OUTPUT=$OutputDirectory"
    }

    "browser" {
        Invoke-ArxirJson $Core "browser-extensions" @("browser-extensions") | Out-Null
        "ARXIR_MISSION=browser"
        "ARXIR_MISSION_EXECUTION_PASS=True"
        "OUTPUT=$OutputDirectory"
    }

    "security" {
        Invoke-ArxirJson $Core "security-posture" @("security-posture") | Out-Null
        Invoke-ArxirJson $Core "security-review" @("security-review") | Out-Null
        "ARXIR_MISSION=security"
        "ARXIR_MISSION_EXECUTION_PASS=True"
        "OUTPUT=$OutputDirectory"
    }

    "updates" {
        Invoke-ArxirJson $Core "update-exposure" @("updates") | Out-Null
        "ARXIR_MISSION=updates"
        "ARXIR_MISSION_EXECUTION_PASS=True"
        "OUTPUT=$OutputDirectory"
    }

    "baseline" {
        $LatestRunFile = Join-Path $Root "output\latest-run.txt"
        if (-not (Test-Path -LiteralPath $LatestRunFile -PathType Leaf)) {
            throw "No complete-investigation run exists in this package."
        }

        $LatestRun = [System.IO.File]::ReadAllText($LatestRunFile).Trim()

        Invoke-ArxirJson $Baseline "sensitive-baseline" @(
            "--hardware", (Join-Path $LatestRun "hardware-trust.json"),
            "--kernel", (Join-Path $LatestRun "kernel-posture.json"),
            "--drivers", (Join-Path $LatestRun "driver-trust.json"),
            "--persistence", (Join-Path $LatestRun "persistence-combined.json"),
            "--network", (Join-Path $LatestRun "network-service-review.json"),
            "--updates", (Join-Path $LatestRun "update-exposure.json")
        ) | Out-Null

        "ARXIR_MISSION=baseline"
        "ARXIR_MISSION_EXECUTION_PASS=True"
        "OUTPUT=$OutputDirectory"
    }

    "score" {
        $LatestRunFile = Join-Path $Root "output\latest-run.txt"
        if (-not (Test-Path -LiteralPath $LatestRunFile -PathType Leaf)) {
            throw "No complete-investigation run exists in this package."
        }

        $LatestRun = [System.IO.File]::ReadAllText($LatestRunFile).Trim()

        Invoke-ArxirJson $CorrelationScore "correlation-score" @(
            "--correlation", (Join-Path $LatestRun "audit-correlation.json"),
            "--processes", (Join-Path $LatestRun "process-integrity.json"),
            "--network", (Join-Path $LatestRun "network-service-review.json"),
            "--kernel", (Join-Path $LatestRun "kernel-review.json"),
            "--hardware", (Join-Path $LatestRun "hardware-trust.json")
        ) | Out-Null

        "ARXIR_MISSION=score"
        "ARXIR_MISSION_EXECUTION_PASS=True"
        "OUTPUT=$OutputDirectory"
    }

    "advisories" {
        $LatestRunFile = Join-Path $Root "output\latest-run.txt"
        if (-not (Test-Path -LiteralPath $LatestRunFile -PathType Leaf)) {
            throw "No complete-investigation run exists in this package."
        }

        $LatestRun = [System.IO.File]::ReadAllText($LatestRunFile).Trim()

        Invoke-ArxirJson $HardwareAdvisory "hardware-advisory" @(
            "--hardware", (Join-Path $LatestRun "hardware-trust.json"),
            "--drivers", (Join-Path $LatestRun "driver-trust.json"),
            "--updates", (Join-Path $LatestRun "update-exposure.json")
        ) | Out-Null

        "ARXIR_MISSION=advisories"
        "ARXIR_MISSION_EXECUTION_PASS=True"
        "OUTPUT=$OutputDirectory"
    }

    "defender" {
        $Evidence = Invoke-ArxirJson $DefenderEvidence "defender-evidence" @(
            "--days", "30",
            "--max-events", "500"
        )

        Invoke-ArxirJson $DefenderTamperReview "defender-tamper-review" @(
            "--defender", $Evidence,
            "--event-cap", "500"
        ) | Out-Null

        "ARXIR_MISSION=defender"
        "ARXIR_MISSION_EXECUTION_PASS=True"
        "OUTPUT=$OutputDirectory"
    }

    "persistence-execution" {
        $LatestRunFile = Join-Path $Root "output\latest-run.txt"

        if (-not (Test-Path -LiteralPath $LatestRunFile -PathType Leaf)) {
            throw "No complete-investigation run exists in this package."
        }

        $LatestRun = [System.IO.File]::ReadAllText($LatestRunFile).Trim()

        Invoke-ArxirJson $PersistenceExecution "persistence-execution-review" @(
            "--persistence", (Join-Path $LatestRun "persistence-combined.json"),
            "--processes", (Join-Path $LatestRun "process-integrity.json"),
            "--live", (Join-Path $LatestRun "live-activity.json"),
            "--network", (Join-Path $LatestRun "network-service-review.json"),
            "--drivers", (Join-Path $LatestRun "driver-trust.json"),
            "--code-integrity", (Join-Path $LatestRun "code-integrity-investigation.json")
        ) | Out-Null

        "ARXIR_MISSION=persistence-execution"
        "ARXIR_MISSION_EXECUTION_PASS=True"
        "OUTPUT=$OutputDirectory"
    }

    "applications" {
        $FileAudit = Invoke-ArxirJson $Audit "fast-triage" @(
            "--mode", "fast", "--max-files", "3000", "--recent-days", "365"
        )
        Invoke-ArxirJson $Applications "application-investigation" @("--audit", $FileAudit) | Out-Null
        "ARXIR_MISSION=applications"
        "ARXIR_MISSION_EXECUTION_PASS=True"
        "OUTPUT=$OutputDirectory"
    }

    "correlate" {
        $Persistence = Invoke-ArxirJson $Core "registry-persistence" @("registry-persistence")
        $Live = Invoke-ArxirJson $Core "live-activity" @("live-activity")
        $FileAudit = Invoke-ArxirJson $Audit "fast-triage" @(
            "--mode", "fast", "--max-files", "3000", "--recent-days", "365",
            "--seed-report", $Persistence,
            "--seed-report", $Live
        )
        Invoke-ArxirJson $Correlate "audit-correlation" @(
            "--audit", $FileAudit,
            "--persistence", $Persistence,
            "--live-activity", $Live
        ) | Out-Null
        "ARXIR_MISSION=correlate"
        "ARXIR_MISSION_EXECUTION_PASS=True"
        "OUTPUT=$OutputDirectory"
    }

    "review" {
        $LatestRunFile = Join-Path $Root "output\latest-run.txt"
        if (-not (Test-Path -LiteralPath $LatestRunFile -PathType Leaf)) {
            throw "No complete-investigation run exists in this package."
        }

        $LatestRun = [System.IO.File]::ReadAllText($LatestRunFile).Trim()
        Invoke-ArxirJson $EvidenceReview "evidence-review" @(
            "--audit", (Join-Path $LatestRun "universal-file-audit.json"),
            "--processes", (Join-Path $LatestRun "process-integrity.json"),
            "--network", (Join-Path $LatestRun "network-service-review.json"),
            "--response-plan", (Join-Path $LatestRun "response-plan.json"),
            "--correlation", (Join-Path $LatestRun "audit-correlation.json")
        ) | Out-Null

        "ARXIR_MISSION=review"
        "ARXIR_MISSION_EXECUTION_PASS=True"
        "OUTPUT=$OutputDirectory"
    }

    "show-last" {
        Show-LastComplete
    }
}
