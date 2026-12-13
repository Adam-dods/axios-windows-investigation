[CmdletBinding()]
param(
    [string]$OutputDirectory = (Join-Path $env:USERPROFILE "Downloads")
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"

$ArxirUtf8 = New-Object System.Text.UTF8Encoding($false)
[Console]::InputEncoding = $ArxirUtf8
[Console]::OutputEncoding = $ArxirUtf8
$OutputEncoding = $ArxirUtf8

$Root = Split-Path -Parent $PSScriptRoot
$Bin = Join-Path $Root "bin"
$Stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$Work = Join-Path ([System.IO.Path]::GetTempPath()) (
    "ARXIR-Developer-Exposure-{0}" -f [Guid]::NewGuid().ToString("N")
)

$Collectors = @(
    "arxir-user-exposure-audit",
    "arxir-user-scope-access-review",
    "arxir-remote-access-review",
    "arxir-security-controls-review",
    "arxir-execution-policy-review"
)

function Get-ArxirValue {
    param(
        [object]$Object,
        [string]$Name,
        [object]$Default = $null
    )

    if ($null -eq $Object) {
        return $Default
    }

    $Property = $Object.PSObject.Properties[$Name]

    if ($null -eq $Property) {
        return $Default
    }

    return $Property.Value
}

function Get-ArxirEvidencePath {
    param([object]$Evidence)

    foreach ($Name in @("ExecutablePath", "executable_path", "process_path", "path")) {
        $Value = [string](Get-ArxirValue $Evidence $Name "")
        if (-not [string]::IsNullOrWhiteSpace($Value)) {
            return $Value
        }
    }

    return ""
}

function Get-ArxirTrustedPackageHashes {
    $Hashes = @{}
    $Manifest = Join-Path $Root "SHA256SUMS.txt"

    if (-not (Test-Path -LiteralPath $Manifest -PathType Leaf)) {
        return $Hashes
    }

    foreach ($Line in @(Get-Content -Encoding UTF8 -LiteralPath $Manifest)) {
        if ($Line -match '^(?<hash>[0-9a-fA-F]{64})\s+\*?(?<path>.+)$') {
            $RelativePath = $Matches.path.Trim().Replace('/', '\')
            if ($RelativePath.StartsWith("bin\", [StringComparison]::OrdinalIgnoreCase)) {
                $Hashes[$RelativePath.ToLowerInvariant()] = $Matches.hash.ToLowerInvariant()
            }
        }
    }

    return $Hashes
}

$TrustedPackageHashes = Get-ArxirTrustedPackageHashes

$CurrentIdentity = [Security.Principal.WindowsIdentity]::GetCurrent()
$CurrentPrincipal = [Security.Principal.WindowsPrincipal]::new(
    $CurrentIdentity
)
$IsAdministrator = $CurrentPrincipal.IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
$ArxirExecutionContext = if ($IsAdministrator) {
    "Administrator"
}
else {
    "Standard user"
}

function Test-ArxirTrustedPackageBinary {
    param([string]$Path)

    if ([string]::IsNullOrWhiteSpace($Path)) {
        return $false
    }

    try {
        $FullPath = [IO.Path]::GetFullPath($Path)
        $FileName = [IO.Path]::GetFileName($FullPath)

        if ([string]::IsNullOrWhiteSpace($FileName)) {
            return $false
        }

        $ManifestKey = (
            "bin\{0}" -f $FileName
        ).ToLowerInvariant()

        $ExpectedHash = $TrustedPackageHashes[$ManifestKey]

        if ([string]::IsNullOrWhiteSpace([string]$ExpectedHash)) {
            return $false
        }

        $ActualHash = (
            Get-FileHash `
                -LiteralPath $FullPath `
                -Algorithm SHA256 `
                -ErrorAction Stop
        ).Hash.ToLowerInvariant()

        return $ActualHash -eq $ExpectedHash
    }
    catch {
        return $false
    }
}

function ConvertTo-ArxirEvidenceFinding {
    param(
        [string]$Source,
        [object]$Finding
    )

    [PSCustomObject]@{
        source = $Source
        priority = Get-ArxirValue $Finding "priority" (
            Get-ArxirValue $Finding "severity" "review"
        )
        classification = Get-ArxirValue $Finding "classification" "observation"
        id = Get-ArxirValue $Finding "id" $null
        title = Get-ArxirValue $Finding "title" $null
        evidence = Get-ArxirValue $Finding "evidence" $null
        affected_sides = @(
            Get-ArxirValue $Finding "affected_sides" @()
        )
        service = Get-ArxirValue $Finding "service" $null
    }
}

New-Item -ItemType Directory -Path $Work -Force | Out-Null
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null

$Reports = New-Object System.Collections.ArrayList
$Findings = New-Object System.Collections.ArrayList
$Gaps = New-Object System.Collections.ArrayList
$OperatingSystem = $null
$InstalledHotfixes = @()
$TokenPrivileges = @()

try {
    foreach ($Collector in $Collectors) {
        $Binary = Join-Path $Bin ("{0}.exe" -f $Collector)
        $RawPath = Join-Path $Work ("{0}.json" -f $Collector)

        if (-not (Test-Path -LiteralPath $Binary -PathType Leaf)) {
            [void]$Gaps.Add("missing_binary:$Collector")
            continue
        }

        try {
            & $Binary --output $RawPath | Out-Null

            if ($LASTEXITCODE -ne 0) {
                [void]$Gaps.Add((
                    "collector_exit:{0}:{1}" -f $Collector, $LASTEXITCODE
                ))
                continue
            }

            if (-not (Test-Path -LiteralPath $RawPath -PathType Leaf)) {
                [void]$Gaps.Add("missing_report:$Collector")
                continue
            }

            $Report = Get-Content -Encoding UTF8 -LiteralPath $RawPath -Raw |
                ConvertFrom-Json
            $Success = (Get-ArxirValue $Report "success" $false) -eq $true
            $DefaultStatus = if ($Success) {
                "complete"
            }
            else {
                "failed"
            }
            $Status = [string](
                Get-ArxirValue $Report "collection_status" $DefaultStatus
            )
            $ReportFindings = @(
                Get-ArxirValue $Report "findings" @()
            )
            $ReportErrors = @(
                Get-ArxirValue $Report "collection_errors" @()
            )

            foreach ($Finding in $ReportFindings) {
                [void]$Findings.Add((
                    ConvertTo-ArxirEvidenceFinding $Collector $Finding
                ))
            }

            foreach ($ErrorItem in $ReportErrors) {
                [void]$Gaps.Add(("{0}:{1}" -f $Collector, [string]$ErrorItem))
            }

            if (
                (-not $Success -or $Status -ne "complete") -and
                $ReportErrors.Count -eq 0
            ) {
                [void]$Gaps.Add((
                    "collector_status:{0}:{1}" -f
                    $Collector,
                    $Status
                ))
            }

            [void]$Reports.Add([PSCustomObject]@{
                collector = $Collector
                success = $Success
                collection_status = $Status
                summary = Get-ArxirValue $Report "summary" $null
            })

            if ($Collector -eq "arxir-user-exposure-audit") {
                $OperatingSystem = Get-ArxirValue $Report "operating_system" $null
                $InstalledHotfixes = @(
                    Get-ArxirValue $Report "installed_hotfixes" @()
                )
                $TokenPrivileges = @(
                    Get-ArxirValue $Report "token_privileges" @()
                )
            }
        }
        catch {
            [void]$Gaps.Add(("collector_error:{0}:{1}" -f $Collector, $_.Exception.Message))
        }
    }

    $VisibleFindings = New-Object System.Collections.ArrayList
    $SuppressedSelfFindings = 0
    foreach ($Finding in $Findings) {
        $EvidencePath = Get-ArxirEvidencePath $Finding.evidence
        if (Test-ArxirTrustedPackageBinary $EvidencePath) {
            $SuppressedSelfFindings += 1
            continue
        }

        [void]$VisibleFindings.Add($Finding)
    }
    $Findings = $VisibleFindings

    $High = @($Findings | Where-Object {
        [string]$_.priority -eq "high"
    }).Count
    $Medium = @($Findings | Where-Object {
        [string]$_.priority -eq "medium"
    }).Count
    $SuccessfulCollectors = @($Reports | Where-Object {
        $_.success -eq $true
    }).Count
    $CollectionStatus = if ($SuccessfulCollectors -eq $Collectors.Count -and $Gaps.Count -eq 0) {
        "complete"
    }
    elseif ($SuccessfulCollectors -gt 0) {
        "partial"
    }
    else {
        "failed"
    }

    $Result = [PSCustomObject]@{
        success = ($SuccessfulCollectors -gt 0)
        collector = "axios_developer_exposure_view"
        read_only = $true
        exploitation_performed = $false
        connection_attempted = $false
        system_modified = $false
        credentials_collected = $false
        collection_status = $CollectionStatus
        operating_system = $OperatingSystem
        installed_hotfixes = @($InstalledHotfixes)
        token_privileges = @($TokenPrivileges)
        summary = [PSCustomObject]@{
            collectors_total = $Collectors.Count
            collectors_successful = $SuccessfulCollectors
            findings_total = $Findings.Count
            high_priority = $High
            medium_priority = $Medium
            collection_gaps = $Gaps.Count
            verified_self_findings_suppressed = $SuppressedSelfFindings
        }
        collectors = @($Reports)
        findings = @($Findings)
        collection_gaps = @($Gaps)
    }

    $JsonPath = Join-Path $OutputDirectory (
        "ARXIR-Developer-Exposure-{0}.json" -f $Stamp
    )
    $TxtPath = Join-Path $OutputDirectory (
        "ARXIR-Developer-Exposure-{0}.txt" -f $Stamp
    )

    [System.IO.File]::WriteAllText(
        $JsonPath,
        ($Result | ConvertTo-Json -Depth 20),
        $ArxirUtf8
    )

    $ReportLines = [System.Collections.Generic.List[string]]::new()

    function Add-ArxirReportLine {
        param([string]$Text = "")

        $ReportLines.Add($Text)
    }

    function Format-ArxirEvidenceName {
        param([string]$Name)

        if ([string]::IsNullOrWhiteSpace($Name)) {
            return "Value"
        }

        $Text = $Name -replace "_", " "
        $Text = $Text -creplace "([a-z0-9])([A-Z])", '$1 $2'

        return (
            [Globalization.CultureInfo]::InvariantCulture.TextInfo.ToTitleCase(
                $Text.ToLowerInvariant()
            )
        )
    }

    function Format-ArxirEvidenceValue {
        param([AllowNull()][object]$Value)

        if ($null -eq $Value) {
            return "Not available"
        }

        if ($Value -is [bool]) {
            if ($Value) {
                return "Enabled"
            }

            return "Disabled"
        }

        if ($Value -is [string]) {
            if ([string]::IsNullOrWhiteSpace($Value)) {
                return "Not configured"
            }

            return $Value.Trim()
        }

        if ($Value -is [ValueType]) {
            return [string]$Value
        }

        if (
            $Value -is [System.Collections.IEnumerable] -and
            $Value -isnot [string]
        ) {
            $Items = @($Value)

            if ($Items.Count -eq 0) {
                return "None"
            }

            if ($Items.Count -le 8) {
                return ($Items -join ", ")
            }

            return "$($Items.Count) items"
        }

        return [string]$Value
    }

    Add-ArxirReportLine
    Add-ArxirReportLine "ADVANCED EXPOSURE ASSESSMENT"
    Add-ArxirReportLine ("=" * "ADVANCED EXPOSURE ASSESSMENT".Length)
    Add-ArxirReportLine (
        "Assessment status       : {0}" -f $CollectionStatus
    )
    Add-ArxirReportLine (
        "Collectors returned     : {0}/{1}" -f
        $SuccessfulCollectors,
        $Collectors.Count
    )
    Add-ArxirReportLine (
        "Assessment observations : {0}" -f $Findings.Count
    )
    Add-ArxirReportLine (
        "High severity           : {0}" -f $High
    )
    Add-ArxirReportLine (
        "Medium severity         : {0}" -f $Medium
    )
    Add-ArxirReportLine (
        "Visibility limitations  : {0}" -f $Gaps.Count
    )
    Add-ArxirReportLine (
        "Verified self activity  : {0} suppressed" -f
        $SuppressedSelfFindings
    )

    Add-ArxirReportLine
    Add-ArxirReportLine "SYSTEM AND SECURITY PROFILE"
    Add-ArxirReportLine "---------------------------"

    if ($null -ne $OperatingSystem) {
        $WindowsCaption = Get-ArxirValue `
            $OperatingSystem `
            "caption" `
            "Not available"

        $WindowsVersion = Get-ArxirValue `
            $OperatingSystem `
            "version" `
            "Not available"

        $WindowsBuild = Get-ArxirValue `
            $OperatingSystem `
            "build_number" `
            "Not available"

        $DisplayVersion = Get-ArxirValue `
            $OperatingSystem `
            "display_version" `
            "Not available"

        $UpdateBuildRevision = Get-ArxirValue `
            $OperatingSystem `
            "ubr" `
            "Not available"

        Add-ArxirReportLine (
            "Operating system       : {0}" -f $WindowsCaption
        )
        Add-ArxirReportLine (
            "Version                : {0}" -f $WindowsVersion
        )
        Add-ArxirReportLine (
            "Build                  : {0}.{1}" -f
            $WindowsBuild,
            $UpdateBuildRevision
        )
        Add-ArxirReportLine (
            "Feature release        : {0}" -f $DisplayVersion
        )
    }
    else {
        Add-ArxirReportLine "Operating system       : Not available"
    }

    Add-ArxirReportLine (
        "Installed hotfixes      : {0}" -f $InstalledHotfixes.Count
    )
    Add-ArxirReportLine (
        "Token privileges seen   : {0}" -f $TokenPrivileges.Count
    )
    Add-ArxirReportLine (
        "Execution context      : {0}" -f $ArxirExecutionContext
    )

    Add-ArxirReportLine
    Add-ArxirReportLine "CONFIGURATION EXPOSURES"
    Add-ArxirReportLine "-----------------------"

    if ($Findings.Count -eq 0) {
        Add-ArxirReportLine "Observed exposures     : None"
    }
    else {
        $FindingIndex = 0

        foreach ($Finding in @($Findings | Select-Object -First 25)) {
            $FindingIndex += 1

            $Priority = [string](
                Get-ArxirValue $Finding "priority" ""
            )

            $Classification = [string](
                Get-ArxirValue $Finding "classification" ""
            )

            if ([string]::IsNullOrWhiteSpace($Priority)) {
                if ($Classification -in @(
                    "context",
                    "informational",
                    "observation",
                    "visibility_limited",
                    "forensic_visibility_reduced",
                    "credential_exposure_context"
                )) {
                    $Priority = "context"
                }
                else {
                    $Priority = "review"
                }
            }

            $Title = ""

            foreach ($TitleField in @(
                "title",
                "label",
                "finding",
                "id",
                "classification"
            )) {
                $CandidateTitle = [string](
                    Get-ArxirValue $Finding $TitleField ""
                )

                if (-not [string]::IsNullOrWhiteSpace($CandidateTitle)) {
                    $Title = $CandidateTitle
                    break
                }
            }

            if ([string]::IsNullOrWhiteSpace($Title)) {
                $Title = "Unnamed security exposure"
            }

            $Title = $Title -replace "_", " "

            Add-ArxirReportLine
            Add-ArxirReportLine (
                "[{0}] {1}" -f
                $Priority.ToUpperInvariant(),
                $Title
            )

            if (-not [string]::IsNullOrWhiteSpace($Classification)) {
                Add-ArxirReportLine (
                    "  Finding class          : {0}" -f
                    $Classification
                )
            }

            $FindingSource = [string](
                Get-ArxirValue $Finding "source" "Not available"
            )

            Add-ArxirReportLine (
                "  Evidence source        : {0}" -f $FindingSource
            )

            $VerificationState = [string](
                Get-ArxirValue $Finding "verification_state" ""
            )

            if ([string]::IsNullOrWhiteSpace($VerificationState)) {
                $VerificationState = [string](
                    Get-ArxirValue $Finding "status" "Observed"
                )
            }

            Add-ArxirReportLine (
                "  Verification           : {0}" -f
                $VerificationState
            )

            $Evidence = Get-ArxirValue $Finding "evidence" $null

            if ($null -ne $Evidence) {
                $EvidenceRows = 0

                foreach ($Property in @($Evidence.PSObject.Properties)) {
                    if ($EvidenceRows -ge 14) {
                        break
                    }

                    if ($Property.Name -in @(
                        "success",
                        "collector",
                        "recommended_actions",
                        "next_check"
                    )) {
                        continue
                    }

                    $EvidenceName = Format-ArxirEvidenceName `
                        $Property.Name

                    $EvidenceValue = Format-ArxirEvidenceValue `
                        $Property.Value

                    if (
                        -not [string]::IsNullOrWhiteSpace(
                            [string]$EvidenceValue
                        )
                    ) {
                        Add-ArxirReportLine (
                            "  {0,-23}: {1}" -f
                            $EvidenceName,
                            $EvidenceValue
                        )

                        $EvidenceRows += 1
                    }
                }
            }
        }
    }

    Add-ArxirReportLine
    Add-ArxirReportLine "VISIBILITY LIMITATIONS"
    Add-ArxirReportLine "----------------------"

    if ($Gaps.Count -eq 0) {
        Add-ArxirReportLine "Limitations observed   : None"
    }
    else {
        foreach ($Gap in @($Gaps | Select-Object -First 25)) {
            $GapText = [string]$Gap
            $GapParts = $GapText -split ":", 3

            Add-ArxirReportLine

            if ($GapParts.Count -ge 1) {
                Add-ArxirReportLine (
                    "Collector              : {0}" -f
                    ($GapParts[0] -replace "_", " ")
                )
            }

            if ($GapParts.Count -ge 2) {
                Add-ArxirReportLine (
                    "Component              : {0}" -f
                    ($GapParts[1] -replace "_", " ")
                )
            }

            if ($GapParts.Count -ge 3) {
                Add-ArxirReportLine (
                    "Collection result      : {0}" -f
                    $GapParts[2]
                )
            }
            else {
                Add-ArxirReportLine (
                    "Collection result      : {0}" -f $GapText
                )
            }

            Add-ArxirReportLine (
                "Assessment effect       : Evidence remains partial"
            )
        }
    }

    [System.IO.File]::WriteAllLines(
        $TxtPath,
        $ReportLines,
        $ArxirUtf8
    )

    if ($env:ARXIR_TABLE_OUTPUT -eq "1") {
        . (Join-Path $PSScriptRoot "Write-Arxir-Terminal-Results.ps1")
        $Important = @($Result.findings | Where-Object {
            (Get-ArxirConsolePriority $_) -in @('high','medium')
        })
        $Other = @($Result.findings | Where-Object {
            (Get-ArxirConsolePriority $_) -notin @('high','medium')
        })
        $DisplaySummary = [PSCustomObject]@{
            overall_status = $Result.collection_status
            confirmed_threats = 0
        }
        $SavedPath = if ($env:ARXIR_CONSOLE_SESSION -eq "1") { "" } else { $JsonPath }
        Write-ArxirTerminalResults -Summary $DisplaySummary -Findings $Important `
            -Context $Other -Gaps $Gaps -SavedPath $SavedPath
    }
    else {
        foreach ($ReportLine in $ReportLines) { Write-Host $ReportLine }
    }

    if ($env:ARXIR_CONSOLE_SESSION -ne "1") {
        Write-Host ""
        Write-Host ("JSON={0}" -f $JsonPath)
        Write-Host ("TXT={0}" -f $TxtPath)
    }
}
finally {
    if (Test-Path -LiteralPath $Work -PathType Container) {
        Remove-Item -LiteralPath $Work -Recurse -Force -ErrorAction SilentlyContinue
    }
}
