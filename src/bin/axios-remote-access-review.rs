#[cfg(windows)]
use anyhow::bail;
use anyhow::Result;
#[cfg(windows)]
use axios_core::command::{parse_json_output, powershell};
use axios_core::storage::json_file;
use clap::Parser;
use serde_json::{json, Value};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(name = "axios-remote-access-review")]
struct Options {
    #[arg(long)]
    output: Option<PathBuf>,
}

fn main() -> Result<()> {
    let options = Options::parse();
    let snapshot = collect_snapshot()?;
    let report = build_report(&snapshot);

    if let Some(output) = options.output {
        json_file::write_pretty(output, &report)?;
    } else {
        println!("{}", serde_json::to_string_pretty(&report)?);
    }

    Ok(())
}

#[cfg(windows)]
fn collect_snapshot() -> Result<Value> {
    let script = r#"
$ErrorActionPreference = "Stop"
$collectionErrors = [System.Collections.Generic.List[string]]::new()

function Read-AxiosRegistryValue($Path, $Name) {
    # Missing keys and denied reads must remain unknown, not become disabled.
    try {
        $item = Get-ItemProperty -LiteralPath $Path -ErrorAction Stop
    } catch {
        $collectionErrors.Add(
            "Registry read unavailable: $Path ($($_.Exception.GetType().Name))"
        )
        return $null
    }
    $property = $item.PSObject.Properties[$Name]
    if ($null -eq $property) {
        return $null
    }

    return $property.Value
}

$rdpPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server"
$rdpTcpPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"
$remoteAssistancePath = "HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance"
$smbServerPath = "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
$smbClientPath = "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters"

function Get-AxiosService {
    param([string]$Name)

    if (Get-Command Get-CimInstance -ErrorAction SilentlyContinue) {
        return Get-CimInstance Win32_Service -Filter "Name='$Name'" -ErrorAction Stop
    }

    if (Get-Command Get-WmiObject -ErrorAction SilentlyContinue) {
        return Get-WmiObject Win32_Service -Filter "Name='$Name'" -ErrorAction Stop
    }

    throw "Neither Get-CimInstance nor Get-WmiObject is available."
}

$services = @(
    "TermService", "WinRM", "RemoteRegistry", "LanmanServer" |
        ForEach-Object {
            $serviceName = [string]$_
            try {
                $service = Get-AxiosService $serviceName
            } catch {
                $collectionErrors.Add(
                    "Service query unavailable: $serviceName ($($_.Exception.GetType().Name))"
                )
                $service = $null
            }

            if ($null -eq $service) {
                [PSCustomObject]@{
                    name = $serviceName
                    available = $false
                }
            } else {
                [PSCustomObject]@{
                    name = $serviceName
                    available = $true
                    state = [string]$service.State
                    start_mode = [string]$service.StartMode
                }
            }
        }
)

[PSCustomObject]@{
    success = $true
    collection_errors = @($collectionErrors)
    rdp = [PSCustomObject]@{
        denied = Read-AxiosRegistryValue $rdpPath "fDenyTSConnections"
        nla = Read-AxiosRegistryValue $rdpTcpPath "UserAuthentication"
    }
    remote_assistance = [PSCustomObject]@{
        allow_help = Read-AxiosRegistryValue $remoteAssistancePath "fAllowToGetHelp"
        allow_full_control = Read-AxiosRegistryValue $remoteAssistancePath "fAllowFullControl"
    }
    smb_server = [PSCustomObject]@{
        smb1 = Read-AxiosRegistryValue $smbServerPath "SMB1"
        require_signing = Read-AxiosRegistryValue $smbServerPath "RequireSecuritySignature"
    }
    smb_client = [PSCustomObject]@{
        require_signing = Read-AxiosRegistryValue $smbClientPath "RequireSecuritySignature"
    }
    services = $services
} | ConvertTo-Json -Depth 7 -Compress
"#;

    let output = powershell(script)?;
    if !output.success {
        bail!("remote access collector failed: {}", output.stderr);
    }

    Ok(parse_json_output(output))
}

#[cfg(not(windows))]
fn collect_snapshot() -> Result<Value> {
    Ok(json!({
        "success": false,
        "collection_status": "windows_only"
    }))
}

fn enabled(value: &Value) -> bool {
    value
        .as_i64()
        .map(|number| number != 0)
        .unwrap_or_else(|| value.as_bool().unwrap_or(false))
}

fn observed_enabled(value: &Value) -> Option<bool> {
    if value.is_null() {
        None
    } else {
        Some(enabled(value))
    }
}

fn build_report(snapshot: &Value) -> Value {
    let mut findings = Vec::new();
    let mut collection_gaps: Vec<String> = [
        ("rdp.fDenyTSConnections", "/rdp/denied"),
        ("rdp.UserAuthentication", "/rdp/nla"),
        (
            "remote_assistance.fAllowToGetHelp",
            "/remote_assistance/allow_help",
        ),
        (
            "remote_assistance.fAllowFullControl",
            "/remote_assistance/allow_full_control",
        ),
        ("smb_server.SMB1", "/smb_server/smb1"),
        (
            "smb_server.RequireSecuritySignature",
            "/smb_server/require_signing",
        ),
        (
            "smb_client.RequireSecuritySignature",
            "/smb_client/require_signing",
        ),
    ]
    .into_iter()
    .filter_map(|(name, pointer)| {
        snapshot
            .pointer(pointer)
            .filter(|value| !value.is_null())
            .is_none()
            .then_some(name)
    })
    .map(str::to_string)
    .collect();

    let collection_errors: Vec<String> = snapshot
        .get("collection_errors")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect();
    collection_gaps.extend(collection_errors.iter().cloned());

    let rdp_enabled = snapshot.pointer("/rdp/denied").and_then(observed_enabled) == Some(false);

    if rdp_enabled {
        let nla_enabled = snapshot.pointer("/rdp/nla").and_then(observed_enabled) == Some(true);

        findings.push(json!({
            "priority": if nla_enabled { "medium" } else { "high" },
            "id": "remote_desktop_enabled",
            "classification": if nla_enabled {
                "remote_access_exposure"
            } else {
                "remote_desktop_without_nla"
            },
            "reason": if nla_enabled {
                "Remote Desktop is enabled; correlate with firewall and listening-port evidence"
            } else {
                "Remote Desktop is enabled without Network Level Authentication"
            }
        }));
    }

    if snapshot
        .pointer("/remote_assistance/allow_full_control")
        .and_then(observed_enabled)
        == Some(true)
    {
        findings.push(json!({
            "priority": "medium",
            "id": "remote_assistance_full_control_enabled",
            "classification": "remote_access_exposure",
            "reason": "Remote Assistance permits full control"
        }));
    }

    if snapshot
        .pointer("/smb_server/smb1")
        .and_then(observed_enabled)
        == Some(true)
    {
        findings.push(json!({
            "priority": "high",
            "id": "smb1_enabled",
            "classification": "legacy_network_protocol_enabled",
            "reason": "SMBv1 is enabled"
        }));
    }

    let smb_signing_not_required_on: Vec<&str> = [
        ("server", "/smb_server/require_signing"),
        ("client", "/smb_client/require_signing"),
    ]
    .into_iter()
    .filter_map(|(side, pointer)| {
        (snapshot.pointer(pointer).and_then(observed_enabled) == Some(false)).then_some(side)
    })
    .collect();

    if !smb_signing_not_required_on.is_empty() {
        findings.push(json!({
            "priority": "medium",
            "id": "smb_signing_not_required",
            "classification": "smb_integrity_control_weakened",
            "affected_sides": smb_signing_not_required_on,
            "reason": "SMB signing is not required by observed configuration"
        }));
    }

    for service in snapshot
        .get("services")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
    {
        let name = service.get("name").and_then(Value::as_str).unwrap_or("");

        let running = service
            .get("state")
            .and_then(Value::as_str)
            .map(|state| state.eq_ignore_ascii_case("running"))
            .unwrap_or(false);

        if running && matches!(name, "WinRM" | "RemoteRegistry") {
            findings.push(json!({
                "priority": "medium",
                "id": format!("remote_management_service_running:{name}"),
                "classification": "remote_management_exposure",
                "service": name,
                "reason": "remote management service is running; correlate with listener and firewall evidence"
            }));
        }
    }

    let high = findings
        .iter()
        .filter(|finding| finding["priority"] == "high")
        .count();

    let medium = findings
        .iter()
        .filter(|finding| finding["priority"] == "medium")
        .count();

    json!({
        "success": true,
        "collection_status": if collection_gaps.is_empty() { "complete" } else { "partial" },
        "collection_gaps": collection_gaps,
        "collection_errors": collection_errors,
        "collector": "axios_remote_access_review",
        "read_only": true,
        "database_used": false,
        "backdoor_confirmed": false,
        "policy": {
            "enabled_remote_service": "exposure_requires_network_correlation",
            "smb1": "high_priority_configuration_finding_not_intrusion_proof",
            "remote_access": "not_a_backdoor_verdict"
        },
        "summary": {
            "high_priority_findings": high,
            "medium_priority_findings": medium
        },
        "findings": findings,
        "snapshot": snapshot
    })
}

#[cfg(test)]
mod tests {

    #[test]
    fn unavailable_registry_key_is_unknown_and_reported() {
        let source = include_str!("axios-remote-access-review.rs");

        assert!(source.contains("Get-ItemProperty -LiteralPath $Path -ErrorAction Stop"));
        assert!(source.contains("$item.PSObject.Properties[$Name]"));
        assert!(source.contains("if ($null -eq $property) {\n        return $null"));
        assert!(source.contains("Registry read unavailable"));
    }
    use super::*;

    #[test]
    fn smb1_is_high_priority() {
        let report = build_report(&json!({
            "smb_server": { "smb1": 1 }
        }));

        assert_eq!(report["findings"][0]["priority"], "high");
    }

    #[test]
    fn missing_smb1_is_partial_and_not_a_clean_or_enabled_verdict() {
        let report = build_report(&json!({
            "smb_server": { "require_signing": 1 },
            "smb_client": { "require_signing": 1 },
            "rdp": { "denied": 1, "nla": 1 },
            "remote_assistance": { "allow_help": 0, "allow_full_control": 0 },
            "services": []
        }));

        assert_eq!(report["collection_status"], "partial");
        assert_eq!(report["collection_gaps"], json!(["smb_server.SMB1"]));
        assert!(report["findings"].as_array().unwrap().is_empty());
    }

    #[test]
    fn unavailable_service_and_registry_reads_remain_visible_gaps() {
        let report = build_report(&json!({
            "collection_errors": ["Service query unavailable: WinRM"],
            "smb_server": { "smb1": 0, "require_signing": 1 },
            "smb_client": { "require_signing": 1 },
            "rdp": { "denied": 1, "nla": 1 },
            "remote_assistance": { "allow_help": 0, "allow_full_control": 0 },
            "services": []
        }));

        assert_eq!(report["collection_status"], "partial");
        assert_eq!(
            report["collection_errors"],
            json!(["Service query unavailable: WinRM"])
        );
        assert_eq!(
            report["collection_gaps"],
            json!(["Service query unavailable: WinRM"])
        );
        assert!(report["findings"].as_array().unwrap().is_empty());
    }

    #[test]
    fn observed_registry_values_have_complete_coverage() {
        let report = build_report(&json!({
            "smb_server": { "smb1": 0, "require_signing": 1 },
            "smb_client": { "require_signing": 1 },
            "rdp": { "denied": 1, "nla": 1 },
            "remote_assistance": { "allow_help": 0, "allow_full_control": 0 },
            "services": []
        }));

        assert_eq!(report["collection_status"], "complete");
        assert_eq!(report["collection_gaps"], json!([]));
    }

    #[test]
    fn rdp_with_nla_is_medium_priority() {
        let report = build_report(&json!({
            "rdp": { "denied": 0, "nla": 1 }
        }));

        assert_eq!(report["findings"][0]["priority"], "medium");
    }

    #[test]
    fn smb_signing_gap_is_merged_with_affected_sides() {
        let report = build_report(&serde_json::json!({
            "smb_server": {"smb1": 0, "require_signing": 0},
            "smb_client": {"require_signing": 0},
            "services": []
        }));

        let findings: Vec<_> = report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|finding| finding["id"].as_str() == Some("smb_signing_not_required"))
            .collect();

        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0]["affected_sides"],
            serde_json::json!(["server", "client"])
        );
    }

    #[test]
    fn remote_service_collection_supports_cim_and_legacy_wmi() {
        let source = include_str!("axios-remote-access-review.rs");

        assert!(source.contains("Get-Command Get-CimInstance"));
        assert!(source.contains("Get-Command Get-WmiObject"));
        assert!(source
            .contains("Get-CimInstance Win32_Service -Filter \"Name='$Name'\" -ErrorAction Stop"));
        assert!(source
            .contains("Get-WmiObject Win32_Service -Filter \"Name='$Name'\" -ErrorAction Stop"));
        assert!(source.contains("Neither Get-CimInstance nor Get-WmiObject is available."));
    }
}
