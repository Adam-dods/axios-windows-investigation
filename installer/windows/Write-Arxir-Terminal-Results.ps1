# Console-only presentation. Evidence and machine-readable reports are unchanged.
function Write-ArxirConsoleTable {
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Rows)
    if ($Rows.Count -eq 0) { return }
    $width = 100
    try { $width = [Math]::Max(78, [Console]::WindowWidth - 1) } catch {}
    $text = $Rows | Format-Table -AutoSize -Wrap | Out-String -Width $width
    Write-Host $text.TrimEnd()
}

function Get-ArxirConsoleProperty {
    param([AllowNull()][object]$Item, [string]$Name)
    if ($null -eq $Item) { return $null }
    if ($Item -is [System.Collections.IDictionary]) {
        if ($Item.Contains($Name)) { return $Item[$Name] }
        return $null
    }
    $property = $Item.PSObject.Properties[$Name]
    if ($null -eq $property) { return $null }
    return $property.Value
}

function Get-ArxirConsoleFirst {
    param([AllowNull()][object]$Item, [string[]]$Names, [string]$Default = '')
    foreach ($name in $Names) {
        $value = Get-ArxirConsoleProperty $Item $name
        if (-not [string]::IsNullOrWhiteSpace([string]$value)) { return $value }
    }
    return $Default
}

function Get-ArxirConsoleNested {
    param([AllowNull()][object]$Item, [string[]]$Path)
    foreach ($name in $Path) { $Item = Get-ArxirConsoleProperty $Item $name }
    return $Item
}

function Get-ArxirConsolePriority {
    param([AllowNull()][object]$Item)
    return [string](Get-ArxirConsoleFirst $Item @('priority','severity','level') 'review')
}

function Get-ArxirConsoleObservationTitle {
    param([AllowNull()][object]$Item)
    foreach ($name in @('reason','description','message','title','label','finding','name','id','classification')) {
        $candidate = [string](Get-ArxirConsoleProperty $Item $name)
        $normalized = ($candidate -replace '_',' ' -replace '\s+',' ').Trim().ToLowerInvariant()
        if ($normalized -and $normalized -notin @('context','informational','information','observation')) {
            return $candidate
        }
    }
    $collector = [string](Get-ArxirConsoleProperty $Item 'collector')
    if ($collector -eq 'axios_audit_correlation') {
        return 'Artifact activity correlated across audit and runtime evidence'
    }
    if ($collector) { return ('Context from {0} (no description supplied)' -f $collector) }
    return 'Context record without a description'
}

function Get-ArxirConsoleFindingRows {
    param([object[]]$Findings)
    foreach ($finding in $Findings) {
        $source = Get-ArxirConsoleValue (Get-ArxirConsoleFirst $finding @('evidence_sources','evidence_source','source'))
        $details = @()
        foreach ($key in @('verification_state','status','path','observed_value','endpoint','service_name','process_id')) {
            $value = Get-ArxirConsoleProperty $finding $key
            if ($null -ne $value -and -not [string]::IsNullOrWhiteSpace([string]$value)) {
                $details += ('{0}: {1}' -f ($key -replace '_',' '), (Get-ArxirConsoleValue $value))
            }
        }
        $evidence = Get-ArxirConsoleProperty $finding 'evidence'
        if ($null -ne $evidence) { $details += Get-ArxirConsoleValue $evidence }
        $reason = [string](Get-ArxirConsoleProperty $finding 'reason')
        if ($reason) { $details += $reason }
        if ($source) { $details += "Source: $source" }
        [pscustomobject]@{
            Level=(Get-ArxirConsolePriority $finding).ToUpperInvariant()
            Finding=([string](Get-ArxirConsoleFirst $finding @('title','label','finding','description','reason','id') 'Unlabelled finding') -replace '_',' ')
            Details=($details | Where-Object { $_ }) -join "`n"
        }
    }
}

function Get-ArxirConsoleValue {
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return '' }
    if ($Value -is [bool]) { return $(if ($Value) { 'Yes' } else { 'No' }) }
    if ($Value -is [string] -and $Value -match '^/Date\((-?\d+)(?:[+-]\d{4})?\)/$') {
        try {
            return ([datetime]::new(1970,1,1,0,0,0,[DateTimeKind]::Utc)).AddMilliseconds(
                [double]::Parse($Matches[1], [Globalization.CultureInfo]::InvariantCulture)
            ).ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [Globalization.CultureInfo]::InvariantCulture)
        } catch { return $Value }
    }
    if ($Value -is [string] -or $Value -is [ValueType]) { return [string]$Value }
    if ($Value -is [System.Collections.IDictionary]) {
        return (@($Value.GetEnumerator() | ForEach-Object {
            '{0}: {1}' -f ($_.Key -replace '_',' '), (Get-ArxirConsoleValue $_.Value)
        }) -join '; ')
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        return (@($Value | ForEach-Object { Get-ArxirConsoleValue $_ }) -join ', ')
    }
    return (@($Value.PSObject.Properties | ForEach-Object {
        '{0}: {1}' -f ($_.Name -replace '_',' '), (Get-ArxirConsoleValue $_.Value)
    }) -join '; ')
}

function Format-ArxirConsoleEndpoint {
    param([string]$Address, [AllowNull()][object]$Port)
    if ($Address.Contains(':') -and -not $Address.StartsWith('[')) {
        $Address = '[{0}]' -f $Address
    }
    return ('{0}:{1}' -f $Address,$Port)
}

function Get-ArxirConsoleTcpRows {
    param([object]$Report, [object[]]$Connections)
    $processNames = @{}
    foreach ($process in @(Get-ArxirConsoleProperty $Report 'processes')) {
        if ($null -eq $process) { continue }
        $processId = [string](Get-ArxirConsoleProperty $process 'pid')
        $processName = [string](Get-ArxirConsoleProperty $process 'name')
        if ($processId -and $processName) { $processNames[$processId] = $processName }
    }
    foreach ($connection in $Connections) {
        if ($null -eq $connection) { continue }
        $processId = [string](Get-ArxirConsoleProperty $connection 'owning_process')
        $processLabel = if ($processId -and $processNames.ContainsKey($processId)) {
            '{0} ({1})' -f $processNames[$processId],$processId
        } elseif ($processId) {
            'PID {0} (name unavailable)' -f $processId
        } else { 'PID unavailable' }
        [pscustomobject]@{
            Local=Format-ArxirConsoleEndpoint `
                ([string](Get-ArxirConsoleProperty $connection 'local_address')) `
                (Get-ArxirConsoleProperty $connection 'local_port')
            Remote=Format-ArxirConsoleEndpoint `
                ([string](Get-ArxirConsoleProperty $connection 'remote_address')) `
                (Get-ArxirConsoleProperty $connection 'remote_port')
            State=Get-ArxirConsoleProperty $connection 'state'
            Process=$processLabel
        }
    }
}

function Get-ArxirConsoleNetworkObservationRows {
    param([object[]]$Observations)
    $groups = [ordered]@{}
    foreach ($item in $Observations) {
        if ($null -eq $item) { continue }
        $classification = [string](Get-ArxirConsoleProperty $item 'classification')
        if ($classification -eq 'wildcard_listener_observed') {
            $path = [string](Get-ArxirConsoleProperty $item 'process_path')
            $name = [string](Get-ArxirConsoleProperty $item 'process_name')
            $identity = if ($path) { $path } elseif ($name) { $name } else { 'name unavailable' }
            [pscustomobject]@{
                Observation='wildcard listener observed'
                Detail=('pid: {0}; process: {1}; local endpoint: {2}' -f
                    (Get-ArxirConsoleProperty $item 'pid'),$identity,
                    (Format-ArxirConsoleEndpoint `
                        ([string](Get-ArxirConsoleProperty $item 'local_address')) `
                        (Get-ArxirConsoleProperty $item 'local_port')))
            }
            continue
        }
        if ($classification -ne 'user_writable_process_public_connection_observed') {
            [pscustomobject]@{
                Observation=($classification -replace '_',' ')
                Detail=Get-ArxirConsoleValue $item
            }
            continue
        }
        $path = [string](Get-ArxirConsoleProperty $item 'process_path')
        $address = [string](Get-ArxirConsoleProperty $item 'remote_address')
        $port = [string](Get-ArxirConsoleProperty $item 'remote_port')
        $processId = [string](Get-ArxirConsoleProperty $item 'pid')
        $key = @($processId,$path,$address,$port) -join '|'
        if (-not $groups.Contains($key)) {
            $groups[$key] = [pscustomobject]@{
                Pid=$processId; Process=$path; Address=$address; Port=$port; Count=0
            }
        }
        $groups[$key].Count++
    }
    foreach ($group in $groups.Values) {
        [pscustomobject]@{
            Observation='user writable process public connection observed'
            Detail=('pid: {0}; process path: {1}; remote endpoint: {2}:{3}; connection count: {4}' -f
                $group.Pid,$group.Process,$group.Address,$group.Port,$group.Count)
        }
    }
}

function Write-ArxirTerminalLayer {
    param([object]$LayerResult, [System.Collections.IDictionary]$ReportData,
          [string]$SavedPath = '')
    $name = [string](Get-ArxirConsoleProperty $LayerResult 'layer')
    Write-Host ''
    Write-Host ('ARXIR {0}  {1}' -f $name.ToUpperInvariant(),
        ([string](Get-ArxirConsoleProperty $LayerResult 'collection_status')).ToUpperInvariant())
    Write-ArxirConsoleTable @(
        [pscustomobject]@{ Area='Reports'; Result=@(Get-ArxirConsoleProperty $LayerResult 'reports' | Where-Object { $null -ne $_ }).Count }
        [pscustomobject]@{ Area='Partial reports'; Result=(Get-ArxirConsoleNested $LayerResult @('summary','reports_partial')) }
        [pscustomobject]@{ Area='Failed reports'; Result=(Get-ArxirConsoleNested $LayerResult @('summary','reports_failed')) }
        [pscustomobject]@{ Area='Security findings'; Result=@(Get-ArxirConsoleProperty $LayerResult 'findings' | Where-Object { $null -ne $_ }).Count }
        [pscustomobject]@{ Area='Context observations'; Result=@(Get-ArxirConsoleProperty $LayerResult 'context_observations' | Where-Object { $null -ne $_ }).Count }
    )
    Write-Host 'ASSESSMENT COVERAGE'
    Write-ArxirConsoleTable @(Get-ArxirConsoleProperty $LayerResult 'reports' | Where-Object { $null -ne $_ } | ForEach-Object {
        [pscustomobject]@{
            Collector=[string](Get-ArxirConsoleProperty $_ 'command')
            Status=[string](Get-ArxirConsoleProperty $_ 'collection_status')
            Findings=(Get-ArxirConsoleProperty $_ 'findings')
            Context=(Get-ArxirConsoleProperty $_ 'context_observations')
            Errors=(Get-ArxirConsoleProperty $_ 'collection_errors')
        }
    })
    foreach ($entry in $ReportData.GetEnumerator()) {
        $report = $entry.Value
        if ($null -eq $report) { continue }
        $summary = Get-ArxirConsoleProperty $report 'summary'
        if ($null -eq $summary) { continue }
        $rows = @($summary.PSObject.Properties | Where-Object {
            $null -ne $_.Value -and ($_.Value -is [string] -or $_.Value -is [ValueType])
        } | ForEach-Object {
            [pscustomobject]@{ Measure=($_.Name -replace '_',' '); Observed=$_.Value }
        })
        if ($rows.Count -gt 0) {
            Write-Host (([string]$entry.Key -replace '-',' ').ToUpperInvariant())
            Write-ArxirConsoleTable $rows
        }
    }
    if ($name -eq 'Context' -and $null -ne $ReportData['context-posture']) {
        $context = $ReportData['context-posture']
        Write-Host 'TIME, LANGUAGE AND NETWORK CONTEXT'
        Write-ArxirConsoleTable @(
            [pscustomobject]@{ Setting='Local time'; Observed=(Get-ArxirConsoleNested $context @('time','local_time')) }
            [pscustomobject]@{ Setting='UTC time'; Observed=(Get-ArxirConsoleNested $context @('time','utc_time')) }
            [pscustomobject]@{ Setting='Time zone'; Observed=(Get-ArxirConsoleNested $context @('time','timezone','Id')) }
            [pscustomobject]@{ Setting='Synchronization'; Observed=(Get-ArxirConsoleNested $context @('time','synchronization_state')) }
            [pscustomobject]@{ Setting='Culture'; Observed=(Get-ArxirConsoleNested $context @('locale','culture','Name')) }
            [pscustomobject]@{ Setting='UI language'; Observed=(Get-ArxirConsoleNested $context @('locale','ui_culture','Name')) }
            [pscustomobject]@{ Setting='Public profiles'; Observed=(Get-ArxirConsoleNested $context @('network_context','public_profiles')) }
            [pscustomobject]@{ Setting='Private profiles'; Observed=(Get-ArxirConsoleNested $context @('network_context','private_profiles')) }
        )
    }
    $layerFindings = @(Get-ArxirConsoleProperty $LayerResult 'findings' | Where-Object { $null -ne $_ })
    if ($layerFindings.Count -gt 0) {
        Write-Host 'SECURITY FINDINGS'
        Write-ArxirConsoleTable @(Get-ArxirConsoleFindingRows $layerFindings)
    } else { Write-Host 'No security finding established within available visibility.' }
    $layerContext = @(Get-ArxirConsoleProperty $LayerResult 'context_observations' | Where-Object { $null -ne $_ })
    if ($layerContext.Count -gt 0) {
        Write-Host 'FORENSIC CONTEXT'
        Write-ArxirConsoleTable @($layerContext | ForEach-Object {
            [pscustomobject]@{
                Observation=Get-ArxirConsoleObservationTitle $_
                Evidence=(Get-ArxirConsoleValue (Get-ArxirConsoleProperty $_ 'evidence'))
            }
        })
    }
    $gaps = @(@(Get-ArxirConsoleProperty $LayerResult 'collection_errors') + @(
        Get-ArxirConsoleProperty $LayerResult 'reports' | Where-Object {
            (Get-ArxirConsoleProperty $_ 'success') -ne $true -or
            (Get-ArxirConsoleProperty $_ 'collection_status') -ne 'complete'
        } | ForEach-Object {
            '{0}: {1}' -f (Get-ArxirConsoleProperty $_ 'command'),(Get-ArxirConsoleProperty $_ 'collection_status')
        }) | Where-Object { $null -ne $_ -and [string]$_ -ne '' })
    if ($gaps.Count -gt 0) {
        Write-Host 'COLLECTION LIMITATIONS'
        Write-ArxirConsoleTable @($gaps | ForEach-Object { [pscustomobject]@{ Reason=[string]$_ } })
    }
    if ($SavedPath) { Write-Host ('Saved result: {0}' -f $SavedPath) }
}

function Write-ArxirTerminalResults {
    param(
        [Parameter(Mandatory)][object]$Summary,
        [object[]]$Findings = @(),
        [object[]]$Context = @(),
        [string[]]$Gaps = @(),
        [object[]]$Checks = @(),
        [string]$SavedPath = ''
    )
    Write-Host ''
    Write-Host 'ARXIR RESULTS'
    Write-ArxirConsoleTable @(
        [pscustomobject]@{ Metric = 'Status'; Result = $Summary.overall_status }
        [pscustomobject]@{ Metric = 'Confirmed threats'; Result = $Summary.confirmed_threats }
        [pscustomobject]@{ Metric = 'Important findings'; Result = $Findings.Count }
        [pscustomobject]@{ Metric = 'Context observations'; Result = $Context.Count }
        [pscustomobject]@{ Metric = 'Collection gaps'; Result = $Gaps.Count }
    )
    if ($Findings.Count -eq 0) {
        Write-Host 'No important finding established within available visibility.'
    } else {
        Write-Host 'SECURITY FINDINGS'
        Write-ArxirConsoleTable @(Get-ArxirConsoleFindingRows $Findings)
    }
    if ($Context.Count -gt 0) {
        Write-Host 'FORENSIC CONTEXT'
        $rows = foreach ($item in $Context) {
            [pscustomobject]@{
                Observation = Get-ArxirConsoleObservationTitle $item
                Evidence = Get-ArxirConsoleValue (Get-ArxirConsoleProperty $item 'evidence')
            }
        }
        Write-ArxirConsoleTable @($rows)
    }
    if ($Gaps.Count -gt 0) {
        Write-Host 'COLLECTION LIMITATIONS'
        Write-ArxirConsoleTable @($Gaps | ForEach-Object { [pscustomobject]@{ Reason = $_ } })
    }
    if ($Checks.Count -gt 0) {
        Write-Host 'NEXT CHECKS'
        Write-ArxirConsoleTable @($Checks | ForEach-Object {
            $id = [string](Get-ArxirConsoleProperty $_ 'id')
            $label = [string](Get-ArxirConsoleFirst $_ @('title') '')
            if (-not $label) {
                $label = $id -replace '^check\.', '' -replace '^[^.]+\.', '' -replace '_', ' '
            }
            [pscustomobject]@{
                Check = $label
                Detail = [string](Get-ArxirConsoleFirst $_ @('action','reason','description') 'No action supplied')
            }
        })
    }
    if ($SavedPath) { Write-Host ("Saved result: {0}" -f $SavedPath) }
}

function Write-ArxirTerminalUser {
    param([object]$Manifest, [object]$Network, [object]$Scope, [object]$Exposure,
          [string]$SavedPath = '')
    Write-Host ''
    Write-Host ("ARXIR USER  {0}" -f ([string](Get-ArxirConsoleProperty $Manifest 'collection_status')).ToUpperInvariant())
    Write-ArxirConsoleTable @(
        [pscustomobject]@{ Area = 'Collectors'; Status = 'Completed'; Result = (Get-ArxirConsoleNested $Manifest @('summary','reports_completed')) }
        [pscustomobject]@{ Area = 'Security findings'; Status = 'Observed'; Result = (Get-ArxirConsoleNested $Manifest @('summary','findings')) }
        [pscustomobject]@{ Area = 'Network posture'; Status = (Get-ArxirConsoleProperty $Network 'collection_status'); Result = 'Current-user visibility' }
        [pscustomobject]@{ Area = 'User access scope'; Status = (Get-ArxirConsoleProperty $Scope 'collection_status'); Result = 'Processes, startup and accessible tasks' }
        [pscustomobject]@{ Area = 'Exposure assessment'; Status = (Get-ArxirConsoleProperty $Exposure 'collection_status'); Result = 'Accessible service and task exposure' }
    )
    foreach ($section in @(
        [pscustomobject]@{ Name='USER EXECUTION SURFACE'; Report=$Scope },
        [pscustomobject]@{ Name='EXPOSURE COVERAGE'; Report=$Exposure }
    )) {
        $summary = Get-ArxirConsoleProperty $section.Report 'summary'
        if ($null -eq $summary) { continue }
        $rows = @($summary.PSObject.Properties | Where-Object {
            $_.Name -notin @('success','collection_errors','response_actions') -and
            $null -ne $_.Value -and ($_.Value -is [string] -or $_.Value -is [ValueType])
        } | ForEach-Object {
            [pscustomobject]@{ Area=($_.Name -replace '_',' '); Observed=$_.Value }
        })
        if ($rows.Count -gt 0) {
            Write-Host $section.Name
            Write-ArxirConsoleTable $rows
        }
    }
    $userFindings = @(Get-ArxirConsoleProperty $Manifest 'findings' | Where-Object { $null -ne $_ })
    if ($userFindings.Count -gt 0) {
        Write-Host 'SECURITY FINDINGS'
        Write-ArxirConsoleTable @(Get-ArxirConsoleFindingRows $userFindings)
    } else { Write-Host 'No security finding established within available visibility.' }
    $userGaps = @(
        @(Get-ArxirConsoleProperty $Manifest 'collection_gaps') +
        @(Get-ArxirConsoleProperty $Scope 'collection_errors') +
        @(Get-ArxirConsoleProperty $Exposure 'collection_errors') +
        @(Get-ArxirConsoleProperty $Network 'collection_errors') |
            Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } |
            Select-Object -Unique
    )
    if ($userGaps.Count -gt 0) {
        Write-Host 'COLLECTION LIMITATIONS'
        Write-ArxirConsoleTable @($userGaps | ForEach-Object {
            [pscustomobject]@{ Reason = [string]$_ }
        })
    }
    if ($SavedPath) { Write-Host ("Saved result: {0}" -f $SavedPath) }
}

function Write-ArxirTerminalNetwork {
    param([object]$Report, [string]$Focus, [string]$SavedPath = '')
    $ipConfiguration = @(Get-ArxirConsoleProperty $Report 'ip_configuration')
    $firewallProfiles = @(Get-ArxirConsoleProperty $Report 'firewall_profiles')
    $tcpConnections = @(Get-ArxirConsoleProperty $Report 'tcp_connections')
    $targets = @(Get-ArxirConsoleProperty $Report 'active_target_results')
    $findings = @(Get-ArxirConsoleProperty $Report 'findings')
    $observations = @(Get-ArxirConsoleProperty $Report 'observations')
    $errors = @(Get-ArxirConsoleProperty $Report 'collection_errors')
    Write-Host ''
    Write-Host ("ARXIR NETWORK - {0}  {1}" -f $Focus.ToUpperInvariant(),
        ([string](Get-ArxirConsoleProperty $Report 'collection_status')).ToUpperInvariant())
    $rows = @(
        [pscustomobject]@{ Area='Findings'; Observed=@($findings | Where-Object { $null -ne $_ }).Count }
        [pscustomobject]@{ Area='Observations'; Observed=@($observations | Where-Object { $null -ne $_ }).Count }
        [pscustomobject]@{ Area='Collection errors'; Observed=@($errors | Where-Object { $null -ne $_ }).Count }
    )
    foreach ($name in @('adapters','ip_configuration','firewall_profiles','tcp_connections',
                        'udp_endpoints','routes','neighbors','dns_cache','firewall_rules')) {
        $property = $Report.PSObject.Properties[$name]
        if ($null -ne $property -and $null -ne $property.Value) {
            $count = @($property.Value | Where-Object { $null -ne $_ }).Count
            if ($count -gt 0) {
                $rows += [pscustomobject]@{ Area=($name -replace '_',' '); Observed=$count }
            }
        }
    }
    Write-ArxirConsoleTable $rows
    if ($Focus -in @('overview','wifi','full')) {
        $interfaces = @($ipConfiguration | Where-Object { $null -ne $_ } | ForEach-Object {
            [pscustomobject]@{
                Interface = [string](Get-ArxirConsoleProperty $_ 'interface_alias')
                Address = Get-ArxirConsoleValue (Get-ArxirConsoleProperty $_ 'ipv4_addresses')
                Gateway = Get-ArxirConsoleValue (Get-ArxirConsoleProperty $_ 'ipv4_gateways')
                DNS = Get-ArxirConsoleValue (Get-ArxirConsoleProperty $_ 'dns_servers')
            }
        })
        if ($interfaces.Count -gt 0) {
            Write-Host 'IP CONFIGURATION'
            Write-ArxirConsoleTable $interfaces
        }
        $wireless = Get-ArxirConsoleProperty $Report 'wireless'
        $wirelessRows = @(Get-ArxirConsoleProperty $wireless 'raw' | Where-Object { $null -ne $_ } | ForEach-Object {
            $line = [string]$_
            if ($line -match '^\s*(SSID|Authentication|Authentification|Cipher|Chiffrement|Signal|RSSI|Band|Bande|Channel|Canal)\s*:\s*(.+)$') {
                [pscustomobject]@{ Wireless=$Matches[1]; Value=$Matches[2].Trim() }
            }
        })
        if ($wirelessRows.Count -gt 0) {
            Write-Host 'WIRELESS NETWORK'
            Write-ArxirConsoleTable $wirelessRows
        }
    }
    if ($Focus -in @('overview','firewall','full') -and @($firewallProfiles | Where-Object { $null -ne $_ }).Count -gt 0) {
        Write-Host 'FIREWALL PROFILES'
        Write-ArxirConsoleTable @($firewallProfiles | ForEach-Object {
            [pscustomobject]@{
                Profile=(Get-ArxirConsoleProperty $_ 'Name'); Enabled=(Get-ArxirConsoleProperty $_ 'Enabled');
                Inbound=(Get-ArxirConsoleProperty $_ 'DefaultInboundAction'); Outbound=(Get-ArxirConsoleProperty $_ 'DefaultOutboundAction')
            }
        })
    }
    if ($Focus -in @('connections','services')) {
        $connections = @($tcpConnections | Where-Object { $null -ne $_ })
        if ($Focus -eq 'services') {
            $connections = @($connections | Where-Object { (Get-ArxirConsoleProperty $_ 'state') -match '^(?i:listen|listening)$' })
        }
        if ($connections.Count -gt 0) {
            Write-Host 'TCP ENDPOINTS'
            Write-ArxirConsoleTable @(Get-ArxirConsoleTcpRows $Report $connections)
        }
    }
    if ($Focus -in @('connections','targeted','full') -and @($targets | Where-Object { $null -ne $_ }).Count -gt 0) {
        Write-Host 'EXPLICIT TARGET CHECKS'
        Write-ArxirConsoleTable @($targets | ForEach-Object {
            [pscustomobject]@{ Target=(Get-ArxirConsoleProperty $_ 'target'); Port=(Get-ArxirConsoleProperty $_ 'port');
                State=(Get-ArxirConsoleProperty $_ 'state'); Resolved=(Get-ArxirConsoleProperty $_ 'resolved_address') }
        })
    }
    if ($Focus -in @('dns','routing')) {
        foreach ($name in $(if ($Focus -eq 'dns') { @('ip_configuration','dns_cache') }
                         else { @('routes','neighbors') })) {
            $items = @(Get-ArxirConsoleProperty $Report $name | Where-Object { $null -ne $_ })
            if ($items.Count -gt 0) {
                Write-Host (($name -replace '_',' ').ToUpperInvariant())
                Write-ArxirConsoleTable @($items | ForEach-Object {
                    [pscustomobject]@{ Item=Get-ArxirConsoleValue $_ }
                })
            }
        }
    }
    if (@($findings | Where-Object { $null -ne $_ }).Count -gt 0) {
        Write-Host 'SECURITY FINDINGS'
        Write-ArxirConsoleTable @(Get-ArxirConsoleFindingRows $findings)
    } else { Write-Host 'No verified network finding within available visibility.' }
    if (@($observations | Where-Object { $null -ne $_ }).Count -gt 0) {
        Write-Host 'NETWORK OBSERVATIONS'
        Write-ArxirConsoleTable @(Get-ArxirConsoleNetworkObservationRows $observations)
    }
    if (@($errors | Where-Object { $null -ne $_ }).Count -gt 0) {
        Write-Host 'COLLECTION LIMITATIONS'
        Write-ArxirConsoleTable @($errors | ForEach-Object {
            [pscustomobject]@{ Reason=[string]$_ }
        })
    }
    if ($SavedPath) { Write-Host ("Saved result: {0}" -f $SavedPath) }
}
