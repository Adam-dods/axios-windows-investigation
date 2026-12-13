@echo off
setlocal
color 07 >nul
set "ARXIR_INSTALLER_PATH=%~f0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$source=[IO.File]::ReadAllText($env:ARXIR_INSTALLER_PATH); $start=$source.LastIndexOf(':ARXIR_POWERSHELL'); $end=$source.LastIndexOf(':ARXIR_ARCHIVE_BASE64'); if($start -lt 0 -or $end -le $start){throw 'The ARXIR package is incomplete.'}; Invoke-Expression $source.Substring($start+':ARXIR_POWERSHELL'.Length,$end-$start-':ARXIR_POWERSHELL'.Length)"
set "ARXIR_EXIT_CODE=%ERRORLEVEL%"
exit /b %ARXIR_EXIT_CODE%
:ARXIR_POWERSHELL
$ErrorActionPreference = 'Stop'
$downloadFolder = Split-Path -Parent $env:ARXIR_INSTALLER_PATH
$source = [IO.File]::ReadAllText($env:ARXIR_INSTALLER_PATH)
$marker = ':ARXIR_ARCHIVE_BASE64'
$offset = $source.LastIndexOf($marker)
if ($offset -lt 0) { throw 'The ARXIR package has no archive.' }
$payload = $source.Substring($offset + $marker.Length).Replace('::', '')
$archiveBytes = [Convert]::FromBase64String($payload)
$stream = New-Object IO.MemoryStream(,$archiveBytes)
$destination = Join-Path $downloadFolder 'ARXIR'
$base = [IO.Path]::GetFullPath($destination).TrimEnd('\') + '\'
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$archive = New-Object IO.Compression.ZipArchive($stream, [IO.Compression.ZipArchiveMode]::Read)
try {
    $total = $archive.Entries.Count
    if ($total -eq 0) { throw 'The ARXIR ZIP is empty.' }
    $done = 0
    foreach ($entry in $archive.Entries) {
        $target = [IO.Path]::GetFullPath((Join-Path $base $entry.FullName))
        if (-not $target.StartsWith($base, [StringComparison]::OrdinalIgnoreCase)) {
            throw 'The ZIP contains a path outside the ARXIR folder.'
        }
        if ($entry.Name) {
            [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($target))
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $target, $true)
        }
        else {
            [void][IO.Directory]::CreateDirectory($target)
        }
        $done++
        $percent = [int][Math]::Floor(($done * 100.0) / $total)
        $filled = [int][Math]::Floor(($percent * 24.0) / 100)
        $line = [string]::Format("`rARXIR unzip {0,3}% [{1}{2}]", $percent, ('#' * $filled), ('-' * (24 - $filled)))
        [Console]::Write($line)
    }
    [Console]::WriteLine()
}
finally {
    $archive.Dispose()
    $stream.Dispose()
}
$package = Join-Path $destination 'arxir'
if (-not (Test-Path -LiteralPath (Join-Path $package 'arxir.cmd') -PathType Leaf)) {
    throw 'The ZIP did not contain the ARXIR launcher.'
}
