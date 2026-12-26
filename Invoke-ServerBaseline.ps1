<#
.SYNOPSIS
Checks a Windows Server against a short security baseline and, only if asked, fixes what fails.
.PARAMETER Apply
Fixes the failed checks, asking before each one. Without it, nothing is changed.
.PARAMETER HtmlReport
Path of an HTML report to write.
.EXAMPLE
.\Invoke-ServerBaseline.ps1 -HtmlReport report.html
.EXAMPLE
.\Invoke-ServerBaseline.ps1 -Apply -WhatIf
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param([switch]$Apply, [string]$HtmlReport)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'ServerBaseline.psm1') -Force

$identity = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
$isAdmin = $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    if ($Apply -and -not $WhatIfPreference) { throw 'Run as administrator to use -Apply.' }
    Write-Warning 'Not running as administrator: some checks will be Unknown.'
}

$results = foreach ($check in Get-BaselineCheck) {
    $result = Invoke-BaselineCheck $check
    if ($Apply -and $result.Status -eq 'Fail' -and $check.Fix) {
        if ($PSCmdlet.ShouldProcess($env:COMPUTERNAME, "$($check.Id) $($check.Title)")) {
            try { & $check.Fix; $result = Invoke-BaselineCheck $check }
            catch { Write-Warning "$($check.Id): $($_.Exception.Message)" }
        }
    }
    $result
}

if ($HtmlReport) {
    $path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($HtmlReport)
    [IO.File]::WriteAllText($path, (ConvertTo-BaselineHtml $results $env:COMPUTERNAME))
    Write-Verbose "Report: $path"
}
$results | Select-Object Id, Status, Title, Current
