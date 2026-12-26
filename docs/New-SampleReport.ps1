# Writes sample-report.html with made-up results for a made-up server.
Import-Module (Join-Path $PSScriptRoot '..\ServerBaseline.psm1') -Force
$found = @{
    'FW-01' = 'Pass', 'On'; 'RDP-01' = 'Pass', 'Required'; 'ACC-01' = 'Fail', 'Accounts are never locked'
    'ACC-02' = 'Fail', 'Minimum: 8'; 'ACC-03' = 'Pass', 'Disabled'; 'SMB-01' = 'Pass', 'Disabled'
    'SSH-01' = 'Fail', 'Passwords accepted'; 'LOG-01' = 'Fail', 'Off'; 'AV-01' = 'Pass', 'On'; 'UPD-01' = 'Pass', 'Last: 2026-12-09'
}
$results = foreach ($c in Get-BaselineCheck) {
    [pscustomobject]@{ Id = $c.Id; Status = $found[$c.Id][0]; Title = $c.Title; Why = $c.Why; Current = $found[$c.Id][1]; CanFix = [bool]$c.Fix }
}
[IO.File]::WriteAllText((Join-Path $PSScriptRoot 'sample-report.html'), (ConvertTo-BaselineHtml $results 'SERVER01'))
