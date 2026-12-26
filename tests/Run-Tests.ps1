# No dependencies and no changes to the system.
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '..\ServerBaseline.psm1') -Force
$script:failed = 0
function Assert($Name, $Condition) {
    if ($Condition) { "ok    $Name" } else { $script:failed++; "FAIL  $Name" }
}

$config = 'Port 22', '#PasswordAuthentication yes', 'PasswordAuthentication yes', 'Match Group administrators', '  PasswordAuthentication yes'
Assert 'reads the first active SSH value' ((Get-SshdSetting $config 'PasswordAuthentication' 'x') -eq 'yes')
Assert 'uses the default when only commented' ((Get-SshdSetting @('#PasswordAuthentication no') 'PasswordAuthentication' 'yes') -eq 'yes')
Assert 'ignores values inside Match' ((Get-SshdSetting @('Match User a', 'PasswordAuthentication no') 'PasswordAuthentication' 'yes') -eq 'yes')
$new = @(Set-SshdSetting $config 'PasswordAuthentication' 'no')
Assert 'writes the SSH value' ((Get-SshdSetting $new 'PasswordAuthentication' 'yes') -eq 'no')
Assert 'keeps the rest of the file' ($new -contains 'Port 22' -and $new[-1] -eq '  PasswordAuthentication yes')

$policy = ConvertFrom-SecurityPolicy @('[System Access]', 'MinimumPasswordLength = 8', 'LockoutBadCount = 0', 'NewAdministratorName = "x"')
Assert 'parses the security policy' ($policy['MinimumPasswordLength'] -eq 8 -and $policy['LockoutBadCount'] -eq 0)
Assert 'no lockout fails' (-not (Test-LockoutPolicy @{ LockoutBadCount = 0 }).Ok)
Assert '10 attempts passes' ((Test-LockoutPolicy @{ LockoutBadCount = 10 }).Ok)
Assert '11 attempts fails' (-not (Test-LockoutPolicy @{ LockoutBadCount = 11 }).Ok)

$broken = [pscustomobject]@{ Id = 'X'; Title = 'x'; Why = 'x'; Fix = $null; Test = { throw 'no access' } }
Assert 'an unreadable check is Unknown, not Pass' ((Invoke-BaselineCheck $broken).Status -eq 'Unknown')

$checks = @(Get-BaselineCheck)
Assert 'check ids are unique' (@($checks.Id | Select-Object -Unique).Count -eq $checks.Count)
$row = [pscustomobject]@{ Id = 'X'; Status = 'Fail'; Title = '<script>'; Current = 'a & b'; Why = 'w'; CanFix = $false }
$html = ConvertTo-BaselineHtml @($row) 'SERVER01'
Assert 'the report escapes HTML' ($html -match '&lt;script&gt;' -and $html -notmatch '<script>')

# The whole script in simulation mode: it must run and change nothing.
$all = @(& (Join-Path $PSScriptRoot '..\Invoke-ServerBaseline.ps1') -Apply -WhatIf 3>$null)
Assert 'the script runs with -Apply -WhatIf' ($all.Count -eq $checks.Count)

if ($script:failed) { "$script:failed failed"; exit 1 }
'All tests passed'
