Set-StrictMode -Version 2

# Each check returns an object with Current (text) and Ok ($true, $false or $null when it does not apply).

function New-Result($Current, $Ok) { [pscustomobject]@{ Current = [string]$Current; Ok = $Ok } }

function Get-SshdSetting {
    # sshd uses the first value it finds, and a Match block only applies to some users.
    param([string[]]$Lines, [string]$Name, [string]$Default)
    foreach ($line in $Lines) {
        if ($line -match '^\s*Match\s') { break }
        if ($line -match "^\s*$Name[\s=]+(\S+)") { return $Matches[1].ToLower() }
    }
    return $Default
}

function Set-SshdSetting {
    # Returns the new lines: the setting goes first, and older global values are commented out.
    param([string[]]$Lines, [string]$Name, [string]$Value)
    $inMatch = $false
    "$Name $Value"
    foreach ($line in $Lines) {
        if ($line -match '^\s*Match\s') { $inMatch = $true }
        if (-not $inMatch -and $line -match "^\s*$Name[\s=]") { "# $line" } else { $line }
    }
}

function ConvertFrom-SecurityPolicy {
    param([string[]]$Lines)
    $policy = @{}
    foreach ($line in $Lines) {
        if ($line -match '^\s*(\w+)\s*=\s*(-?\d+)\s*$') { $policy[$Matches[1]] = [int]$Matches[2] }
    }
    $policy
}

function Get-SecurityPolicy {
    $file = Join-Path $env:TEMP ('baseline-' + [guid]::NewGuid() + '.inf')
    try {
        secedit.exe /export /areas SECURITYPOLICY /cfg $file /quiet | Out-Null
        if (-not (Test-Path $file)) { throw 'The security policy could not be read. Run as administrator.' }
        ConvertFrom-SecurityPolicy (Get-Content $file)
    }
    finally { Remove-Item $file -ErrorAction SilentlyContinue -WhatIf:$false }
}

function Test-LockoutPolicy([hashtable]$Policy) {
    if (-not $Policy.ContainsKey('LockoutBadCount')) { throw 'Lockout policy not found.' }
    $count = $Policy['LockoutBadCount']
    if ($count -eq 0) { return New-Result 'Accounts are never locked' $false }
    New-Result "Locked after $count failed attempts" ($count -le 10)
}

function Invoke-Native([string]$File, [string[]]$Arguments) {
    & $File @Arguments | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "$File failed with code $LASTEXITCODE." }
}

function Get-RegistryNumber($Path, $Name) {
    $item = Get-ItemProperty -Path $Path -Name $Name -ErrorAction SilentlyContinue
    if ($item) { [int]$item.$Name } else { $null }
}

$RdpKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
$LogKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
$SshDir = Join-Path $env:ProgramData 'ssh'

function Get-BaselineCheck {
    @(
        [pscustomobject]@{
            Id = 'FW-01'; Title = 'Firewall on in every profile'
            Why = 'A profile without a firewall exposes every service that is listening.'
            Test = {
                $off = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop | Where-Object { "$($_.Enabled)" -ne 'True' })
                if ($off.Count) { New-Result ('Off: ' + ($off.Name -join ', ')) $false } else { New-Result 'On' $true }
            }
            Fix = { Set-NetFirewallProfile -All -Enabled True -ErrorAction Stop }
        }
        [pscustomobject]@{
            Id = 'RDP-01'; Title = 'Remote Desktop asks for credentials first (NLA)'
            Why = 'Without NLA, anyone who reaches the port gets a session screen before signing in.'
            Test = {
                $denied = Get-RegistryNumber 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
                if ($denied -eq 1) { return New-Result 'Remote Desktop is off' $null }
                $value = Get-RegistryNumber $RdpKey 'UserAuthentication'
                if ($value -eq 1) { New-Result 'Required' $true } else { New-Result 'Not required' $false }
            }
            Fix = { Set-ItemProperty -Path $RdpKey -Name UserAuthentication -Value 1 -ErrorAction Stop }
        }
        [pscustomobject]@{
            Id = 'ACC-01'; Title = 'Accounts lock after failed sign-ins'
            Why = 'It slows down password guessing, which a public server receives constantly.'
            Test = { Test-LockoutPolicy (Get-SecurityPolicy) }
            Fix = { Invoke-Native net.exe @('accounts', '/lockoutthreshold:10', '/lockoutduration:30', '/lockoutwindow:30') }
        }
        [pscustomobject]@{
            Id = 'ACC-02'; Title = 'Passwords have 14 characters or more'
            Why = 'Length is what makes a password expensive to guess.'
            Test = {
                $length = (Get-SecurityPolicy)['MinimumPasswordLength']
                if ($null -eq $length) { throw 'Password policy not found.' }
                New-Result "Minimum: $length" ($length -ge 14)
            }
            Fix = { Invoke-Native net.exe @('accounts', '/minpwlen:14') }
        }
        [pscustomobject]@{
            Id = 'ACC-03'; Title = 'Guest account disabled'
            Why = 'It allows access without a personal account.'
            Test = {
                $guest = Get-LocalUser -ErrorAction Stop | Where-Object { $_.SID.Value -like '*-501' }
                if (-not $guest) { New-Result 'Not present' $null }
                elseif ($guest.Enabled) { New-Result 'Enabled' $false } else { New-Result 'Disabled' $true }
            }
            Fix = { Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' } | Disable-LocalUser -ErrorAction Stop }
        }
        [pscustomobject]@{
            Id = 'SMB-01'; Title = 'SMBv1 server disabled'
            Why = 'Obsolete protocol, used by WannaCry to spread.'
            Test = {
                $on = (Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol
                if ($on) { New-Result 'Enabled' $false } else { New-Result 'Disabled' $true }
            }
            Fix = { Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -Confirm:$false -ErrorAction Stop }
        }
        [pscustomobject]@{
            Id = 'SSH-01'; Title = 'SSH accepts keys only'
            Why = 'A key cannot be guessed like a password.'
            Test = {
                $config = Join-Path $SshDir 'sshd_config'
                if (-not (Get-Service sshd -ErrorAction SilentlyContinue)) { return New-Result 'OpenSSH Server not installed' $null }
                $lines = Get-Content $config -ErrorAction Stop
                $password = Get-SshdSetting $lines 'PasswordAuthentication' 'yes'
                $keyboard = Get-SshdSetting $lines 'KbdInteractiveAuthentication' 'yes'
                if ($password -eq 'no' -and $keyboard -eq 'no') { New-Result 'Keys only' $true } else { New-Result 'Passwords accepted' $false }
            }
            Fix = {
                $config = Join-Path $SshDir 'sshd_config'
                $keys = Join-Path $SshDir 'administrators_authorized_keys'
                if (-not (Test-Path $keys) -or -not (Get-Content $keys | Where-Object { $_ -match '^\s*(ssh-|ecdsa-|sk-)' })) {
                    throw 'No administrator key found. Passwords stay on so you are not locked out.'
                }
                $backup = "$config.$(Get-Date -Format yyyyMMdd-HHmmss).bak"
                Copy-Item $config $backup -ErrorAction Stop
                $lines = Set-SshdSetting (Get-Content $config) 'KbdInteractiveAuthentication' 'no'
                $lines = Set-SshdSetting $lines 'PasswordAuthentication' 'no'
                [IO.File]::WriteAllLines($config, [string[]]$lines)
                try { Invoke-Native (Join-Path $env:WINDIR 'System32\OpenSSH\sshd.exe') @('-t') }
                catch { Copy-Item $backup $config -Force; throw 'The new SSH configuration was not valid. The previous one was restored.' }
                Restart-Service sshd -ErrorAction Stop
            }
        }
        [pscustomobject]@{
            Id = 'LOG-01'; Title = 'PowerShell script logging on'
            Why = 'It leaves a record of what was run, which is needed to investigate an incident.'
            Test = {
                if ((Get-RegistryNumber $LogKey 'EnableScriptBlockLogging') -eq 1) { New-Result 'On' $true } else { New-Result 'Off' $false }
            }
            Fix = {
                if (-not (Test-Path $LogKey)) { New-Item $LogKey -Force -ErrorAction Stop | Out-Null }
                Set-ItemProperty -Path $LogKey -Name EnableScriptBlockLogging -Value 1 -ErrorAction Stop
            }
        }
        [pscustomobject]@{
            Id = 'AV-01'; Title = 'Defender real-time protection on'
            Why = 'Report only: another antivirus may be in use.'
            Test = {
                $on = (Get-MpComputerStatus -ErrorAction Stop).RealTimeProtectionEnabled
                if ($on) { New-Result 'On' $true } else { New-Result 'Off' $false }
            }
            Fix = $null
        }
        [pscustomobject]@{
            Id = 'UPD-01'; Title = 'An update installed in the last 45 days'
            Why = 'Report only: installing updates needs a maintenance window.'
            Test = {
                $dates = @(Get-HotFix -ErrorAction Stop | Where-Object { $_.InstalledOn } | ForEach-Object { $_.InstalledOn })
                if (-not $dates.Count) { throw 'No update dates found.' }
                $last = ($dates | Measure-Object -Maximum).Maximum
                New-Result ('Last: ' + $last.ToString('yyyy-MM-dd')) ($last -gt (Get-Date).AddDays(-45))
            }
            Fix = $null
        }
    )
}

function Invoke-BaselineCheck {
    # A check that cannot be read is Unknown. It never counts as passed.
    param([Parameter(Mandatory)]$Check)
    try {
        $result = & $Check.Test
        $status = if ($null -eq $result.Ok) { 'NotApplicable' } elseif ($result.Ok) { 'Pass' } else { 'Fail' }
        $current = $result.Current
    }
    catch { $status = 'Unknown'; $current = $_.Exception.Message }
    [pscustomobject]@{ Id = $Check.Id; Status = $status; Title = $Check.Title; Current = $current; Why = $Check.Why; CanFix = [bool]$Check.Fix }
}

function ConvertTo-BaselineHtml {
    param([object[]]$Results, [string]$Computer)
    function Protect([string]$Text) { [Net.WebUtility]::HtmlEncode($Text) }
    $labels = @{ Pass = 'Pass'; Fail = 'Fail'; Unknown = 'Unknown'; NotApplicable = 'Not applicable' }
    $rows = foreach ($r in $Results) {
        '<tr><td><b class="{0}">{1}</b></td><td>{2}</td><td><strong>{3}</strong><br><small>{4}</small></td><td>{5}</td></tr>' -f `
            $r.Status, $labels[$r.Status], (Protect $r.Id), (Protect $r.Title), (Protect $r.Why), (Protect $r.Current)
    }
    $pass = @($Results | Where-Object Status -eq 'Pass').Count
    $total = @($Results | Where-Object Status -ne 'NotApplicable').Count
@"
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Server baseline</title><style>
body{font:15px/1.5 'Segoe UI',sans-serif;color:#1d2733;max-width:960px;margin:40px auto;padding:0 24px}
h1{margin:0;font-size:26px}p{color:#526070;margin:4px 0 24px}table{border-collapse:collapse;width:100%}
th,td{text-align:left;vertical-align:top;padding:10px 12px;border-bottom:1px solid #dde3ea}small{color:#526070}
b{white-space:nowrap}.Pass{color:#17693a}.Fail{color:#b3261e}.Unknown{color:#8a5300}.NotApplicable{color:#526070}
</style></head><body><h1>Server baseline</h1>
<p>$(Protect $Computer) &middot; $(Get-Date -Format 'yyyy-MM-dd HH:mm') &middot; $pass of $total checks passed</p>
<table><tr><th>Status</th><th>Check</th><th>What it looks at</th><th>Found</th></tr>
$($rows -join "`n")
</table></body></html>
"@
}

Export-ModuleMember -Function Get-BaselineCheck, Invoke-BaselineCheck, ConvertTo-BaselineHtml, Get-SshdSetting, Set-SshdSetting, ConvertFrom-SecurityPolicy, Test-LockoutPolicy
