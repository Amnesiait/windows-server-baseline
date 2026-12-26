# Windows Server Baseline

[Leer en español](README.es.md)

Checks a Windows Server against ten basic security settings, explains why each one matters, and fixes what you approve. One PowerShell script, nothing to install.

It started as the list of things to do on a new Windows VPS before leaving it on the internet.

![Sample report](docs/report.png)

*Sample report with made-up data.*

## Use it

Open PowerShell as administrator in the project folder.

```powershell
# Look, change nothing
.\Invoke-ServerBaseline.ps1

# The same, with an HTML report
.\Invoke-ServerBaseline.ps1 -HtmlReport report.html

# See what would be fixed
.\Invoke-ServerBaseline.ps1 -Apply -WhatIf

# Fix, asking before each change
.\Invoke-ServerBaseline.ps1 -Apply
```

If Windows blocks the script, allow it for this window only: `Set-ExecutionPolicy -Scope Process Bypass`.

## What it checks

| Check | Expected | Can fix |
| --- | --- | --- |
| FW-01 Firewall | On in every profile | Yes |
| RDP-01 Remote Desktop | Network Level Authentication required | Yes |
| ACC-01 Lockout | After 10 failed attempts or fewer | Yes |
| ACC-02 Password length | 14 characters or more | Yes |
| ACC-03 Guest account | Disabled | Yes |
| SMB-01 SMBv1 server | Disabled | Yes |
| SSH-01 OpenSSH | Keys only, no passwords | Yes |
| LOG-01 PowerShell logging | Script block logging on | Yes |
| AV-01 Defender | Real-time protection on | Report only |
| UPD-01 Updates | One installed in the last 45 days | Report only |

## Design decisions

- **Read-only by default.** Changes need `-Apply` and a confirmation for each one.
- **Unknown is not a pass.** If a setting cannot be read, the report says so.
- **It avoids locking you out.** Before turning off SSH passwords it looks for an administrator key, saves a copy of the configuration, validates the new one and restores the old one if it is not valid.
- **It checks again after each fix**, so the result shown is the real one.
- **Language independent.** Accounts are found by SID and policies by internal name, so it does not depend on English Windows.

## Tests

```powershell
.\tests\Run-Tests.ps1
```

They need no extra modules and change nothing.

## Limits

- Tested on Windows 11 in read-only and `-WhatIf` mode. `-Apply` has not been tested on a server yet: try it on a test machine first and keep another way in, such as the provider's console.
- In a domain, account policies come from Group Policy. Change them there.
- It is a starting point, not a replacement for the CIS or Microsoft baselines.
- Real reports include the server name. `.gitignore` keeps them out of the repository.

Built with the help of AI coding assistants. License: [MIT](LICENSE).
