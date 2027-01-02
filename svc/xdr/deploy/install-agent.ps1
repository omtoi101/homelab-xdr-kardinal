<#
  install-agent.ps1 - install labagent on a Windows PC as a SYSTEM scheduled task (starts at boot, restarts on failure).
  The console's one line (Hosts -> Add client) fetches and runs this (bootstrap.ps1). By hand, in an elevated PowerShell, from
  the lab checkout:
    powershell -ExecutionPolicy Bypass -File svc\xdr\deploy\install-agent.ps1 -Config C:\path\desktop.json
  -Config is the file `lab-xdr enroll desktop --out desktop.json` wrote on the server (copy it over SSH/SMB, not chat);
  without it the enrollment already in C:\ProgramData\labagent is used. -Python: default the agent's own one there, else PATH's.
  The Wazuh agent comes with it: one already installed (WazuhSvc) is kept and adopted as it is (labagent reports its id,
  name and manager; labxdr correlates it with this host); none: the signed MSI is installed, pinned to the manager's
  version and enrolled under the lab host name (manager and version come with the enrollment; -NoWazuh skips it).
  Undo: Stop-ScheduledTask labagent; Unregister-ScheduledTask labagent -Confirm:$false; Remove-Item -Recurse -Force C:\ProgramData\labagent
#>
param(
  [string]$Config = '',
  [string]$Python = '',
  [string]$WazuhManager = '',
  [string]$WazuhVersion = '',
  [switch]$NoWazuh,
  [switch]$NoSystemCa
)
$ErrorActionPreference = 'Stop'
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'run this in an elevated PowerShell' }
$dst = 'C:\ProgramData\labagent'
if (-not $Python) { $Python = Get-ChildItem "$dst\python-*\python.exe" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime | Select-Object -Last 1 -ExpandProperty FullName }
if (-not $Python) { $Python = (Get-Command python -ErrorAction Stop).Source }
if ($Python -match 'WindowsApps') { throw "python resolves to the Store alias ($Python); pass -Python with the real python.exe (e.g. C:\Users\you\AppData\Local\Programs\Python\Python312\python.exe)" }
$repo = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))
if (-not $Config -and -not (Test-Path "$dst\agent.json")) { throw 'this PC is not enrolled yet: pass -Config, or use the line from the console (Hosts -> Add client)' }
New-Item -ItemType Directory -Force -Path $dst, "$dst\state" | Out-Null
# only SYSTEM and Administrators may open the folder, before anything goes in: agent.json holds the host secret
icacls $dst /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE) { throw "could not lock $dst" }
Copy-Item -Force "$repo\svc\xdr\agent\labagent.py" "$dst\labagent.py"
Copy-Item -Force "$repo\svc\xdr\audit\lab-audit.ps1" "$dst\lab-audit.ps1"
if ($Config) { Copy-Item -Force $Config "$dst\agent.json" }
# the lab's HTTPS certificate authority: the agent has it in agent.json; Windows (Edge, Chrome) is told to trust it too
$pem = [string](Get-Content -Raw "$dst\agent.json" | ConvertFrom-Json).tls_ca_pem
if ($pem -and -not $NoSystemCa) {
  Set-Content -Path "$dst\lab-ca.crt" -Value $pem -Encoding Ascii
  Import-Certificate -FilePath "$dst\lab-ca.crt" -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
  Write-Host "the lab's HTTPS certificates are trusted on this PC (-NoSystemCa to leave it alone)"
}
& $Python "$dst\labagent.py" --config "$dst\agent.json" selftest
if ($LASTEXITCODE) { throw 'labagent selftest failed' }
$action = New-ScheduledTaskAction -Execute $Python -Argument "`"$dst\labagent.py`" --config `"$dst\agent.json`" run" -WorkingDirectory $dst
$trigger = New-ScheduledTaskTrigger -AtStartup
$settings = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
$principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
# an agent that runs already is the old code: stop it, or Windows would leave it running and ignore the start below
Stop-ScheduledTask -TaskName 'labagent' -ErrorAction SilentlyContinue
for ($i = 0; $i -lt 50 -and (Get-ScheduledTask -TaskName 'labagent' -ErrorAction SilentlyContinue).State -eq 'Running'; $i++) { Start-Sleep -Milliseconds 200 }
Set-Content -Path "$dst\.client-version" -Encoding Ascii -Value $(if ($env:LAB_CLIENT_VERSION) { $env:LAB_CLIENT_VERSION } else { 'local' })
Register-ScheduledTask -TaskName 'labagent' -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force | Out-Null
Start-ScheduledTask -TaskName 'labagent'
Get-ChildItem $dst -Directory -Filter 'python-*' | Where-Object { -not $Python.StartsWith($_.FullName + '\') } | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue      # an older one of the agent's own

# ---- Wazuh: adopt the agent that is here, or install one (a Wazuh problem never undoes the lab agent) ----
if (-not $NoWazuh) {
  try {
    $enr = Get-Content -Raw "$dst\agent.json" | ConvertFrom-Json
    $name = [string]$enr.host
    $wz = $enr.wazuh_enroll
    if (-not $WazuhManager -and $wz) { $WazuhManager = [string]$wz.manager }
    if (-not $WazuhVersion -and $wz) { $WazuhVersion = [string]$wz.version }
    $svc = Get-Service -Name WazuhSvc -ErrorAction SilentlyContinue
    $wdir = Join-Path ${env:ProgramFiles(x86)} 'ossec-agent'
    if ($svc) {
      $keys = Join-Path $wdir 'client.keys'
      $ident = if (Test-Path $keys) { (Get-Content $keys | Where-Object { $_ -match '^\d+\s+\S+\s+\S+\s+\S+' } | Select-Object -First 1) } else { $null }
      if ($ident) { $f = $ident -split '\s+'; Write-Host "Wazuh agent already installed: id $($f[0]), name '$($f[1])' (kept; labxdr correlates it with '$name')" }
      else { Write-Host "Wazuh agent installed but not registered: register it from the Wazuh dashboard or agent-auth.exe -m <manager> -A $name" }
      if ($svc.Status -ne 'Running') { Set-Service WazuhSvc -StartupType Automatic; Start-Service WazuhSvc; Write-Host 'started the stopped Wazuh agent' }
    } elseif (-not $WazuhManager) {
      Write-Host 'No Wazuh agent here and no manager address known: skipped (set wazuh.agent_manager on the controller, re-enroll)'
    } else {
      if ($WazuhVersion -notmatch '^\d+\.\d+\.\d+$') { throw "no Wazuh version to pin (pass -WazuhVersion, the manager's version)" }
      $msi = Join-Path $env:TEMP "wazuh-agent-$WazuhVersion-1.msi"
      Invoke-WebRequest -UseBasicParsing -Uri "https://packages.wazuh.com/4.x/windows/wazuh-agent-$WazuhVersion-1.msi" -OutFile $msi
      $sig = Get-AuthenticodeSignature $msi
      if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Wazuh') { Remove-Item $msi; throw "the Wazuh MSI's signature is not valid ($($sig.Status)): not installed" }
      $p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList @('/i', "`"$msi`"", '/q', "WAZUH_MANAGER=$WazuhManager", "WAZUH_AGENT_NAME=$name")
      Remove-Item $msi
      if ($p.ExitCode) { throw "msiexec exit code $($p.ExitCode)" }
      Start-Service WazuhSvc
      Write-Host "Wazuh agent $WazuhVersion installed and started as '$name' (manager $WazuhManager)"
    }
  } catch { Write-Warning "the Wazuh step failed: $_ (labagent is installed regardless; re-run to retry)" }
}
Write-Host "labagent installed in $dst and started (Task Scheduler: labagent)$(if ($Config) { ". Remove $Config now: it holds the host secret" })."
