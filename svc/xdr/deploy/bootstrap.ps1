# The lab client's installer for Windows 10/11, as labxdr serves it at /install.ps1 (svc/xdr/labxdr/client.py fills in its
# address). Paste the line from the lab console (Hosts -> Add client) or `lab-xdr install-command --windows [HOST]` into
# PowerShell as administrator: it pins this file's sha256 and runs it from memory, so no other program can change it in between.
#
#   -Token T       one-time install token: enrolls this PC under the token's host name
#   (no token)     updates or repairs the client already enrolled here
#   -Replace       this PC is enrolled under another name that still works: give it the token's name instead
#   -NoWazuh, -NoSystemCa, -Python PATH      go to install-agent.ps1
#
# It needs nothing installed: the agent gets a Python of its own (the official build, pinned below) inside its folder, which
# only SYSTEM and administrators can open. ASCII only, and no `exit`: it runs in the person's own window.
param([string]$Token = '', [switch]$Replace, [switch]$NoWazuh, [switch]$NoSystemCa, [string]$Python = '')
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$controller = '@CONTROLLER@'
# the certificate authority the controller's HTTPS is checked with (public; empty: the system's, or plain http on this machine)
$labCa = @'
@LAB_CA@
'@
# python.org's "embeddable package": signed by Python's release manager (checked with sigstore when these were pinned)
$pyVersion = '3.14.11'
$pySha256 = @{
  AMD64 = '52b9775fe08eb7344068fb2ea161482cd78fdccbbe921603271cd60aaaec5964'
  ARM64 = 'e3468b4af2bec7dd6390a271f347213b1a18658b0bf33a9d2b73554a2fba536e'
}
if ($controller -notmatch '^https?://') { throw 'this is the template: fetch it from labxdr (/install.ps1)' }
$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'PowerShell must run as administrator: right-click Start, choose "Terminal (Admin)" or "Windows PowerShell (Admin)", and paste the line there. Nothing was changed, and the line still works.'
}

# The agent runs as SYSTEM from this folder, so nobody else may write to it, not even for a moment: it is created locked. One
# that somebody without administrator rights made is refused (they could take it back later).
$dst = 'C:\ProgramData\labagent'
if (Test-Path -LiteralPath $dst) {
  $link = (Get-Item -LiteralPath $dst -Force).Attributes -band [IO.FileAttributes]::ReparsePoint
  $owner = (Get-Acl -LiteralPath $dst).GetOwner([Security.Principal.SecurityIdentifier]).Value
  if ($link -or @('S-1-5-18', 'S-1-5-32-544') -notcontains $owner) {
    throw "$dst exists and was not made by an administrator (owner $owner). Look at what is in it, remove it, and run the line again."
  }
  icacls $dst /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
  if ($LASTEXITCODE) { throw "could not lock $dst" }
} else {
  $acl = New-Object Security.AccessControl.DirectorySecurity
  $acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
  if ($PSVersionTable.PSVersion.Major -ge 6) { [void][IO.FileSystemAclExtensions]::CreateDirectory($acl, $dst) }
  else { [void][IO.Directory]::CreateDirectory($dst, $acl) }
}
$tmp = Join-Path $dst ('install-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
  if (-not $Python) {
    $pyHome = Join-Path $dst "python-$pyVersion"
    $Python = Join-Path $pyHome 'python.exe'
    if (-not (Test-Path -LiteralPath $Python)) {
      $arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
      if (-not $pySha256[$arch]) { throw "no Python build is pinned for this processor ($arch): install Python 3.8+ for all users and add -Python PATH before the closing }" }
      Write-Host "==> fetching Python $pyVersion for the agent (from python.org, kept in $dst)"
      [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
      $zip = Join-Path $tmp 'python.zip'
      Invoke-WebRequest -UseBasicParsing -OutFile $zip -Uri "https://www.python.org/ftp/python/$pyVersion/python-$pyVersion-embed-$($arch.ToLower()).zip"
      if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne $pySha256[$arch]) { throw 'the Python download is not the pinned file: not used' }
      Expand-Archive -LiteralPath $zip -DestinationPath (Join-Path $tmp 'python')
      if (Test-Path -LiteralPath $pyHome) { Remove-Item -Recurse -Force -LiteralPath $pyHome }      # an unfinished one
      Move-Item -LiteralPath (Join-Path $tmp 'python') -Destination $pyHome                            # complete, or not there
    }
  }
  Set-Content -LiteralPath (Join-Path $tmp 'enroll.py') -Encoding Ascii -Value @'
@ENROLL_PY@
'@
  $env:LAB_TOKEN = $Token; $env:LAB_CA = $labCa
  try { & $Python -I (Join-Path $tmp 'enroll.py') $controller $tmp ([int][bool]$Replace) }
  finally { Remove-Item Env:LAB_TOKEN, Env:LAB_CA -ErrorAction SilentlyContinue }
  if ($LASTEXITCODE) { throw 'the lab client was not installed: the reason is above' }

  $pass = @('-Python', $Python)
  if ($NoWazuh) { $pass += '-NoWazuh' }
  if ($NoSystemCa) { $pass += '-NoSystemCa' }
  $env:LAB_CLIENT_VERSION = [IO.File]::ReadAllText((Join-Path $tmp 'version'))
  # always Windows' own PowerShell 5.1, whichever one the line was pasted into
  try { & "$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File (Join-Path $tmp 'svc\xdr\deploy\install-agent.ps1') @pass }
  finally { Remove-Item Env:LAB_CLIENT_VERSION -ErrorAction SilentlyContinue }
  if ($LASTEXITCODE) { throw 'the lab client was not installed completely: the reason is above. Running the line again continues.' }
} finally { Remove-Item -Recurse -Force -LiteralPath $tmp -ErrorAction SilentlyContinue }
