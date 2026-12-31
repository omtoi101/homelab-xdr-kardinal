<#
 lab-audit.ps1 - simple READ-ONLY audit for the Windows desktop (llama-server host). PowerShell 5.1+.
 Writes one redacted markdown report + a lab.audit/1 JSON sidecar. Nothing is installed or changed.
   powershell -ExecutionPolicy Bypass -File .\lab-audit.ps1
   powershell -ExecutionPolicy Bypass -File .\lab-audit.ps1 -Llama "desktop-brain=http://127.0.0.1:8080" -LlamaLog C:\path\llama.log
 Run it in an ELEVATED PowerShell (right-click > Run as administrator) to include Defender/firewall/event-log details.
#>
param(
  [string]$OutDir = (Join-Path $PWD 'lab-audit-out'),
  [string[]]$Llama = @('desktop-brain=http://127.0.0.1:8080'),
  [string[]]$LlamaLog = @(),
  [string]$ApiKey = $env:LLAMA_API_KEY,
  [string]$Role = 'desktop (t2 brain, Windows)'
)
$ErrorActionPreference = 'SilentlyContinue'
$Version = '1.2'; $Start = Get-Date
$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$Body = New-Object System.Text.StringBuilder
$Findings = New-Object System.Collections.ArrayList

function Protect([string]$t) {   # redaction: tokens, keys, passwords, webhooks, URL creds, long blobs
  if ($null -eq $t) { return '' }
  $t = [regex]::Replace($t, '-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)', '[REDACTED PRIVATE KEY]')
  $t = [regex]::Replace($t, '\bsk-(ant-|proj-|or-v1-)?[A-Za-z0-9_\-]{16,}', '[REDACTED:sk]')
  $t = [regex]::Replace($t, '\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|hf_[A-Za-z0-9]{20,}|xox[abprs]-[A-Za-z0-9\-]{10,}|AKIA[0-9A-Z]{16})', '[REDACTED:token]')
  $t = [regex]::Replace($t, 'eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*', '[REDACTED:jwt]')
  $t = [regex]::Replace($t, '(discord(app)?\.com/api(/v\d+)?/webhooks/)\d+/[A-Za-z0-9_\-]+', '$1[REDACTED:webhook]', 'IgnoreCase')
  $t = [regex]::Replace($t, '(hooks\.slack\.com/services/)[A-Za-z0-9/]+', '$1[REDACTED:webhook]', 'IgnoreCase')
  $t = [regex]::Replace($t, '([?&](token|key|apikey|api_key|access_token|secret|password)=)[^&\s"'']+', '$1[REDACTED]', 'IgnoreCase')
  $t = [regex]::Replace($t, '(://[^/\s:@]+:)[^@\s/]+@', '$1[REDACTED]@')
  $t = [regex]::Replace($t, '(?<![A-Za-z0-9\-])(--?[A-Za-z0-9\-]*(api-?key|token|password|secret)[A-Za-z0-9\-]*)([ =]+)("[^"]*"|''[^'']*''|[^\s"'']+)', '$1$3[REDACTED]', 'IgnoreCase')
  $t = [regex]::Replace($t, '(?im)(^|[\s"''{,;(])([A-Za-z0-9_.\-]*?(pass(word|wd)?|secret|token(?![sA-Za-z])|api[_\-]?key|apikey|private[_\-]?key|authorization|cookie|credential)[A-Za-z0-9_.\-]*["'']?\s*[:=]\s*)(?!(yes|no|true|false|on|off|none|null|0|1)(["'',;\s]|$))("[^"\r\n]*"|''[^''\r\n]*''|[^\s,;"''&]+)', '$1$2[REDACTED]')
  $t = [regex]::Replace($t, '\b[A-Fa-f0-9]{40,}\b', '[HEX]')
  return $t
}
function Add-Out([string]$s) { [void]$Body.AppendLine($s) }
function Sec([string]$title) { [void]$Body.AppendLine(''); [void]$Body.AppendLine("## $title"); Write-Host "[lab-audit] $title" }
function Blk([string]$label, $lines, [int]$max = 30) {
  $arr = @($lines | ForEach-Object { "$_".TrimEnd() } | Where-Object { $_ -ne '' })
  if ($arr.Count -eq 0) { return }
  if ($arr.Count -gt $max) { $h = [math]::Max(1, [math]::Floor($max / 4)); $t = [math]::Max(1, $max - $h - 1); $arr = @($arr[0..($h-1)]) + @("... [$($arr.Count - $h - $t) lines omitted] ...") + @($arr[($arr.Count - $t)..($arr.Count - 1)]) }
  [void]$Body.AppendLine(''); [void]$Body.AppendLine("**$label**"); [void]$Body.AppendLine('```')
  foreach ($l in $arr) { $x = Protect $l; if ($x.Length -gt 300) { $x = $x.Substring(0, 300) }; [void]$Body.AppendLine($x) }
  [void]$Body.AppendLine('```')
}
function Find([string]$sev, [string]$area, [string]$text, [string]$fix = '') { [void]$Findings.Add([pscustomobject]@{ severity = $sev; area = $area; text = (Protect $text); fix = $fix }) }
function Tldr($lines, [string]$re, [int]$top = 8) {   # top recurring signatures of matching lines
  $c = @{}; $n = 0; $m = 0
  foreach ($l in $lines) { $n++; if ($l -match $re) { $m++; $k = ($l -replace '^\S+\s+\d{1,2}:\d\d:\d\d(\.\d+)?\s*', '' -replace '0x[0-9a-fA-F]+', '0xN' -replace '\d+', 'N' -replace '\s+', ' '); if ($k.Length -gt 160) { $k = $k.Substring(0, 160) }; $c[$k] = 1 + [int]$c[$k] } }
  if ($m -eq 0) { return @() }
  @("scanned $n lines, $m matches, $($c.Count) distinct") + @($c.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First $top | ForEach-Object { '{0,5}x {1}' -f $_.Value, $_.Key })
}

# ---------------- System ----------------
Sec 'System'
$os = Get-CimInstance Win32_OperatingSystem; $cs = Get-CimInstance Win32_ComputerSystem; $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$memTotal = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1); $memFree = [math]::Round($os.FreePhysicalMemory / 1MB, 1)
$ips = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254*' } | ForEach-Object { "$($_.InterfaceAlias)=$($_.IPAddress)" }) -join ' '
$uptime = (Get-Date) - $os.LastBootUpTime
$load = (Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average
Add-Out "- **Hostname:** $env:COMPUTERNAME"; Add-Out "- **Role:** $Role"; Add-Out "- **OS:** $($os.Caption) $($os.Version) (build $($os.BuildNumber))"
Add-Out "- **CPU:** $($cpu.Name.Trim()) ($($cpu.NumberOfCores)c/$($cpu.NumberOfLogicalProcessors)t), load ${load}%"; Add-Out "- **RAM:** $memTotal GB total, $memFree GB free"
Add-Out "- **IPv4:** $ips"; Add-Out ("- **Uptime:** {0}d {1}h; run as {2}; elevated: {3}" -f $uptime.Days, $uptime.Hours, $env:USERNAME, $IsAdmin)
Blk 'Disks' (Get-Volume | Where-Object { $_.DriveLetter } | ForEach-Object { '{0}: {1} {2:N0}/{3:N0} GB free ({4})' -f $_.DriveLetter, $_.FileSystemLabel, ($_.SizeRemaining/1GB), ($_.Size/1GB), $_.HealthStatus })
Get-Volume | Where-Object { $_.DriveLetter -and $_.Size -gt 0 -and ($_.SizeRemaining / $_.Size) -lt 0.15 } | ForEach-Object { Find 'MED' 'disk' "Drive $($_.DriveLetter): has under 15% free" 'free space' }
Blk 'Top processes by working set' (Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 8 | ForEach-Object { '{0,6} {1,-24} {2,7:N0} MB  cpu {3:N0}s' -f $_.Id, $_.ProcessName, ($_.WorkingSet64/1MB), $_.CPU })
# End of servicing per build, Home/Pro (learn.microsoft.com/lifecycle/products/windows-11-home-and-pro). Enterprise/Education get ~12 months more.
# A plain hashtable, NOT [ordered]: an OrderedDictionary indexed with an [int] returns the entry at that POSITION, so
# $eos[26200] was $null, $end stayed $null and ($null -lt 0) is $true -> a false HIGH "stopped receiving updates on <blank>".
$eos = @{ 19045 = '2025-10-14'; 22000 = '2023-10-10'; 22621 = '2024-10-08'; 22631 = '2025-11-11'; 26100 = '2026-10-13'; 26200 = '2027-10-13'; 28000 = '2028-03-15' }
$build = [int]$os.BuildNumber; $known = @($eos.Keys | Where-Object { $_ -le $build } | Sort-Object)
if ($os.Caption -match 'Server') { }   # Windows Server has its own (longer) lifecycle; the Home/Pro table does not apply
elseif ($build -lt 19045) { Find 'HIGH' 'os' "Windows build $build is out of support" 'upgrade to a supported Windows 11 release' }
elseif ($known -and $eos.ContainsKey([int]$known[-1])) {
  $end = [datetime]::ParseExact($eos[[int]$known[-1]], 'yyyy-MM-dd', $null)
  if ($os.Caption -match 'Enterprise|Education') { $end = $end.AddDays(365) }
  $left = ($end - (Get-Date)).Days
  if ($left -lt 0) { Find 'HIGH' 'os' "Windows build $build stopped receiving security updates on $($end.ToString('yyyy-MM-dd'))" 'Settings > Windows Update: install the current feature update (25H2 or later)' }
  elseif ($left -le 60) { Find 'MED' 'os' "Windows build $build stops receiving security updates on $($end.ToString('yyyy-MM-dd')) ($left days)" 'plan the next feature update' }
}
Blk 'Latest hotfixes' (Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 4 | ForEach-Object { "$($_.HotFixID) $($_.InstalledOn)" }) 6
$lastFix = Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 1
if ($lastFix -and $lastFix.InstalledOn -and $lastFix.InstalledOn -lt (Get-Date).AddDays(-75)) { Find 'MED' 'updates' "Newest Windows hotfix is from $($lastFix.InstalledOn.ToString('yyyy-MM-dd')) (over 75 days)" 'run Windows Update' }

# ---------------- GPU ----------------
Sec 'GPU and temperatures'
$gpuSum = 'none detected'
$smi = Get-Command nvidia-smi -ErrorAction SilentlyContinue
if ($smi) {
  $q = 'index,name,driver_version,memory.total,memory.used,temperature.gpu,utilization.gpu,power.draw,power.limit,clocks.sm,clocks.max.sm,pstate,fan.speed'
  $out = & nvidia-smi "--query-gpu=$q" --format=csv 2>$null
  if ($LASTEXITCODE -ne 0) { $out = & nvidia-smi '--query-gpu=index,name,driver_version,memory.total,memory.used,temperature.gpu,utilization.gpu' --format=csv 2>$null }
  Blk 'GPU state (nvidia-smi query)' $out 8
  foreach ($tr in 'clocks_event_reasons', 'clocks_throttle_reasons') {
    $thr = & nvidia-smi "--query-gpu=index,$tr.active,$tr.hw_thermal_slowdown,$tr.sw_thermal_slowdown,$tr.sw_power_cap,$tr.hw_slowdown" --format=csv 2>$null
    if ($LASTEXITCODE -eq 0 -and $thr) { Blk "Throttle reasons ($tr)" $thr 6; $thr | Select-Object -Skip 1 | ForEach-Object { $f = $_ -split ',\s*'; if ($f[2] -eq 'Active' -or $f[3] -eq 'Active') { Find 'MED' 'gpu' "GPU $($f[0]) is thermally throttling" 'airflow / power limit' } }; break }
  }
  & nvidia-smi --query-gpu=index,temperature.gpu --format=csv,noheader,nounits 2>$null | ForEach-Object { $f = $_ -split ',\s*'; $t = [int]$f[1]; if ($t -ge 85) { Find 'HIGH' 'gpu' "GPU $($f[0]) at ${t}C" 'cooling / power limit' } elseif ($t -ge 78) { Find 'MED' 'gpu' "GPU $($f[0]) at ${t}C under current load" 'watch' } }
  Blk 'GPU compute processes' (& nvidia-smi --query-compute-apps=pid,process_name,used_memory --format=csv 2>$null) 10
  $gpuSum = (& nvidia-smi --query-gpu=name,memory.total,driver_version --format=csv,noheader 2>$null) -join '; '
} else {
  Blk 'GPU fallback (no nvidia-smi on PATH)' (Get-CimInstance Win32_VideoController | ForEach-Object { "$($_.Name) driver $($_.DriverVersion)" }) 5
  Add-Out '(nvidia-smi not found: usually C:\Windows\System32\nvidia-smi.exe or C:\Program Files\NVIDIA Corporation\NVSMI\nvidia-smi.exe)'
  $gpuSum = ((Get-CimInstance Win32_VideoController | ForEach-Object { $_.Name }) -join '; ') + ' (no nvidia-smi)'
}

# ---------------- llama-server ----------------
Sec 'llama-server processes, endpoints, logs'
$llp = Get-CimInstance Win32_Process | Where-Object { $_.Name -match 'llama|ollama|koboldcpp|vllm' -and $_.CommandLine }
$llamaSum = 'none running locally'; $ports = @()
if ($llp) {
  $llamaSum = "$(@($llp).Count) inference process(es)"
  foreach ($p in $llp) {
    $c = $p.CommandLine; $o = @()
    foreach ($pair in @(@('model', '(?:-m|--model)[ =]("[^"]+"|\S+)'), @('ctx', '(?:-c|--ctx-size)[ =](\d+)'), @('ngl', '(?:-ngl|--n-gpu-layers|--gpu-layers)[ =](\S+)'), @('port', '--port[ =](\d+)'), @('host', '--host[ =](\S+)'), @('parallel', '(?:-np|--parallel)[ =](\d+)'), @('batch', '(?:-b|--batch-size)[ =](\d+)'), @('ubatch', '(?:-ub|--ubatch-size)[ =](\d+)'), @('ctk', '(?:-ctk|--cache-type-k)[ =](\S+)'), @('ctv', '(?:-ctv|--cache-type-v)[ =](\S+)'), @('threads', '(?:-t|--threads)[ =](\d+)'), @('moe', '(--n-cpu-moe[ =]\d+|(?:-ot|--override-tensor)[ =]\S+)'))) {
      if ($c -match $pair[1]) { $v = $Matches[1]; if ($pair[0] -eq 'model') { $v = Split-Path $v.Trim('"') -Leaf }; $o += "$($pair[0])=$v"; if ($pair[0] -eq 'port') { $ports += [int]$v } }
    }
    if ($c -notmatch '--host') { $o += 'host=127.0.0.1(default)' }
    if ($c -match '(?:-fa|--flash-attn)(?:[ =](\S+))?') { $o += 'flash-attn=' + $(if ($Matches[1]) { $Matches[1] } else { 'on' }) } else { $o += 'flash-attn=off/unset' }
    ([regex]::Matches($c, '--(?:rope|yarn)-[a-z\-]+[ =]\S+') | ForEach-Object { $o += $_.Value })
    foreach ($fl in '--jinja', '--mlock', '--no-mmap', '--metrics', '--no-webui') { if ($c -match [regex]::Escape($fl) + '(\s|$)') { $o += $fl } }
    if ($c -match '--api-key(-file)?[ =]\S+') { $o += 'PROTECTED-BY-API-KEY' } else { $o += 'NO-API-KEY(open to any caller)'; Find 'MED' 'llama' "$($p.Name) (pid $($p.ProcessId)) runs without api-key auth" 'enable api-key auth; let LiteLLM hold the key' }
    if ($c -match '--host[ =](0\.0\.0\.0|::)') { Find 'MED' 'llama' "$($p.Name) is bound to all interfaces" 'bind the LAN IP and firewall to your gateway host' }
    Add-Out ("- pid $($p.ProcessId): " + ($o -join ' '))
    Blk 'Command line (redacted)' @($c) 4
  }
} else { Add-Out 'No llama-server/ollama/vllm process on this host.' }
# endpoint probes
$probe = @()
foreach ($e in $Llama) {
  $name, $url = $e -split '=', 2; $url = $url.TrimEnd('/'); $h = @{}; if ($ApiKey) { $h['Authorization'] = "Bearer $ApiKey" }
  try { $r = Invoke-WebRequest -UseBasicParsing -TimeoutSec 5 -Headers $h "$url/health"; $probe += "$name $url -> /health HTTP $($r.StatusCode)" } catch { $probe += "$name $url -> UNREACHABLE or auth required ($($_.Exception.Message))"; continue }
  try { $pr = Invoke-RestMethod -TimeoutSec 5 -Headers $h "$url/props"; $probe += "  props: n_ctx=$($pr.default_generation_settings.n_ctx) slots=$($pr.total_slots) model=$($pr.model_alias) build=$($pr.build_info)" } catch {}
  try { $sl = Invoke-RestMethod -TimeoutSec 5 -Headers $h "$url/slots"; $probe += '  slots: ' + (($sl | ForEach-Object { "slot$($_.id):n_ctx=$($_.n_ctx)$(if ($_.is_processing) {'(busy)'} else {'(idle)'})" }) -join ' ') } catch {}
  try { $m = (Invoke-WebRequest -UseBasicParsing -TimeoutSec 5 -Headers $h "$url/metrics").Content; $g = [regex]::Match($m, 'tokens_predicted_total (\S+)').Groups[1].Value; $gs = [regex]::Match($m, 'tokens_predicted_seconds_total (\S+)').Groups[1].Value
    if ($g -and $gs -and [double]$gs -gt 0) { $probe += "  metrics: gen_tokens=$g avg $([math]::Round([double]$g/[double]$gs,1)) tok/s" } } catch { $probe += '  metrics: not enabled (add --metrics for Prometheus/Grafana)' }
}
Blk 'Endpoint probes' $probe 20
# listening sockets: wildcard exposure
$listen = Get-NetTCPConnection -State Listen | ForEach-Object { $pn = (Get-Process -Id $_.OwningProcess).ProcessName; [pscustomobject]@{ Port = $_.LocalPort; Addr = $_.LocalAddress; Proc = $pn } }
$wild = $listen | Where-Object { $_.Addr -in '0.0.0.0', '::' } | Sort-Object Port -Unique
Blk 'Listening on ALL interfaces (port, process)' ($wild | ForEach-Object { "$($_.Port) $($_.Proc)" }) 30
foreach ($w in $wild) { switch ($w.Port) { 3389 { Find 'MED' 'network' 'RDP (3389) listens on all interfaces' 'restrict by firewall / disable if unused' } 445 { Find 'LOW' 'network' 'SMB (445) listens on all interfaces' '' } 5985 { Find 'MED' 'network' 'WinRM (5985) listens on all interfaces' 'restrict or disable' } 22 { Find 'INFO' 'network' 'OpenSSH server is listening' '' } } }
foreach ($pt in $ports) { if ($wild | Where-Object { $_.Port -eq $pt }) { Find 'MED' 'llama' "llama port $pt is reachable on all interfaces" 'bind the LAN IP and restrict in Windows Firewall' } }
# log discovery + digest
# Bounded breadth-first search: depth <= 2, junctions/reparse points skipped, 15 s budget. `Get-ChildItem -Recurse -Depth 2`
# took 7.5 minutes under Windows PowerShell 5.1 on a CI host (5 s under PowerShell 7) and 5.1 follows junctions such as
# AppData\Local\Application Data, so on a desktop with models under $HOME it looked like a hang.
function Find-Logs([string[]]$roots, [string]$pattern, [int]$maxDepth = 2, [int]$budgetSec = 15, [int]$maxFiles = 6) {
  $deadline = (Get-Date).AddSeconds($budgetSec); $cut = (Get-Date).AddDays(-30)
  $found = New-Object System.Collections.ArrayList; $queue = New-Object System.Collections.Queue
  foreach ($r in $roots) { foreach ($d in @(Resolve-Path -Path $r -ErrorAction SilentlyContinue)) { if (Test-Path -LiteralPath $d.Path -PathType Container) { $queue.Enqueue(@($d.Path, 0)) } } }
  while ($queue.Count -gt 0 -and $found.Count -lt $maxFiles) {
    if ((Get-Date) -gt $deadline) { $script:LogSearchCut = $true; break }
    $item = $queue.Dequeue(); $dir = [string]$item[0]; $depth = [int]$item[1]
    try { foreach ($f in [System.IO.Directory]::EnumerateFiles($dir, $pattern)) { if ((New-Object System.IO.FileInfo($f)).LastWriteTime -gt $cut) { [void]$found.Add($f) } } } catch {}
    if ($depth -lt $maxDepth) {
      try { foreach ($sd in [System.IO.Directory]::EnumerateDirectories($dir)) { if (-not ([System.IO.File]::GetAttributes($sd) -band [System.IO.FileAttributes]::ReparsePoint)) { $queue.Enqueue(@($sd, ($depth + 1))) } } } catch {}
    }
  }
  return @($found | Select-Object -Unique | Select-Object -First $maxFiles)
}
$script:LogSearchCut = $false; $t0 = Get-Date
$logs = @($LlamaLog) + @(Find-Logs @($HOME, "$HOME\Documents", "$HOME\Desktop", 'C:\llama*', 'C:\tools') '*llama*.log')
Add-Out ("- llama log search: $(@($logs | Where-Object { $_ }).Count) file(s) in {0:N1}s{1}" -f ((Get-Date) - $t0).TotalSeconds, $(if ($script:LogSearchCut) { ' (stopped at the 15 s budget: pass -LlamaLog to name the log)' } else { '' }))
foreach ($lf in ($logs | Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique)) {
  $fi = Get-Item $lf; $tailN = if ($fi.Length -lt 262144) { 4000 } elseif ($fi.Length -lt 5MB) { 12000 } else { 30000 }
  $lines = Get-Content $lf -Tail $tailN
  $sp = [regex]::Matches(($lines -join "`n"), '(?<!prompt )eval time\s*=\s*[\d.]+ ms\s*/\s*(\d+) (?:tokens|runs).*?([\d.]+) tokens per second') | ForEach-Object { [double]$_.Groups[2].Value }
  $res = @("file: $lf ($([math]::Round($fi.Length/1KB)) KB, modified $($fi.LastWriteTime))")
  if ($sp) { $res += ('generation: {0} reqs, avg {1:N1} tok/s, min {2:N1}, max {3:N1}' -f $sp.Count, ($sp | Measure-Object -Average).Average, ($sp | Measure-Object -Minimum).Minimum, ($sp | Measure-Object -Maximum).Maximum) }
  $res += ($lines | Where-Object { $_ -match 'n_ctx\s*=|flash_attn|offloaded \d+/\d+|rope|yarn|KV (self|buffer) size' } | Select-Object -Last 8)
  $res += Tldr $lines 'CUDA error|out of memory|failed to (allocate|load|decode)|GGML_ASSERT|truncat|context shift|exceeds the available context|\berror\b' 6
  Blk "llama log: $(Split-Path $lf -Leaf)" $res 40
}
if (-not $logs) { Add-Out '(No llama log found. Start llama-server with output redirected, e.g. `llama-server ... *> C:\llama\server.log`, or pass -LlamaLog.)' }

# ---------------- Environments and load ----------------
Sec 'Running environments and load'
Blk 'CPU/memory snapshot' @("CPU load ${load}%", "RAM free $memFree GB of $memTotal GB") 3
Blk 'Top processes by CPU time' (Get-Process | Sort-Object CPU -Descending | Select-Object -First 8 | ForEach-Object { '{0,6} {1,-24} cpu {2,8:N0}s  ws {3:N0} MB' -f $_.Id, $_.ProcessName, $_.CPU, ($_.WorkingSet64/1MB) }) 8
$envSum = "load ${load}%"
if (Get-Command docker -ErrorAction SilentlyContinue) { $dps = docker ps --format '{{.Names}}  {{.Image}}  {{.Status}}' 2>$null; Blk 'Docker containers' $dps 20; $envSum += "; $(@($dps).Count) containers"; Blk 'Docker stats' (docker stats --no-stream --format '{{.Name}} cpu {{.CPUPerc}} mem {{.MemUsage}}' 2>$null) 20 }
if (Get-Command wsl -ErrorAction SilentlyContinue) { Blk 'WSL distros' ((wsl -l -v 2>$null) -replace "`0", '') 8 }
Blk 'Python / Node / Java processes' (Get-CimInstance Win32_Process | Where-Object { $_.Name -match '^(python|pythonw|node|java|uvicorn)' } | ForEach-Object { "{0,6} {1,-12} {2}" -f $_.ProcessId, $_.Name, $_.CommandLine } | Select-Object -First 15) 15
Blk 'Hyper-V VMs' (Get-VM -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Name) $($_.State) cpu $($_.CPUUsage)% mem $([math]::Round($_.MemoryAssigned/1GB,1)) GB" }) 10

# ---------------- Logs ----------------
Sec 'Event logs (last 48h, tldr)'
$since = (Get-Date).AddHours(-48)
$ev = Get-WinEvent -FilterHashtable @{ LogName = 'System', 'Application'; Level = 1, 2; StartTime = $since } -MaxEvents 3000 -ErrorAction SilentlyContinue
if ($ev) { $g = $ev | Group-Object { "$($_.ProviderName) id $($_.Id)" } | Sort-Object Count -Descending | Select-Object -First 10; Blk 'Errors/critical by source and id' ($g | ForEach-Object { '{0,5}x {1}   e.g. {2}' -f $_.Count, $_.Name, (($_.Group[0].Message -split "`r?`n")[0]) }) 12 }
$tdr = @($ev | Where-Object { $_.ProviderName -match 'nvlddmkm|Display' -or $_.Id -eq 4101 }).Count
$kp = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 41; StartTime = $since } -ErrorAction SilentlyContinue).Count
$whea = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WHEA-Logger'; StartTime = $since } -ErrorAction SilentlyContinue).Count
Add-Out "- GPU driver resets / display errors (nvlddmkm, 4101): $tdr; unexpected shutdowns (Kernel-Power 41): $kp; hardware errors (WHEA): $whea"
if ($tdr -gt 0) { Find 'MED' 'gpu' "$tdr GPU driver/display error events in 48h (TDR resets kill llama-server)" 'update driver; lower power limit / clocks; check temps' }
if ($kp -gt 0) { Find 'MED' 'stability' "$kp unexpected shutdowns (Kernel-Power 41) in 48h" 'check PSU/thermals' }
if ($whea -gt 0) { Find 'HIGH' 'stability' "$whea WHEA hardware error events in 48h" 'check RAM/CPU/PCIe' }
if (-not $IsAdmin) { Add-Out '(not elevated: Security log, Defender and firewall details may be incomplete; re-run as administrator)' }
$fail = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625; StartTime = $since } -ErrorAction SilentlyContinue).Count
if ($IsAdmin) { Add-Out "- Failed logons (4625) in 48h: $fail"; if ($fail -ge 50) { Find 'MED' 'auth' "$fail failed Windows logons in 48h" 'check RDP/SMB exposure' } }

# ---------------- Hardening ----------------
Sec 'Security hardening'
$fw = Get-NetFirewallProfile
Blk 'Windows Firewall profiles' ($fw | ForEach-Object { "$($_.Name): enabled=$($_.Enabled) inbound-default=$($_.DefaultInboundAction)" }) 4
$fw | Where-Object { -not $_.Enabled } | ForEach-Object { Find 'HIGH' 'firewall' "Windows Firewall profile $($_.Name) is OFF" 'Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True' }
$allow = @(); if ($ports) { $allow = @(Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True | ForEach-Object { [pscustomobject]@{ Rule = $_; Ports = @(($_ | Get-NetFirewallPortFilter).LocalPort) } }) }
foreach ($pt in $ports) {
  $rules = @($allow | Where-Object { ($_.Ports -contains "$pt") -or (($_.Ports -contains 'Any') -and ($_.Rule.DisplayName -match 'llama')) } | ForEach-Object { $_.Rule })
  Blk "Inbound allow rules for llama port $pt (name, profile, remote addresses)" ($rules | ForEach-Object { "$($_.DisplayName) | $($_.Profile) | $((($_ | Get-NetFirewallAddressFilter).RemoteAddress) -join ',')" }) 8
  if ($rules | Where-Object { (($_ | Get-NetFirewallAddressFilter).RemoteAddress) -contains 'Any' }) { Find 'MED' 'firewall' "llama port $pt is allowed from ANY remote address" 'limit RemoteAddress to 192.168.1.10 (homeserver)' }
}
$mp = Get-MpComputerStatus
if ($mp) { Add-Out "- Defender: realtime=$($mp.RealTimeProtectionEnabled), signatures age $($mp.AntivirusSignatureAge) days, last quick scan $($mp.QuickScanEndTime)"; if (-not $mp.RealTimeProtectionEnabled) { Find 'MED' 'defender' 'Defender real-time protection is off' 'enable unless another AV is active' }; if ($mp.AntivirusSignatureAge -gt 7) { Find 'LOW' 'defender' "Defender signatures are $($mp.AntivirusSignatureAge) days old" 'Update-MpSignature' } }
$rdp = (Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections).fDenyTSConnections
Add-Out "- RDP enabled: $(if ($rdp -eq 0) {'yes'} else {'no'}); SMBv1: $((Get-SmbServerConfiguration).EnableSMB1Protocol); UAC: $((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System').EnableLUA); BitLocker: $((Get-BitLockerVolume -MountPoint 'C:').ProtectionStatus)"
if ($rdp -eq 0) { Find 'MED' 'rdp' 'Remote Desktop is enabled' 'disable or restrict to LAN with NLA' }
if ((Get-SmbServerConfiguration).EnableSMB1Protocol) { Find 'HIGH' 'smb' 'SMBv1 is enabled' 'Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol' }
Blk 'Local administrators' (Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object { $_.Name }) 8
Blk 'Auto-start services of interest' (Get-Service | Where-Object { $_.Status -eq 'Running' -and $_.Name -match 'sshd|ssh-agent|WinRM|TermService|docker|wazuh|Wazuh|llama|Tailscale|WireGuard' } | ForEach-Object { "$($_.Name) ($($_.Status))" }) 10
if (-not (Get-Service -Name 'WazuhSvc' -ErrorAction SilentlyContinue)) { Find 'MED' 'monitoring' 'No Wazuh agent service (WazuhSvc) on this host' 'install/enroll the Wazuh Windows agent' }

# ---------------- Inventory for the JSON sidecar (feeds bridge watchlist -> cve-intel, and bridge scan) ----------------
$sw = New-Object System.Collections.ArrayList
function Add-Sw([string]$kind, [string]$name, [string]$ver, [string]$src) { if ($name) { [void]$sw.Add([ordered]@{ kind = $kind; name = $name; version = "$ver".Trim(); source = $src }) } }
function Exe([string]$n) { $c = Get-Command $n -CommandType Application -ErrorAction SilentlyContinue | Where-Object { $_.Source -notmatch '\\WindowsApps\\' } | Select-Object -First 1; return $c }  # skip Store alias stubs
Add-Sw 'os' 'windows' "$($os.Version)" 'cim'
if ($smi) { Add-Sw 'product' 'nvidia gpu display driver' ((& nvidia-smi --query-gpu=driver_version --format=csv,noheader 2>$null) | Select-Object -First 1) 'nvidia-smi' }
$bi = ($probe | Where-Object { $_ -match 'build=(\S+)' } | ForEach-Object { $Matches[1] } | Select-Object -First 1); if ($bi) { Add-Sw 'product' 'llama.cpp' $bi 'llama-server-props' }
if (Exe 'docker') { Add-Sw 'product' 'docker engine' (docker version --format '{{.Server.Version}}' 2>$null) 'docker'
  docker ps --format '{{.Image}}' 2>$null | Sort-Object -Unique | Where-Object { $_ -match '^[A-Za-z0-9][A-Za-z0-9._/:@-]*$' } | ForEach-Object {
    $ref = ($_ -split '@')[0]; $last = ($ref -split '/')[-1]
    if ($last -match ':') { Add-Sw 'application' ($last -split ':')[0] ($last -split ':', 2)[1] "docker-image:$_" } else { Add-Sw 'application' $last 'latest' "docker-image:$_" } } }
if (Exe 'python') { Add-Sw 'product' 'python' (((& python --version 2>&1) -replace '^Python\s*', '') | Select-Object -First 1) 'python' }
if (Exe 'node') { Add-Sw 'product' 'node.js' ((& node -v 2>$null) -replace '^v', '') 'node' }
if (Exe 'ssh') { $sv = "$(& ssh -V 2>&1)"; if ($sv -match 'OpenSSH[_A-Za-z]*_([0-9][0-9.p]*)') { Add-Sw 'product' 'openssh' $Matches[1] 'ssh' } }
if (Exe 'git') { Add-Sw 'product' 'git' (((& git --version 2>$null) -replace '^git version\s*', '') -replace '\.windows.*$', '') 'git' }
$ls = New-Object System.Collections.ArrayList; $lseen = @{}
function Scope([string]$a) { if ($a -like '127.*' -or $a -eq '::1') { 'loopback' } elseif ($a -eq '0.0.0.0' -or $a -eq '::') { 'ALL-IFACES' } else { "lan:$a" } }
$udp = Get-NetUDPEndpoint -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Proto = 'udp'; Port = $_.LocalPort; Addr = $_.LocalAddress; Pid = $_.OwningProcess } }
$tcp = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Proto = 'tcp'; Port = $_.LocalPort; Addr = $_.LocalAddress; Pid = $_.OwningProcess } }
foreach ($l in @($tcp) + @($udp)) { if (-not $l -or [int]$l.Port -lt 1) { continue }; $sc = Scope "$($l.Addr)"; $k = "$($l.Proto)|$($l.Port)|$sc"; if ($lseen[$k]) { continue }; $lseen[$k] = 1
  [void]$ls.Add([ordered]@{ proto = $l.Proto; port = [int]$l.Port; scope = $sc; process = "$((Get-Process -Id $l.Pid -ErrorAction SilentlyContinue).ProcessName)" }) }

# ---------------- Assemble ----------------
$null = New-Item -ItemType Directory -Force -Path $OutDir
$stamp = Get-Date -Format 'yyyyMMdd-HHmm'; $md = Join-Path $OutDir "lab-audit-$env:COMPUTERNAME-$stamp.md"; $js = Join-Path $OutDir "lab-audit-$env:COMPUTERNAME-$stamp.json"
$order = @{ HIGH = 1; MED = 2; LOW = 3; INFO = 4 }
$sorted = $Findings | Sort-Object { $order[$_.severity] }, area, text -Unique
$head = New-Object System.Text.StringBuilder
[void]$head.AppendLine("# Lab audit: $env:COMPUTERNAME"); [void]$head.AppendLine('')
[void]$head.AppendLine("_$(Get-Date -Format 'yyyy-MM-dd HH:mm') | lab-audit.ps1 v$Version | run as $env:USERNAME (elevated: $IsAdmin) | redaction: on_"); [void]$head.AppendLine('')
[void]$head.AppendLine('## Machine card'); [void]$head.AppendLine('')
[void]$head.AppendLine("- **Role:** $Role"); [void]$head.AppendLine("- **OS:** $($os.Caption) $($os.Version)"); [void]$head.AppendLine("- **CPU / RAM:** $($cpu.Name.Trim()) / $memTotal GB"); [void]$head.AppendLine("- **IPs:** $ips"); [void]$head.AppendLine("- **GPU:** $gpuSum"); [void]$head.AppendLine("- **Inference servers here:** $llamaSum"); [void]$head.AppendLine("- **Environments / load:** $envSum"); [void]$head.AppendLine('')
[void]$head.AppendLine("## Findings ($(@($sorted).Count) total)"); [void]$head.AppendLine('')
if ($sorted) { [void]$head.AppendLine('| Sev | Area | Finding | Suggested fix |'); [void]$head.AppendLine('|---|---|---|---|'); foreach ($f in $sorted) { [void]$head.AppendLine("| $($f.severity) | $($f.area) | $(($f.text) -replace '\|','\|') | $(($f.fix) -replace '\|','\|') |") } } else { [void]$head.AppendLine('_No findings._') }
$report = Protect ($head.ToString() + $Body.ToString())
$utf8 = New-Object System.Text.UTF8Encoding($false)
$hostId = "$env:COMPUTERNAME".ToLower()
[System.IO.File]::WriteAllText($md, $report, $utf8)
$md5 = [System.Security.Cryptography.MD5]::Create()
$jf = @($sorted | ForEach-Object { $id = ([BitConverter]::ToString($md5.ComputeHash([Text.Encoding]::UTF8.GetBytes("$hostId|$($_.area)|$($_.text)"))) -replace '-', '').ToLower().Substring(0, 12); [ordered]@{ id = $id; severity = $_.severity; area = $_.area; text = $_.text; fix = $_.fix } })
$doc = [ordered]@{ schema = 'lab.audit/1'; tool = "lab-audit.ps1 $Version"; collected_at = (Get-Date).ToUniversalTime().ToString('s') + 'Z'; privilege = $(if ($IsAdmin) { 'administrator' } else { 'standard user' }); host = $hostId
  facts = [ordered]@{ host = $hostId; role = $Role; os = "$($os.Caption) $($os.Version)"; cpu = $cpu.Name.Trim(); memory = "$memTotal GB"; ips = $ips; gpu = $gpuSum; llama = $llamaSum; environments = $envSum }; software = @($sw); listeners = @($ls); findings = $jf }
[System.IO.File]::WriteAllText($js, (Protect (ConvertTo-Json $doc -Depth 6)), $utf8)
$h = @($sorted | Where-Object severity -eq 'HIGH').Count; $m = @($sorted | Where-Object severity -eq 'MED').Count
Write-Host ""; Write-Host "[lab-audit] done in $([int]((Get-Date) - $Start).TotalSeconds)s: $h HIGH, $m MED findings."
Write-Host "REPORT: $md"; Write-Host "JSON:   $js"
