[CmdletBinding()]
param(
    [datetime]$CampaignStart = [datetime]"2026-12-08"
);

$ErrorActionPreference = "SilentlyContinue";
$computer = $env:COMPUTERNAME;

# Verify elevation
$identity = [Security.Principal.WindowsIdentity]::GetCurrent();
$principal = New-Object Security.Principal.WindowsPrincipal($identity);
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Warning "[$computer] Not running as Administrator. Security log and Scheduled Task checks may be incomplete.";
};

# 1. OS & EOL Check
$os = Get-CimInstance Win32_OperatingSystem;
$osCaption = $os.Caption.Trim();
$osVersion = $os.Version;
$isEOL = ($osVersion -like "6.1.*") -or ($osVersion -like "6.2.*") -or ($osVersion -like "6.3.*");

# 2. IIS & ASP.NET Exposure
$w3svc = Get-Service -Name "W3SVC";
$iisStatus = if ($w3svc) { $w3svc.Status.ToString() } else { "NotInstalled" };

$aspNetInstalled = $false;
$aspNetDetails = New-Object System.Collections.Generic.List[string];
if (Get-Command Get-WindowsFeature) {
    $features = @(Get-WindowsFeature Web-Asp-Net, Web-Asp-Net45);
    for ($i = 0; $i -lt $features.Count; $i++) {
        if ($features[$i].Installed) {
            $aspNetInstalled = $true;
            $aspNetDetails.Add($features[$i].Name);
        };
    };
} else {
    if (Test-Path "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\aspnet_isapi.dll") { $aspNetInstalled = $true; $aspNetDetails.Add("ASP.NET-4.x"); };
    if (Test-Path "$env:WINDIR\Microsoft.NET\Framework\v2.0.50727\aspnet_isapi.dll")   { $aspNetInstalled = $true; $aspNetDetails.Add("ASP.NET-3.5"); };
};

# 3. .NET Framework Versions
$dotNetVersions = New-Object System.Collections.Generic.List[string];
$ndp4 = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full";
if ($ndp4 -and ($ndp4.Release -ge 394802)) {
    $dotNetVersions.Add("$($ndp4.Version) (Release $($ndp4.Release))");
};
$ndp35 = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5";
if ($ndp35 -and ($ndp35.Install -eq 1)) {
    $dotNetVersions.Add("3.5 ($($ndp35.Version))");
};

# 4. Patch & Pending Reboot Verification
$recentPatches = New-Object System.Collections.Generic.List[string];
$allHotfixes = @(Get-HotFix);
for ($i = 0; $i -lt $allHotfixes.Count; $i++) {
    if ($allHotfixes[$i].InstalledOn -ge $CampaignStart) {
        $recentPatches.Add($allHotfixes[$i].HotFixID);
    };
};
$patchList = if ($recentPatches.Count -gt 0) { [string]::Join(", ", $recentPatches.ToArray()) } else { "None" };

$rebootPending = $false;
if (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending") { $rebootPending = $true; };
if (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Windows Update\Auto Update\RebootRequired") { $rebootPending = $true; };
$pfro = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager" -Name "PendingFileRenameOperations").PendingFileRenameOperations;
if ($pfro) { $rebootPending = $true; };

$iisRunning = ($iisStatus -eq "Running");
if ((-not $iisRunning) -and (-not $aspNetInstalled)) {
    $patchVerdict = "NOT_EXPOSED (IIS/ASP.NET inactive)";
} elseif ($isEOL) {
    $patchVerdict = "VULNERABLE_UNPATCHABLE_EOL (No Dec 2026 patch for OS)";
} elseif ($recentPatches.Count -eq 0) {
    $patchVerdict = "VULNERABLE_UNPATCHED (No updates since 2026-12-08)";
} elseif ($rebootPending) {
    $patchVerdict = "VULNERABLE_REBOOT_PENDING (Updates installed, reboot required)";
} else {
    $patchVerdict = "PATCHED_VERIFY_KB (Updates installed & no reboot pending)";
};

# 5. IoC Hunt: IIS Logs (Multi-line U+2028 safe via Select-String)
$logDirs = New-Object System.Collections.Generic.List[string];
if (Test-Path "C:\inetpub\logs\LogFiles") { $logDirs.Add("C:\inetpub\logs\LogFiles"); };

if (Get-Module -ListAvailable -Name WebAdministration) {
    Import-Module WebAdministration;
    $defaultLogProp = Get-WebConfigurationProperty -pspath 'MACHINE/WEBROOT/APPHOST' -filter 'system.applicationHost/sites/siteDefaults/logFile' -name 'directory';
    if ($defaultLogProp -and $defaultLogProp.Value) {
        $expandedDefault = [Environment]::ExpandEnvironmentVariables($defaultLogProp.Value);
        if ((Test-Path $expandedDefault) -and (-not $logDirs.Contains($expandedDefault))) {
            $logDirs.Add($expandedDefault);
        };
    };
    $sites = @(Get-Website);
    for ($s = 0; $s -lt $sites.Count; $s++) {
        if ($sites[$s].logFile.directory) {
            $expandedSiteLog = [Environment]::ExpandEnvironmentVariables($sites[$s].logFile.directory);
            if ((Test-Path $expandedSiteLog) -and (-not $logDirs.Contains($expandedSiteLog))) {
                $logDirs.Add($expandedSiteLog);
            };
        };
    };
};

$totalExploitHits = 0;
$non404ExploitHits = 0;
$non404Samples = New-Object System.Collections.Generic.List[string];

for ($d = 0; $d -lt $logDirs.Count; $d++) {
    $dir = $logDirs[$d];
    $logFiles = @(Get-ChildItem -Path $dir -Recurse -Filter "*.log");
    for ($f = 0; $f -lt $logFiles.Count; $f++) {
        $file = $logFiles[$f];
        if ($file.LastWriteTime -lt $CampaignStart) { continue; };

        $fieldsMatches = @(Select-String -Path $file.FullName -Pattern '^#Fields:');
        $fields = if ($fieldsMatches.Count -gt 0) { ($fieldsMatches[0].Line -replace '^#Fields:\s*', '') -split '\s+' } else { @() };
        $statusIdx = [Array]::IndexOf($fields, 'sc-status');
        $bytesIdx  = [Array]::IndexOf($fields, 'sc-bytes');

        $hits = @(Select-String -Path $file.FullName -Pattern '\(X\(|\(S\(|\(F\(|/\.\.\./|%E2%80%A8|zz_probe');
        for ($h = 0; $h -lt $hits.Count; $h++) {
            $hit = $hits[$h];
            if ($hit.Line -match '^#') { continue; };
            $totalExploitHits++;
            $cols = $hit.Line.Trim() -split ' ';
            $status = if (($statusIdx -ge 0) -and ($cols.Count -gt $statusIdx)) { $cols[$statusIdx] } else { "Unknown" };
            $bytes  = if (($bytesIdx -ge 0) -and ($cols.Count -gt $bytesIdx))   { $cols[$bytesIdx] }  else { "?" };

            if ($status -ne "404") {
                $non404ExploitHits++;
                if ($non404Samples.Count -lt 10) {
                    $non404Samples.Add("$($file.Name):$($hit.LineNumber) [Status=$status Bytes=$bytes]");
                };
            };
        };
    };
};

# 6. IoC Hunt: Suspicious Temp & Web Root Files
$suspiciousFiles = New-Object System.Collections.Generic.List[string];

$tempFiles = @(Get-ChildItem "C:\Windows\TEMP" -Force);
for ($t = 0; $t -lt $tempFiles.Count; $t++) {
    $tf = $tempFiles[$t];
    if ($tf.PSIsContainer) { continue; };
    $isProbeOut = ($tf.Name -match '^o_[a-zA-Z0-9]{6}\.txt$');
    $isRecentBin = ($tf.LastWriteTime -ge $CampaignStart) -and ($tf.Extension -match '\.(exe|dll|ps1|bat|vbs|hta)$');
    if ($isProbeOut -or $isRecentBin) {
        if (-not $suspiciousFiles.Contains($tf.FullName)) { $suspiciousFiles.Add($tf.FullName); };
    };
};

$webRoots = New-Object System.Collections.Generic.List[string];
if (Test-Path "C:\inetpub\wwwroot") { $webRoots.Add("C:\inetpub\wwwroot"); };
if (Get-Module -Name WebAdministration) {
    $sites = @(Get-Website);
    for ($s = 0; $s -lt $sites.Count; $s++) {
        if ($sites[$s].PhysicalPath) {
            $expandedRoot = [Environment]::ExpandEnvironmentVariables($sites[$s].PhysicalPath);
            if ((Test-Path $expandedRoot) -and (-not $webRoots.Contains($expandedRoot))) {
                $webRoots.Add($expandedRoot);
            };
        };
    };
};

for ($r = 0; $r -lt $webRoots.Count; $r++) {
    $rootFiles = @(Get-ChildItem -Path $webRoots[$r] -Recurse -Force);
    for ($rf = 0; $rf -lt $rootFiles.Count; $rf++) {
        $item = $rootFiles[$rf];
        if ($item.PSIsContainer) { continue; };
        $isZzProbe = ($item.Name -like "zz_probe*");
        $isRecentScript = ($item.LastWriteTime -ge $CampaignStart) -and ($item.Extension -match '\.(aspx|ashx|asmx|ascx|asp|cshtml|vbhtml|dll)$');
        if ($isZzProbe -or $isRecentScript) {
            if (-not $suspiciousFiles.Contains($item.FullName)) { $suspiciousFiles.Add($item.FullName); };
        };
    };
};

# 7. IoC Hunt: Live & Historical w3wp.exe Child Processes
$suspiciousProcs = New-Object System.Collections.Generic.List[string];
$w3wpProcs = @(Get-Process -Name "w3wp");
$w3wpIds = New-Object System.Collections.Generic.List[int];
for ($w = 0; $w -lt $w3wpProcs.Count; $w++) {
    $w3wpIds.Add([int]$w3wpProcs[$w].Id);
};

if ($w3wpIds.Count -gt 0) {
    $allProcs = @(Get-CimInstance Win32_Process);
    for ($p = 0; $p -lt $allProcs.Count; $p++) {
        $proc = $allProcs[$p];
        if ($w3wpIds.Contains([int]$proc.ParentProcessId)) {
            $suspiciousProcs.Add("LIVE: $($proc.Name) (PID $($proc.ProcessId)) -> $($proc.CommandLine)");
        };
    };
};

$sec4688 = @(Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4688; StartTime=$CampaignStart});
for ($e = 0; $e -lt $sec4688.Count; $e++) {
    $msg = $sec4688[$e].Message;
    if (($msg -match 'w3wp\.exe') -and ($msg -match 'vbc\.exe|csc\.exe|cmd\.exe|powershell\.exe|pwsh\.exe|whoami\.exe|hostname\.exe|ipconfig\.exe|tasklist\.exe|netstat\.exe|net\.exe|net1\.exe|certutil\.exe|bitsadmin\.exe|rundll32\.exe|mshta\.exe')) {
        $suspiciousProcs.Add("EVENT 4688 ($($sec4688[$e].TimeCreated)): w3wp.exe spawned suspicious child process");
    };
};

# 8. IoC Hunt: Persistence & AV Exclusions
$persistenceAlerts = New-Object System.Collections.Generic.List[string];

$adminGroup = [ADSI]"WinNT://./Administrators,group";
$members = @($adminGroup.Invoke("Members"));
$localAdmins = New-Object System.Collections.Generic.List[string];
for ($m = 0; $m -lt $members.Count; $m++) {
    $memberName = $members[$m].GetType().InvokeMember("Name", 'GetProperty', $null, $members[$m], $null);
    $localAdmins.Add([string]$memberName);
};

$secAccountEvents = @(Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4720,4732; StartTime=$CampaignStart});
if ($secAccountEvents.Count -gt 0) { $persistenceAlerts.Add("Security Events 4720/4732 detected: $($secAccountEvents.Count)"); };

$newServices = @(Get-WinEvent -FilterHashtable @{LogName='System'; ID=7045; StartTime=$CampaignStart});
if ($newServices.Count -gt 0) { $persistenceAlerts.Add("New Services installed (Event 7045): $($newServices.Count)"); };

$taskFiles = @(Get-ChildItem "C:\Windows\System32\Tasks" -Recurse -Force);
for ($tfIdx = 0; $tfIdx -lt $taskFiles.Count; $tfIdx++) {
    $task = $taskFiles[$tfIdx];
    if ((-not $task.PSIsContainer) -and ($task.LastWriteTime -ge $CampaignStart) -and ($task.FullName -notlike "*\Microsoft\Windows\*")) {
        $persistenceAlerts.Add("Modified Task: $($task.FullName)");
    };
};

$avExclusions = New-Object System.Collections.Generic.List[string];
$avRegPaths = @("HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths", "HKLM:\SOFTWARE\Microsoft\Microsoft Antimalware\Exclusions\Paths");
for ($av = 0; $av -lt $avRegPaths.Count; $av++) {
    if (Test-Path $avRegPaths[$av]) {
        $props = @((Get-Item $avRegPaths[$av]).Property);
        for ($pr = 0; $pr -lt $props.Count; $pr++) {
            if ($props[$pr]) { $avExclusions.Add($props[$pr]); };
        };
    };
};

# 9. Compromise Verdict
if (($non404ExploitHits -gt 0) -or ($suspiciousFiles.Count -gt 0) -or ($suspiciousProcs.Count -gt 0)) {
    $compromiseVerdict = "HIGH_RISK_INVESTIGATE_IMMEDIATELY";
} elseif (($totalExploitHits -gt 0) -or ($persistenceAlerts.Count -gt 0)) {
    $compromiseVerdict = "PROBED_OR_REVIEW_NEEDED (404-only log hits or task/account changes)";
} else {
    $compromiseVerdict = "NO_IOCS_FOUND";
};

# Console Summary Banner
$patchColor = if ($patchVerdict -like "VULNERABLE*") { "Red" } else { "Green" };
$compColor  = if ($compromiseVerdict -like "HIGH_RISK*") { "Red" } elseif ($compromiseVerdict -like "PROBED*") { "Yellow" } else { "Green" };

Write-Host "============================================================" -ForegroundColor Cyan;
Write-Host " NemesIIS (CVE-2026-142748) Audit: $computer" -ForegroundColor Cyan;
Write-Host "============================================================" -ForegroundColor Cyan;
Write-Host "OS:                 $osCaption ($osVersion)";
Write-Host "IIS / ASP.NET:      W3SVC=$iisStatus | ASP.NET=$([string]::Join(', ', $aspNetDetails.ToArray()))";
Write-Host "Patch Status:       $patchVerdict" -ForegroundColor $patchColor;
Write-Host "Patches >= Dec 8:   $patchList";
Write-Host "Reboot Pending:     $rebootPending";
Write-Host "Compromise Status:  $compromiseVerdict" -ForegroundColor $compColor;
Write-Host "IIS Exploit Hits:   Total=$totalExploitHits | Non-404 (Potential RCE)=$non404ExploitHits";
Write-Host "Local Admins:       $([string]::Join(', ', $localAdmins.ToArray()))";
if ($avExclusions.Count -gt 0)      { Write-Host "AV Exclusions:      $([string]::Join('; ', $avExclusions.ToArray()))" -ForegroundColor Yellow; };
if ($non404Samples.Count -gt 0)     { Write-Host "Non-404 Samples:    $([string]::Join('; ', $non404Samples.ToArray()))" -ForegroundColor Red; };
if ($suspiciousFiles.Count -gt 0)   { Write-Host "Suspicious Files:   $([string]::Join('; ', $suspiciousFiles.ToArray()))" -ForegroundColor Red; };
if ($suspiciousProcs.Count -gt 0)   { Write-Host "Suspicious Procs:   $([string]::Join('; ', $suspiciousProcs.ToArray()))" -ForegroundColor Red; };
if ($persistenceAlerts.Count -gt 0) { Write-Host "Persistence Notes:  $([string]::Join('; ', $persistenceAlerts.ToArray()))" -ForegroundColor Yellow; };
Write-Host "============================================================`n" -ForegroundColor Cyan;

# Emit structured object for RMM / Invoke-Command CSV aggregation
[PSCustomObject]@{
    ComputerName         = $computer;
    OS                   = $osCaption;
    IISStatus            = $iisStatus;
    AspNetFeatures       = [string]::Join("; ", $aspNetDetails.ToArray());
    DotNetVersions       = [string]::Join("; ", $dotNetVersions.ToArray());
    PatchesSinceDec8     = $patchList;
    RebootPending        = $rebootPending;
    PatchVerdict         = $patchVerdict;
    CompromiseVerdict    = $compromiseVerdict;
    ExploitLogHitsTotal  = $totalExploitHits;
    ExploitLogHitsNon404 = $non404ExploitHits;
    SuspiciousFiles      = [string]::Join("; ", $suspiciousFiles.ToArray());
    SuspiciousProcesses  = [string]::Join("; ", $suspiciousProcs.ToArray());
    PersistenceAlerts    = [string]::Join("; ", $persistenceAlerts.ToArray());
    AVExclusions         = [string]::Join("; ", $avExclusions.ToArray());
    LocalAdmins          = [string]::Join("; ", $localAdmins.ToArray());
};