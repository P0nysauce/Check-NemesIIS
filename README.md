# NemesIIS Audit

A PowerShell triage script for investigating potential **NemesIIS (CVE-2026-142748)** exposure and signs of compromise on Windows systems running IIS and ASP.NET.

NemesIIS affects the ASP.NET dynamic compilation pipeline. See the [Canadian Centre for Cyber Security advisory](https://www.cyber.gc.ca/en/alerts-advisories/al26-030-critical-vulnerability-impacting-microsoft-net-framework-aspnet-cve-2026-142748) for vulnerability background.

The script gathers configuration, update, and security-event information to help administrators prioritise investigation. It produces a colour-coded console summary and a structured PowerShell object suitable for CSV export or RMM collection.

> **This is a triage tool, not a definitive vulnerability scanner.** It does not verify the specific security update required for each system. Recent updates do not prove the vulnerability is patched, and an absence of detected indicators does not prove a system is uncompromised.

## What it checks

| Area | Checks |
| --- | --- |
| Operating system | Windows version and a basic legacy-version flag |
| IIS and ASP.NET | W3SVC service status and ASP.NET installation indicators |
| .NET Framework | Selected .NET Framework registry information |
| Updates | Hotfixes reported by `Get-HotFix` since the campaign start date |
| Restart status | Common Windows indicators of a pending reboot |
| IIS logs | Requests matching the script’s configured suspicious patterns, with separate counts for non-404 responses |
| Files | Probe-style filenames and recently modified executable or web application files |
| Processes | Live child processes of `w3wp.exe` and potentially related process-creation events |
| Persistence | Account events, service-installation events, and recently modified scheduled tasks |
| Local administrators | Current members of the local Administrators group |
| Antivirus exclusions | Path exclusions from the configured Defender and Antimalware registry locations |

The script reads local system information. It contains no explicit commands to install updates, remove files, change security settings, or upload results.

## Requirements

- A Windows system with PowerShell and the Windows management commands used by the script.
- An elevated PowerShell session for access to protected logs and system information.
- Access to IIS log files and relevant application directories.
- Existing Windows event logging for historical checks.

The `WebAdministration` module is used when available to discover IIS log locations and website roots. Otherwise, the script checks default IIS locations.

Historical process detection depends on available Security event 4688 records. The script does not enable auditing or recover events that were not recorded.

## Usage

Save the script as `NemesIIS-Audit.ps1`. The examples below assume that filename.

Open PowerShell **as Administrator**, navigate to the script directory, and run:

```powershell
.\NemesIIS-Audit.ps1
```

The default campaign start date is **8 December 2026**.

To use a different date:

```powershell
.\NemesIIS-Audit.ps1 -CampaignStart '2026-12-01'
```

The date controls recent-update checks, event queries, and several file checks. IIS log files are selected by their last-modified time; individual matching log entries are not filtered by request timestamp.

### Export results to CSV

```powershell
.\NemesIIS-Audit.ps1 |
    Export-Csv -Path '.\NemesIIS-results.csv' -NoTypeInformation
```

### Capture the result for further processing

```powershell
$result = .\NemesIIS-Audit.ps1

$result |
    Select-Object ComputerName, PatchVerdict, CompromiseVerdict
```

## Interpreting results

### Patch status

| Result | Meaning |
| --- | --- |
| `NOT_EXPOSED` | The script did not find a running IIS service or its checked ASP.NET installation indicators. This is not a complete exposure assessment. |
| `VULNERABLE_UNPATCHABLE_EOL` | The OS version matched the script’s legacy-version rules. Independently verify support and update availability. |
| `VULNERABLE_UNPATCHED` | No hotfixes were returned with an installation date on or after the campaign start date. |
| `VULNERABLE_REBOOT_PENDING` | Recent hotfixes were found and a reboot-pending indicator was present. |
| `PATCHED_VERIFY_KB` | Recent hotfixes were found and no checked reboot indicator was present. Verify the applicable security update before treating the system as patched. |

These labels reflect the script’s heuristics. They are not authoritative patch or support determinations.

### Compromise status

| Result | Meaning |
| --- | --- |
| `HIGH_RISK_INVESTIGATE_IMMEDIATELY` | At least one non-404 log match, suspicious file, or suspicious process indicator was found. Investigate the underlying evidence. |
| `PROBED_OR_REVIEW_NEEDED` | Log matches or persistence-related events require review. |
| `NO_IOCS_FOUND` | None of the script’s configured checks produced a triggering indicator. |

A non-404 response does **not** establish successful exploitation. Legitimate deployments, administrative activity, and normal ASP.NET compilation can also produce flagged activity.

## Limitations

- **No specific KB validation:** update detection uses `Get-HotFix` and installation dates, rather than a vulnerability-specific update matrix.
- **Errors are suppressed:** the script sets `$ErrorActionPreference` to `SilentlyContinue`. Missing permissions, unavailable commands, and failed checks may leave incomplete results without prominent errors.
- **Detection coverage is limited:** the configured patterns and locations do not cover every exploitation technique or persistence mechanism.
- **Log availability matters:** disabled auditing, log rotation, custom locations, and inaccessible files can reduce coverage.
- **Event matching is heuristic:** historical process checks search rendered event text rather than verifying structured parent-child relationships.
- **Some labels contain fixed dates:** changing `CampaignStart` does not update every December 8 reference in the console output and property names.

## Handling results safely

The source contains no embedded credentials, but its output can contain sensitive system information, including:

- Computer names and administrator usernames.
- Application paths and scheduled task paths.
- Antivirus exclusions.
- Process command lines, which may include credentials or tokens.

Review and redact reports before sharing them. Keep generated CSV files, transcripts, and screenshots out of public repositories.

## Follow-up

Verify the system’s applicable security updates against the [Microsoft Security Response Center advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748).

If the script flags suspicious activity, review the referenced logs, files, processes, and events through your incident-response process. Use the results alongside other evidence when assessing exposure or compromise.
