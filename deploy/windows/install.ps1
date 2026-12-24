# Runs Ammit at every start of Windows, as a scheduled task.
# Run in an administrator PowerShell, from the folder that holds ammit.exe.
# Remove it with: Unregister-ScheduledTask -TaskName "Ammit"
$ErrorActionPreference = "Stop"

$folder = Join-Path $env:ProgramFiles "Ammit"
$data = Join-Path $env:ProgramData "Ammit"
$program = Join-Path $folder "ammit.exe"
$config = Join-Path $data "ammit.yaml"

New-Item -ItemType Directory -Force $folder, $data | Out-Null
# Only administrators and the system may read the alerts and the API token.
icacls $data /inheritance:r /grant "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" | Out-Null
Copy-Item .\ammit.exe $program -Force

if (-not (Test-Path $config)) {
    & $program init $config
    Write-Host "Edit $config, then run this script again."
    exit
}
& $program check-config $config
if ($LASTEXITCODE -ne 0) { exit 1 }

$log = Join-Path $data "alerts.log"
$command = "/c `"`"$program`" run -c `"$config`" >> `"$log`" 2>&1`""
$action = New-ScheduledTaskAction -Execute "cmd.exe" -Argument $command
$trigger = New-ScheduledTaskTrigger -AtStartup
$settings = New-ScheduledTaskSettingsSet -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)
Register-ScheduledTask -TaskName "Ammit" -Action $action -Trigger $trigger -Settings $settings -User "SYSTEM" -RunLevel Highest -Force | Out-Null
Start-ScheduledTask -TaskName "Ammit"
Write-Host "Ammit is running. Alerts go to $log"
