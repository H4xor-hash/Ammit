# Windows

Build `ammit.exe`, then in an administrator PowerShell in the folder that holds it:

```powershell
powershell -ExecutionPolicy Bypass -File install.ps1
```

The first run writes a config to `C:\ProgramData\Ammit\ammit.yaml`. Set the log paths in it and run the script again.
It then starts Ammit as a scheduled task, now and at every start of Windows. Alerts go to `alerts.log` in the same folder.

IIS writes a log format that Ammit does not read. Use it for nginx, Apache or Caddy on Windows, or for Sysmon
events exported as JSON.
