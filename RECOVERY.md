# Project AEGIS — Manual Recovery Guide (`RECOVERY.md`)

You should **never** need to reinstall Windows to remove AEGIS.

### Option 1 (Fastest): Emergency Code
Run an elevated Command Prompt or PowerShell (works offline, with services dead, and in Safe Mode):
```powershell
"C:\Program Files\Aegis\bin\aegis-rescue.exe"
```
Enter the single-use `XXXXX-XXXXX-...` emergency code held by your trusted person and choose `[1] Pause 2h` or `[2] Full uninstall`.

### Option 2: Planned Unseal (48-Hour Odysseus Lock)
1. Run `aegis unseal-request` and complete the 5×100 character challenge.
2. Wait 48 hours (15 minutes during the 7-day burn-in).
3. Inside the 2-hour confirm window, run `aegis unseal-confirm`.
4. Run `scripts\uninstall.ps1` as Administrator.

### Option 3: Manual Removal from Safe Mode (No Emergency Code Available)
If both services and recovery records were destroyed without unsealing:
1. Reboot into **Safe Mode** (hold Shift + Restart → Troubleshoot → Advanced Options → Startup Settings → F4).
   *(Note: AEGIS services do not run in Safe Mode, so file locks and service repair loops are inactive.)*
2. Open an **Administrator Command Prompt**:
   ```cmd
   takeown /F "C:\Program Files\Aegis" /R /D Y
   icacls "C:\Program Files\Aegis" /grant Administrators:F /T
   takeown /F "C:\ProgramData\Aegis" /R /D Y
   icacls "C:\ProgramData\Aegis" /grant Administrators:F /T

   sc delete AegisSentinel
   sc delete AegisCore
   sc delete WinDivert
   ```
3. Reboot normally. If the persistent WFP gate (`AEGIS-GATE`) still blocks outbound traffic because `aegis-rescue` wasn't run, delete the AEGIS WFP provider (`{A1E61500-1111-4000-8000-000000000001}`) or run `netsh wfp` / a small PowerShell/Go call to `wfp.RemoveAllAegisObjects()`, then strip `# AEGIS BEGIN`..`# AEGIS END` from `C:\Windows\System32\drivers\etc\hosts` and delete `HKLM\SOFTWARE\Policies\{Google\Chrome,Microsoft\Edge,BraveSoftware\Brave,Mozilla\Firefox}`.
