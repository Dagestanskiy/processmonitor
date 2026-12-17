@echo off
rem Simulation of suspicious processes for the ProcessMonitor demonstration.
rem
rem   demo_windows.bat start    start the simulation
rem   demo_windows.bat status   show what is running
rem   demo_windows.bat stop     stop it and delete the created files
rem
rem Copies of the standard cmd.exe are placed in %TEMP% under the names of
rem Office programs and system services. There is no malicious code.
rem
rem Expected reaction of ProcessMonitor (R4 needs about 10 seconds):
rem   cmd.exe (parent excel.exe)     S = 5  R1 + R3        warning
rem   cmd.exe (parent outlook.exe)   S = 5  R1 + R3        warning
rem   cmd.exe (parent powerpnt.exe)  S = 5  R1 + R3        warning
rem   cmd.exe (parent winword.exe)   S = 6  R1 + R3 + R4   warning, CPU load
rem   svchost.exe, csrss.exe         S = 4  R1 + R2        below the threshold
rem   excel/outlook/powerpnt/winword S = 2  R1             below the threshold
rem
rem Only one process loads the CPU (one core).
rem Run it from a command prompt (cmd), not by double-clicking.

setlocal

if /i "%~1"=="start"  goto do_start
if /i "%~1"=="status" goto do_status
if /i "%~1"=="stop"   goto do_stop

echo Usage: %~nx0 start ^| status ^| stop
exit /b 1

:do_start
set "EXISTS="
for %%F in (excel winword powerpnt outlook cmd csrss svchost) do if exist "%TEMP%\%%F.exe" set "EXISTS=1"
if exist "%TEMP%\busy.bat" set "EXISTS=1"
if defined EXISTS goto already

for %%F in (excel winword powerpnt outlook cmd csrss svchost) do copy /y "%SystemRoot%\System32\cmd.exe" "%TEMP%\%%F.exe" >nul

rem CPU load for the winword scenario: a finite batch loop (about 10-20 minutes).
> "%TEMP%\busy.bat" echo @echo off
>> "%TEMP%\busy.bat" echo set /a n=0
>> "%TEMP%\busy.bat" echo :a
>> "%TEMP%\busy.bat" echo set /a n+=1
>> "%TEMP%\busy.bat" echo if %%n%% lss 100000000 goto a

pushd "%TEMP%"

rem Below the threshold: system-like name in a temp folder (S = 4).
start "" /min .\svchost.exe /k
start "" /min .\csrss.exe /k

rem S = 5: an "office" parent starts a shell from a temp folder.
start "" /min .\excel.exe /c ".\cmd.exe /k"
start "" /min .\outlook.exe /c ".\cmd.exe /k"
start "" /min .\powerpnt.exe /c ".\cmd.exe /k"

rem S = 6: the same, and the shell also loads one CPU core.
start "" /min .\winword.exe /c ".\cmd.exe /c busy.bat"

popd

echo Simulation started. In ProcessMonitor wait up to 3 seconds or press Refresh.
echo Expected: 4 warnings (three with S=5, one with S=6 after about 10 seconds).
echo To remove: %~nx0 stop
exit /b 0

:already
echo Files from a previous run exist in %TEMP%. Run: %~nx0 stop
exit /b 1

:do_status
set "PSF=Get-Process | Where-Object { @('excel','winword','powerpnt','outlook','cmd','csrss','svchost') -contains $_.ProcessName -and $_.Path -and ($_.Path -like ($env:TEMP + '\*') -or $_.Path -like '*\Temp\*') }"
powershell -NoProfile -Command "%PSF% | Select-Object Id,ProcessName,Path | Format-Table -AutoSize"
for %%F in (excel winword powerpnt outlook cmd csrss svchost) do if exist "%TEMP%\%%F.exe" echo File exists: %TEMP%\%%F.exe
exit /b 0

:do_stop
rem Only processes with these names that run from a Temp folder are stopped,
rem so the real Office, your terminal and system services are safe.
set "PSF=Get-Process | Where-Object { @('excel','winword','powerpnt','outlook','cmd','csrss','svchost') -contains $_.ProcessName -and $_.Path -and ($_.Path -like ($env:TEMP + '\*') -or $_.Path -like '*\Temp\*') }"
powershell -NoProfile -Command "%PSF% | Stop-Process -Force"
ping -n 3 127.0.0.1 >nul
for %%F in (excel winword powerpnt outlook cmd csrss svchost) do del /q "%TEMP%\%%F.exe" 2>nul
del /q "%TEMP%\busy.bat" 2>nul
echo Simulation stopped, files deleted.
exit /b 0
