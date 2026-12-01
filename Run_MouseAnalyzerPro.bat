@echo off
setlocal
cd /d "%~dp0"

if not exist "MouseAnalyzerPro.cs" goto ERR_NO_CS

set "CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
set "PLAT=x64"
if exist "%CSC%" goto DO_BUILD

set "CSC=%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe"
set "PLAT=anycpu"
if exist "%CSC%" goto DO_BUILD
goto ERR_NO_CSC

:DO_BUILD
echo ============================================================
echo   Building MouseAnalyzerPro v6.1 ... Please wait 1-2 sec
echo ============================================================
if exist "MouseAnalyzerPro.exe" del /f /q "MouseAnalyzerPro.exe"
"%CSC%" /nologo /target:winexe /optimize+ /platform:%PLAT% /r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll /out:"MouseAnalyzerPro.exe" "MouseAnalyzerPro.cs"
if errorlevel 1 goto ERR_BUILD
if not exist "MouseAnalyzerPro.exe" goto ERR_NO_EXE
echo.
echo [OK] MouseAnalyzerPro.exe v6.1 created!

:RUN_EXE
echo Launching MouseAnalyzerPro.exe ...
start "" "%~dp0MouseAnalyzerPro.exe"
exit /b 0

:ERR_NO_CS
echo [ERROR] MouseAnalyzerPro.cs not found in current folder.
echo Please EXTRACT the ZIP archive first, then run this bat file.
pause
exit /b 1

:ERR_NO_CSC
echo [ERROR] .NET Framework 4.x csc.exe was not found on this PC.
pause
exit /b 1

:ERR_BUILD
echo.
echo [ERROR] Build failed. Close any running MouseAnalyzerPro.exe and retry.
pause
exit /b 1

:ERR_NO_EXE
echo.
echo [ERROR] Build finished but MouseAnalyzerPro.exe is missing.
echo Windows Defender or Antivirus may have blocked it.
pause
exit /b 1
