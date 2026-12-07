@echo off
rem Builds CuaLink with the MSBuild 4.8 bundled with Windows.
rem Usage: build.cmd [Release^|Debug] [extra MSBuild arguments]
setlocal
set "ROOT=%~dp0"
set "CONFIG=%~1"
if "%CONFIG%"=="" (set "CONFIG=Release") else shift

set "MSBUILD=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe"
if not exist "%MSBUILD%" set "MSBUILD=%WINDIR%\Microsoft.NET\Framework\v4.0.30319\MSBuild.exe"
if not exist "%MSBUILD%" (
  echo MSBuild 4.x not found. .NET Framework 4.8 is required.
  exit /b 1
)

powershell -NoProfile -ExecutionPolicy Bypass -File "%ROOT%tools\restore-tools.ps1"
if errorlevel 1 exit /b 1

"%MSBUILD%" "%ROOT%src\CuaLink.sln" /nologo /m /v:minimal /p:Configuration=%CONFIG% %1 %2 %3 %4 %5 %6 %7 %8 %9
exit /b %ERRORLEVEL%
