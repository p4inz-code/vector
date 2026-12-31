@echo off
title Vector OSINT — Build Script
echo.
echo  ============================================
echo   Vector OSINT v2.0.0
echo   P4inz Interactive Labs ^| Atharva Patil (p4inz)
echo   GNU GPLv3 Local-First Workbench
echo  ============================================
echo.
echo [1/3] Installing Python engine dependencies...
pip install -r engine\requirements.txt --quiet
if errorlevel 1 ( echo  ERROR: pip install failed. Is Python in PATH? & pause & exit /b 1 )
echo  Done.
echo.
echo [2/3] Building Vector...
cd Vector
dotnet build -c Release --nologo -v quiet
if errorlevel 1 ( echo  ERROR: Build failed. Check errors above. & pause & exit /b 1 )
cd ..
echo  Done.
echo.
echo [3/3] Staging engine beside binary...
set OUTDIR=Vector\bin\Release\net8.0-windows10.0.17763.0
if not exist "%OUTDIR%\engine" mkdir "%OUTDIR%\engine"
xcopy /E /Y /Q engine "%OUTDIR%\engine\" >nul
echo  Done.
echo.
echo  ============================================
echo   Build complete.
echo   Launch: %OUTDIR%\Vector.exe
echo  ============================================
echo.
pause
