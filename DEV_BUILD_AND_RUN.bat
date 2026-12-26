@echo off
title Vector Offensive Suite — Build Script
color 0A
echo.
echo  ============================================
echo   Vector Offensive Suite v1.0.0
echo   OBSIDIAN-V  ^|  Obsidian Labs
echo   by p4inz  ^|  discord.gg/obsidianlabs
echo  ============================================
echo.
echo [1/3] Installing Python engine dependencies...
pip install -r engine\requirements.txt --quiet
if errorlevel 1 ( echo  ERROR: pip install failed. Is Python in PATH? & pause & exit /b 1 )
echo  Done.
echo.
echo [2/3] Building Vector...
cd Vector
dotnet build -c Debug --nologo -v quiet
if errorlevel 1 ( echo  ERROR: Build failed. Check errors above. & pause & exit /b 1 )
cd ..
echo  Done.
echo.
echo [3/3] Copying engine to output...
set OUTDIR=Vector\bin\Debug\net8.0-windows10.0.17763.0
if not exist "%OUTDIR%\engine" mkdir "%OUTDIR%\engine"
xcopy /E /Y /Q engine "%OUTDIR%\engine\"
echo  Done.
echo.
echo  ============================================
echo   Build complete.
echo   Run: %OUTDIR%\Vector.exe  (as Administrator)
echo  ============================================
echo.
pause
