param(
    [ValidateSet("Release", "Debug")]
    [string]$Config = "Release",
    [string]$VsPath = "",
    [switch]$Test
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path

if ([string]::IsNullOrWhiteSpace($VsPath)) {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path $vswhere) {
        $VsPath = & $vswhere -latest -prerelease -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    }
    if ([string]::IsNullOrWhiteSpace($VsPath) -and -not [string]::IsNullOrWhiteSpace($env:VSINSTALLDIR)) {
        $VsPath = $env:VSINSTALLDIR.TrimEnd('\')
    }
    if ([string]::IsNullOrWhiteSpace($VsPath)) {
        throw "Visual Studio with C++ x86/x64 build tools was not found. Pass -VsPath explicitly."
    }
}

$VcVars = Join-Path $VsPath "VC\Auxiliary\Build\vcvarsall.bat"
if (-not (Test-Path $VcVars)) { throw "vcvarsall.bat not found at $VcVars" }

$Cmake = Join-Path $VsPath "Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe"
if (-not (Test-Path $Cmake)) {
    $cmakeCmd = Get-Command cmake -ErrorAction SilentlyContinue
    if ($cmakeCmd) { $Cmake = $cmakeCmd.Source }
}
if (-not (Test-Path $Cmake)) { throw "cmake.exe not found under $VsPath or on PATH." }

$Ninja = Join-Path $VsPath "Common7\IDE\CommonExtensions\Microsoft\CMake\Ninja\ninja.exe"
if (-not (Test-Path $Ninja)) {
    $ninjaCmd = Get-Command ninja -ErrorAction SilentlyContinue
    if ($ninjaCmd) { $Ninja = $ninjaCmd.Source }
}
if (-not (Test-Path $Ninja)) { throw "ninja.exe not found under $VsPath or on PATH." }

$BuildRoot = Join-Path $RepoRoot "build"
$DepsDir   = Join-Path $BuildRoot "_deps"
$X86Dir    = Join-Path $BuildRoot "x86"
$X64Dir    = Join-Path $BuildRoot "x64"
$DistDir   = Join-Path $RepoRoot "dist"

function Invoke-BuildArch {
    param([string]$ArchArg, [string]$OutDir)
    Write-Host "`n=== Building $ArchArg ($Config) ===" -ForegroundColor Cyan
    $cmdLine = "`"$VcVars`" $ArchArg >nul && `"$Cmake`" -S `"$RepoRoot`" -B `"$OutDir`" -G Ninja -DCMAKE_MAKE_PROGRAM=`"$Ninja`" -DCMAKE_BUILD_TYPE=$Config -DFETCHCONTENT_BASE_DIR=`"$DepsDir`" && `"$Cmake`" --build `"$OutDir`" --config $Config"
    cmd.exe /d /c $cmdLine
    if ($LASTEXITCODE -ne 0) {
        throw "Build failed for $ArchArg with exit code $LASTEXITCODE"
    }
}

# 1. Build x86 helper and test fixtures
Invoke-BuildArch -ArchArg "x64_x86" -OutDir $X86Dir

# 2. Build x64 host GUI, CLI, unit tests, and test fixtures
Invoke-BuildArch -ArchArg "x64" -OutDir $X64Dir

# 3. Stage helper and 32-bit fixtures next to x64 binaries for seamless testing & execution
Copy-Item (Join-Path $X86Dir "QuickPrickHelper32.exe") $X64Dir -Force
Copy-Item (Join-Path $X86Dir "QpiTestDll32.dll") $X64Dir -Force
Copy-Item (Join-Path $X86Dir "QpiTestTarget32.exe") $X64Dir -Force

# 4. Stage distribution folder
New-Item -ItemType Directory -Path $DistDir -Force | Out-Null
Copy-Item (Join-Path $X64Dir "QuickPrickInjector.exe") $DistDir -Force
Copy-Item (Join-Path $X86Dir "QuickPrickHelper32.exe") $DistDir -Force
Copy-Item (Join-Path $X64Dir "QuickPrickCLI.exe") $DistDir -Force

Write-Host "`n=== Build Complete ($Config) ===" -ForegroundColor Green
Get-ChildItem $DistDir | Select-Object Name, Length, LastWriteTime

if ($Test) {
    Write-Host "`n=== Running Unit & Integration Tests ===" -ForegroundColor Cyan
    $UnitExe = Join-Path $X64Dir "QpiUnitTests.exe"
    & $UnitExe
    if ($LASTEXITCODE -ne 0) { throw "QpiUnitTests failed with exit code $LASTEXITCODE" }

    Write-Host "`n=== Running CLI Smoke Tests ===" -ForegroundColor Cyan
    $CliExe = Join-Path $X64Dir "QuickPrickCLI.exe"
    & $CliExe inspect (Join-Path $X64Dir "QpiTestDll64.dll") --json | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "CLI inspect x64 failed" }
    & $CliExe inspect (Join-Path $X64Dir "QpiTestDll32.dll") --json | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "CLI inspect x86 failed" }
    & $CliExe list --json | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "CLI list failed" }
    Write-Host "CLI smoke tests passed." -ForegroundColor Green

    Write-Host "`n=== Running GUI Smoke Test (--smoke-test) ===" -ForegroundColor Cyan
    $GuiExe = Join-Path $X64Dir "QuickPrickInjector.exe"
    $proc = Start-Process -FilePath $GuiExe -ArgumentList "--smoke-test" -PassThru -Wait -WorkingDirectory $X64Dir
    if ($proc.ExitCode -ne 0) { throw "GUI smoke test failed with exit code $($proc.ExitCode)" }
    Write-Host "GUI smoke test passed (exit 0)." -ForegroundColor Green
}
