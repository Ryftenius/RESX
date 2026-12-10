<#
Builds the public test samples from source with the x64 MSVC tools.

    powershell -NoProfile -ExecutionPolicy Bypass -File resx\tests\data\build.ps1

Outputs go to target\test-samples unless -OutDir is given. Up-to-date samples are
skipped. The flags below reproduce the code the README examples were captured from.
#>
param([string]$OutDir)

$ErrorActionPreference = "Stop"
$data = $PSScriptRoot
if (-not $OutDir) {
    $OutDir = Join-Path (Resolve-Path (Join-Path $data "..\..\..")) "target\test-samples"
}
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$OutDir = (Resolve-Path $OutDir).Path

$samples = @(
    @{ Name = "manual_resolver"; Source = "manual_resolver.c"; Flags = "/Od /MD" },
    @{ Name = "hash_resolver"; Source = "hash_resolver.c"; Flags = "/O2 /MT /GS-" },
    @{ Name = "anti_tamper"; Source = "anti_tamper.c"; Flags = "/W4 /WX /O2 /GS /guard:cf" },
    @{ Name = "overlap_probe"; Source = "overlap_probe.asm" }
)

function Get-SampleCommand($sample) {
    $source = Join-Path $data $sample.Source
    $exe = Join-Path $OutDir "$($sample.Name).exe"
    $obj = Join-Path $OutDir "$($sample.Name).obj"
    if ($sample.Source.EndsWith(".asm")) {
        "ml64 /nologo /c /Fo`"$obj`" `"$source`" && " +
        "link /nologo /MACHINE:X64 /SUBSYSTEM:CONSOLE /ENTRY:main /NODEFAULTLIB /DEBUG:NONE " +
        "/INCREMENTAL:NO /OPT:NOREF /EXPORT:OverlapProbe /EXPORT:HiddenTarget /OUT:`"$exe`" `"$obj`""
    } else {
        "cl /nologo $($sample.Flags) /Fo`"$obj`" `"$source`" /Fe`"$exe`" /link /DEBUG:NONE"
    }
}

function Find-VsDevCmd {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path $vswhere) {
        $root = & $vswhere -latest -prerelease -products * `
            -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
        if ($root) {
            $candidate = Join-Path $root "Common7\Tools\VsDevCmd.bat"
            if (Test-Path $candidate) { return $candidate }
        }
    }
    throw "The x64 MSVC tools were not found. Install Visual Studio with the C++ workload, or run from a Developer PowerShell."
}

# Test binaries can start in parallel; one builder at a time keeps outputs whole.
$mutex = [System.Threading.Mutex]::new($false, "Local\resx-test-samples")
[void]$mutex.WaitOne()
try {
    $stale = $samples | Where-Object {
        $exe = Join-Path $OutDir "$($_.Name).exe"
        -not (Test-Path $exe) -or
            (Get-Item $exe).LastWriteTimeUtc -lt (Get-Item (Join-Path $data $_.Source)).LastWriteTimeUtc -or
            (Get-Item $exe).LastWriteTimeUtc -lt (Get-Item $PSCommandPath).LastWriteTimeUtc
    }
    if (-not $stale) { return }

    # A batch file keeps the developer environment and the compiler in one cmd.exe
    # session without nested quoting.
    $batch = @("@echo off")
    # cl.exe alone is not enough: a developer environment also sets the SDK paths.
    if (-not (Get-Command cl.exe -ErrorAction SilentlyContinue) -or $env:INCLUDE -notlike "*Windows Kits*") {
        $batch += "call `"$(Find-VsDevCmd)`" -arch=amd64 -host_arch=amd64 >nul || exit /b 1"
    }
    $batch += $stale | ForEach-Object { "$(Get-SampleCommand $_) || exit /b 1" }
    $batchPath = Join-Path $OutDir "build-samples.cmd"
    Set-Content -LiteralPath $batchPath -Value $batch -Encoding ASCII
    & cmd.exe /d /c $batchPath
    if ($LASTEXITCODE -ne 0) { throw "Sample build failed with exit code $LASTEXITCODE." }
    $stale | ForEach-Object { Write-Host "  $(Join-Path $OutDir "$($_.Name).exe")" }
} finally {
    $mutex.ReleaseMutex()
    $mutex.Dispose()
}
