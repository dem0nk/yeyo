# Installs, updates or removes yeyo on Windows.
#
#   irm https://raw.githubusercontent.com/dem0nk/yeyo/master/install.ps1 | iex
#
# Running it again updates yeyo to the latest release.
#
# Environment variables:
#   YEYO_INSTALL_DIR  where yeyo.exe goes (default: %LOCALAPPDATA%\Programs\yeyo)
#   YEYO_VERSION      a release tag such as v0.1.1 (default: the latest release)
#   YEYO_UNINSTALL=1  remove yeyo from YEYO_INSTALL_DIR instead
#
# Errors are thrown rather than exiting, so a failure never closes the
# PowerShell window the script was piped into.

function Install-Yeyo {
    $ErrorActionPreference = 'Stop'
    # Invoke-WebRequest's progress bar slows downloads a lot on Windows PowerShell 5.1.
    $ProgressPreference = 'SilentlyContinue'
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    $repo = 'dem0nk/yeyo'

    function Say([string] $message) {
        Write-Host "yeyo-install: $message"
    }

    function Fail([string] $message) {
        throw "yeyo-install: error: $message"
    }

    # OSArchitecture reports the real CPU even when PowerShell runs under x64 emulation on ARM.
    $arch = $null
    try {
        $arch = [string][System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture
    } catch {
        $arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
    }
    $cpu = switch ($arch) {
        { $_ -in 'X64', 'AMD64' } { 'amd64' }
        { $_ -in 'Arm64', 'ARM64' } { 'arm64' }
        default { Fail "unsupported CPU: $arch (yeyo is built for x86-64 and ARM64)" }
    }

    $dir = if ($env:YEYO_INSTALL_DIR) { $env:YEYO_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'Programs\yeyo' }
    $target = Join-Path $dir 'yeyo.exe'
    $system = Join-Path $env:SystemRoot 'System32'
    $npcap = (Test-Path (Join-Path $system 'Npcap\wpcap.dll')) -or (Test-Path (Join-Path $system 'wpcap.dll'))

    function Get-UserPath {
        $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
        @(if ($userPath) { $userPath -split ';' | Where-Object { $_ } })
    }

    function Test-SameFolder([string] $a, [string] $b) {
        $a.TrimEnd('\') -ieq $b.TrimEnd('\')
    }

    switch ($env:YEYO_UNINSTALL) {
        { $_ -in $null, '', '0' } { }
        '1' {
            if (-not (Test-Path $target)) {
                Say "yeyo is not installed in $dir; nothing to remove"
                return
            }
            try {
                Remove-Item -Force $target
            } catch {
                Fail "could not remove $target; close any running yeyo and try again ($($_.Exception.Message))"
            }
            Say "removed $target"
            # Only an empty folder is removed, so a custom YEYO_INSTALL_DIR keeps its other files.
            if (-not (Get-ChildItem -Force $dir)) {
                Remove-Item -Force $dir
                $kept = @(Get-UserPath | Where-Object { -not (Test-SameFolder $_ $dir) })
                if ($kept.Count -ne (Get-UserPath).Count) {
                    [Environment]::SetEnvironmentVariable('Path', ($kept -join ';'), 'User')
                    Say "removed $dir from your user Path"
                }
            }
            return
        }
        default { Fail "YEYO_UNINSTALL must be 1 to remove yeyo, not '$env:YEYO_UNINSTALL'" }
    }

    $name = "yeyo-windows-$cpu"
    $archive = "$name.zip"
    $version = $env:YEYO_VERSION

    if (-not $version) {
        $base = "https://github.com/$repo/releases/latest/download"
    } elseif ($version -like 'v*') {
        $base = "https://github.com/$repo/releases/download/$version"
    } else {
        Fail "YEYO_VERSION must be a release tag such as v0.1.1, not '$version'"
    }

    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("yeyo-install-" + [Guid]::NewGuid())
    New-Item -ItemType Directory -Path $tmp | Out-Null
    try {
        $label = if ($version) { $version } else { 'latest' }
        Say "downloading $archive ($label)"
        $zip = Join-Path $tmp $archive
        $sums = Join-Path $tmp 'SHA256SUMS'
        try {
            Invoke-WebRequest -UseBasicParsing -Uri "$base/$archive" -OutFile $zip
            Invoke-WebRequest -UseBasicParsing -Uri "$base/SHA256SUMS" -OutFile $sums
        } catch {
            Fail "could not download from ${base}: $($_.Exception.Message)"
        }

        $expected = $null
        foreach ($line in Get-Content $sums) {
            $fields = $line -split '\s+'
            if ($fields.Count -ge 2 -and $fields[1] -eq $archive) {
                $expected = $fields[0]
            }
        }
        if (-not $expected) {
            Fail "SHA256SUMS has no entry for $archive"
        }
        $actual = (Get-FileHash -Algorithm SHA256 $zip).Hash
        if ($actual -ne $expected) {
            Fail "checksum mismatch for $archive (expected $expected, got $actual)"
        }
        Say 'checksum verified'

        Expand-Archive -Path $zip -DestinationPath $tmp -Force
        $exe = Join-Path $tmp "$name\yeyo.exe"
        if (-not (Test-Path $exe)) {
            Fail "$archive does not contain $name\yeyo.exe"
        }

        $old = $null
        if (Test-Path $target) {
            if ((Get-FileHash $exe).Hash -eq (Get-FileHash $target).Hash) {
                $installed = if ($npcap) { & $target -V } else { 'yeyo' }
                Say "$installed is already installed at $target"
                return
            }
            # yeyo.exe can only report its version once Npcap is installed.
            $old = if ($npcap) { & $target -V } else { 'the previous yeyo' }
        }

        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        try {
            Copy-Item -Path $exe -Destination $target -Force
        } catch {
            Fail "could not write $target; close any running yeyo and try again ($($_.Exception.Message))"
        }
    } finally {
        Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
    }

    $entries = Get-UserPath
    $onPath = $entries | Where-Object { Test-SameFolder $_ $dir }
    if (-not $onPath) {
        [Environment]::SetEnvironmentVariable('Path', (($entries + $dir) -join ';'), 'User')
        $env:Path = "$env:Path;$dir"
        Say "added $dir to your user Path; open a new terminal to use 'yeyo' there"
    }

    # yeyo.exe loads Npcap's wpcap.dll at start, so it can only report its version once Npcap is installed.
    $new = if ($npcap) { & $target -V } else { 'yeyo' }
    if ($old) {
        Say "updated $old -> $new at $target"
    } else {
        Say "installed $new to $target"
    }
    if (-not $npcap) {
        Say 'Npcap is not installed, so yeyo cannot start yet.'
        Say "Install it from https://npcap.com/#download with 'WinPcap API-compatible Mode' ticked."
    }
    Say "then run: yeyo -D"
}

Install-Yeyo
