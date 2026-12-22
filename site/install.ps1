# Written by Thomas Conway
#
# Installs Cavalry on Windows, in PowerShell:
#
#     irm https://cavalry.run/install.ps1 | iex
#
# It downloads the newest release from GitHub, compares it with the published
# checksum, puts one file into your user folder, and adds that folder to your PATH.
# $env:CAVALRY_BIN names another folder, $env:CAVALRY_VERSION another release.
& {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

    $releases = 'https://github.com/ThomasConway01/cavalry/releases'
    $file = 'cavalry-windows-x86_64.zip'
    $bin = if ($env:CAVALRY_BIN) { $env:CAVALRY_BIN } else { Join-Path $env:LOCALAPPDATA 'Programs\Cavalry' }
    $from = if ($env:CAVALRY_VERSION) { "$releases/download/$env:CAVALRY_VERSION" } else { "$releases/latest/download" }

    $folder = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid())
    New-Item -ItemType Directory $folder | Out-Null
    try {
        Invoke-WebRequest "$from/$file" -OutFile "$folder/$file" -UseBasicParsing
        Invoke-WebRequest "$from/SHA256SUMS" -OutFile "$folder/SHA256SUMS" -UseBasicParsing
        $line = Get-Content "$folder/SHA256SUMS" | Where-Object { $_.EndsWith(" $file") }
        $actual = (Get-FileHash "$folder/$file" -Algorithm SHA256).Hash
        if (-not $line -or $line.Split(' ')[0] -ne $actual) {
            throw 'The download does not match its checksum, nothing was installed'
        }
        Expand-Archive "$folder/$file" $folder
        New-Item -ItemType Directory $bin -Force | Out-Null
        Copy-Item "$folder/cavalry.exe" $bin -Force
    } finally {
        Remove-Item $folder -Recurse -Force
    }

    $path = [Environment]::GetEnvironmentVariable('Path', 'User')
    if (($path -split ';') -notcontains $bin) {
        [Environment]::SetEnvironmentVariable('Path', "$path;$bin".TrimStart(';'), 'User')
        $env:Path = "$env:Path;$bin"
    }
    Write-Host "Installed $(& (Join-Path $bin 'cavalry.exe') --version) in $bin"
    Write-Host 'Try it: cavalry simulate'
}
