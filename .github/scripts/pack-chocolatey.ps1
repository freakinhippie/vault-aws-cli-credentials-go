param (
    [Parameter(Mandatory)]
    [string] $Version
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
if ($Version -cnotmatch '\A[0-9]+\.[0-9]+\.[0-9]+\z') {
    throw 'Version must match X.Y.Z'
}

$packageId = 'vaultcreds'
$assetName = "vaultcreds_${Version}_windows_x86_64.zip"
$projectUrl = "$env:GITHUB_SERVER_URL/$env:GITHUB_REPOSITORY"
$releaseNotesUrl = "$projectUrl/releases/tag/v$Version"
$archiveUrl = "$projectUrl/releases/download/v$Version/$assetName"
$assetDir = Join-Path $env:RUNNER_TEMP 'vaultcreds-release'
$archive = Join-Path $assetDir $assetName
$checksumsPath = Join-Path $assetDir 'checksums.txt'
$checksumPattern = '^([a-fA-F0-9]{64})\s+\*?' + [Regex]::Escape($assetName) + '$'
$lines = @(Get-Content -LiteralPath $checksumsPath | Where-Object { $_ -cmatch $checksumPattern })
if ($lines.Count -ne 1) {
    throw "Expected one checksum entry for $assetName"
}
$checksum = ($lines[0] -split '\s+')[0]
if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ine $checksum) {
    throw "Checksum mismatch for $assetName"
}

function New-VaultcredsPackage {
    param (
        [string] $Root,
        [string] $ZipUrl
    )

    $toolsDir = Join-Path $Root 'tools'
    $outDir = Join-Path $Root 'out'
    New-Item -ItemType Directory -Path $toolsDir, $outDir -Force | Out-Null

    $nuspec = Join-Path $Root "$packageId.nuspec"
    @"
<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2015/06/nuspec.xsd">
  <metadata>
    <id>$packageId</id>
    <version>$Version</version>
    <title>Vault AWS CLI/SDK Credentials Helper</title>
    <authors>Vault AWS Credentials Helper Maintainers</authors>
    <projectUrl>$projectUrl</projectUrl>
    <licenseUrl>$projectUrl/blob/main/LICENSE</licenseUrl>
    <requireLicenseAcceptance>false</requireLicenseAcceptance>
    <projectSourceUrl>$projectUrl</projectSourceUrl>
    <docsUrl>$projectUrl#readme</docsUrl>
    <bugTrackerUrl>$projectUrl/issues</bugTrackerUrl>
    <tags>vault aws credentials</tags>
    <summary>Vault AWS CLI/SDK external credential process helper</summary>
    <description>Fetches short-lived AWS credentials from Vault/OpenBao for use with AWS CLI/SDK credential_process.</description>
    <releaseNotes>$releaseNotesUrl</releaseNotes>
  </metadata>
  <files>
    <file src="tools\chocolateyinstall.ps1" target="tools" />
  </files>
</package>
"@ | Out-File -LiteralPath $nuspec -Encoding utf8

    $escapedZipUrl = $ZipUrl.Replace("'", "''")
    @"
`$ErrorActionPreference = 'Stop'
`$packageArgs = @{
  packageName    = '$packageId'
  unzipLocation  = `$PSScriptRoot
  url64bit       = '$escapedZipUrl'
  checksum64     = '$checksum'
  checksumType64 = 'sha256'
}
Install-ChocolateyZipPackage @packageArgs
"@ | Out-File -LiteralPath (Join-Path $toolsDir 'chocolateyinstall.ps1') -Encoding utf8

    choco pack $nuspec --outputdirectory $outDir | Out-Host
    $package = Join-Path $outDir "$packageId.$Version.nupkg"
    if (-not (Test-Path -LiteralPath $package -PathType Leaf)) {
        throw 'Unable to find generated Chocolatey package'
    }
    return $package
}

$package = New-VaultcredsPackage -Root (Join-Path $env:RUNNER_TEMP 'vaultcreds-package') -ZipUrl $archiveUrl
# The smoke-test variant runs the same installer against the verified local ZIP.
# The distributable package above retains its release URL.
$localUrl = [uri]::new($archive).AbsoluteUri
$testPackage = New-VaultcredsPackage -Root (Join-Path $env:RUNNER_TEMP 'vaultcreds-smoke') -ZipUrl $localUrl
choco install $packageId --version $Version --source (Split-Path -Parent $testPackage) --yes --force --no-progress
$installedBinary = Join-Path $env:ChocolateyInstall 'lib\vaultcreds\tools\vaultcreds.exe'
if ((& $installedBinary --version) -cne $Version) {
    throw 'Installed vaultcreds version does not match the release'
}

"nupkg=$package" | Out-File -FilePath $env:GITHUB_OUTPUT -Encoding utf8 -Append
