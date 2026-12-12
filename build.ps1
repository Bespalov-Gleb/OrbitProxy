$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$package = 'sing-box-1.14.9-windows-amd64'
$archiveHash = '51fe912f6b357aca1863a747e9e521603c922fdc1557eecbef5f1271186c76f1'
if (!(Test-Path "vendor/$package/sing-box.exe")) {
    $zip = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString() + '.zip')
    try {
        Invoke-WebRequest "https://github.com/SagerNet/sing-box/releases/download/v1.14.9/$package.zip" -OutFile $zip
        if ((Get-FileHash -LiteralPath $zip).Hash -ne $archiveHash) { throw 'Unexpected release checksum' }
        Expand-Archive -LiteralPath $zip -DestinationPath vendor -Force
    } finally { if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip } }
}
$hashes = @{
    'sing-box.exe' = '3B05BED4DCBFCAF2CEA3DE786486D8BCC0354582B104A31DB67C3A7C27FF9B2C'
    'libcronet.dll' = '605AF9EFEB8DAEAB3926F6C3F34E0F075EDF31645E2952BE2E2A5DCA13A97FC2'
}
foreach ($file in $hashes.Keys) {
    if ((Get-FileHash -LiteralPath "vendor/$package/$file").Hash -ne $hashes[$file]) { throw "Unexpected checksum for $file" }
}
dotnet publish OrbitProxy.csproj -c Release -o dist
exit $LASTEXITCODE
