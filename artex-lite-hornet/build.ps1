# Builds a static, reproducible artex-lite-hornet binary into .\dist.
# Usage: .\build.ps1 [-GOOS windows] [-GOARCH amd64]
param(
    [string]$GOOS = $(go env GOOS),
    [string]$GOARCH = $(go env GOARCH)
)
$ErrorActionPreference = 'Stop'

$version = (git describe --tags --always --dirty 2>$null)
if (-not $version) { $version = 'dev' }

$env:CGO_ENABLED = '0'
$env:GOOS = $GOOS
$env:GOARCH = $GOARCH
$env:GOFLAGS = '-mod=readonly'

$ext = if ($GOOS -eq 'windows') { '.exe' } else { '' }
New-Item -ItemType Directory -Force -Path dist | Out-Null
$out = "dist/artex-lite-hornet$ext"

go build -trimpath -buildvcs=false `
    -ldflags "-s -w -buildid= -X github.com/juhanimerilehto/artex-lite-hornet/internal/version.Version=$version" `
    -o $out ./cmd/artex-lite-hornet

$size = (Get-Item $out).Length / 1MB
Write-Host ("built {0} ({1:N1} MB, {2}/{3}, {4})" -f $out, $size, $GOOS, $GOARCH, $version)
