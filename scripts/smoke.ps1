# HTTP smoke test for the Go authority (Windows PowerShell 5.1+).
# Usage (from the authority-go directory):
#   powershell -ExecutionPolicy Bypass -File scripts/smoke.ps1

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$tmp = Join-Path $env:TEMP 'idmesh-authority-go-smoke'
New-Item -ItemType Directory -Force $tmp | Out-Null

Push-Location $root
try {
    go build -o "$tmp/idmeshd.exe" ./cmd/idmeshd
    if ($LASTEXITCODE -ne 0) { throw 'build failed' }

    $env:IDMESH_NODE_ID = 'idm:s1.corp'
    $env:IDMESH_LISTEN = '127.0.0.1:18082'
    $env:IDMESH_ADMIN_TOKEN = 'smoke-admin'
    $env:IDMESH_DATA_DIR = $tmp

    $proc = Start-Process -FilePath "$tmp/idmeshd.exe" `
        -ArgumentList '--config', "$tmp/missing.toml" `
        -NoNewWindow -RedirectStandardOutput "$tmp/out.log" `
        -RedirectStandardError "$tmp/err.log" -PassThru
    Start-Sleep -Seconds 2
    try {
        $health = curl.exe -s http://127.0.0.1:18082/healthz
        if ($health -ne 'ok') { throw "healthz returned '$health'" }

        $discovery = curl.exe -s http://127.0.0.1:18082/.well-known/identity-node.json
        if ($discovery -notmatch 'idm:s1.corp') { throw 'discovery lacks node id' }

        $jwks = curl.exe -s http://127.0.0.1:18082/oauth/jwks.json
        if ($jwks -notmatch 'Ed25519') { throw 'jwks lacks a key' }

        $federationStatus = curl.exe -s -o NUL -w '%{http_code}' http://127.0.0.1:18082/federation/v1/events
        if ($federationStatus -ne '401') { throw "federation without token returned $federationStatus" }

        $userBody = '{\"username\":\"alice\",\"password\":\"secret12345\",\"display_name\":\"Alice\"}'
        $user = curl.exe -s -X POST -H 'X-Admin-Token: smoke-admin' -H 'Content-Type: application/json' `
            -d $userBody `
            http://127.0.0.1:18082/admin/v1/users
        if ($user -notmatch 'alice@') { throw "user creation failed: $user" }

        $clientBody = '{\"client_id\":\"shop\",\"name\":\"Shop\",\"redirect_uris\":[\"http://shop.local/cb\"]}'
        $client = curl.exe -s -X POST -H 'X-Admin-Token: smoke-admin' -H 'Content-Type: application/json' `
            -d $clientBody `
            http://127.0.0.1:18082/admin/v1/clients
        if ($client -notmatch 'client_secret') { throw "client creation failed: $client" }

        $authorizeStatus = curl.exe -s -o NUL -w '%{http_code}' `
            'http://127.0.0.1:18082/oauth/authorize?client_id=shop&redirect_uri=http%3A%2F%2Fshop.local%2Fcb&response_type=code&state=x&code_challenge=abc&code_challenge_method=S256'
        if ($authorizeStatus -ne '200') { throw "authorize page returned $authorizeStatus" }

        Write-Output 'SMOKE OK'
    } finally {
        Stop-Process -Id $proc.Id -Force
    }
} finally {
    Pop-Location
}
