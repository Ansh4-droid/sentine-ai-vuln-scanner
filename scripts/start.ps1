$ErrorActionPreference = "Stop"
$repositoryRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repositoryRoot

try {
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
        throw "Docker was not found. Install Docker Desktop and try again."
    }

    if (-not (Test-Path ".env")) {
        Copy-Item ".env.example" ".env"
    }

    $envContent = Get-Content ".env" -Raw
    if ($envContent -notmatch "(?m)^SECRET_KEY=.+$") {
        $randomBytes = New-Object byte[] 48
        $randomGenerator = [Security.Cryptography.RandomNumberGenerator]::Create()
        try {
            $randomGenerator.GetBytes($randomBytes)
        }
        finally {
            $randomGenerator.Dispose()
        }
        $secret = [Convert]::ToBase64String($randomBytes).TrimEnd("=").Replace("+", "-").Replace("/", "_")
        $envContent = [regex]::Replace($envContent, "(?m)^SECRET_KEY=.*$", "SECRET_KEY=$secret")
        $utf8WithoutBom = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText((Join-Path $repositoryRoot ".env"), $envContent, $utf8WithoutBom)
    }

    & docker compose up --build
    if ($LASTEXITCODE -ne 0) {
        throw "Docker Compose failed with exit code $LASTEXITCODE."
    }
}
finally {
    Pop-Location
}
