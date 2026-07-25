param(
    [switch]$Institutional
)

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot\..

function Invoke-Pip {
    param(
        [Parameter(ValueFromRemainingArguments = $true)]
        [string[]]$PipArgs
    )

    $savedNativePref = $null
    if (Get-Variable -Name PSNativeCommandUseErrorActionPreference -Scope Global -ErrorAction SilentlyContinue) {
        $savedNativePref = $PSNativeCommandUseErrorActionPreference
        $PSNativeCommandUseErrorActionPreference = $false
    }

    $savedErrorPref = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & python -m pip @PipArgs 2>&1 | ForEach-Object {
            if ($_ -is [System.Management.Automation.ErrorRecord]) {
                Write-Host $_.ToString()
            } else {
                Write-Host $_
            }
        }
        if ($LASTEXITCODE -ne 0) {
            throw "python -m pip failed with exit code $LASTEXITCODE"
        }
    }
    finally {
        $ErrorActionPreference = $savedErrorPref
        if ($null -ne $savedNativePref) {
            $PSNativeCommandUseErrorActionPreference = $savedNativePref
        }
    }
}

# Local CI gates (no live AKTA/PF/PCS/S3 Object Lock/remote ledger required).
# Institutional: .\scripts\ci.ps1 -Institutional  (requires SCOPE_LEDGER_DATABASE_URL)

Invoke-Pip install --upgrade pip setuptools wheel
Invoke-Pip install --editable "./scientific-authorization-contracts"
if ($Institutional) {
    $env:SCOPE_CI_PROFILE = "institutional"
    Invoke-Pip install --editable ".[dev,postgres]"
} else {
    Invoke-Pip install --editable ".[dev]"
}
# Fail closed if a stale contracts wheel lacks AS-01..AS-04 APIs.
python scripts/check_contracts_as_coherence.py
if ($LASTEXITCODE -ne 0) { throw "contracts AS coherence failed" }
ruff check scope tests evals adapters
mypy scope
pytest -m "not live_contract and not live_postgres"
python scripts/check_authorization_schema_drift.py
python scripts/check_no_duplicate_envelope_algebra.py
python scripts/check_clean_venv_imports.py
python evals/run_review_cases.py --extended
python scripts/verify_pilot_fixtures.py
# Institutional offline gates (AS-01..AS-08 + full-stack fixture; no Postgres).
python scripts/run_institutional_offline_gates.py

if ($Institutional) {
    if (-not $env:SCOPE_REQUIRE_LIVE_POSTGRES) {
        $env:SCOPE_REQUIRE_LIVE_POSTGRES = "true"
    }
    $dsn = $env:SCOPE_LEDGER_DATABASE_URL
    if (-not $dsn) { $dsn = $env:SCOPE_POSTGRES_URL }
    if (-not $dsn) {
        throw "Institutional CI requires SCOPE_LEDGER_DATABASE_URL or SCOPE_POSTGRES_URL"
    }
    $env:SCOPE_LEDGER_DATABASE_URL = $dsn
    if (-not $env:SCOPE_LEDGER_BACKEND) { $env:SCOPE_LEDGER_BACKEND = "postgres" }
    pytest -m live_postgres -v
    if ($env:SCOPE_REQUIRE_LIVE_CONTRACTS -in @("true", "1", "institutional")) {
        foreach ($var in @("PF_CORE_REPO_PATH", "PCS_CORE_REPO_PATH", "AKTA_REPO_PATH")) {
            $val = [Environment]::GetEnvironmentVariable($var)
            if (-not $val -or -not (Test-Path $val)) {
                throw "SCOPE_REQUIRE_LIVE_CONTRACTS requires $var to point at a sibling repository"
            }
        }
        pytest tests/test_live_contracts.py -m live_contract -v
    } elseif ($env:PF_CORE_REPO_PATH -or $env:PCS_CORE_REPO_PATH -or $env:AKTA_REPO_PATH) {
        Write-Host "Running available live contract tests (sibling paths set; not fail-closed)..."
        pytest tests/test_live_contracts.py -m live_contract -v
    } else {
        Write-Host "Skipping live PF/PCS/AKTA contracts (set sibling *_REPO_PATH and optionally SCOPE_REQUIRE_LIVE_CONTRACTS=true)."
    }
}
