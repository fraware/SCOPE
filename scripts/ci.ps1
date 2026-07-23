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
Invoke-Pip install --upgrade pip setuptools wheel
Invoke-Pip install --editable ".[dev]"
ruff check scope tests evals adapters
mypy scope
pytest -m "not live_contract"
python scripts/check_authorization_schema_drift.py
python evals/run_review_cases.py --extended
python scripts/verify_pilot_fixtures.py
