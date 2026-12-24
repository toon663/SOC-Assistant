# Production Prognostic deployment, explicitly authorized for this artifact.
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$env:SOC_ENVIRONMENT = 'production'
$env:SOC_DEV_MODE = '0'
$env:SOC_REQUIRE_HUMAN_APPROVAL = '1'
$env:SOC_DATABASE_PATH = Join-Path $PSScriptRoot 'backend/soc_agents.db'
$env:SOC_PROGNOSTIC_ENVIRONMENT = 'production'
$env:SOC_PROGNOSTIC_ENGINE = 'new'
$env:SOC_PROGNOSTIC_PROMOTION_STAGE = 'orchestrator'
$env:SOC_PROGNOSTIC_MODEL_PATH = Join-Path $PSScriptRoot 'Prognostic_Agent/private/models/lanl-cyber1-progression.joblib'
$env:SOC_PROGNOSTIC_APPROVAL_PATH = Join-Path $PSScriptRoot 'Prognostic_Agent/private/deployments/lanl-cyber1-production.approval.json'
$env:SOC_PROGNOSTIC_ALLOW_METRIC_OVERRIDE = '1'
& "$PSScriptRoot/backend/.venv/Scripts/python.exe" -u -B -m uvicorn api:app --app-dir backend --host 127.0.0.1 --port 8000
exit $LASTEXITCODE
