[CmdletBinding()]
param(
    [ValidateRange(1, 65535)]
    [int]$Port = 8011,
    [switch]$Restart
)

$ErrorActionPreference = 'Stop'
Push-Location -LiteralPath $PSScriptRoot
try {
    $projectPython = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
    if (-not (Test-Path -LiteralPath $projectPython -PathType Leaf)) {
        Write-Host 'Creating the Python environment for this checkout...'
        if (Get-Command py -ErrorAction SilentlyContinue) {
            & py -3 -m venv .venv
        } elseif (Get-Command python -ErrorAction SilentlyContinue) {
            & python -m venv .venv
        } else {
            throw 'Install Python for Windows (the team uses Python 3.13), reopen the terminal, and run this command again.'
        }
        if ($LASTEXITCODE -ne 0) { throw 'Python could not create .venv. See the message above.' }
    }

    & $projectPython -m pip --disable-pip-version-check install --quiet -r requirements.txt
    if ($LASTEXITCODE -ne 0) { throw 'Package setup failed. See the pip message above.' }

    $url = "http://127.0.0.1:$Port"
    # Check the project API before starting a second copy on the same port.
    $api = $null
    try {
        $api = Invoke-RestMethod "$url/openapi.json" -TimeoutSec 2 -ErrorAction Stop
    } catch { }
    $projectRunning = $api -and $api.info.title -eq 'AI-Based Data Leak Detection and Prevention System'
    if ($projectRunning -and -not $Restart) {
        $scan = $api.paths.PSObject.Properties['/api/scans'].Value.post
        $activity = $api.paths.PSObject.Properties['/api/scans/{scan_id}/activity']
        $policy = $api.paths.PSObject.Properties['/api/scans/{scan_id}/transfer-policy']
        $incidents = $api.paths.PSObject.Properties['/api/admin/incidents']
        $overview = $null
        try {
            $overview = Invoke-WebRequest "$url/frontend/overview.html" -UseBasicParsing -TimeoutSec 2
        } catch { }
        if ($scan.operationId -ne 'scan_file_api_scans_post' -or -not $activity -or -not $policy -or -not $incidents -or -not $api.paths.'/api/scans'.get -or -not $overview) {
            throw 'The running server needs an update. Run .\start.ps1 -Restart to load the new version on the same port.'
        }
        Write-Host "The project is already running. Open $url/app"
        return
    }
    if ($Restart) {
        $listeners = @(Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue)
        if ($listeners.Count) {
            $processIds = @($listeners.OwningProcess | Sort-Object -Unique)
            if (-not $projectRunning -or $processIds.Count -ne 1) {
                throw "Could not confirm the project owns port $Port. Stop its server in its terminal before restarting."
            }
            $server = Get-CimInstance Win32_Process -Filter "ProcessId=$($processIds[0])"
            $venvRelativePath = [regex]::Escape($projectPython)
            $command = $server.CommandLine
            $projectCommand = $command -match '(?i)-m\s+uvicorn\s+backend\.main:app(?:\s|$)'
            $matchingPort = $command -match "(?:^|\s)--port(?:=|\s+)$Port(?:\s|$)"
            if (-not ($projectCommand -and $matchingPort -and $command -match $venvRelativePath)) {
                throw "Could not verify the process on port $Port belongs to this project. Stop its server in its terminal before restarting."
            }
            Stop-Process -Id $server.ProcessId -ErrorAction Stop
            Wait-Process -Id $server.ProcessId -Timeout 5 -ErrorAction SilentlyContinue
        }
    }

    Write-Host "After startup, open $url/app. Keep this terminal open. Press Ctrl+C to stop."
    & $projectPython -m uvicorn backend.main:app --host 127.0.0.1 --port $Port
    if ($LASTEXITCODE -ne 0) { throw "Server startup failed. Check the message above for port $Port." }
} finally {
    Pop-Location
}
