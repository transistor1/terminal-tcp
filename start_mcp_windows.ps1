[CmdletBinding()]
param(
    [ValidateRange(1, 65535)]
    [int]$Port = 9001,
    [ValidateRange(1, 65535)]
    [int]$HealthPort = 8082,
    [ValidateRange(1, 300)]
    [int]$StartupTimeoutSeconds = 30
)

$ErrorActionPreference = "Stop"
$projectRoot = $PSScriptRoot
$serverScript = Join-Path $projectRoot "terminal_mcp.py"
$logsDirectory = Join-Path $projectRoot "logs"
$serverLog = Join-Path $projectRoot "terminal.log"
$serverStdout = Join-Path $logsDirectory "server.stdout.log"
$serverStderr = Join-Path $logsDirectory "server.stderr.log"
$tunnelStdout = Join-Path $logsDirectory "tunnel.stdout.log"
$tunnelStderr = Join-Path $logsDirectory "tunnel.stderr.log"
$serverProcess = $null
$tunnelProcess = $null

function Resolve-Executable([string]$configuredPath, [string[]]$candidates, [string]$commandName) {
    if (-not [string]::IsNullOrWhiteSpace($configuredPath)) {
        if (-not (Test-Path -LiteralPath $configuredPath -PathType Leaf)) {
            throw "$commandName path does not exist: $configuredPath"
        }
        return (Resolve-Path -LiteralPath $configuredPath).Path
    }
    foreach ($candidate in $candidates) {
        if (-not [string]::IsNullOrWhiteSpace($candidate) -and
            (Test-Path -LiteralPath $candidate -PathType Leaf)) {
            return (Resolve-Path -LiteralPath $candidate).Path
        }
    }
    $onPath = Get-Command $commandName -ErrorAction SilentlyContinue
    if ($onPath) {
        return $onPath.Source
    }
    throw "Could not find $commandName. Set the corresponding environment variable or install it on PATH."
}

function Assert-PortAvailable([int]$CheckPort, [string]$Name) {
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, $CheckPort)
    try {
        $listener.Start()
    }
    catch {
        throw "$Name port $CheckPort is already in use. Check for an existing Terminal MCP or tunnel process before starting another."
    }
    finally {
        $listener.Stop()
    }
}

function Test-LoopbackPort([int]$CheckPort) {
    $client = [System.Net.Sockets.TcpClient]::new()
    try {
        $pending = $client.BeginConnect("127.0.0.1", $CheckPort, $null, $null)
        if (-not $pending.AsyncWaitHandle.WaitOne(500)) {
            return $false
        }
        $client.EndConnect($pending)
        return $true
    }
    catch {
        return $false
    }
    finally {
        $client.Close()
    }
}

function Stop-OwnedProcess($Process) {
    if ($null -ne $Process) {
        try {
            $Process.Refresh()
            if (-not $Process.HasExited) {
                Stop-Process -Id $Process.Id -Force -ErrorAction SilentlyContinue
                [void]$Process.WaitForExit(5000)
            }
        }
        catch {
            # Cleanup is best-effort so the original startup/runtime error is preserved.
        }
    }
}

try {
    if (-not (Test-Path -LiteralPath $serverScript -PathType Leaf)) {
        throw "Terminal MCP source was not found: $serverScript"
    }
    if ([string]::IsNullOrWhiteSpace($env:CONTROL_PLANE_TUNNEL_ID) -or
        [string]::IsNullOrWhiteSpace($env:CONTROL_PLANE_API_KEY)) {
        throw "Set CONTROL_PLANE_TUNNEL_ID and CONTROL_PLANE_API_KEY in the environment before starting. Values are not stored in this repository."
    }
    if ($Port -eq $HealthPort) {
        throw "The MCP server port and tunnel health port must be different."
    }

    $python = Resolve-Executable $env:TERMINAL_MCP_PYTHON @(
        (Join-Path $projectRoot ".venv\Scripts\python.exe"),
        (Join-Path $env:USERPROFILE ".conda\envs\mcp\python.exe")
    ) "python.exe"
    $tunnelClient = Resolve-Executable $env:TERMINAL_MCP_TUNNEL_EXE @(
        (Join-Path $env:USERPROFILE "Downloads\tunnel-client-runtime-cloudflared-v0.0.21-windows-amd64\tunnel-client-runtime-cloudflared.exe")
    ) "tunnel-client-runtime-cloudflared.exe"

    Assert-PortAvailable $Port "Terminal MCP"
    Assert-PortAvailable $HealthPort "Tunnel health"

    $dependencyCheck = & $python -c "import mcp, winpty; print('Terminal MCP dependencies OK')" 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "Terminal MCP dependencies are missing from '$python': $($dependencyCheck -join ' ')"
    }

    New-Item -ItemType Directory -Path $logsDirectory -Force | Out-Null
    $quotedServerScript = '"' + $serverScript + '"'
    $quotedServerLog = '"' + $serverLog + '"'
    $serverArguments = "$quotedServerScript --port $Port -vv --log-file $quotedServerLog"

    Write-Host "Starting Terminal MCP on 127.0.0.1:$Port"
    $serverProcess = Start-Process -FilePath $python -ArgumentList $serverArguments -WorkingDirectory $projectRoot -PassThru -NoNewWindow -RedirectStandardOutput $serverStdout -RedirectStandardError $serverStderr

    $deadline = [DateTime]::UtcNow.AddSeconds($StartupTimeoutSeconds)
    while ([DateTime]::UtcNow -lt $deadline) {
        $serverProcess.Refresh()
        if ($serverProcess.HasExited) {
            throw "Terminal MCP exited during startup (exit code $($serverProcess.ExitCode)). See $serverLog and $serverStderr."
        }
        if (Test-LoopbackPort $Port) {
            break
        }
        Start-Sleep -Milliseconds 250
    }
    if (-not (Test-LoopbackPort $Port)) {
        throw "Terminal MCP did not open port $Port within $StartupTimeoutSeconds seconds. See $serverLog and $serverStderr."
    }

    $tunnelArguments = "run --mcp.server-url http://127.0.0.1:$Port/mcp --mcp.oauth-discovery=disabled --health.listen-addr 127.0.0.1:$HealthPort"
    Write-Host "Starting tunnel client; logs: $tunnelStdout and $tunnelStderr"
    $tunnelProcess = Start-Process -FilePath $tunnelClient -ArgumentList $tunnelArguments -WorkingDirectory (Split-Path -Parent $tunnelClient) -PassThru -NoNewWindow -RedirectStandardOutput $tunnelStdout -RedirectStandardError $tunnelStderr

    Write-Host "Terminal MCP and tunnel are running. Press Ctrl+C to stop both."
    while (-not $tunnelProcess.WaitForExit(1000)) {
        $serverProcess.Refresh()
        if ($serverProcess.HasExited) {
            throw "Terminal MCP stopped while the tunnel was running (exit code $($serverProcess.ExitCode))."
        }
    }
    if ($tunnelProcess.ExitCode -ne 0) {
        throw "Tunnel client exited with code $($tunnelProcess.ExitCode). See $tunnelStderr."
    }
}
catch {
    Write-Error $_
    exit 1
}
finally {
    Stop-OwnedProcess $tunnelProcess
    Stop-OwnedProcess $serverProcess
}
