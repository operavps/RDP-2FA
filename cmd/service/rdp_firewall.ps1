$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::InputEncoding = New-Object System.Text.UTF8Encoding($false)
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)

$request = ConvertFrom-Json ([Console]::In.ReadToEnd())
$registryPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
$portNumber = [int](Get-ItemPropertyValue -Path $registryPath -Name PortNumber)

function Restart-RemoteDesktopServices([bool]$restartRedirector) {
    $termService = Get-Service -Name 'TermService' -ErrorAction Stop
    $termService.Refresh()
    if ($termService.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Running) {
        Stop-Service -Name 'TermService' -Force -ErrorAction Stop
        $termService.WaitForStatus(
            [System.ServiceProcess.ServiceControllerStatus]::Stopped,
            [TimeSpan]::FromSeconds(30))
    }
    Start-Service -Name 'TermService' -ErrorAction Stop
    (Get-Service -Name 'TermService' -ErrorAction Stop).WaitForStatus(
        [System.ServiceProcess.ServiceControllerStatus]::Running,
        [TimeSpan]::FromSeconds(30))

    if ($restartRedirector) {
        $redirector = Get-Service -Name 'UmRdpService' -ErrorAction Stop
        $redirector.Refresh()
        if ($redirector.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Running) {
            Start-Service -Name 'UmRdpService' -ErrorAction Stop
        }
        (Get-Service -Name 'UmRdpService' -ErrorAction Stop).WaitForStatus(
            [System.ServiceProcess.ServiceControllerStatus]::Running,
            [TimeSpan]::FromSeconds(30))
    }
}

function Get-RdpFirewallRules([int]$port) {
    $rules = @()
    $allRules = @(Get-NetFirewallRule -PolicyStore PersistentStore -Enabled True -Direction Inbound -Action Allow)
    $portFilters = @{}
    foreach ($filter in (Get-NetFirewallPortFilter -PolicyStore PersistentStore)) {
        if ($filter.InstanceID) { $portFilters[[string]$filter.InstanceID] = $filter }
    }
    $serviceFilters = @{}
    foreach ($filter in (Get-NetFirewallServiceFilter -PolicyStore PersistentStore)) {
        if ($filter.InstanceID) { $serviceFilters[[string]$filter.InstanceID] = $filter }
    }
    $addressFilters = @{}
    foreach ($filter in (Get-NetFirewallAddressFilter -PolicyStore PersistentStore)) {
        if ($filter.InstanceID) { $addressFilters[[string]$filter.InstanceID] = $filter }
    }

    foreach ($rule in $allRules) {
        $instanceID = [string]$rule.InstanceID
        $portFilter = $portFilters[$instanceID]
        if ($null -eq $portFilter) { continue }
        $localPorts = @($portFilter.LocalPort | ForEach-Object { [string]$_ })
        if ($localPorts -notcontains [string]$port) { continue }

        $identity = [string]$rule.DisplayName + ' ' + [string]$rule.DisplayGroup + ' ' + [string]$rule.Name
        $serviceFilter = $serviceFilters[$instanceID]
        $isRemoteDesktopRule = $identity -match '(?i)remote[ -]*desktop|\bRDP\b' -or @($serviceFilter.Service) -contains 'TermService'
        if (-not $isRemoteDesktopRule) { continue }

        $addressFilter = $addressFilters[$instanceID]
        if ($null -eq $addressFilter) { continue }
        $rules += [pscustomobject]@{
            name = [string]$rule.Name
            protocol = [string]$portFilter.Protocol
            local_ports = $localPorts
            remote_addresses = @($addressFilter.RemoteAddress | ForEach-Object { [string]$_ })
        }
    }
    return $rules
}

function Get-Status([int]$port) {
    $rules = @(Get-RdpFirewallRules $port)
    return [pscustomobject]@{ port = $port; rules = $rules }
}

function Get-SavedOriginalRemoteAddresses([string]$ruleName) {
    $values = @()

    # Use the protected persisted state as the authority. The request map is
    # only a fallback for upgrades where the state file has not been created.
    $statePath = Join-Path $env:ProgramData 'RDP-2FA\Settings\rdp-firewall.json'
    if (Test-Path -LiteralPath $statePath) {
        $savedState = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
        $savedMap = $savedState.original_remote_addresses
        if ($null -ne $savedMap) {
            $property = $savedMap.PSObject.Properties |
                Where-Object { [System.String]::Equals($_.Name, $ruleName, [System.StringComparison]::OrdinalIgnoreCase) } |
                Select-Object -First 1
            if ($null -ne $property) {
                $values = @($property.Value | ForEach-Object { [string]$_ } | Where-Object { -not [String]::IsNullOrWhiteSpace($_) })
            }
        }
    }

    if ($values.Count -eq 0 -and $null -ne $request.original_remote_addresses) {
        $property = $request.original_remote_addresses.PSObject.Properties |
            Where-Object { [System.String]::Equals($_.Name, $ruleName, [System.StringComparison]::OrdinalIgnoreCase) } |
            Select-Object -First 1
        if ($null -ne $property) {
            $values = @($property.Value | ForEach-Object { [string]$_ } | Where-Object { -not [String]::IsNullOrWhiteSpace($_) })
        }
    }

    # Do not cast an empty collection to string[]: Windows PowerShell can
    # turn that into a one-element array containing an empty string.
    if ($values.Count -gt 0) { return $values }
    return
}

switch ([string]$request.operation) {
    'status' {
        $result = Get-Status $portNumber
    }
    'set_port' {
        $newPort = [int]$request.port
        if ($newPort -lt 1 -or $newPort -gt 65535) { throw 'RDP port must be between 1 and 65535.' }
        $oldPort = $portNumber
        $rules = @(Get-RdpFirewallRules $portNumber)
        if (@($rules | Where-Object { $_.protocol -eq 'TCP' }).Count -eq 0) {
            throw 'No enabled inbound RDP TCP firewall rule matches the current listener port.'
        }

        $redirectorWasRunning = $false
        try { $redirectorWasRunning = (Get-Service -Name 'UmRdpService' -ErrorAction Stop).Status -eq [System.ServiceProcess.ServiceControllerStatus]::Running } catch { }
        $changed = @()
        $settingsChanged = $false
        try {
            foreach ($item in $rules) {
                $rule = Get-NetFirewallRule -PolicyStore PersistentStore -Name $item.name
                $filter = $rule | Get-NetFirewallPortFilter
                $changed += $item
                Set-NetFirewallPortFilter -InputObject $filter -LocalPort $newPort -ErrorAction Stop | Out-Null
                $settingsChanged = $true
            }
            Set-ItemProperty -Path $registryPath -Name PortNumber -Value ([uint32]$newPort) -ErrorAction Stop
            $portNumber = $newPort
            $settingsChanged = $true
            Restart-RemoteDesktopServices $redirectorWasRunning
        }
        catch {
            $restartError = $_.Exception.Message
            $rollbackErrors = @()
            foreach ($item in $changed) {
                try {
                    $rule = Get-NetFirewallRule -PolicyStore PersistentStore -Name $item.name
                    $filter = $rule | Get-NetFirewallPortFilter
                    Set-NetFirewallPortFilter -InputObject $filter -LocalPort @($item.local_ports) -ErrorAction Stop | Out-Null
                } catch { $rollbackErrors += $_.Exception.Message }
            }
            if ($settingsChanged) {
                try { Set-ItemProperty -Path $registryPath -Name PortNumber -Value ([uint32]$oldPort) -ErrorAction Stop }
                catch { $rollbackErrors += $_.Exception.Message }
                $portNumber = $oldPort
                try { Restart-RemoteDesktopServices $redirectorWasRunning }
                catch { $rollbackErrors += $_.Exception.Message }
            }
            if ($rollbackErrors.Count -gt 0) {
                throw "Remote Desktop Services could not restart after the port change. Previous settings were restored where possible, but service recovery needs attention. Restart error: $restartError. Recovery error: $($rollbackErrors -join '; ')"
            }
            throw "Remote Desktop Services could not restart. The previous RDP port and firewall settings were restored. $restartError"
        }
        $result = [pscustomobject]@{ port = $newPort; rules = @() }
    }
    'set_ips' {
        $rules = @(Get-RdpFirewallRules $portNumber)
        if (@($rules | Where-Object { $_.protocol -eq 'TCP' }).Count -eq 0) {
            throw 'No enabled inbound RDP TCP firewall rule matches the current listener port.'
        }
        # When the JSON field is absent/null, Windows PowerShell can still
        # run ForEach-Object once with $null; casting it to string produces
        # "" and incorrectly selects the non-empty allow-list branch.
        $ips = @($request.ips |
            Where-Object { $null -ne $_ -and -not [String]::IsNullOrWhiteSpace([string]$_) } |
            ForEach-Object { [string]$_ })
        foreach ($item in $rules) {
            $savedAddresses = @(Get-SavedOriginalRemoteAddresses ([string]$item.name))
            if ($savedAddresses.Count -eq 0) {
                throw "The saved original address scope for firewall rule '$($item.name)' is unavailable; no changes were made."
            }
        }

        $changed = @()
        try {
            foreach ($item in $rules) {
                $rule = Get-NetFirewallRule -PolicyStore PersistentStore -Name $item.name
                $filter = $rule | Get-NetFirewallAddressFilter
                if ($ips.Count -gt 0) {
                    $addresses = [string[]]$ips
                } else {
                    # Removing the final managed IP restores each rule's saved
                    # original scope instead of broadening it to Any.
                    # Resolve it directly from protected state at the point of
                    # use rather than carrying an array on a firewall object.
                    $addresses = @(Get-SavedOriginalRemoteAddresses ([string]$item.name) | ForEach-Object { [string]$_ } | Where-Object { -not [String]::IsNullOrWhiteSpace($_) })
                    if ($addresses.Count -eq 0) {
                        throw "The saved original address scope for firewall rule '$($item.name)' is empty; no changes were made."
                    }
                }
                try {
                    Set-NetFirewallAddressFilter -InputObject $filter -RemoteAddress $addresses -ErrorAction Stop | Out-Null
                } catch {
                    $scope = $addresses -join ', '
                    throw "Could not set firewall rule '$($item.name)' remote addresses to [$scope]: $($_.Exception.Message)"
                }
                $changed += $item
            }
        }
        catch {
            foreach ($item in $changed) {
                try {
                    $rule = Get-NetFirewallRule -PolicyStore PersistentStore -Name $item.name
                    $filter = $rule | Get-NetFirewallAddressFilter
                    Set-NetFirewallAddressFilter -InputObject $filter -RemoteAddress @($item.remote_addresses) -ErrorAction Stop | Out-Null
                } catch { }
            }
            throw
        }
        $result = [pscustomobject]@{ port = $portNumber; rules = @() }
    }
    default { throw 'Unsupported RDP firewall operation.' }
}

ConvertTo-Json -InputObject $result -Compress -Depth 8
