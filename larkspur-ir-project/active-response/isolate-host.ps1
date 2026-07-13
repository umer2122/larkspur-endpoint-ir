$input_json = [Console]::In.ReadLine()
$data = $input_json | ConvertFrom-Json

$logFile = "C:\Program Files (x86)\ossec-agent\active-response\active-responses.log"
$managerIP = "192.168.56.112"  # Wazuh manager - always allowed

try {
    # Remove any prior isolation rule first (idempotent)
    Remove-NetFirewallRule -DisplayName "WAZUH_ISOLATION" -ErrorAction SilentlyContinue

    # Block all outbound except to the Wazuh manager
    New-NetFirewallRule -DisplayName "WAZUH_ISOLATION" -Direction Outbound -Action Block -RemoteAddress "0.0.0.0/0" -ErrorAction Stop
    New-NetFirewallRule -DisplayName "WAZUH_ISOLATION_ALLOW_MGR" -Direction Outbound -Action Allow -RemoteAddress $managerIP -ErrorAction Stop

    # Block all inbound except from the Wazuh manager
    New-NetFirewallRule -DisplayName "WAZUH_ISOLATION_IN" -Direction Inbound -Action Block -RemoteAddress "0.0.0.0/0" -ErrorAction Stop
    New-NetFirewallRule -DisplayName "WAZUH_ISOLATION_ALLOW_MGR_IN" -Direction Inbound -Action Allow -RemoteAddress $managerIP -ErrorAction Stop

    Add-Content -Path $logFile -Value "$(Get-Date): isolate-host.ps1 - host isolated, only allowing $managerIP"
} catch {
    Add-Content -Path $logFile -Value "$(Get-Date): isolate-host.ps1 - FAILED: $_"
}