# WARP.md

This file provides guidance to WARP (warp.dev) when working with code in this repository.

## Overview
This is a pfSense/router network monitoring system that uses SNMP to track security threats, configuration changes, and performance metrics in a homelab environment. The system detects anomalies like unauthorized devices, interface changes, traffic spikes, and firewall rule modifications.

## Environment Context
- **Router**: pfSense at 192.168.1.1 with SNMPv2c (community string in .env file)
- **SNMP Protocol**: SNMPv2c over enterprise OID 12325 (pfSense-specific)
- **User Hardware**: Mac M2 Pro with 32GB RAM
- **Infrastructure**: Homelab with NAS and server infrastructure
- **Network**: Private network addressing
- **Platform**: macOS (primary), with Linux support in scripts

## Commands

### Setup and Installation
```bash
# Initial setup (installs dependencies, tests SNMP, creates baseline)
./setup_monitoring.sh

# Manual SNMP connectivity test
snmpwalk -v2c -c ${SNMP_COMMUNITY} 192.168.1.1 system
```

### Running Monitors
```bash
# View real-time dashboard (no dependencies)
./simple_dashboard.py

# View dashboard with matplotlib graphs
./network_dashboard.py

# Start continuous monitoring (polls every 5 minutes, logs to network_alerts.log)
./network_monitor.py

# Advanced monitoring with threat detection
./advanced_monitor.py
```

### Development and Testing
```bash
# Test a single Python script
python3 network_monitor.py

# Run with specific config
python3 network_monitor.py --config custom_config.json

# Check logs
tail -f network_alerts.log
cat network_baseline.json

# Test SNMP OIDs directly
snmpwalk -v2c -c ${SNMP_COMMUNITY} 192.168.1.1 IF-MIB::ifDescr
snmpwalk -v2c -c ${SNMP_COMMUNITY} 192.168.1.1 IP-MIB::ipNetToMediaPhysAddress
snmpwalk -v2c -c ${SNMP_COMMUNITY} 192.168.1.1 enterprises.12325.1.200.1
```

### Local LLM Tools
```bash
# Demo local LLM setup with Ollama
./demo_local_llm.sh

# Hardware planning for local LLM
./hardware_planner.sh
```

## Architecture

### Core Components
1. **NetworkMonitor** (network_monitor.py): Base monitoring class with baseline tracking, SNMP queries, and anomaly detection
2. **AdvancedNetworkMonitor** (advanced_monitor.py): Enhanced monitor with threat intelligence, pattern recognition, and security analysis
3. **SimpleNetworkDashboard** (simple_dashboard.py): Text-based dashboard with no external dependencies
4. **NetworkDashboard** (network_dashboard.py): Visualization dashboard using matplotlib for graphs

### Data Flow
```
pfSense Router (SNMP) → Monitor Scripts → Baseline Comparison → Alert Generation → Logs
                                        ↓
                                 Dashboard Display
```

### Key SNMP OIDs
- **System Info**: SNMPv2-MIB::sysDescr, sysName, sysContact, sysUpTime
- **Interfaces**: IF-MIB::ifDescr, ifOperStatus, ifSpeed
- **ARP Table**: IP-MIB::ipNetToMediaPhysAddress (format: [interface][ip] = MAC)
- **TCP Connections**: TCP-MIB::tcpConnState
- **pfSense Stats**: enterprises.12325.1.200.1.* (firewall-specific counters)

### Monitoring Classes
All monitor classes follow this pattern:
- `snmp_walk(oid)`: Execute SNMP queries with error handling
- `get_*_info()`: Retrieve specific data (ARP, interfaces, firewall stats, etc.)
- `check_baseline_changes()`: Compare current state to baseline
- `log_alert()`: Write alerts to network_alerts.log with severity levels

### Data Storage
- **monitor_config.json**: Configuration (router IP, thresholds, known devices, alert settings)
- **network_baseline.json**: Historical baseline for change detection
- **network_alerts.log**: JSON-formatted alert log with timestamps
- **network_threats.log**: Security-specific threat log (advanced_monitor.py only)

### Alert Severity Levels
- **CRITICAL**: System config changes, interface down, high state table usage
- **WARNING**: New devices, packet rate spikes, device removed
- **INFO**: VPN status changes, baseline updates
- **ERROR**: SNMP failures, connectivity issues

## Configuration

### Thresholds (monitor_config.json)
```json
{
  "alert_thresholds": {
    "state_table_usage": 100000,              // pfSense state table limit
    "packet_rate_spike_multiplier": 3.0,      // 3x normal = alert
    "interface_utilization_percent": 80.0,    // 80% bandwidth usage
    "memory_usage_percent": 85.0              // 85% memory usage
  }
}
```

### Known Devices
Add devices to `monitor_config.json` to reduce false positives:
```json
{
  "known_devices": {
    "device_name": {
      "mac": "aa:bb:cc:dd:ee:ff",
      "ip": "192.168.1.x",
      "description": "Device description"
    }
  }
}
```

## Code Style and Patterns

### SNMP Query Pattern
```python
# All SNMP queries use subprocess with timeouts
result = subprocess.run(
    ['snmpwalk', '-v2c', '-c', self.community, self.router_ip, oid],
    capture_output=True, text=True, timeout=30
)
```

### Alert Logging Pattern
```python
# Alerts are JSON objects with timestamp, severity, message, details
alert = {
    "timestamp": datetime.datetime.now().isoformat(),
    "severity": "WARNING",
    "message": "Description",
    "details": {...}
}
```

### Baseline Comparison Pattern
All monitors maintain baseline data in `network_baseline.json` and compare current state to detect changes. Changes trigger alerts based on type and severity.

## Important Files
- **MONITORING.md**: Comprehensive monitoring guide with troubleshooting
- **LOCAL_LLM_SETUP.md**: Guide for setting up local LLMs (Ollama, hardware requirements)
- **monitor_config.json**: Central configuration file
- **setup_monitoring.sh**: Cross-platform setup script (macOS/Linux)

## Testing SNMP Connectivity
If monitors fail, always test SNMP first:
```bash
snmpwalk -v2c -c ${SNMP_COMMUNITY} 192.168.1.1 system
```
Common issues: SNMP not enabled on pfSense, wrong community string, network connectivity, firewall blocking SNMP port 161.

## Notes for Development
- All Python scripts use `#!/usr/bin/env python3` shebang
- Scripts are executable (`chmod +x`)
- No virtual environment required (uses system Python)
- Dependencies: `net-snmp`, `matplotlib`, `pandas` (optional for network_dashboard.py)
- simple_dashboard.py has no external dependencies beyond net-snmp
- SNMP queries have 30-second timeouts to prevent hangs
- Alert logs are append-only JSON lines (one alert per line)
- Baseline data is automatically created on first run
- Poll interval defaults to 300 seconds (5 minutes) in network_monitor.py

## Security Considerations
- SNMP community string should be stored in .env file (not committed to git)
- monitor_config.json is in .gitignore to prevent accidental commit of network topology
- Consider SNMPv3 with authentication for production use
- SNMP traffic is unencrypted (consider VPN or management VLAN)
- Alert logs may contain sensitive network topology information
- Access audit script (access_audit.py) checks file access patterns on macOS
