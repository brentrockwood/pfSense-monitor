# pfSense Network Monitor

SNMP-based monitoring system for pfSense routers, detecting security threats, configuration changes, and performance anomalies in homelab environments.

## Quick Start

### 1. Configuration Setup

```bash
# Copy example config
cp monitor_config.json.example monitor_config.json

# Copy environment template
cp .env.example .env

# Edit .env and add your SNMP community string
# SNMP_COMMUNITY=your_community_string
```

### 2. Set Environment Variable

Add to your `~/.zshrc` or `~/.bash_profile`:

```bash
export SNMP_COMMUNITY="your_snmp_community_string"
```

Or for this session only:

```bash
export SNMP_COMMUNITY="your_snmp_community_string"
```

### 3. Install Dependencies and Run

```bash
# Run setup script
./setup_monitoring.sh

# Test connectivity
snmpwalk -v2c -c $SNMP_COMMUNITY 192.168.1.1 system

# View dashboard
./simple_dashboard.py

# Start monitoring
./network_monitor.py
```

## Features

- **Security Monitoring**: Device discovery, configuration change detection, unknown device alerts
- **Performance Monitoring**: Interface utilization, state table usage, packet rates, TCP connections
- **Threat Detection**: New MAC addresses, interface flapping, port scans, traffic anomalies
- **Baseline Tracking**: Automatic baseline creation and comparison for anomaly detection

## Available Monitors

- `simple_dashboard.py` - Text-based real-time dashboard (no dependencies)
- `network_dashboard.py` - Dashboard with matplotlib graphs
- `network_monitor.py` - Continuous background monitoring (5 min intervals)
- `advanced_monitor.py` - Enhanced monitoring with threat intelligence

## Configuration

Edit `monitor_config.json` to customize:
- Alert thresholds
- Known devices (reduces false positives)
- Email/webhook notifications
- Poll intervals

## Documentation

- `MONITORING.md` - Comprehensive monitoring guide and troubleshooting
- `LOCAL_LLM_SETUP.md` - Guide for setting up local LLMs
- `WARP.md` - Development guidelines for AI assistants

## Requirements

- macOS or Linux
- net-snmp tools
- Python 3.x
- Optional: matplotlib, pandas (for graphical dashboard)

## Security Notes

- Store SNMP community string in environment variables, not in config files
- Consider using SNMPv3 with authentication for production
- SNMP traffic is unencrypted - use management VLAN or VPN
- Alert logs contain network topology information
