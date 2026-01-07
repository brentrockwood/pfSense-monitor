# Network Monitoring & Security System

This comprehensive monitoring system provides real-time visibility into your homelab network, detecting configuration changes, anomalous behavior, and security threats.

## 🚀 Quick Start

```bash
# 1. Setup the environment
./setup_monitoring.sh

# 2. View current network status
./simple_dashboard.py

# 3. Start continuous monitoring
./network_monitor.py
```

## 📊 What It Monitors

### 🔍 Security Monitoring
- **Device Discovery**: Tracks all MAC/IP addresses on network
- **Configuration Changes**: Detects SNMP contact, hostname, interface changes
- **Unknown Devices**: Alerts when new devices join the network
- **VPN Status**: Monitors WireGuard/OpenVPN tunnel state
- **Firewall Rules**: Tracks pfSense rule modifications

### 📈 Performance Monitoring
- **Interface Utilization**: Monitors bandwidth usage and link status
- **State Table Usage**: Alerts on potential state exhaustion attacks
- **Packet Rates**: Detects traffic spikes and DDoS patterns
- **TCP Connections**: Tracks active connection counts
- **System Resources**: Memory and CPU utilization

### 🛡️ Threat Detection
- **New MAC Addresses**: Unauthorized device detection
- **Interface Flapping**: Link stability issues
- **Port Scans**: Unusual connection patterns
- **High Traffic Volumes**: Potential exfiltration or attacks
- **VPN Tunnel Changes**: Security boundary modifications

## 📋 Monitoring Components

### 1. Network Dashboard (`simple_dashboard.py`)
Real-time view of:
- System overview and uptime
- Interface status and speeds
- Connected devices by interface
- Firewall statistics
- Recent alerts
- Unknown devices

### 2. Continuous Monitor (`network_monitor.py`)
Background monitoring that:
- Polls router every 5 minutes (configurable)
- Maintains historical baselines
- Detects changes and anomalies
- Logs alerts with timestamps
- Updates baseline data

### 3. Configuration (`monitor_config.json`)
Central configuration for:
- Router IP and SNMP community
- Alert thresholds and sensitivities
- Known device inventory
- Notification settings

## 🔧 Customization

### Alert Thresholds
Edit `monitor_config.json` to adjust:

```json
{
  "alert_thresholds": {
    "state_table_usage": 100000,        // Alert if > 100k states
    "packet_rate_spike_multiplier": 3.0, // Alert if 3x normal traffic
    "interface_utilization_percent": 80.0,
    "memory_usage_percent": 85.0
  }
}
```

### Known Devices
Add your infrastructure to reduce false positives:

```json
{
  "known_devices": {
    "example_nas": {
      "mac": "aa:bb:cc:dd:ee:01",
      "ip": "192.168.1.100",
      "description": "NAS Server"
    },
    "workstation": {
      "mac": "aa:bb:cc:dd:ee:02",
      "ip": "192.168.1.101",
      "description": "Workstation"
    }
  }
}
```

### Monitoring Frequency
Change poll interval in `network_monitor.py`:

```python
# Default: 300 seconds (5 minutes)
sleep_time = 300
```

## 🚨 Alert Types

### 🔴 Critical Alerts
- **SYSTEM_CONFIG_CHANGE**: Router hostname/contact modified
- **INTERFACE_STATUS_CHANGE**: Critical interface went down
- **HIGH_STATE_TABLE_USAGE**: Potential attack or exhaustion

### 🟡 Warning Alerts
- **NEW_DEVICE**: Unknown MAC address detected
- **PACKET_RATE_SPIKE**: Unusual traffic increase
- **DEVICE_REMOVED**: Known device went offline

### 🔵 Info Alerts
- **VPN_STATUS_CHANGE**: Tunnel state modified
- **BASELINE_UPDATE**: Initial baseline established

## 📈 Advanced Monitoring Ideas

### Future Enhancements
1. **Geolocation**: Map external IPs to countries
2. **Device Fingerprinting**: Identify device types/OS
3. **Traffic Analysis**: Protocol and port usage patterns
4. **Machine Learning**: Anomaly detection algorithms
5. **Integration**: Slack, Discord, or email notifications
6. **Historical Analysis**: Trend reporting and capacity planning

### Additional Metrics to Monitor
- **DHCP Lease Usage**: Detect lease exhaustion
- **DNS Query Patterns**: Identify suspicious domains
- **NAT Translation Counts**: Track connection volumes
- **VPN User Activity**: Monitor remote access
- **Certificate Expiry**: SSL/TLS certificate monitoring
- **Backup Job Status**: NAS and system backup monitoring

## 🔍 Security Best Practices

### SNMP Security
- Consider using SNMPv3 with authentication
- Restrict SNMP access to management VLAN
- Monitor SNMP access logs
- Rotate community strings regularly

### Network Segmentation
- Place IoT devices on separate VLAN
- Monitor inter-VLAN traffic
- Implement firewall logging
- Regular audit of network access

### Incident Response
- Establish alert escalation procedures
- Document network baseline behavior
- Create response playbooks for common alerts
- Regular security review of monitoring data

## 🛠️ Troubleshooting

### Common Issues

**SNMP Timeout/Connection Failed**
```bash
# Test connectivity
snmpwalk -v2c -c ${SNMP_COMMUNITY} 192.168.1.1 system

# Check router SNMP settings
# pfSense: Services > SNMP > Enable SNMP
```

**No Devices Showing**
- Check if SNMP is exposing ARP table
- Verify community string permissions
- Check network interface mappings

**High False Positives**
- Add known devices to configuration
- Adjust alert thresholds
- Update baseline data regularly

### Log Locations
- **Alerts**: `network_alerts.log`
- **Baseline**: `network_baseline.json`
- **Configuration**: `monitor_config.json`

## 📞 Support

This monitoring system is designed to be extensible and customizable. For issues:

1. Check SNMP connectivity first
2. Review alert logs for patterns
3. Verify configuration syntax
4. Test with manual snmpwalk commands

## 🔄 Maintenance

### Regular Tasks
- **Weekly**: Review unknown device alerts
- **Monthly**: Update known device inventory
- **Quarterly**: Adjust alert thresholds based on traffic patterns
- **Annually**: Security review of SNMP access

### Backup and Recovery
- Backup configuration files regularly
- Export alert history for analysis
- Document customizations and modifications
- Test monitoring restoration procedures