#!/usr/bin/env python3
"""
Advanced Network Security Monitor
Enhanced monitoring with pattern recognition and threat detection
"""

import subprocess
import json
import time
import datetime
import re
import os
import hashlib
from collections import defaultdict, deque
import socket
import struct

class AdvancedNetworkMonitor:
    def __init__(self, router_ip="192.168.1.1", community=None):
        self.router_ip = router_ip
        self.community = community or os.getenv('SNMP_COMMUNITY', 'public')
        self.baseline_file = "network_baseline.json"
        self.alert_log = "network_alerts.log"
        self.threat_log = "network_threats.log"
        self.history = defaultdict(lambda: deque(maxlen=100))
        self.baseline = self.load_baseline()
        
        # Threat intelligence patterns
        self.suspicious_ports = [22, 23, 80, 443, 3389, 5900, 1433, 3306]
        self.private_ranges = ['10.', '192.168.', '172.16.', '172.17.', '172.18.', '172.19.', 
                               '172.20.', '172.21.', '172.22.', '172.23.', '172.24.', '172.25.',
                               '172.26.', '172.27.', '172.28.', '172.29.', '172.30.', '172.31.']
        
    def load_baseline(self):
        """Load or create baseline data"""
        try:
            with open(self.baseline_file, 'r') as f:
                return json.load(f)
        except FileNotFoundError:
            return {}
    
    def save_baseline(self):
        """Save current baseline data"""
        with open(self.baseline_file, 'w') as f:
            json.dump(self.baseline, f, indent=2)
    
    def log_alert(self, severity, message, details=None, threat_type=None):
        """Log alerts with timestamp and threat classification"""
        timestamp = datetime.datetime.now().isoformat()
        alert = {
            "timestamp": timestamp,
            "severity": severity,
            "message": message,
            "details": details or {},
            "threat_type": threat_type
        }
        
        # Color coding for console output
        colors = {
            "CRITICAL": "\033[91m",  # Red
            "WARNING": "\033[93m",   # Yellow
            "INFO": "\033[94m",      # Blue
            "RESET": "\033[0m"       # Reset
        }
        
        color = colors.get(severity, "")
        reset = colors["RESET"]
        print(f"{color}[{severity}] {reset}{message}")
        
        # Write to alert log
        with open(self.alert_log, 'a') as f:
            f.write(f"{json.dumps(alert)}\n")
        
        # Write to threat log if it's a security threat
        if threat_type:
            with open(self.threat_log, 'a') as f:
                f.write(f"{json.dumps(alert)}\n")
    
    def snmp_walk(self, oid):
        """Execute snmpwalk and return parsed results"""
        try:
            cmd = ['snmpwalk', '-v2c', '-c', self.community, self.router_ip, oid]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            if result.returncode != 0:
                return None
                
            return result.stdout.strip()
        except Exception as e:
            self.log_alert("ERROR", f"SNMP query failed: {e}")
            return None
    
    def get_arp_table(self):
        """Get ARP table with enhanced parsing"""
        arp_data = {}
        
        ip_mac = self.snmp_walk('IP-MIB::ipNetToMediaPhysAddress')
        if not ip_mac:
            return arp_data
            
        for line in ip_mac.split('\n'):
            if ' = STRING: ' in line:
                match = re.search(r'\[(\d+)\](\d+\.\d+\.\d+\.\d+)', line)
                mac = line.split(' = STRING: ')[-1].strip('"')
                
                if match:
                    interface = match.group(1)
                    ip = match.group(2)
                    
                    # Enhanced MAC address validation
                    if self.is_valid_mac(mac):
                        arp_data[ip] = {
                            'mac': mac.lower(),
                            'interface': interface,
                            'vendor': self.get_mac_vendor(mac),
                            'is_private': self.is_private_ip(ip)
                        }
        
        return arp_data
    
    def get_tcp_connections(self):
        """Get TCP connections with security analysis"""
        connections = []
        
        tcp_data = self.snmp_walk('TCP-MIB::tcpConnState')
        if not tcp_data:
            return connections
            
        for line in tcp_data.split('\n'):
            if ' = INTEGER: established' in line:
                match = re.search(r'(\d+\.\d+\.\d+\.\d+)\.(\d+)', line)
                if match:
                    ip = match.group(1)
                    port = int(match.group(2))
                    
                    conn_info = {
                        'ip': ip,
                        'port': port,
                        'is_external': not self.is_private_ip(ip),
                        'is_suspicious_port': port in self.suspicious_ports,
                        'service_name': self.get_service_name(port)
                    }
                    
                    connections.append(conn_info)
        
        return connections
    
    def get_interface_info(self):
        """Get interface information with security context"""
        interfaces = {}
        
        # Get interface descriptions
        if_data = self.snmp_walk('IF-MIB::ifDescr')
        if if_data:
            for line in if_data.split('\n'):
                if ' = STRING: ' in line:
                    parts = line.split('.')
                    if_index = parts[-1].split(' = ')[0]
                    if_name = line.split(' = STRING: ')[-1].strip('"')
                    
                    interfaces[if_index] = {
                        'name': if_name,
                        'is_wan': 'wan' in if_name.lower() or if_name == 'igb0',
                        'is_management': 'mgmt' in if_name.lower(),
                        'is_vpn': any(vpn in if_name.lower() for vpn in ['wg', 'ovpn', 'vpn'])
                    }
        
        # Get interface status
        if_status = self.snmp_walk('IF-MIB::ifOperStatus')
        if if_status:
            for line in if_status.split('\n'):
                if ' = INTEGER: ' in line:
                    parts = line.split('.')
                    if_index = parts[-1].split(' = ')[0]
                    status = line.split(' = INTEGER: ')[-1]
                    
                    if if_index in interfaces:
                        interfaces[if_index]['status'] = status
                        interfaces[if_index]['is_up'] = status == 'up(1)'
        
        return interfaces
    
    def get_firewall_stats(self):
        """Get firewall statistics with security metrics"""
        stats = {}
        
        pf_data = self.snmp_walk('enterprises.12325.1.200.1')
        if pf_data:
            for line in pf_data.split('\n'):
                if 'Counter64:' in line:
                    value = line.split('Counter64: ')[-1]
                    oid = line.split('enterprises.12325.1.200.1.')[-1].split(' = ')[0]
                    stats[f'pf_{oid}'] = int(value)
        
        return stats
    
    def is_valid_mac(self, mac):
        """Validate MAC address format"""
        mac_regex = re.compile(r'^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$')
        return bool(mac_regex.match(mac))
    
    def is_private_ip(self, ip):
        """Check if IP is private/rfc1918"""
        for range_prefix in self.private_ranges:
            if ip.startswith(range_prefix):
                return True
        return False
    
    def get_mac_vendor(self, mac):
        """Simple MAC vendor identification"""
        # This is a simplified version - in production you'd use a MAC vendor database
        mac_prefix = mac[:8].lower()
        
        vendor_map = {
            '00:1a:2b': 'QNAP',
            '1c:69:7a': 'Intel',
            'b8:27:eb': 'Raspberry Pi',
            '24:5e:be': 'QNAP',
            '40:ae:30': 'Unknown',
            'd0:cf:13': 'Unknown',
            'bc:24:11': 'Unknown'
        }
        
        return vendor_map.get(mac_prefix, 'Unknown')
    
    def get_service_name(self, port):
        """Get service name for port"""
        service_map = {
            22: 'SSH',
            23: 'Telnet',
            53: 'DNS',
            80: 'HTTP',
            443: 'HTTPS',
            3389: 'RDP',
            5900: 'VNC',
            1433: 'MSSQL',
            3306: 'MySQL',
            853: 'DNS over TLS'
        }
        
        return service_map.get(port, 'Unknown')
    
    def detect_threats(self, current_data):
        """Advanced threat detection"""
        threats = []
        
        # 1. Unknown Device Detection
        if 'arp_table' in self.baseline:
            current_macs = set(info['mac'] for info in current_data['arp_table'].values())
            baseline_macs = set(info['mac'] for info in self.baseline['arp_table'].values() if 'mac' in info.values())
            
            new_macs = current_macs - baseline_macs
            for ip, info in current_data['arp_table'].items():
                if info['mac'] in new_macs:
                    threat = {
                        'type': 'UNKNOWN_DEVICE',
                        'severity': 'WARNING',
                        'ip': ip,
                        'mac': info['mac'],
                        'vendor': info['vendor'],
                        'interface': info['interface'],
                        'is_external': not info['is_private']
                    }
                    threats.append(threat)
        
        # 2. Suspicious Connection Detection
        for conn in current_data['tcp_connections']:
            if conn['is_external'] and conn['is_suspicious_port']:
                threat = {
                    'type': 'SUSPICIOUS_EXTERNAL_CONNECTION',
                    'severity': 'WARNING',
                    'external_ip': conn['ip'],
                    'port': conn['port'],
                    'service': conn['service_name']
                }
                threats.append(threat)
        
        # 3. Interface Security Analysis
        for if_id, iface in current_data['interfaces'].items():
            if iface.get('is_wan') and not iface.get('is_up'):
                threat = {
                    'type': 'WAN_INTERFACE_DOWN',
                    'severity': 'CRITICAL',
                    'interface': iface['name']
                }
                threats.append(thread)
        
        # 4. VPN Tunnel Monitoring
        vpn_interfaces = [iface for iface in current_data['interfaces'].values() if iface.get('is_vpn')]
        for vpn_iface in vpn_interfaces:
            if not vpn_iface.get('is_up'):
                threat = {
                    'type': 'VPN_TUNNEL_DOWN',
                    'severity': 'WARNING',
                    'interface': vpn_iface['name']
                }
                threats.append(threat)
        
        # 5. Firewall State Analysis
        fw_stats = current_data.get('firewall_stats', {})
        if 'pf_3_1_0' in fw_stats:  # State table usage
            states = fw_stats['pf_3_1_0']
            if states > 200000:  # Very high state usage
                threat = {
                    'type': 'POTENTIAL_DOS_ATTACK',
                    'severity': 'CRITICAL',
                    'state_count': states,
                    'threshold': 200000
                }
                threats.append(threat)
        
        return threats
    
    def analyze_behavioral_patterns(self, current_data):
        """Analyze behavioral patterns for anomalies"""
        anomalies = []
        
        # Device count patterns
        current_device_count = len(current_data['arp_table'])
        self.history['device_count'].append(current_device_count)
        
        if len(self.history['device_count']) >= 10:
            avg_devices = sum(self.history['device_count']) / len(self.history['device_count'])
            if current_device_count > avg_devices * 1.5:  # 50% increase
                anomalies.append({
                    'type': 'DEVICE_COUNT_SPIKE',
                    'current': current_device_count,
                    'average': avg_devices,
                    'severity': 'WARNING'
                })
        
        # Connection count patterns
        current_conn_count = len(current_data['tcp_connections'])
        self.history['connection_count'].append(current_conn_count)
        
        if len(self.history['connection_count']) >= 10:
            avg_conns = sum(self.history['connection_count']) / len(self.history['connection_count'])
            if current_conn_count > avg_conns * 2.0:  # 100% increase
                anomalies.append({
                    'type': 'CONNECTION_COUNT_SPIKE',
                    'current': current_conn_count,
                    'average': avg_conns,
                    'severity': 'WARNING'
                })
        
        return anomalies
    
    def run_security_scan(self):
        """Run comprehensive security scan"""
        print(f"\n🔍 Advanced Security Scan - {datetime.datetime.now()}")
        print("=" * 60)
        
        # Collect current data
        current_data = {
            'arp_table': self.get_arp_table(),
            'tcp_connections': self.get_tcp_connections(),
            'interfaces': self.get_interface_info(),
            'firewall_stats': self.get_firewall_stats()
        }
        
        # Threat detection
        threats = self.detect_threats(current_data)
        
        # Behavioral analysis
        anomalies = self.analyze_behavioral_patterns(current_data)
        
        # Process and log threats
        threat_count = 0
        for threat in threats:
            threat_count += 1
            self.log_alert(
                threat['severity'], 
                f"Security threat detected: {threat['type']}", 
                threat,
                threat['type']
            )
        
        # Process and log anomalies
        for anomaly in anomalies:
            self.log_alert(
                anomaly.get('severity', 'INFO'),
                f"Behavioral anomaly: {anomaly['type']}",
                anomaly
            )
        
        # Update baseline
        self.baseline.update(current_data)
        self.save_baseline()
        
        # Summary
        print(f"\n📊 Scan Summary:")
        print(f"   Devices monitored: {len(current_data['arp_table'])}")
        print(f"   TCP connections: {len(current_data['tcp_connections'])}")
        print(f"   Interfaces: {len(current_data['interfaces'])}")
        print(f"   Security threats: {threat_count}")
        print(f"   Behavioral anomalies: {len(anomalies)}")
        
        if threat_count > 0:
            print(f"\n🚨 {threat_count} security threats detected! Check {self.threat_log}")
        
        return threat_count > 0

def main():
    monitor = AdvancedNetworkMonitor()
    
    print("🛡️  Advanced Network Security Monitor")
    print("   Monitoring for threats, anomalies, and configuration changes")
    print("   Press Ctrl+C to stop")
    
    try:
        while True:
            threats_detected = monitor.run_security_scan()
            
            # Sleep for 5 minutes (adjust as needed)
            sleep_time = 300
            print(f"\n⏰ Next scan in {sleep_time//60} minutes...")
            time.sleep(sleep_time)
            
    except KeyboardInterrupt:
        print("\n🛑 Security monitoring stopped by user")
    except Exception as e:
        print(f"❌ Monitoring error: {e}")

if __name__ == "__main__":
    main()