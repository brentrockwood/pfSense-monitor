#!/usr/bin/env python3
"""
Network Monitoring & Anomaly Detection Script
Monitors pfSense router via SNMP for security and performance issues
"""

import subprocess
import json
import time
import datetime
import re
import os
from collections import defaultdict, deque
import hashlib

class NetworkMonitor:
    def __init__(self, router_ip="192.168.1.1", community=None):
        self.router_ip = router_ip
        self.community = community or os.getenv('SNMP_COMMUNITY', 'public')
        self.baseline_file = "network_baseline.json"
        self.alert_log = "network_alerts.log"
        self.history = defaultdict(lambda: deque(maxlen=100))
        self.baseline = self.load_baseline()
        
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
    
    def log_alert(self, severity, message, details=None):
        """Log alerts with timestamp"""
        timestamp = datetime.datetime.now().isoformat()
        alert = {
            "timestamp": timestamp,
            "severity": severity,
            "message": message,
            "details": details or {}
        }
        
        print(f"[{severity.upper()}] {message}")
        
        with open(self.alert_log, 'a') as f:
            f.write(f"{json.dumps(alert)}\n")
    
    def snmp_walk(self, oid):
        """Execute snmpwalk and return parsed results"""
        try:
            # Use shorter timeout and no retries for faster failure detection
            cmd = ['snmpwalk', '-v2c', '-c', self.community, '-t', '5', '-r', '1', self.router_ip, oid]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            
            if result.returncode != 0:
                stderr = result.stderr.strip()
                if stderr and 'Timeout' not in stderr:  # Don't log every timeout
                    self.log_alert("DEBUG", f"SNMP query failed for {oid}: {stderr}")
                return None
                
            return result.stdout.strip()
        except subprocess.TimeoutExpired:
            # Only log timeout for unusual OIDs, not expected failures
            if 'enterprises.12325.1.200.1.1' in oid:  # Only log pfSense-specific timeouts
                self.log_alert("WARNING", f"SNMP query timed out for OID: {oid}")
            return None
        except Exception as e:
            self.log_alert("ERROR", f"SNMP query failed for {oid}: {e}")
            return None
    
    def get_system_info(self):
        """Get basic system information"""
        data = {}
        
        # System description and contact
        sys_desc = self.snmp_walk('SNMPv2-MIB::sysDescr.0')
        sys_contact = self.snmp_walk('SNMPv2-MIB::sysContact.0')
        sys_name = self.snmp_walk('SNMPv2-MIB::sysName.0')
        
        if sys_desc:
            data['description'] = sys_desc.split(' = STRING: ')[-1].strip('"')
        if sys_contact:
            data['contact'] = sys_contact.split(' = STRING: ')[-1].strip('"')
        if sys_name:
            data['name'] = sys_name.split(' = STRING: ')[-1].strip('"')
            
        return data
    
    def get_interface_info(self):
        """Get network interface information"""
        interfaces = {}
        
        # Get interface descriptions and status
        if_data = self.snmp_walk('IF-MIB::ifDescr')
        if not if_data:
            return interfaces
            
        for line in if_data.split('\n'):
            if ' = STRING: ' in line:
                parts = line.split('.')
                if_index = parts[-1].split(' = ')[0]
                if_name = line.split(' = STRING: ')[-1].strip('"')
                
                interfaces[if_index] = {'name': if_name}
        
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
                        
        return interfaces
    
    def get_arp_table(self):
        """Get ARP table (MAC to IP mappings)"""
        arp_data = {}
        
        # Get IP to MAC mappings
        ip_mac = self.snmp_walk('IP-MIB::ipNetToMediaPhysAddress')
        if not ip_mac:
            return arp_data
            
        for line in ip_mac.split('\n'):
            if ' = STRING: ' in line:
                # Parse format: IP-MIB::ipNetToMediaPhysAddress[interface][ip] = MAC
                match = re.search(r'\[(\d+)\](\d+\.\d+\.\d+\.\d+)', line)
                mac = line.split(' = STRING: ')[-1].strip('"')
                
                if match:
                    interface = match.group(1)
                    ip = match.group(2)
                    arp_data[ip] = {
                        'mac': mac,
                        'interface': interface
                    }
        
        return arp_data
    
    def get_firewall_stats(self):
        """Get pfSense firewall statistics"""
        stats = {}
        
        # Query specific pfSense metrics instead of entire tree
        # pfInfo group - basic pf state info
        pf_oids = [
            ('enterprises.12325.1.200.1.1.1.0', 'pf_running'),       # pfRunning
            ('enterprises.12325.1.200.1.1.2.0', 'pf_runtime'),       # pfRuntime
            ('enterprises.12325.1.200.1.1.3.0', 'pf_debug'),         # pfDebug
        ]
        
        for oid, name in pf_oids:
            result = self.snmp_walk(oid)
            if result and ' = ' in result:
                try:
                    if 'INTEGER:' in result:
                        value = result.split('INTEGER: ')[-1].strip()
                        stats[name] = int(value)
                    elif 'Timeticks:' in result:
                        # Extract timeticks value
                        match = re.search(r'\((\d+)\)', result)
                        if match:
                            stats[name] = int(match.group(1))
                    elif 'STRING:' in result:
                        value = result.split('STRING: ')[-1].strip('"')
                        stats[name] = value
                except (ValueError, IndexError) as e:
                    self.log_alert("DEBUG", f"Failed to parse {name}: {e}")
        
        return stats
    
    def get_tcp_connections(self):
        """Get active TCP connections"""
        connections = []
        
        tcp_data = self.snmp_walk('TCP-MIB::tcpConnState')
        if not tcp_data:
            return connections
            
        for line in tcp_data.split('\n'):
            if ' = INTEGER: established' in line:
                # Parse connection info
                match = re.search(r'(\d+\.\d+\.\d+\.\d+)\.(\d+)', line)
                if match:
                    ip = match.group(1)
                    port = match.group(2)
                    connections.append({'ip': ip, 'port': int(port)})
        
        return connections
    
    def check_baseline_changes(self, current_data, data_type):
        """Check for changes against baseline"""
        if data_type not in self.baseline:
            self.baseline[data_type] = current_data
            return []
        
        changes = []
        baseline_data = self.baseline[data_type]
        
        if data_type == 'arp_table':
            # Check for new/removed MAC addresses
            current_macs = set(data['mac'] for data in current_data.values())
            baseline_macs = set(data['mac'] for data in baseline_data.values() if 'mac' in baseline_data.values())
            
            new_macs = current_macs - baseline_macs
            removed_macs = baseline_macs - current_macs
            
            for ip, info in current_data.items():
                if info['mac'] in new_macs:
                    changes.append({
                        'type': 'NEW_DEVICE',
                        'ip': ip,
                        'mac': info['mac'],
                        'interface': info['interface']
                    })
            
            for mac in removed_macs:
                changes.append({
                    'type': 'DEVICE_REMOVED',
                    'mac': mac
                })
        
        elif data_type == 'interfaces':
            # Check for interface status changes
            for if_id, current_if in current_data.items():
                if if_id in baseline_data:
                    baseline_if = baseline_data[if_id]
                    if current_if.get('status') != baseline_if.get('status'):
                        changes.append({
                            'type': 'INTERFACE_STATUS_CHANGE',
                            'interface': current_if['name'],
                            'old_status': baseline_if.get('status'),
                            'new_status': current_if.get('status')
                        })
        
        elif data_type == 'system_info':
            # Check for system configuration changes
            for key, current_value in current_data.items():
                if key in baseline_data and baseline_data[key] != current_value:
                    changes.append({
                        'type': 'SYSTEM_CONFIG_CHANGE',
                        'field': key,
                        'old_value': baseline_data[key],
                        'new_value': current_value
                    })
        
        return changes
    
    def check_performance_anomalies(self, stats):
        """Check for performance anomalies"""
        anomalies = []
        
        # Check if pf is running
        if 'pf_running' in stats and stats['pf_running'] != 1:
            anomalies.append({
                'type': 'PF_NOT_RUNNING',
                'value': stats['pf_running']
            })
        
        # Monitor runtime changes (could indicate restarts)
        if 'pf_runtime' in stats:
            current_runtime = stats['pf_runtime']
            self.history['pf_runtime'].append(current_runtime)
            
            if len(self.history['pf_runtime']) >= 2:
                prev_runtime = self.history['pf_runtime'][-2]
                # If runtime decreased, pf was restarted
                if current_runtime < prev_runtime:
                    anomalies.append({
                        'type': 'PF_RESTART_DETECTED',
                        'previous_runtime': prev_runtime,
                        'current_runtime': current_runtime
                    })
        
        return anomalies
    
    def run_monitoring_cycle(self):
        """Run one complete monitoring cycle"""
        print(f"\n=== Monitoring Cycle: {datetime.datetime.now()} ===")
        
        # Collect data
        system_info = self.get_system_info()
        interfaces = self.get_interface_info()
        arp_table = self.get_arp_table()
        firewall_stats = self.get_firewall_stats()
        tcp_connections = self.get_tcp_connections()
        
        # Check for changes
        changes = []
        changes.extend(self.check_baseline_changes(arp_table, 'arp_table'))
        changes.extend(self.check_baseline_changes(interfaces, 'interfaces'))
        changes.extend(self.check_baseline_changes(system_info, 'system_info'))
        
        # Check for anomalies
        anomalies = self.check_performance_anomalies(firewall_stats)
        
        # Process alerts
        for change in changes:
            self.log_alert("INFO", f"Configuration change detected: {change['type']}", change)
        
        for anomaly in anomalies:
            self.log_alert("WARNING", f"Performance anomaly detected: {anomaly['type']}", anomaly)
        
        # Update baseline
        self.baseline['arp_table'] = arp_table
        self.baseline['interfaces'] = interfaces
        self.baseline['system_info'] = system_info
        self.save_baseline()
        
        # Summary
        print(f"Devices monitored: {len(arp_table)}")
        print(f"Interfaces: {len(interfaces)}")
        print(f"TCP connections: {len(tcp_connections)}")
        print(f"Changes detected: {len(changes)}")
        print(f"Anomalies detected: {len(anomalies)}")
        
        return len(changes) + len(anomalies) > 0

def main():
    monitor = NetworkMonitor()
    
    print("Starting Network Monitoring...")
    print("Press Ctrl+C to stop")
    
    try:
        while True:
            alerts_triggered = monitor.run_monitoring_cycle()
            
            # Sleep for 5 minutes (adjust as needed)
            sleep_time = 300
            print(f"Sleeping for {sleep_time} seconds...")
            time.sleep(sleep_time)
            
    except KeyboardInterrupt:
        print("\nMonitoring stopped by user")
    except Exception as e:
        print(f"Monitoring error: {e}")

if __name__ == "__main__":
    main()