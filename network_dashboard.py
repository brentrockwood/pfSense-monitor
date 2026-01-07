#!/usr/bin/env python3
"""
Network Monitoring Dashboard
Real-time visualization of network monitoring data
"""

import json
import datetime
import subprocess
import os
from collections import defaultdict
import matplotlib.pyplot as plt
import matplotlib.dates as mdates
from matplotlib.animation import FuncAnimation
import pandas as pd

class NetworkDashboard:
    def __init__(self, config_file="monitor_config.json"):
        with open(config_file, 'r') as f:
            self.config = json.load(f)
        
        self.router_ip = self.config['monitoring']['router_ip']
        self.community = os.getenv('SNMP_COMMUNITY') or self.config['monitoring'].get('community', 'public')
        self.alert_log = "network_alerts.log"
        
    def get_current_data(self):
        """Get current monitoring data"""
        data = {
            'timestamp': datetime.datetime.now(),
            'arp_table': self.get_arp_table(),
            'interfaces': self.get_interface_info(),
            'firewall_stats': self.get_firewall_stats(),
            'tcp_connections': self.get_tcp_connections()
        }
        return data
    
    def get_arp_table(self):
        """Get ARP table"""
        arp_data = {}
        try:
            cmd = ['snmpwalk', '-v2c', '-c', self.community, self.router_ip, 'IP-MIB::ipNetToMediaPhysAddress']
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0:
                for line in result.stdout.strip().split('\n'):
                    if ' = STRING: ' in line:
                        import re
                        match = re.search(r'\[(\d+)\](\d+\.\d+\.\d+\.\d+)', line)
                        mac = line.split(' = STRING: ')[-1].strip('"')
                        
                        if match:
                            interface = match.group(1)
                            ip = match.group(2)
                            arp_data[ip] = {
                                'mac': mac,
                                'interface': interface
                            }
        except Exception as e:
            print(f"Error getting ARP data: {e}")
        
        return arp_data
    
    def get_interface_info(self):
        """Get interface information"""
        interfaces = {}
        try:
            # Get interface descriptions
            cmd = ['snmpwalk', '-v2c', '-c', self.community, self.router_ip, 'IF-MIB::ifDescr']
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0:
                for line in result.stdout.strip().split('\n'):
                    if ' = STRING: ' in line:
                        parts = line.split('.')
                        if_index = parts[-1].split(' = ')[0]
                        if_name = line.split(' = STRING: ')[-1].strip('"')
                        interfaces[if_index] = {'name': if_name}
            
            # Get interface status
            cmd = ['snmpwalk', '-v2c', '-c', self.community, self.router_ip, 'IF-MIB::ifOperStatus']
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0:
                for line in result.stdout.strip().split('\n'):
                    if ' = INTEGER: ' in line:
                        parts = line.split('.')
                        if_index = parts[-1].split(' = ')[0]
                        status = line.split(' = INTEGER: ')[-1]
                        
                        if if_index in interfaces:
                            interfaces[if_index]['status'] = status
                            
        except Exception as e:
            print(f"Error getting interface data: {e}")
        
        return interfaces
    
    def get_firewall_stats(self):
        """Get firewall statistics"""
        stats = {}
        try:
            cmd = ['snmpwalk', '-v2c', '-c', self.community, self.router_ip, 'enterprises.12325.1.200.1']
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0:
                for line in result.stdout.strip().split('\n'):
                    if 'Counter64:' in line:
                        value = line.split('Counter64: ')[-1]
                        oid = line.split('enterprises.12325.1.200.1.')[-1].split(' = ')[0]
                        stats[f'pf_{oid}'] = int(value)
        except Exception as e:
            print(f"Error getting firewall stats: {e}")
        
        return stats
    
    def get_tcp_connections(self):
        """Get TCP connections"""
        connections = []
        try:
            cmd = ['snmpwalk', '-v2c', '-c', self.community, self.router_ip, 'TCP-MIB::tcpConnState']
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0:
                for line in result.stdout.strip().split('\n'):
                    if ' = INTEGER: established' in line:
                        import re
                        match = re.search(r'(\d+\.\d+\.\d+\.\d+)\.(\d+)', line)
                        if match:
                            ip = match.group(1)
                            port = match.group(2)
                            connections.append({'ip': ip, 'port': int(port)})
        except Exception as e:
            print(f"Error getting TCP connections: {e}")
        
        return connections
    
    def load_alerts(self):
        """Load alert history"""
        alerts = []
        try:
            with open(self.alert_log, 'r') as f:
                for line in f:
                    if line.strip():
                        alerts.append(json.loads(line.strip()))
        except FileNotFoundError:
            pass
        
        return alerts
    
    def generate_dashboard(self):
        """Generate text-based dashboard"""
        current_data = self.get_current_data()
        alerts = self.load_alerts()
        
        print("\n" + "="*80)
        print(f"NETWORK MONITORING DASHBOARD - {current_data['timestamp'].strftime('%Y-%m-%d %H:%M:%S')}")
        print("="*80)
        
        # System Overview
        print("\n📊 SYSTEM OVERVIEW")
        print("-" * 40)
        print(f"Total Devices: {len(current_data['arp_table'])}")
        print(f"Active Interfaces: {len([i for i in current_data['interfaces'].values() if i.get('status') == 'up(1)'])}")
        print(f"TCP Connections: {len(current_data['tcp_connections'])}")
        
        # Interface Status
        print("\n🔌 INTERFACE STATUS")
        print("-" * 40)
        for if_id, iface in current_data['interfaces'].items():
            status = "🟢 UP" if iface.get('status') == 'up(1)' else "🔴 DOWN"
            print(f"{iface['name']:<15} {status}")
        
        # Top Devices by Traffic
        print("\n🖥️  CONNECTED DEVICES")
        print("-" * 40)
        print(f"{'IP Address':<15} {'MAC Address':<18} {'Interface'}")
        print("-" * 50)
        
        for ip, info in list(current_data['arp_table'].items())[:10]:
            print(f"{ip:<15} {info['mac']:<18} {info['interface']}")
        
        if len(current_data['arp_table']) > 10:
            print(f"... and {len(current_data['arp_table']) - 10} more devices")
        
        # Firewall Statistics
        fw_stats = current_data['firewall_stats']
        if fw_stats:
            print("\n🛡️  FIREWALL STATISTICS")
            print("-" * 40)
            if 'pf_3_1_0' in fw_stats:
                print(f"Active States: {fw_stats['pf_3_1_0']:,}")
            if 'pf_7_2_0' in fw_stats:
                print(f"Packets In: {fw_stats['pf_7_2_0']:,}")
            if 'pf_7_3_0' in fw_stats:
                print(f"Packets Out: {fw_stats['pf_7_3_0']:,}")
        
        # Recent Alerts
        recent_alerts = [a for a in alerts if datetime.datetime.fromisoformat(a['timestamp'].replace('Z', '+00:00')) > datetime.datetime.now() - datetime.timedelta(hours=24)]
        
        if recent_alerts:
            print("\n🚨 RECENT ALERTS (24h)")
            print("-" * 40)
            for alert in recent_alerts[-5:]:  # Show last 5 alerts
                timestamp = datetime.datetime.fromisoformat(alert['timestamp'].replace('Z', '+00:00'))
                print(f"[{timestamp.strftime('%H:%M')}] {alert['severity'].upper()}: {alert['message']}")
        
        # Unknown Devices
        known_macs = set(device['mac'] for device in self.config['known_devices'].values())
        unknown_devices = [info for info in current_data['arp_table'].values() if info['mac'] not in known_macs]
        
        if unknown_devices:
            print("\n❓ UNKNOWN DEVICES")
            print("-" * 40)
            print(f"{'MAC Address':<18} {'IP Address':<15}")
            print("-" * 35)
            for device in unknown_devices[:5]:
                # Find IP for this MAC
                ip = next((ip for ip, info in current_data['arp_table'].items() if info['mac'] == device['mac']), 'Unknown')
                print(f"{device['mac']:<18} {ip:<15}")
            
            if len(unknown_devices) > 5:
                print(f"... and {len(unknown_devices) - 5} more unknown devices")
        
        print("\n" + "="*80)

def main():
    dashboard = NetworkDashboard()
    dashboard.generate_dashboard()

if __name__ == "__main__":
    main()