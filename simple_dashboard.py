#!/usr/bin/env python3
"""
Simple Network Monitoring Dashboard (No external dependencies)
Real-time visualization of network monitoring data
"""

import json
import datetime
import subprocess
import os
from collections import defaultdict
import re

class SimpleNetworkDashboard:
    def __init__(self, config_file="monitor_config.json"):
        try:
            with open(config_file, 'r') as f:
                self.config = json.load(f)
        except FileNotFoundError:
            self.config = {
                "monitoring": {
                    "router_ip": "192.168.1.1"
                },
                "known_devices": {}
            }
        
        self.router_ip = self.config['monitoring']['router_ip']
        self.community = os.getenv('SNMP_COMMUNITY') or self.config['monitoring'].get('community', 'public')
        self.alert_log = "network_alerts.log"
        
    def snmp_walk(self, oid):
        """Execute snmpwalk and return parsed results"""
        try:
            cmd = ['snmpwalk', '-v2c', '-c', self.community, self.router_ip, oid]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            if result.returncode != 0:
                return None
                
            return result.stdout.strip()
        except Exception as e:
            return None
    
    def get_current_data(self):
        """Get current monitoring data"""
        data = {
            'timestamp': datetime.datetime.now(),
            'arp_table': self.get_arp_table(),
            'interfaces': self.get_interface_info(),
            'firewall_stats': self.get_firewall_stats(),
            'tcp_connections': self.get_tcp_connections(),
            'system_info': self.get_system_info()
        }
        return data
    
    def get_system_info(self):
        """Get system information"""
        info = {}
        
        sys_desc = self.snmp_walk('SNMPv2-MIB::sysDescr.0')
        sys_contact = self.snmp_walk('SNMPv2-MIB::sysContact.0')
        sys_name = self.snmp_walk('SNMPv2-MIB::sysName.0')
        sys_uptime = self.snmp_walk('SNMPv2-MIB::sysUpTime.0')
        
        if sys_desc:
            info['description'] = sys_desc.split(' = STRING: ')[-1].strip('"')
        if sys_contact:
            info['contact'] = sys_contact.split(' = STRING: ')[-1].strip('"')
        if sys_name:
            info['name'] = sys_name.split(' = STRING: ')[-1].strip('"')
        if sys_uptime:
            uptime_str = sys_uptime.split(' = Timeticks: ')[-1].split(' ')[0].strip('()')
            info['uptime'] = int(uptime_str)
        
        return info
    
    def get_arp_table(self):
        """Get ARP table"""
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
                    arp_data[ip] = {
                        'mac': mac,
                        'interface': interface
                    }
        
        return arp_data
    
    def get_interface_info(self):
        """Get interface information"""
        interfaces = {}
        
        # Get interface descriptions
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
        
        # Get interface speeds
        if_speed = self.snmp_walk('IF-MIB::ifSpeed')
        if if_speed:
            for line in if_speed.split('\n'):
                if ' = Gauge32: ' in line:
                    parts = line.split('.')
                    if_index = parts[-1].split(' = ')[0]
                    speed = line.split(' = Gauge32: ')[-1]
                    
                    if if_index in interfaces:
                        interfaces[if_index]['speed'] = int(speed)
        
        return interfaces
    
    def get_firewall_stats(self):
        """Get firewall statistics"""
        stats = {}
        
        pf_data = self.snmp_walk('enterprises.12325.1.200.1')
        if pf_data:
            for line in pf_data.split('\n'):
                if 'Counter64:' in line:
                    value = line.split('Counter64: ')[-1]
                    oid = line.split('enterprises.12325.1.200.1.')[-1].split(' = ')[0]
                    stats[f'pf_{oid}'] = int(value)
        
        return stats
    
    def get_tcp_connections(self):
        """Get TCP connections"""
        connections = []
        
        tcp_data = self.snmp_walk('TCP-MIB::tcpConnState')
        if not tcp_data:
            return connections
            
        for line in tcp_data.split('\n'):
            if ' = INTEGER: established' in line:
                match = re.search(r'(\d+\.\d+\.\d+\.\d+)\.(\d+)', line)
                if match:
                    ip = match.group(1)
                    port = match.group(2)
                    connections.append({'ip': ip, 'port': int(port)})
        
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
    
    def format_bytes(self, bytes_val):
        """Format bytes to human readable"""
        for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
            if bytes_val < 1024.0:
                return f"{bytes_val:.1f} {unit}"
            bytes_val /= 1024.0
        return f"{bytes_val:.1f} PB"
    
    def format_speed(self, bps):
        """Format bits per second to human readable"""
        for unit in ['bps', 'Kbps', 'Mbps', 'Gbps']:
            if bps < 1000.0:
                return f"{bps:.1f} {unit}"
            bps /= 1000.0
        return f"{bps:.1f} Tbps"
    
    def format_uptime(self, timeticks):
        """Format timeticks to human readable"""
        seconds = timeticks / 100
        days = int(seconds // 86400)
        hours = int((seconds % 86400) // 3600)
        minutes = int((seconds % 3600) // 60)
        
        if days > 0:
            return f"{days}d {hours}h {minutes}m"
        elif hours > 0:
            return f"{hours}h {minutes}m"
        else:
            return f"{minutes}m"
    
    def generate_dashboard(self):
        """Generate text-based dashboard"""
        current_data = self.get_current_data()
        alerts = self.load_alerts()
        
        print("\n" + "="*80)
        print(f"🔍 NETWORK MONITORING DASHBOARD")
        print(f"   {current_data['timestamp'].strftime('%Y-%m-%d %H:%M:%S')}")
        print("="*80)
        
        # System Overview
        sys_info = current_data['system_info']
        print("\n📊 SYSTEM OVERVIEW")
        print("-" * 40)
        if 'name' in sys_info:
            print(f"Router: {sys_info['name']}")
        if 'uptime' in sys_info:
            print(f"Uptime: {self.format_uptime(sys_info['uptime'])}")
        print(f"Total Devices: {len(current_data['arp_table'])}")
        print(f"Active Interfaces: {len([i for i in current_data['interfaces'].values() if i.get('status') == 'up(1)'])}")
        print(f"TCP Connections: {len(current_data['tcp_connections'])}")
        
        # Interface Status
        print("\n🔌 INTERFACE STATUS")
        print("-" * 40)
        print(f"{'Interface':<12} {'Status':<8} {'Speed':<10} {'Type'}")
        print("-" * 50)
        
        for if_id, iface in sorted(current_data['interfaces'].items()):
            status = "🟢 UP" if iface.get('status') == 'up(1)' else "🔴 DOWN"
            speed = self.format_speed(iface.get('speed', 0)) if iface.get('speed', 0) > 0 else "N/A"
            
            # Determine interface type
            name = iface['name']
            if 'igb' in name:
                if_type = "Ethernet"
            elif 'wg' in name or 'ovpn' in name:
                if_type = "VPN"
            elif 'vlan' in name:
                if_type = "VLAN"
            elif 'lo' in name:
                if_type = "Loopback"
            else:
                if_type = "Other"
            
            print(f"{name:<12} {status:<8} {speed:<10} {if_type}")
        
        # Key Devices
        print("\n🖥️  KEY DEVICES")
        print("-" * 40)
        
        # Show known devices first
        known_devices = self.config.get('known_devices', {})
        device_list = []
        
        for device_name, device_info in known_devices.items():
            ip = device_info.get('ip', '')
            mac = device_info.get('mac', '')
            description = device_info.get('description', '')
            
            # Check if device is online
            if ip in current_data['arp_table']:
                status = "🟢 Online"
            else:
                status = "🔴 Offline"
            
            device_list.append((device_name, ip, mac, description, status))
        
        if device_list:
            print(f"{'Device':<12} {'IP':<15} {'MAC':<18} {'Status':<10}")
            print("-" * 65)
            for name, ip, mac, desc, status in device_list:
                print(f"{name:<12} {ip:<15} {mac:<18} {status:<10}")
        
        # All Devices Summary
        print(f"\n📱 ALL CONNECTED DEVICES ({len(current_data['arp_table'])} total)")
        print("-" * 40)
        
        # Group by interface
        devices_by_interface = defaultdict(list)
        for ip, info in current_data['arp_table'].items():
            devices_by_interface[info['interface']].append((ip, info['mac']))
        
        for interface, devices in sorted(devices_by_interface.items()):
            interface_name = "Unknown"
            for if_id, iface in current_data['interfaces'].items():
                if if_id == interface:
                    interface_name = iface['name']
                    break
            
            print(f"\n{interface_name} (Interface {interface}): {len(devices)} devices")
            
            # Show first few devices
            for ip, mac in devices[:3]:
                # Check if it's a known device
                known = False
                for device_name, device_info in known_devices.items():
                    if device_info.get('mac') == mac or device_info.get('ip') == ip:
                        print(f"  {device_name:<12} {ip:<15}")
                        known = True
                        break
                
                if not known:
                    print(f"  Unknown      {ip:<15} {mac}")
            
            if len(devices) > 3:
                print(f"  ... and {len(devices) - 3} more devices")
        
        # Firewall Statistics
        fw_stats = current_data['firewall_stats']
        if fw_stats:
            print("\n🛡️  FIREWALL STATISTICS")
            print("-" * 40)
            
            if 'pf_3_1_0' in fw_stats:
                states = fw_stats['pf_3_1_0']
                print(f"Active States: {states:,}")
                
                # Alert if high
                if states > 100000:
                    print(f"  ⚠️  High state table usage!")
            
            if 'pf_7_2_0' in fw_stats and 'pf_7_3_0' in fw_stats:
                packets_in = fw_stats['pf_7_2_0']
                packets_out = fw_stats['pf_7_3_0']
                print(f"Packets In: {packets_in:,}")
                print(f"Packets Out: {packets_out:,}")
                print(f"Total: {packets_in + packets_out:,}")
            
            if 'pf_7_7_0' in fw_stats and 'pf_7_8_0' in fw_stats:
                bytes_in = fw_stats['pf_7_7_0']
                bytes_out = fw_stats['pf_7_8_0']
                print(f"Traffic In: {self.format_bytes(bytes_in)}")
                print(f"Traffic Out: {self.format_bytes(bytes_out)}")
        
        # Recent Alerts
        recent_alerts = []
        try:
            for alert in alerts:
                alert_time = datetime.datetime.fromisoformat(alert['timestamp'].replace('Z', '+00:00'))
                if alert_time > datetime.datetime.now() - datetime.timedelta(hours=24):
                    recent_alerts.append(alert)
        except:
            pass
        
        if recent_alerts:
            print("\n🚨 RECENT ALERTS (24h)")
            print("-" * 40)
            for alert in recent_alerts[-5:]:  # Show last 5 alerts
                try:
                    timestamp = datetime.datetime.fromisoformat(alert['timestamp'].replace('Z', '+00:00'))
                    severity_icon = "🔴" if alert['severity'] == 'ERROR' else "🟡" if alert['severity'] == 'WARNING' else "🔵"
                    print(f"{severity_icon} [{timestamp.strftime('%H:%M')}] {alert['message']}")
                except:
                    print(f"  {alert['message']}")
        
        # Unknown Devices
        known_macs = set(device['mac'] for device in self.config.get('known_devices', {}).values())
        unknown_devices = []
        
        for ip, info in current_data['arp_table'].items():
            if info['mac'] not in known_macs:
                unknown_devices.append((ip, info['mac'], info['interface']))
        
        if unknown_devices:
            print("\n❓ UNKNOWN DEVICES")
            print("-" * 40)
            print(f"{'IP Address':<15} {'MAC Address':<18} {'Interface'}")
            print("-" * 50)
            
            for ip, mac, interface in unknown_devices[:10]:
                print(f"{ip:<15} {mac:<18} {interface}")
            
            if len(unknown_devices) > 10:
                print(f"... and {len(unknown_devices) - 10} more unknown devices")
        
        print("\n" + "="*80)
        print("💡 Tip: Run './network_monitor.py' to start continuous monitoring")
        print("="*80)

def main():
    dashboard = SimpleNetworkDashboard()
    dashboard.generate_dashboard()

if __name__ == "__main__":
    main()