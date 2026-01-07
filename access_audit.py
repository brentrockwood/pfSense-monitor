#!/usr/bin/env python3
"""
System Access Audit Tool
Verifies what files were accessed and when
"""

import os
import subprocess
import datetime
import json
from pathlib import Path

class AccessAuditor:
    def __init__(self, base_path="/Users/br"):
        self.base_path = Path(base_path)
        self.audit_log = "access_audit.json"
        
    def get_recent_files(self, hours=24):
        """Find files modified in last N hours"""
        recent_files = []
        
        try:
            # Use find to get recently modified files
            result = subprocess.run([
                'find', str(self.base_path), 
                '-type', 'f', 
                '-mtime', f'-{hours//24}',
                '-ls'
            ], capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0:
                for line in result.stdout.strip().split('\n'):
                    if line and not line.startswith('find:'):
                        parts = line.split()
                        if len(parts) >= 11:
                            file_path = ' '.join(parts[10:])
                            recent_files.append({
                                'path': file_path,
                                'size': int(parts[6]) if parts[6].isdigit() else 0,
                                'modified': datetime.datetime.fromtimestamp(int(parts[8]))
                            })
        except Exception as e:
            print(f"Error getting recent files: {e}")
        
        return recent_files
    
    def check_sensitive_directories(self):
        """Check access to sensitive directories"""
        sensitive_dirs = [
            'Desktop', 'Documents', 'Downloads', 
            'Music', 'Movies', 'Pictures',
            '.ssh', '.gnupg'
        ]
        
        accessed_sensitive = []
        
        for sensitive_dir in sensitive_dirs:
            sensitive_path = self.base_path / sensitive_dir
            if sensitive_path.exists():
                try:
                    # Check for recent access
                    result = subprocess.run([
                        'find', str(sensitive_path),
                        '-type', 'f',
                        '-atime', '-1',  # Accessed in last day
                        '-ls'
                    ], capture_output=True, text=True, timeout=10)
                    
                    if result.returncode == 0 and result.stdout.strip():
                        accessed_sensitive.append({
                            'directory': sensitive_dir,
                            'files_accessed': len(result.stdout.strip().split('\n'))
                        })
                except Exception as e:
                    print(f"Error checking {sensitive_dir}: {e}")
        
        return accessed_sensitive
    
    def check_network_docs_access(self):
        """Check specific access to network docs"""
        network_docs_path = self.base_path / 'src' / 'network-docs'
        
        if not network_docs_path.exists():
            return []
        
        accessed_files = []
        
        try:
            result = subprocess.run([
                'find', str(network_docs_path),
                '-type', 'f',
                '-mtime', '-1',  # Modified in last day
                '-ls'
            ], capture_output=True, text=True, timeout=10)
            
            if result.returncode == 0:
                for line in result.stdout.strip().split('\n'):
                    if line and not line.startswith('find:'):
                        parts = line.split()
                        if len(parts) >= 11:
                            file_path = ' '.join(parts[10:])
                            accessed_files.append({
                                'path': file_path,
                                'modified': datetime.datetime.fromtimestamp(int(parts[8]))
                            })
        except Exception as e:
            print(f"Error checking network docs: {e}")
        
        return accessed_files
    
    def get_macos_security_logs(self):
        """Check macOS security logs"""
        security_events = []
        
        try:
            # Check for recent security-related events
            result = subprocess.run([
                'log', 'show',
                '--predicate', 'eventMessage CONTAINS[c] "auth" OR eventMessage CONTAINS[c] "access"',
                '--info',
                '--last', '1h',
                '--style', 'compact'
            ], capture_output=True, text=True, timeout=10)
            
            if result.returncode == 0:
                for line in result.stdout.strip().split('\n'):
                    if line and ('network' in line.lower() or 'file' in line.lower()):
                        security_events.append({
                            'timestamp': datetime.datetime.now(),
                            'event': line[:200]  # Truncate long lines
                        })
        except Exception as e:
            print(f"Error checking security logs: {e}")
        
        return security_events
    
    def generate_audit_report(self):
        """Generate comprehensive audit report"""
        report = {
            'audit_time': datetime.datetime.now().isoformat(),
            'recent_files': self.get_recent_files(),
            'sensitive_access': self.check_sensitive_directories(),
            'network_docs_access': self.check_network_docs_access(),
            'security_events': self.get_macos_security_logs()
        }
        
        # Save audit report
        with open(self.audit_log, 'w') as f:
            json.dump(report, f, indent=2, default=str)
        
        return report
    
    def display_summary(self, report):
        """Display audit summary"""
        print("\n" + "="*60)
        print("🔍 SYSTEM ACCESS AUDIT REPORT")
        print("="*60)
        
        print(f"\n📅 Audit Time: {report['audit_time']}")
        
        # Recent files
        recent_files = report['recent_files']
        print(f"\n📁 Files Modified (last 24h): {len(recent_files)}")
        
        # Filter to user directories (exclude system/hidden)
        user_files = [f for f in recent_files if '/.config/' in f['path'] or '/src/' in f['path']]
        
        if user_files:
            print(f"   User-related files: {len(user_files)}")
            for file in user_files[:5]:
                print(f"     • {file['path']}")
                print(f"       Modified: {file['modified']}")
        
        # Sensitive directory access
        sensitive = report['sensitive_access']
        if sensitive:
            print(f"\n⚠️  Sensitive Directory Access:")
            for item in sensitive:
                print(f"   • {item['directory']}: {item['files_accessed']} files")
        else:
            print(f"\n✅ No recent access to sensitive directories")
        
        # Network docs access
        network_docs = report['network_docs_access']
        if network_docs:
            print(f"\n📋 Network Documentation Access: {len(network_docs)} files")
            for file in network_docs[:5]:
                print(f"   • {os.path.basename(file['path'])}")
        else:
            print(f"\n📋 No recent network documentation changes")
        
        # Security events
        security = report['security_events']
        if security:
            print(f"\n🛡️  Security Events: {len(security)}")
            for event in security[:3]:
                print(f"   • {event['event']}")
        
        print(f"\n📄 Full audit saved to: {self.audit_log}")
        print("="*60)

def main():
    auditor = AccessAuditor()
    report = auditor.generate_audit_report()
    auditor.display_summary(report)

if __name__ == "__main__":
    main()