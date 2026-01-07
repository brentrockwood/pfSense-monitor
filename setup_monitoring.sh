#!/bin/bash

# Network Monitoring Setup Script
# Sets up the monitoring environment and dependencies

echo "🚀 Setting up Network Monitoring System..."

# Check if we're on macOS or Linux
if [[ "$OSTYPE" == "darwin"* ]]; then
    echo "📱 Detected macOS"
    
    # Check if Homebrew is installed
    if ! command -v brew &> /dev/null; then
        echo "❌ Homebrew not found. Please install Homebrew first."
        echo "   /bin/bash -c \"\$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)\""
        exit 1
    fi
    
    # Install required packages
    echo "📦 Installing required packages..."
    brew install net-snmp python3 matplotlib pandas
    
elif [[ "$OSTYPE" == "linux-gnu"* ]]; then
    echo "🐧 Detected Linux"
    
    # Check distribution
    if command -v apt-get &> /dev/null; then
        # Ubuntu/Debian
        echo "📦 Installing packages with apt..."
        sudo apt-get update
        sudo apt-get install -y snmp python3 python3-pip python3-venv
        
    elif command -v yum &> /dev/null; then
        # CentOS/RHEL
        echo "📦 Installing packages with yum..."
        sudo yum install -y net-snmp python3 python3-pip
        
    elif command -v dnf &> /dev/null; then
        # Fedora
        echo "📦 Installing packages with dnf..."
        sudo dnf install -y net-snmp python3 python3-pip
    fi
    
    # Install Python packages
    echo "🐍 Installing Python packages..."
    pip3 install --user matplotlib pandas
else
    echo "❌ Unsupported OS: $OSTYPE"
    exit 1
fi

# Create virtual environment
echo "🐍 Creating Python virtual environment..."
python3 -m venv venv
source venv/bin/activate

# Install Python dependencies
echo "📦 Installing Python dependencies..."
pip install matplotlib pandas

# Make scripts executable
echo "🔧 Making scripts executable..."
chmod +x network_monitor.py
chmod +x network_dashboard.py

# Test SNMP connectivity
echo "🔍 Testing SNMP connectivity to router..."
if [ -f .env ]; then
    source .env
    ROUTER_IP=$(python3 -c "import json; print(json.load(open('monitor_config.json'))['monitoring']['router_ip'])" 2>/dev/null || echo "192.168.1.1")
    if snmpwalk -v2c -c "${SNMP_COMMUNITY}" "${ROUTER_IP}" system &> /dev/null; then
        echo "✅ SNMP connectivity test passed"
    else
        echo "❌ SNMP connectivity test failed"
        echo "   Please check:"
        echo "   - Router IP address in monitor_config.json"
        echo "   - SNMP community string in .env file"
        echo "   - Network connectivity"
        echo "   - SNMP service enabled on router"
    fi
else
    echo "⚠️  .env file not found. Skipping SNMP connectivity test."
    echo "   Create .env file with: SNMP_COMMUNITY=your_community_string"
fi

# Create initial baseline
echo "📊 Creating initial baseline..."
python3 network_dashboard.py

echo ""
echo "✅ Setup complete!"
echo ""
echo "🎯 Next steps:"
echo "   1. Run dashboard:     ./network_dashboard.py"
echo "   2. Start monitoring:  ./network_monitor.py"
echo "   3. View alerts:       cat network_alerts.log"
echo "   4. Edit config:       nano monitor_config.json"
echo ""
echo "📈 Monitoring features:"
echo "   - Device discovery and tracking"
echo "   - Interface status monitoring"
echo "   - Firewall performance metrics"
echo "   - Configuration change detection"
echo "   - Anomaly detection and alerting"
echo ""
echo "🔧 Customization:"
echo "   - Edit monitor_config.json to adjust thresholds"
echo "   - Add known devices to reduce false positives"
echo "   - Configure email/webhook alerts"
echo ""