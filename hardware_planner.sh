#!/bin/bash
# Local LLM Hardware Planning Script

echo "🔍 Local LLM Hardware Assessment Tool"
echo "======================================"

# Check current system
echo "📊 Current System Analysis:"
echo "RAM: $(sysctl -n hw.memsize | awk '{printf "%.1f GB", $1/1024^3}')"
echo "CPU: $(sysctl -n machdep.cpu.brand_string)"
echo "Cores: $(sysctl -n hw.ncpu)"

# Check for GPU
if command -v nvidia-smi &> /dev/null; then
    echo "GPU: $(nvidia-smi --query-gpu=name --format=csv,noheader,nounits | head -1)"
    echo "VRAM: $(nvidia-smi --query-gpu=memory.total --format=csv,noheader,nounits | head -1) MB"
elif command -v system_profiler &> /dev/null; then
    echo "GPU: $(system_profiler SPDisplaysDataType | grep 'Chipset Model' | head -1 | cut -d: -f2 | xargs)"
    echo "Note: Apple Silicon - unified memory architecture"
else
    echo "GPU: No dedicated GPU detected"
fi

echo ""
echo "🎯 Model Recommendations Based on Hardware:"
echo "=========================================="

# Detect hardware and recommend
if command -v nvidia-smi &> /dev/null; then
    VRAM=$(nvidia-smi --query-gpu=memory.total --format=csv,noheader,nounits | head -1)
    if [ "$VRAM" -lt 12000 ]; then
        echo "• 7B models (8-12GB VRAM) - Good for basic assistance"
    elif [ "$VRAM" -lt 24000 ]; then
        echo "• 13B models (16-24GB VRAM) - Solid daily workhorse"
    elif [ "$VRAM" -lt 48000 ]; then
        echo "• 34B models (32-48GB VRAM) - Advanced coding & analysis"
    else
        echo "• 70B+ models (48GB+ VRAM) - Near-parity with cloud models"
    fi
else
    echo "• CPU-only: 7B models recommended"
    echo "• Consider M-series Mac or add GPU for better performance"
fi

echo ""
echo "💰 Cost Estimate for Hardware Setup:"
echo "==================================="

# Check if we're on Mac
if [[ "$(uname)" == "Darwin" ]]; then
    if [[ "$(uname -m)" == "arm64" ]]; then
        echo "🍎 Apple Silicon Options:"
        echo "• Mac Mini M2 (24GB): $1,099 - Great for 7B-13B models"
        echo "• Mac Studio M2 (64GB): $1,999 - Good for 13B-34B models" 
        echo "• Mac Studio M2 Ultra (128GB): $3,999 - Excellent for all models"
    else
        echo "🍎 Intel Mac Options:"
        echo "• Add eGPU enclosure + RTX 3090: $1,500-2,000"
    fi
else
    echo "🖥️ Linux/Windows Options:"
    echo "• RTX 4090 (24GB VRAM): $1,600 - Best consumer card"
    echo "• RTX 3090 (24GB VRAM): $800-1,000 - Great value"
    echo "• Used RTX A6000 (48GB VRAM): $2,000-3,000 - Professional tier"
fi

echo ""
echo "⚡ Performance Comparison:"
echo "=========================="
echo "Cloud Model (me): ~100 tokens/sec"
echo "7B Local: ~20-40 tokens/sec (CPU), ~60-100 tokens/sec (GPU)"
echo "13B Local: ~10-20 tokens/sec (CPU), ~40-80 tokens/sec (GPU)"
echo "34B Local: ~5-15 tokens/sec (GPU)"
echo "70B Local: ~3-10 tokens/sec (GPU)"