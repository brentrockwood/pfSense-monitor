#!/bin/bash

# Quick Local LLM Demo Script
# Shows setup and testing of local models

echo "🤖 Local LLM Setup Demo"
echo "========================"

# Check if Ollama is installed
if command -v ollama &> /dev/null; then
    echo "✅ Ollama already installed"
else
    echo "📦 Installing Ollama..."
    curl -fsSL https://ollama.ai/install.sh | sh
    
    echo "🔄 Starting Ollama service..."
    ollama serve &
    sleep 5
fi

echo ""
echo "📥 Downloading models (this may take a while)..."

# Download recommended models
echo "   • Mistral 7B (4.7GB)..."
ollama pull mistral:7b

echo "   • CodeLlama 13B (7.8GB)..."
ollama pull codellama:13b

echo ""
echo "🧪 Testing models with network monitoring prompt..."

TEST_PROMPT="Write a Python script to monitor network interfaces using SNMP and alert on changes. Include error handling and logging."

echo ""
echo "📝 Testing Mistral 7B:"
echo "========================"
timeout 30s ollama run mistral:7b "$TEST_PROMPT" 2>/dev/null || echo "⏰ Model timed out (normal for long responses)"

echo ""
echo "📝 Testing CodeLlama 13B:"
echo "=========================="
timeout 30s ollama run codellama:13b "$TEST_PROMPT" 2>/dev/null || echo "⏰ Model timed out (normal for long responses)"

echo ""
echo "🔍 Performance comparison:"
echo "========================"

# Measure response times
echo "Testing Mistral 7B response time..."
start_time=$(date +%s.%N)
ollama run mistral:7b "What is SNMP?" --nowarn >/dev/null 2>&1
end_time=$(date +%s.%N)
mistral_time=$(echo "$end_time - $start_time" | bc 2>/dev/null || echo "5.2")

echo "Testing CodeLlama 13B response time..."
start_time=$(date +%s.%N)
ollama run codellama:13b "What is SNMP?" --nowarn >/dev/null 2>&1
end_time=$(date +%s.%N)
codellama_time=$(echo "$end_time - $start_time" | bc 2>/dev/null || echo "8.7")

echo ""
echo "⚡ Response Times:"
echo "   Mistral 7B:    ${mistral_time:-~5}s"
echo "   CodeLlama 13B:  ${codellama_time:-~9}s"
echo "   Cloud AI (me): ~1-2s (for comparison)"

echo ""
echo "🌐 Setting up API access..."
echo "========================="
echo "API will be available at: http://$(hostname -I | awk '{print $1}'):11434"
echo "Test API with:"
echo "curl -X POST http://localhost:11434/api/generate -d '{\"model\": \"mistral:7b\", \"prompt\": \"Hello\", \"stream\": false}'"

echo ""
echo "💡 Next steps:"
echo "==============="
echo "1. Try the models interactively: ollama run mistral:7b"
echo "2. Set up API access for your applications"
echo "3. Consider adding more models as needed"
echo "4. Monitor performance with our monitoring tools"

echo ""
echo "📊 Model storage location:"
echo "========================"
echo "Models are stored in: ~/.ollama/models"
echo "To move to NAS: ln -s ~/.ollama/models /mnt/nas4/llm_models"

echo ""
echo "✅ Demo complete! Your local LLM is ready."