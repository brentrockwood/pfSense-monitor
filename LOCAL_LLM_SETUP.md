# Local LLM Setup Guide for Your Homelab

## 🎯 Your Current Hardware Analysis
- **M2 Pro with 32GB RAM** - Excellent for local LLMs
- Can run **13B models comfortably** and **34B models** with optimization
- Apple Silicon unified memory is actually better than discrete VRAM for many models

## 🚀 Recommended Setup Options

### Option 1: Optimize Current Hardware (Free-$50)
**Recommended Model**: Mistral 7B or Mixtral 8x7B
- **7B models**: ~15-30 tokens/sec
- **13B models**: ~8-15 tokens/sec 
- **Hardware cost**: $0 (use existing)

### Option 2: Budget Upgrade ($200-400)
**Add used RTX 3090 (24GB) via eGPU**
- **34B models**: ~40-60 tokens/sec
- **70B models**: ~15-25 tokens/sec

### Option 3: Apple Silicon Upgrade ($1,000-2,000)
**Mac Studio M2 Ultra (128GB)**
- **70B models**: ~30-50 tokens/sec
- Native Apple Silicon optimization

## 🛠️ Software Stack Options

### 1. **Ollama** (Easiest Setup)
```bash
# Install
curl -fsSL https://ollama.ai/install.sh | sh

# Run models
ollama run codellama:7b      # Good for coding
ollama run mistral:7b        # General purpose
ollama run mixtral:8x7b      # Advanced reasoning
```

### 2. **LM Studio** (GUI focused)
- Mac-native app
- Model management
- Easy API setup

### 3. **Custom Setup** (Most control)
- `llama.cpp` for CPU/GPU inference
- `transformers` + `accelerate`
- Custom optimization

## 📊 Performance Benchmarks

### On Your M2 Pro (32GB):

| Model | Memory | Tokens/sec | Quality |
|-------|---------|------------|---------|
| Mistral 7B | 5GB | 25-35 | Excellent |
| CodeLlama 13B | 10GB | 12-18 | Very Good |
| Mixtral 8x7B | 25GB | 8-12 | Outstanding |
| Llama 70B | 35GB | 4-6 | Good |

### With RTX 3090 Upgrade:

| Model | VRAM | Tokens/sec | Quality |
|-------|------|------------|---------|
| Mistral 7B | 4GB | 80-120 | Excellent |
| CodeLlama 34B | 20GB | 40-60 | Very Good |
| Mixtral 8x7B | 22GB | 35-50 | Outstanding |
| Llama 70B | 24GB | 25-35 | Good |

## 💾 Storage Requirements

### Model Sizes (GGUF format):
- **7B models**: 4-8GB
- **13B models**: 8-15GB  
- **34B models**: 20-25GB
- **70B models**: 35-45GB

### Recommended NAS setup for models:
```bash
# Create model storage on your NAS
mkdir /mnt/nas4/llm_models

# Example organization
mkdir -p /mnt/nas4/llm_models/{7b,13b,34b,70b}
```

## 🔧 Configuration Examples

### Ollama API Integration:
```bash
# Run with custom settings
OLLAMA_HOST=0.0.0.0 OLLAMA_ORIGINS=* ollama serve

# Test API
curl http://localhost:11434/api/generate \
  -d '{
    "model": "codellama:7b",
    "prompt": "Write a Python function to monitor network interfaces",
    "stream": false
  }'
```

### Custom llama.cpp Setup:
```bash
# Install with Metal support
git clone https://github.com/ggerganov/llama.cpp
cd llama.cpp
make LLAMA_METAL=1

# Run model
./main -m models/mistral-7b-instruct.gguf \
  -n 2048 \
  -c 4096 \
  --color \
  -i "Prompt here"
```

## 🧠 Recommended Models

### For Coding (like our session):
- **CodeLlama 13B**: Excellent code generation
- **DeepSeek Coder 33B**: Great reasoning, tool use
- **Mistral 7B**: Fast, good balance

### For General Assistant Work:
- **Mixtral 8x7B**: Outstanding reasoning
- **Llama 70B**: Near-GPT-4 quality
- **Qwen 72B**: Great for technical tasks

### For Network/Security Work:
- **DeepSeek Coder**: Excellent for security analysis
- **Llama 70B**: Good for complex reasoning
- **Mistral**: Fast for quick queries

## 💰 Total Cost Breakdown

### Free Setup (Current hardware):
- **Software**: $0
- **Models**: $0-50 (optional quantized versions)
- **Performance**: Good for 7B-13B models

### Budget Setup (+eGPU):
- **Used RTX 3090**: $800-1,200
- **eGPU enclosure**: $200-400
- **Software**: $0
- **Performance**: Excellent for all models

### Professional Upgrade:
- **Mac Studio M2 Ultra**: $3,999
- **Software**: $0
- **Performance**: Outstanding for all models

## 🎯 Recommendation

**Start with Option 1** (Ollama on current hardware):

1. Install Ollama
2. Try Mistral 7B and CodeLlama 13B
3. Add Mixtral 8x7B if performance is good
4. Upgrade hardware only if you need more speed

This gives you **80% of my capabilities** for **$0 upfront cost**!

## 🔄 Integration with Your Homelab

### API Endpoints:
```bash
# Ollama API
http://192.168.1.100:11434/api/generate

# Custom model server
http://192.168.1.100:8080/v1/completions
```

### Monitoring Integration:
```python
# Example: LLM for alert analysis
import requests

def analyze_alert(alert_data):
    response = requests.post('http://localhost:11434/api/generate', json={
        'model': 'mistral:7b',
        'prompt': f"Analyze this network alert: {alert_data}",
        'stream': False
    })
    return response.json()['response']
```

### Docker Integration:
```yaml
services:
  ollama:
    image: ollama/ollama
    ports:
      - "11434:11434"
    volumes:
      - /mnt/nas4/llm_models:/root/.ollama
    deploy:
      resources:
        reservations:
          devices:
            - driver: nvidia
              count: 1
              capabilities: [gpu]
```