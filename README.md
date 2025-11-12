# 🛡️ Network Vulnerability Scanner

Advanced automated security assessment tool for network infrastructure.

## 🌟 Features

- ✅ **Host Discovery**: ICMP, ARP, TCP probes
- ✅ **Port Scanning**: Powered by Nmap
- ✅ **Service Detection**: Banner grabbing & version detection
- ✅ **CVE Mapping**: Real-time vulnerability lookup from NVD
- ✅ **Risk Assessment**: CVSS-based scoring with recommendations
- ✅ **Multiple Reports**: JSON, HTML, TXT formats
- ✅ **Database Storage**: MySQL/SQLite support
- ✅ **Beautiful CLI**: Rich terminal interface

## 📦 Installation

### Prerequisites

- Python 3.10+
- Nmap (https://nmap.org/download.html)
- MySQL (XAMPP) - Optional

### Setup

```bash
# Clone repository
git clone <repo-url>
cd VulnerScanner

# Create virtual environment
python -m venv venv

# Activate (Windows)
venv\Scripts\activate

# Activate (Linux/Mac)
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Configure database (optional)
cp .env.example .env
# Edit .env with your settings
```

## 🚀 Usage

### Command Line Mode

```bash
# Scan single host
python main.py --target 192.168.1.1

# Scan network range
python main.py --target 192.168.1.0/24

# Scan specific ports
python main.py --target 192.168.1.1 --ports 80,443,22,3306

# Custom discovery method
python main.py --target 192.168.1.0/24 --discovery tcp

# Save to custom directory
python main.py --target 192.168.1.1 --output /path/to/reports
```

### Interactive Mode

```bash
python main.py --interactive
```

### Quick Launchers

```bash
# Linux/Mac
./scanner --target 192.168.1.0/24

# Windows
scanner.bat --target 192.168.1.0/24
```

## 📊 Output

### Terminal Output
- Real-time progress tracking
- Vulnerability summary
- Risk assessment
- Service details

### Reports
- **HTML**: Beautiful web-based report
- **JSON**: Machine-readable data
- **TXT**: Plain text summary

## 🗂️ Project Structure

```
VulnerScanner/
├── main.py                 # CLI entry point
├── config/
│   └── settings.py        # Configuration
├── src/
│   ├── discovery/         # Host discovery
│   ├── scanner/           # Port scanning
│   ├── parser/            # Banner parsing
│   ├── mapping/           # CVE mapping
│   ├── risk_assessor/     # Risk calculation
│   ├── storage/           # Database
│   ├── reporter/          # Report generation
│   └── orchestrator/      # Workflow coordination
├── data/                  # SQLite database
├── logs/                  # Application logs
├── reports/               # Generated reports
└── requirements.txt
```

## ⚙️ Configuration

Edit `.env` file:

```bash
# Database
DB_TYPE=mysql
DB_HOST=localhost
DB_USER=root
DB_PASSWORD=
DB_NAME=vuln_scanner

# NVD API (optional, for higher rate limits)
NVD_API_KEY=your_key_here

# Logging
LOG_LEVEL=INFO
```

## 🧪 Testing

```bash
# Test individual modules
python test/test_discovery.py
python test/test_scanner.py
python test/test_mapping.py
python test/test_risk_assessor.py
python test/test_orchestrator.py

# Quick scan localhost
python main.py --target 127.0.0.1
```

## 📝 Examples

### Scan XAMPP Server

```bash
python main.py --target 127.0.0.1 --ports 80,443,3306
```

### Scan Local Network

```bash
python main.py --target 192.168.1.0/24 --discovery icmp
```

### Full Scan with All Options

```bash
python main.py \
  --target 192.168.1.0/24 \
  --ports common \
  --discovery all \
  --output custom_reports/
```

## 🛠️ Development

```bash
# Setup development environment
python -m venv venv
source venv/bin/activate  # or venv\Scripts\activate on Windows
pip install -r requirements.txt

# Run tests
pytest test/

# Check logs
tail -f logs/scanner.log
```

## 📄 License

MIT License - See LICENSE file

## 👤 Author

**tanbrando**
- GitHub: [@tanbrando](https://github.com/tanbrando)

## 🙏 Acknowledgments

- NIST NVD for CVE data
- Nmap for port scanning
- Rich library for beautiful terminal UI