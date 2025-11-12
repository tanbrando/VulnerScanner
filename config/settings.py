"""
Configuration settings for Network Vulnerability Scanner
"""
import os
from pathlib import Path
from dotenv import load_dotenv

# Load .env from project root (if present) so env vars (DB_TYPE, DB_HOST, etc.) are available
BASE_ENV_PATH = Path(__file__).resolve().parent.parent / '.env'
if BASE_ENV_PATH.exists():
    load_dotenv(BASE_ENV_PATH)
else:
    # fallback to default load (loads from CWD or system env)
    load_dotenv()

# Project root directory
BASE_DIR = Path(__file__).resolve().parent.parent

# Database settings
DATABASE = {
    'type': os.getenv('DB_TYPE', 'sqlite'),  # sqlite hoặc mysql
    'sqlite': {
        'path': BASE_DIR / 'data' / 'scanner.db'
    },
    'mysql': {
        'host': os.getenv('DB_HOST', 'localhost'),
        'port': int(os.getenv('DB_PORT', 3306)),
        'user': os.getenv('DB_USER', 'root'),
        'password': os.getenv('DB_PASSWORD', ''),
        'database': os.getenv('DB_NAME', 'vuln_scanner')
    }
}

# Scanning settings
SCAN_CONFIG = {
    'timeout': 5,  # seconds
    'max_threads': 10,
    'rate_limit': 100,  # packets per second
    'ports': {
        'common': [21, 22, 23, 25, 80, 110, 143, 443, 445, 3306, 3389, 5432, 8080, 8443],
        'full': range(1, 65536)
    }
}

# Discovery settings
DISCOVERY_CONFIG = {
    'timeout': 2,
    'retry': 2,
    'method': 'icmp'  # icmp, arp, tcp
}

# CVE API settings
CVE_APIS = {
    'nvd': {
        'enabled': True,
        'api_key': os.getenv('NVD_API_KEY', ''),
        'base_url': 'https://services.nvd.nist.gov/rest/json/cves/2.0',
        'rate_limit': 5  # requests per 30 seconds without API key
    },
    'vulners': {
        'enabled': True,
        'api_key': os.getenv('VULNERS_API_KEY', ''),
        'base_url': 'https://vulners.com/api/v3'
    }
}

# Risk scoring thresholds
RISK_THRESHOLDS = {
    'critical': 9.0,
    'high': 7.0,
    'medium': 4.0,
    'low': 0.1,
    'none': 0.0
}

# Logging settings
LOGGING = {
    'level': os.getenv('LOG_LEVEL', 'INFO'),
    'format': '{time:YYYY-MM-DD HH:mm:ss} | {level: <8} | {name}:{function}:{line} - {message}',
    'log_dir': BASE_DIR / 'logs',
    'rotation': '100 MB',
    'retention': '30 days'
}

# Report settings
REPORT_CONFIG = {
    'output_dir': BASE_DIR / 'reports',
    'formats': ['json', 'html', 'txt']
}