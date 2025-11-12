"""
Scanner utility functions
"""
import re
from typing import Dict, List, Optional
from loguru import logger


def parse_nmap_ports(port_string: str) -> List[int]:
    """
    Parse Nmap-style port string
    
    Examples:
        '80,443,22' -> [80, 443, 22]
        '1-100' -> [1, 2, 3, ..., 100]
        '80,443,1000-1010' -> [80, 443, 1000, 1001, ..., 1010]
    """
    ports = []
    
    for part in port_string.split(','):
        if '-' in part:
            start, end = map(int, part.split('-'))
            ports.extend(range(start, end + 1))
        else:
            ports.append(int(part))
    
    return sorted(list(set(ports)))


def extract_version(banner: str) -> Optional[str]:
    """Extract version number from banner"""
    # Common version patterns
    patterns = [
        r'(\d+\.\d+\.\d+)',
        r'(\d+\.\d+)',
        r'v(\d+\.\d+\.\d+)',
        r'version\s*(\d+\.\d+)',
    ]
    
    for pattern in patterns:
        match = re.search(pattern, banner, re.IGNORECASE)
        if match:
            return match.group(1)
    
    return None


def categorize_port(port: int) -> str:
    """Categorize port by number"""
    if port < 1024:
        return 'well-known'
    elif port < 49152:
        return 'registered'
    else:
        return 'dynamic'


def get_service_by_port(port: int) -> str:
    """Get common service name by port number"""
    common_services = {
        20: 'ftp-data',
        21: 'ftp',
        22: 'ssh',
        23: 'telnet',
        25: 'smtp',
        53: 'dns',
        80: 'http',
        110: 'pop3',
        143: 'imap',
        443: 'https',
        445: 'smb',
        3306: 'mysql',
        3389: 'rdp',
        5432: 'postgresql',
        6379: 'redis',
        8080: 'http-proxy',
        8443: 'https-alt',
        27017: 'mongodb',
    }
    
    return common_services.get(port, 'unknown')


def is_dangerous_port(port: int) -> bool:
    """Check if port is commonly associated with vulnerabilities"""
    dangerous_ports = [
        21,    # FTP (often unencrypted)
        23,    # Telnet (unencrypted)
        445,   # SMB (ransomware vector)
        3389,  # RDP (brute force target)
        5900,  # VNC (often weak auth)
        6379,  # Redis (often no auth)
        27017, # MongoDB (often exposed)
    ]
    
    return port in dangerous_ports