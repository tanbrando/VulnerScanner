"""
Utility functions for discovery module
"""
import ipaddress
import socket
from typing import List, Tuple
from loguru import logger


def validate_ip(ip: str) -> bool:
    """Validate IP address"""
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def validate_cidr(cidr: str) -> bool:
    """Validate CIDR notation"""
    try:
        ipaddress.ip_network(cidr, strict=False)
        return True
    except ValueError:
        return False


def ip_range_to_list(start_ip: str, end_ip: str) -> List[str]:
    """Convert IP range to list"""
    try:
        start = ipaddress.ip_address(start_ip)
        end = ipaddress.ip_address(end_ip)
        
        return [str(ipaddress.ip_address(ip)) 
                for ip in range(int(start), int(end) + 1)]
    except Exception as e:
        logger.error(f"Invalid IP range: {e}")
        return []


def get_local_ip() -> str:
    """Get local machine IP address"""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
        return local_ip
    except:
        return "127.0.0.1"


def get_network_from_ip(ip: str, netmask: str = "255.255.255.0") -> str:
    """Get network CIDR from IP and netmask"""
    try:
        interface = ipaddress.ip_interface(f"{ip}/{netmask}")
        return str(interface.network)
    except Exception as e:
        logger.error(f"Failed to get network: {e}")
        return None


def cidr_to_ip_count(cidr: str) -> int:
    """Get number of IPs in CIDR range"""
    try:
        network = ipaddress.ip_network(cidr, strict=False)
        return network.num_addresses - 2  # Exclude network and broadcast
    except:
        return 0