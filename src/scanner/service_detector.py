"""
Service Detection and Banner Grabbing
"""
import socket
import re
from typing import Dict, Optional, Tuple
from loguru import logger
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))


class ServiceDetector:
    """Service detection and banner grabbing"""
    
    def __init__(self, timeout: int = 5):
        """
        Initialize service detector
        
        Args:
            timeout: Connection timeout in seconds
        """
        self.timeout = timeout
        
        # Common service probes
        self.probes = {
            'http': b'GET / HTTP/1.0\r\n\r\n',
            'ftp': b'',
            'smtp': b'EHLO test\r\n',
            'ssh': b'',
            'telnet': b'',
            'mysql': b'',
            'postgresql': b'',
            'redis': b'INFO\r\n',
            'mongodb': b'',
        }
    
    def grab_banner(self, host: str, port: int, protocol: str = 'tcp') -> Optional[str]:
        """
        Grab service banner
        
        Args:
            host: Target host
            port: Target port
            protocol: Protocol (tcp/udp)
            
        Returns:
            Banner string or None
        """
        try:
            logger.debug(f"Grabbing banner from {host}:{port}")
            
            # Create socket
            if protocol == 'tcp':
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            else:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            
            sock.settimeout(self.timeout)
            sock.connect((host, port))
            
            # Send probe if available
            probe = self._get_probe(port)
            if probe:
                sock.send(probe)
            
            # Receive banner
            banner = sock.recv(4096)
            sock.close()
            
            banner_str = banner.decode('utf-8', errors='ignore').strip()
            logger.debug(f"Banner received: {banner_str[:100]}")
            
            return banner_str
            
        except socket.timeout:
            logger.debug(f"Banner grab timeout for {host}:{port}")
            return None
        except Exception as e:
            logger.debug(f"Banner grab failed for {host}:{port}: {e}")
            return None
    
    def _get_probe(self, port: int) -> bytes:
        """Get probe data for specific port"""
        # Common port-to-service mapping
        port_service_map = {
            21: 'ftp',
            22: 'ssh',
            23: 'telnet',
            25: 'smtp',
            80: 'http',
            110: 'pop3',
            143: 'imap',
            443: 'http',
            3306: 'mysql',
            5432: 'postgresql',
            6379: 'redis',
            8080: 'http',
            8443: 'http',
        }
        
        service = port_service_map.get(port, '')
        return self.probes.get(service, b'')
    
    def detect_service(self, host: str, port: int) -> Dict:
        """
        Detect service from banner
        
        Args:
            host: Target host
            port: Target port
            
        Returns:
            Service information dictionary
        """
        banner = self.grab_banner(host, port)
        
        service_info = {
            'port': port,
            'banner': banner,
            'service_name': 'unknown',
            'product': '',
            'version': '',
            'confidence': 0
        }
        
        if not banner:
            return service_info
        
        # Parse banner for service information
        service_info.update(self._parse_banner(banner, port))
        
        return service_info
    
    def _parse_banner(self, banner: str, port: int) -> Dict:
        """Parse banner to extract service info"""
        info = {
            'service_name': 'unknown',
            'product': '',
            'version': '',
            'confidence': 50
        }
        
        banner_lower = banner.lower()
        
        # HTTP/HTTPS
        if 'http' in banner_lower or port in [80, 443, 8080, 8443]:
            info['service_name'] = 'http'
            info['confidence'] = 80
            
            # Apache
            if 'apache' in banner_lower:
                info['product'] = 'Apache'
                version_match = re.search(r'apache[\/\s]*([\d\.]+)', banner_lower)
                if version_match:
                    info['version'] = version_match.group(1)
                    info['confidence'] = 95
            
            # Nginx
            elif 'nginx' in banner_lower:
                info['product'] = 'nginx'
                version_match = re.search(r'nginx[\/\s]*([\d\.]+)', banner_lower)
                if version_match:
                    info['version'] = version_match.group(1)
                    info['confidence'] = 95
            
            # IIS
            elif 'microsoft-iis' in banner_lower or 'iis' in banner_lower:
                info['product'] = 'Microsoft IIS'
                version_match = re.search(r'iis[\/\s]*([\d\.]+)', banner_lower)
                if version_match:
                    info['version'] = version_match.group(1)
                    info['confidence'] = 95
        
        # SSH
        elif 'ssh' in banner_lower or port == 22:
            info['service_name'] = 'ssh'
            info['confidence'] = 90
            
            if 'openssh' in banner_lower:
                info['product'] = 'OpenSSH'
                version_match = re.search(r'openssh[_\s]*([\d\.]+[a-z]*\d*)', banner_lower)
                if version_match:
                    info['version'] = version_match.group(1)
                    info['confidence'] = 95
        
        # FTP
        elif 'ftp' in banner_lower or port == 21:
            info['service_name'] = 'ftp'
            info['confidence'] = 85
            
            # ProFTPD
            if 'proftpd' in banner_lower:
                info['product'] = 'ProFTPD'
                version_match = re.search(r'proftpd\s*([\d\.]+)', banner_lower)
                if version_match:
                    info['version'] = version_match.group(1)
                    info['confidence'] = 95
            
            # vsftpd
            elif 'vsftpd' in banner_lower:
                info['product'] = 'vsftpd'
                version_match = re.search(r'vsftpd\s*([\d\.]+)', banner_lower)
                if version_match:
                    info['version'] = version_match.group(1)
                    info['confidence'] = 95
        
        # MySQL
        elif 'mysql' in banner_lower or port == 3306:
            info['service_name'] = 'mysql'
            info['product'] = 'MySQL'
            info['confidence'] = 85
            
            version_match = re.search(r'([\d\.]+)', banner)
            if version_match:
                info['version'] = version_match.group(1)
                info['confidence'] = 90
        
        # PostgreSQL
        elif 'postgresql' in banner_lower or port == 5432:
            info['service_name'] = 'postgresql'
            info['product'] = 'PostgreSQL'
            info['confidence'] = 85
        
        # Redis
        elif 'redis' in banner_lower or port == 6379:
            info['service_name'] = 'redis'
            info['product'] = 'Redis'
            version_match = re.search(r'redis_version:([\d\.]+)', banner_lower)
            if version_match:
                info['version'] = version_match.group(1)
                info['confidence'] = 95
        
        # SMTP
        elif 'smtp' in banner_lower or port == 25:
            info['service_name'] = 'smtp'
            info['confidence'] = 85
            
            if 'postfix' in banner_lower:
                info['product'] = 'Postfix'
                info['confidence'] = 90
            elif 'sendmail' in banner_lower:
                info['product'] = 'Sendmail'
                info['confidence'] = 90
        
        return info
    
    def bulk_detect(self, host: str, ports: list) -> list:
        """
        Detect services on multiple ports
        
        Args:
            host: Target host
            ports: List of port numbers
            
        Returns:
            List of service information dictionaries
        """
        results = []
        
        for port in ports:
            logger.info(f"Detecting service on {host}:{port}")
            service_info = self.detect_service(host, port)
            results.append(service_info)
        
        return results


def main():
    """Test service detector"""
    import argparse
    from rich.console import Console
    from rich.table import Table
    
    console = Console()
    
    parser = argparse.ArgumentParser(description='Service Detection & Banner Grabbing')
    parser.add_argument('host', help='Target host')
    parser.add_argument('port', type=int, help='Target port')
    parser.add_argument('-t', '--timeout', type=int, default=5, help='Timeout in seconds')
    
    args = parser.parse_args()
    
    # Configure logger
    logger.add("logs/service_detector.log", rotation="10 MB")
    
    console.print(f"\n[bold cyan]Service Detector[/bold cyan]")
    console.print(f"Target: [yellow]{args.host}:{args.port}[/yellow]\n")
    
    # Run detection
    detector = ServiceDetector(timeout=args.timeout)
    
    with console.status("[bold green]Detecting service...", spinner="dots"):
        result = detector.detect_service(args.host, args.port)
    
    # Display results
    if result['banner']:
        console.print(f"[bold green]✅ Banner received[/bold green]\n")
        
        table = Table(title="Service Information")
        table.add_column("Property", style="cyan")
        table.add_column("Value", style="yellow")
        
        table.add_row("Service", result['service_name'])
        table.add_row("Product", result['product'] or 'Unknown')
        table.add_row("Version", result['version'] or 'Unknown')
        table.add_row("Confidence", f"{result['confidence']}%")
        
        console.print(table)
        
        console.print(f"\n[bold]Banner:[/bold]")
        console.print(f"[dim]{result['banner'][:500]}[/dim]\n")
    else:
        console.print(f"[bold red]❌ No banner received[/bold red]\n")


if __name__ == "__main__":
    main()