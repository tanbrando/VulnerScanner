"""
Banner Parser
Extract product, version, and other metadata from service banners
"""
import re
from typing import Dict, Optional, List, Tuple
from loguru import logger
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))


class BannerParser:
    """Parse service banners to extract product and version information"""
    
    def __init__(self):
        """Initialize banner parser with common patterns"""
        
        # Common version patterns
        self.version_patterns = [
            # Apache: Apache/2.4.41 (Ubuntu)
            r'Apache[/\s]+(\d+\.\d+\.?\d*)',
            
            # Nginx: nginx/1.18.0
            r'nginx[/\s]+(\d+\.\d+\.?\d*)',
            
            # OpenSSH: OpenSSH_8.2p1
            r'OpenSSH[_\s]+(\d+\.\d+p?\d*)',
            
            # MySQL: 5.7.33-0ubuntu0.18.04.1
            r'MySQL.*?(\d+\.\d+\.\d+)',
            
            # PHP: PHP/7.4.3
            r'PHP[/\s]+(\d+\.\d+\.?\d*)',
            
            # IIS: Microsoft-IIS/10.0
            r'Microsoft-IIS[/\s]+(\d+\.\d+)',
            
            # ProFTPD: ProFTPD 1.3.6
            r'ProFTPD\s+(\d+\.\d+\.?\d*)',
            
            # vsftpd: (vsFTPd 3.0.3)
            r'vsFTPd\s+(\d+\.\d+\.?\d*)',
            
            # Postfix: Postfix
            r'Postfix',
            
            # Redis: redis_version:6.0.9
            r'redis_version:(\d+\.\d+\.?\d*)',
            
            # PostgreSQL
            r'PostgreSQL\s+(\d+\.\d+\.?\d*)',
            
            # MongoDB
            r'MongoDB\s+(\d+\.\d+\.?\d*)',
            
            # General version pattern
            r'(\d+\.\d+\.?\d*[a-zA-Z0-9_-]*)',
        ]
        
        # Product identification patterns
        self.product_patterns = {
            'apache': r'Apache',
            'nginx': r'nginx',
            'iis': r'Microsoft-IIS|IIS',
            'openssh': r'OpenSSH',
            'mysql': r'MySQL',
            'mariadb': r'MariaDB',
            'postgresql': r'PostgreSQL',
            'php': r'PHP',
            'tomcat': r'Apache-Coyote|Tomcat',
            'jetty': r'Jetty',
            'lighttpd': r'lighttpd',
            'proftpd': r'ProFTPD',
            'vsftpd': r'vsftpd',
            'pureftpd': r'Pure-FTPd',
            'postfix': r'Postfix',
            'sendmail': r'Sendmail',
            'dovecot': r'Dovecot',
            'redis': r'Redis|redis_version',
            'mongodb': r'MongoDB',
            'elasticsearch': r'Elasticsearch',
        }
    
    def parse(self, banner: str, service_name: str = None, port: int = None) -> Dict:
        """
        Parse banner to extract product and version
        
        Args:
            banner: Service banner string
            service_name: Known service name (optional)
            port: Port number (optional)
            
        Returns:
            Dictionary with parsed information
        """
        if not banner:
            return self._empty_result()
        
        result = {
            'original_banner': banner,
            'product': None,
            'version': None,
            'extrainfo': None,
            'os': None,
            'confidence': 0,
            'service_name': service_name,
            'port': port
        }
        
        # Identify product
        product = self._identify_product(banner)
        if product:
            result['product'] = product
            result['confidence'] = 70
        
        # Extract version
        version = self._extract_version(banner, product)
        if version:
            result['version'] = version
            result['confidence'] = 90
        
        # Extract OS information
        os_info = self._extract_os(banner)
        if os_info:
            result['os'] = os_info
            result['confidence'] = min(result['confidence'] + 5, 95)
        
        # Extract extra info
        extrainfo = self._extract_extrainfo(banner)
        if extrainfo:
            result['extrainfo'] = extrainfo
        
        logger.debug(f"Parsed banner: {result['product']} {result['version']}")
        
        return result
    
    def _identify_product(self, banner: str) -> Optional[str]:
        """Identify product from banner"""
        banner_lower = banner.lower()
        
        for product, pattern in self.product_patterns.items():
            if re.search(pattern, banner, re.IGNORECASE):
                return product.title()
        
        return None
    
    def _extract_version(self, banner: str, product: str = None) -> Optional[str]:
        """Extract version number from banner"""
        
        # Try specific patterns first
        for pattern in self.version_patterns:
            match = re.search(pattern, banner, re.IGNORECASE)
            if match:
                version = match.group(1) if match.lastindex else match.group(0)
                # Clean version string
                version = self._clean_version(version)
                if version:
                    return version
        
        return None
    
    def _clean_version(self, version: str) -> str:
        """Clean and normalize version string"""
        # Remove common prefixes
        version = re.sub(r'^[vV]', '', version)
        
        # Remove trailing non-numeric characters except valid suffixes
        version = re.sub(r'[^\d\.]+(.*?)$', r'\1', version)
        
        # Ensure valid format
        if re.match(r'^\d+(\.\d+)*', version):
            return version
        
        return None
    
    def _extract_os(self, banner: str) -> Optional[str]:
        """Extract OS information from banner"""
        os_patterns = {
            'Ubuntu': r'\(Ubuntu\)',
            'Debian': r'\(Debian\)',
            'CentOS': r'\(CentOS\)',
            'Red Hat': r'\(Red Hat\)',
            'FreeBSD': r'\(FreeBSD\)',
            'Windows': r'Win32|Win64|Windows',
            'Unix': r'Unix',
        }
        
        for os_name, pattern in os_patterns.items():
            if re.search(pattern, banner, re.IGNORECASE):
                # Try to extract version
                version_match = re.search(rf'{os_name}\s*(\d+\.?\d*)', banner, re.IGNORECASE)
                if version_match:
                    return f"{os_name} {version_match.group(1)}"
                return os_name
        
        return None
    
    def _extract_extrainfo(self, banner: str) -> Optional[str]:
        """Extract additional information from banner"""
        # Extract content in parentheses
        paren_match = re.search(r'\(([^)]+)\)', banner)
        if paren_match:
            return paren_match.group(1)
        
        return None
    
    def _empty_result(self) -> Dict:
        """Return empty result structure"""
        return {
            'original_banner': '',
            'product': None,
            'version': None,
            'extrainfo': None,
            'os': None,
            'confidence': 0,
            'service_name': None,
            'port': None
        }
    
    def parse_multiple(self, banners: List[Dict]) -> List[Dict]:
        """
        Parse multiple banners
        
        Args:
            banners: List of dictionaries with 'banner', 'service', 'port' keys
            
        Returns:
            List of parsed results
        """
        results = []
        
        for item in banners:
            parsed = self.parse(
                banner=item.get('banner', ''),
                service_name=item.get('service'),
                port=item.get('port')
            )
            results.append(parsed)
        
        return results
    
    def parse_nmap_result(self, nmap_result: Dict) -> List[Dict]:
        """
        Parse Nmap scan result
        
        Args:
            nmap_result: Result from PortScanner.scan()
            
        Returns:
            List of parsed services
        """
        results = []
        
        if 'ports' in nmap_result:
            for port_info in nmap_result['ports']:
                # Build banner from Nmap data
                banner_parts = []
                
                if port_info.get('service_product'):
                    banner_parts.append(port_info['service_product'])
                
                if port_info.get('service_version'):
                    banner_parts.append(port_info['service_version'])
                
                if port_info.get('service_extrainfo'):
                    banner_parts.append(f"({port_info['service_extrainfo']})")
                
                banner = ' '.join(banner_parts)
                
                parsed = self.parse(
                    banner=banner,
                    service_name=port_info.get('service_name'),
                    port=port_info.get('port')
                )
                
                # Merge with original Nmap data
                parsed.update({
                    'port': port_info['port'],
                    'protocol': port_info.get('protocol', 'tcp'),
                    'state': port_info.get('state', 'open'),
                    'cpe': port_info.get('cpe', ''),
                })
                
                results.append(parsed)
        
        return results


def main():
    """Test banner parser"""
    from rich.console import Console
    from rich.table import Table
    
    console = Console()
    
    console.print("\n[bold cyan]Banner Parser Test[/bold cyan]\n")
    
    # Test banners
    test_banners = [
        {
            'banner': 'Apache/2.4.41 (Ubuntu)',
            'service': 'http',
            'port': 80
        },
        {
            'banner': 'nginx/1.18.0',
            'service': 'http',
            'port': 80
        },
        {
            'banner': 'OpenSSH_8.2p1 Ubuntu-4ubuntu0.5',
            'service': 'ssh',
            'port': 22
        },
        {
            'banner': 'MySQL 5.7.33-0ubuntu0.18.04.1',
            'service': 'mysql',
            'port': 3306
        },
        {
            'banner': 'Microsoft-IIS/10.0',
            'service': 'http',
            'port': 80
        },
        {
            'banner': 'ProFTPD 1.3.6 Server',
            'service': 'ftp',
            'port': 21
        },
        {
            'banner': '220 (vsFTPd 3.0.3)',
            'service': 'ftp',
            'port': 21
        },
        {
            'banner': 'redis_version:6.0.9',
            'service': 'redis',
            'port': 6379
        },
    ]
    
    parser = BannerParser()
    results = parser.parse_multiple(test_banners)
    
    # Display results
    table = Table(title="Banner Parsing Results")
    table.add_column("Port", justify="right", style="cyan")
    table.add_column("Service", style="yellow")
    table.add_column("Product", style="green")
    table.add_column("Version", style="magenta")
    table.add_column("OS", style="blue")
    table.add_column("Confidence", justify="right", style="red")
    
    for result in results:
        table.add_row(
            str(result['port']),
            result['service_name'] or 'unknown',
            result['product'] or 'Unknown',
            result['version'] or 'N/A',
            result['os'] or 'N/A',
            f"{result['confidence']}%"
        )
    
    console.print(table)
    
    # Show original banners
    console.print("\n[bold]Original Banners:[/bold]")
    for i, result in enumerate(results, 1):
        console.print(f"{i}. [dim]{result['original_banner']}[/dim]")
    
    console.print("\n[bold green]✅ Banner parser test completed![/bold green]\n")


if __name__ == "__main__":
    logger.add("logs/parser.log", rotation="10 MB")
    main()