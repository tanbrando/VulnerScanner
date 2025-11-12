"""
CPE (Common Platform Enumeration) Parser
Parse and construct CPE strings for CVE matching
"""
import re
from typing import Dict, Optional
from loguru import logger


class CPEParser:
    """Parse and construct CPE strings"""
    
    def __init__(self):
        """Initialize CPE parser"""
        # CPE format: cpe:2.3:part:vendor:product:version:update:edition:language:sw_edition:target_sw:target_hw:other
        pass
    
    def parse_cpe(self, cpe_string: str) -> Dict:
        """
        Parse CPE string into components
        
        Args:
            cpe_string: CPE string (e.g., cpe:/a:apache:http_server:2.4.41)
            
        Returns:
            Dictionary with CPE components
        """
        if not cpe_string:
            return {}
        
        # Handle both CPE 2.2 and CPE 2.3 formats
        if cpe_string.startswith('cpe:2.3:'):
            return self._parse_cpe_23(cpe_string)
        elif cpe_string.startswith('cpe:/'):
            return self._parse_cpe_22(cpe_string)
        
        return {}
    
    def _parse_cpe_23(self, cpe_string: str) -> Dict:
        """Parse CPE 2.3 format"""
        # cpe:2.3:a:vendor:product:version:update:edition:language:sw_edition:target_sw:target_hw:other
        parts = cpe_string.split(':')
        
        return {
            'format': '2.3',
            'part': parts[2] if len(parts) > 2 else None,  # a=application, o=os, h=hardware
            'vendor': parts[3] if len(parts) > 3 else None,
            'product': parts[4] if len(parts) > 4 else None,
            'version': parts[5] if len(parts) > 5 else None,
            'update': parts[6] if len(parts) > 6 else None,
            'edition': parts[7] if len(parts) > 7 else None,
        }
    
    def _parse_cpe_22(self, cpe_string: str) -> Dict:
        """Parse CPE 2.2 format"""
        # cpe:/a:vendor:product:version
        parts = cpe_string.split(':')
        
        part_code = parts[0].replace('cpe:/', '') if len(parts) > 0 else None
        
        return {
            'format': '2.2',
            'part': part_code,
            'vendor': parts[1] if len(parts) > 1 else None,
            'product': parts[2] if len(parts) > 2 else None,
            'version': parts[3] if len(parts) > 3 else None,
        }
    
    def construct_cpe(self, vendor: str, product: str, version: str = None, 
                     part: str = 'a') -> str:
        """
        Construct CPE 2.3 string
        
        Args:
            vendor: Vendor name
            product: Product name
            version: Version (optional)
            part: Part type (a=application, o=os, h=hardware)
            
        Returns:
            CPE 2.3 string
        """
        vendor = vendor.lower().replace(' ', '_')
        product = product.lower().replace(' ', '_')
        version = version if version else '*'
        
        cpe = f"cpe:2.3:{part}:{vendor}:{product}:{version}:*:*:*:*:*:*:*"
        
        return cpe
    
    def extract_from_banner(self, banner_info: Dict) -> str:
        """
        Extract CPE from parsed banner information
        
        Args:
            banner_info: Dictionary from BannerParser.parse()
            
        Returns:
            CPE string or None
        """
        product = banner_info.get('product')
        version = banner_info.get('version')
        
        if not product:
            return None
        
        # Map common products to vendors
        vendor_map = {
            'apache': 'apache',
            'nginx': 'nginx',
            'openssh': 'openbsd',
            'mysql': 'oracle',
            'mariadb': 'mariadb',
            'postgresql': 'postgresql',
            'iis': 'microsoft',
            'php': 'php',
            'redis': 'redis',
            'mongodb': 'mongodb',
        }
        
        product_lower = product.lower()
        vendor = vendor_map.get(product_lower, product_lower)
        
        # Construct CPE
        cpe = self.construct_cpe(vendor, product_lower, version)
        
        logger.debug(f"Constructed CPE: {cpe}")
        
        return cpe
    
    def cpe_to_search_query(self, cpe_string: str) -> str:
        """
        Convert CPE to search query for CVE databases
        
        Args:
            cpe_string: CPE string
            
        Returns:
            Search query string
        """
        parsed = self.parse_cpe(cpe_string)
        
        if not parsed:
            return ''
        
        query_parts = []
        
        if parsed.get('vendor'):
            query_parts.append(parsed['vendor'].replace('_', ' '))
        
        if parsed.get('product'):
            query_parts.append(parsed['product'].replace('_', ' '))
        
        if parsed.get('version') and parsed['version'] != '*':
            query_parts.append(parsed['version'])
        
        return ' '.join(query_parts)


def main():
    """Test CPE parser"""
    from rich.console import Console
    from rich.table import Table
    
    console = Console()
    
    console.print("\n[bold cyan]CPE Parser Test[/bold cyan]\n")
    
    parser = CPEParser()
    
    # Test CPE parsing
    test_cpes = [
        'cpe:2.3:a:apache:http_server:2.4.41:*:*:*:*:*:*:*',
        'cpe:/a:nginx:nginx:1.18.0',
        'cpe:2.3:a:openbsd:openssh:8.2:p1:*:*:*:*:*:*',
    ]
    
    console.print("[bold]CPE Parsing:[/bold]")
    for cpe in test_cpes:
        parsed = parser.parse_cpe(cpe)
        console.print(f"\n[cyan]{cpe}[/cyan]")
        console.print(f"  Vendor: [yellow]{parsed.get('vendor')}[/yellow]")
        console.print(f"  Product: [green]{parsed.get('product')}[/green]")
        console.print(f"  Version: [magenta]{parsed.get('version')}[/magenta]")
    
    # Test CPE construction
    console.print("\n[bold]CPE Construction:[/bold]")
    constructions = [
        ('Apache', 'http_server', '2.4.41'),
        ('Nginx', 'nginx', '1.18.0'),
        ('OpenBSD', 'openssh', '8.2'),
    ]
    
    table = Table()
    table.add_column("Vendor", style="cyan")
    table.add_column("Product", style="yellow")
    table.add_column("Version", style="green")
    table.add_column("CPE String", style="magenta")
    
    for vendor, product, version in constructions:
        cpe = parser.construct_cpe(vendor, product, version)
        table.add_row(vendor, product, version, cpe)
    
    console.print(table)
    
    # Test extraction from banner
    console.print("\n[bold]CPE from Banner:[/bold]")
    
    from src.parser.banner_parser import BannerParser
    banner_parser = BannerParser()
    
    test_banner = banner_parser.parse('Apache/2.4.41 (Ubuntu)', 'http', 80)
    cpe = parser.extract_from_banner(test_banner)
    
    console.print(f"  Banner: [dim]Apache/2.4.41 (Ubuntu)[/dim]")
    console.print(f"  CPE: [cyan]{cpe}[/cyan]")
    console.print(f"  Search Query: [yellow]{parser.cpe_to_search_query(cpe)}[/yellow]")
    
    console.print("\n[bold green]✅ CPE parser test completed![/bold green]\n")


if __name__ == "__main__":
    logger.add("logs/parser.log", rotation="10 MB")
    main()