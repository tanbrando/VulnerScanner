"""
CVE Matcher
Match services with CVEs using NVD database only
"""
from typing import List, Dict, Optional
from loguru import logger
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from src.mapping.nvd_client import NVDClient
from src.parser.cpe_parser import CPEParser
from src.parser.version_normalizer import VersionNormalizer


class CVEMatcher:
    """Match services with CVE vulnerabilities using NVD"""
    
    def __init__(self):
        """Initialize CVE matcher with NVD client only"""
        self.nvd_client = NVDClient()
        self.cpe_parser = CPEParser()
        self.version_normalizer = VersionNormalizer()
        
        logger.info("CVE Matcher initialized (using NVD only)")
    
    
    def find_vulnerabilities(self, service_info: Dict, limit: int = 20) -> List[Dict]:
        """
        Find vulnerabilities for a service using NVD
        
        Args:
            service_info: Dictionary with 'product', 'version', etc.
            limit: Maximum CVEs to return
            
        Returns:
            List of CVE dictionaries
        """
        product = service_info.get('product')
        version = service_info.get('version')
        
        if not product:
            logger.warning("No product specified for CVE lookup")
            return []
        
        logger.info(f"Finding vulnerabilities for: {product} {version}")
        
        # Search NVD
        cves = self._search_nvd(product, version, limit)
        
        # Sort by CVSS score (highest first)
        sorted_cves = sorted(
            cves, 
            key=lambda x: x.get('cvss_score') or 0, 
            reverse=True
        )
        
        logger.success(f"Found {len(sorted_cves)} vulnerabilities")
        
        return sorted_cves
    
    def _search_nvd(self, product: str, version: str, limit: int) -> List[Dict]:
        """Search NVD database"""
        try:
            # Build search query
            query = self.version_normalizer.format_for_cve_search(product, version)
            
            logger.debug(f"NVD search query: {query}")
            cves = self.nvd_client.search_cve_by_keyword(query, limit=limit)
            
            return cves
            
        except Exception as e:
            logger.error(f"NVD search failed: {e}")
            return []
        seen = {}
        
        for cve in cves:
            cve_id = cve.get('cve_id')
            
            if cve_id not in seen:
                seen[cve_id] = cve
            else:
                # Prefer NVD source
                if cve.get('source') == 'nvd':
                    seen[cve_id] = cve
        
    
    def match_multiple_services(self, services: List[Dict], limit_per_service: int = 10) -> Dict:
        """
        Match multiple services with CVEs
        
        Args:
            services: List of service dictionaries
            limit_per_service: Max CVEs per service
            
        Returns:
            Dictionary mapping services to CVEs
        """
        results = {}
        
        for service in services:
            service_key = f"{service.get('product')}:{service.get('version')}@{service.get('port')}"
            
            cves = self.find_vulnerabilities(service, limit=limit_per_service)
            
            results[service_key] = {
                'service': service,
                'vulnerabilities': cves,
                'vuln_count': len(cves),
                'critical_count': len([c for c in cves if c.get('cvss_score', 0) >= 9.0]),
                'high_count': len([c for c in cves if 7.0 <= c.get('cvss_score', 0) < 9.0]),
            }
        
        return results


def main():
    """Test CVE matcher"""
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    
    console = Console()
    
    console.print("\n[bold cyan]CVE Matcher Test (NVD only)[/bold cyan]\n")
    
    matcher = CVEMatcher()
    
    # Test services
    test_services = [
        {'product': 'Apache', 'version': '2.4.41', 'port': 80},
        {'product': 'OpenSSH', 'version': '7.4', 'port': 22},
        {'product': 'MySQL', 'version': '5.7.33', 'port': 3306},
    ]
    
    for service in test_services:
        console.print(Panel.fit(
            f"[bold]Service:[/bold] {service['product']} {service['version']}\n"
            f"[bold]Port:[/bold] {service['port']}",
            title="Analyzing"
        ))
        
        with console.status("[green]Searching NVD database...", spinner="dots"):
            cves = matcher.find_vulnerabilities(service, limit=5)
        
        if cves:
            table = Table(title=f"Found {len(cves)} Vulnerabilities")
            table.add_column("CVE ID", style="cyan")
            table.add_column("CVSS", justify="right", style="red")
            table.add_column("Severity", style="yellow")
            table.add_column("Source", style="blue")
            
            for cve in cves:
                table.add_row(
                    cve['cve_id'],
                    str(cve['cvss_score']) if cve['cvss_score'] else 'N/A',
                    cve['cvss_severity'] or 'N/A',
                    cve['source']
                )
            
            console.print(table)
        else:
            console.print("[green]✅ No known vulnerabilities found[/green]")
        
        console.print()
    
    console.print("\n[bold green]✅ CVE matcher test completed![/bold green]\n")


if __name__ == "__main__":
    logger.add("logs/cve_matcher.log", rotation="10 MB")
    main()