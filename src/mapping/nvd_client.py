"""
NVD (National Vulnerability Database) Client
Query CVE data from NIST NVD API
"""
import requests
import time
from typing import List, Dict, Optional
from datetime import datetime, timedelta
from loguru import logger
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from config.settings import CVE_APIS
from ratelimit import limits, sleep_and_retry


class NVDClient:
    """Client for NVD API v2.0"""
    
    def __init__(self, api_key: str = None):
        """
        Initialize NVD client
        
        Args:
            api_key: NVD API key (optional, but recommended for higher rate limits)
        """
        self.api_key = api_key or CVE_APIS['nvd']['api_key']
        self.base_url = CVE_APIS['nvd']['base_url']
        self.session = requests.Session()
        
        # Set headers
        self.session.headers.update({
            'User-Agent': 'VulnerabilityScanner/1.0'
        })
        
        if self.api_key:
            self.session.headers.update({
                'apiKey': self.api_key
            })
            logger.info("NVD client initialized with API key")
        else:
            logger.warning("NVD client initialized without API key (rate limited to 5 requests/30s)")
    
    @sleep_and_retry
    @limits(calls=5, period=30)  # 5 requests per 30 seconds without API key
    def _make_request(self, endpoint: str, params: Dict) -> Optional[Dict]:
        """
        Make API request with rate limiting
        
        Args:
            endpoint: API endpoint
            params: Query parameters
            
        Returns:
            Response JSON or None
        """
        url = f"{self.base_url}/{endpoint}" if endpoint else self.base_url
        
        try:
            logger.debug(f"NVD API request: {url} with params: {params}")
            response = self.session.get(url, params=params, timeout=30)
            response.raise_for_status()
            
            return response.json()
            
        except requests.exceptions.HTTPError as e:
            if response.status_code == 403:
                logger.error("NVD API: Access forbidden. Check API key or rate limits.")
            elif response.status_code == 404:
                logger.warning(f"NVD API: No data found for query")
            else:
                logger.error(f"NVD API HTTP error: {e}")
            return None
            
        except requests.exceptions.RequestException as e:
            logger.error(f"NVD API request failed: {e}")
            return None
    
    def search_cve_by_cpe(self, cpe_name: str, limit: int = 10) -> List[Dict]:
        """
        Search CVEs by CPE name
        
        Args:
            cpe_name: CPE 2.3 string (e.g., cpe:2.3:a:apache:http_server:2.4.41)
            limit: Maximum number of results
            
        Returns:
            List of CVE dictionaries
        """
        logger.info(f"Searching NVD for CPE: {cpe_name}")
        
        params = {
            'cpeName': cpe_name,
            'resultsPerPage': min(limit, 2000)
        }
        
        data = self._make_request('', params)
        
        if not data or 'vulnerabilities' not in data:
            logger.warning(f"No CVEs found for CPE: {cpe_name}")
            return []
        
        cves = self._parse_cve_response(data['vulnerabilities'])
        logger.success(f"Found {len(cves)} CVEs for {cpe_name}")
        
        return cves[:limit]
    
    def search_cve_by_keyword(self, keyword: str, limit: int = 10) -> List[Dict]:
        """
        Search CVEs by keyword
        
        Args:
            keyword: Search keyword (product name, version, etc.)
            limit: Maximum number of results
            
        Returns:
            List of CVE dictionaries
        """
        logger.info(f"Searching NVD for keyword: {keyword}")
        
        params = {
            'keywordSearch': keyword,
            'resultsPerPage': min(limit, 2000)
        }
        
        data = self._make_request('', params)
        
        if not data or 'vulnerabilities' not in data:
            logger.warning(f"No CVEs found for keyword: {keyword}")
            return []
        
        cves = self._parse_cve_response(data['vulnerabilities'])
        logger.success(f"Found {len(cves)} CVEs for keyword: {keyword}")
        
        return cves[:limit]
    
    def get_cve_by_id(self, cve_id: str) -> Optional[Dict]:
        """
        Get specific CVE by ID
        
        Args:
            cve_id: CVE ID (e.g., CVE-2021-44228)
            
        Returns:
            CVE dictionary or None
        """
        logger.info(f"Fetching CVE: {cve_id}")
        
        params = {
            'cveId': cve_id
        }
        
        data = self._make_request('', params)
        
        if not data or 'vulnerabilities' not in data or not data['vulnerabilities']:
            logger.warning(f"CVE not found: {cve_id}")
            return None
        
        cve = self._parse_cve_response(data['vulnerabilities'])[0]
        logger.success(f"Retrieved CVE: {cve_id}")
        
        return cve
    
    def _parse_cve_response(self, vulnerabilities: List[Dict]) -> List[Dict]:
        """Parse CVE response from NVD API"""
        parsed_cves = []
        
        for item in vulnerabilities:
            try:
                cve_data = item.get('cve', {})
                cve_id = cve_data.get('id', 'Unknown')
                
                # Get CVSS scores
                metrics = cve_data.get('metrics', {})
                cvss_v3 = self._extract_cvss_v3(metrics)
                cvss_v2 = self._extract_cvss_v2(metrics)
                
                # Prefer CVSS v3, fallback to v2
                cvss_score = cvss_v3.get('baseScore') or cvss_v2.get('baseScore')
                cvss_severity = cvss_v3.get('baseSeverity') or cvss_v2.get('baseSeverity')
                cvss_vector = cvss_v3.get('vectorString') or cvss_v2.get('vectorString')
                
                # Get description
                descriptions = cve_data.get('descriptions', [])
                description = next((d['value'] for d in descriptions if d.get('lang') == 'en'), 
                                 descriptions[0]['value'] if descriptions else 'No description')
                
                # Get references
                references = cve_data.get('references', [])
                reference_urls = [ref.get('url') for ref in references[:5]]  # Limit to 5
                
                # Get published date
                published = cve_data.get('published', '')
                published_date = self._parse_date(published)
                
                # Get modified date
                modified = cve_data.get('lastModified', '')
                modified_date = self._parse_date(modified)
                
                parsed_cve = {
                    'cve_id': cve_id,
                    'description': description[:500],  # Limit length
                    'cvss_score': cvss_score,
                    'cvss_severity': cvss_severity,
                    'cvss_vector': cvss_vector,
                    'published_date': published_date,
                    'modified_date': modified_date,
                    'references': reference_urls,
                    'source': 'nvd'
                }
                
                parsed_cves.append(parsed_cve)
                
            except Exception as e:
                logger.error(f"Error parsing CVE data: {e}")
                continue
        
        return parsed_cves
    
    def _extract_cvss_v3(self, metrics: Dict) -> Dict:
        """Extract CVSS v3 metrics"""
        cvss_v3_data = metrics.get('cvssMetricV31', []) or metrics.get('cvssMetricV30', [])
        
        if cvss_v3_data:
            cvss_data = cvss_v3_data[0].get('cvssData', {})
            return {
                'baseScore': cvss_data.get('baseScore'),
                'baseSeverity': cvss_data.get('baseSeverity'),
                'vectorString': cvss_data.get('vectorString')
            }
        
        return {}
    
    def _extract_cvss_v2(self, metrics: Dict) -> Dict:
        """Extract CVSS v2 metrics"""
        cvss_v2_data = metrics.get('cvssMetricV2', [])
        
        if cvss_v2_data:
            cvss_data = cvss_v2_data[0].get('cvssData', {})
            base_score = cvss_data.get('baseScore')
            
            # Map score to severity
            if base_score:
                if base_score >= 7.0:
                    severity = 'HIGH'
                elif base_score >= 4.0:
                    severity = 'MEDIUM'
                else:
                    severity = 'LOW'
            else:
                severity = None
            
            return {
                'baseScore': base_score,
                'baseSeverity': severity,
                'vectorString': cvss_data.get('vectorString')
            }
        
        return {}
    
    def _parse_date(self, date_string: str) -> Optional[datetime]:
        """Parse ISO date string"""
        if not date_string:
            return None
        
        try:
            return datetime.fromisoformat(date_string.replace('Z', '+00:00'))
        except:
            return None


def main():
    """Test NVD client"""
    from rich.console import Console
    from rich.table import Table
    
    console = Console()
    
    console.print("\n[bold cyan]NVD Client Test[/bold cyan]\n")
    
    client = NVDClient()
    
    # Test 1: Search by keyword
    console.print("[bold]Test 1: Search by keyword (Apache 2.4.41)[/bold]")
    
    with console.status("[green]Searching NVD...", spinner="dots"):
        cves = client.search_cve_by_keyword('apache http_server 2.4.41', limit=5)
    
    if cves:
        table = Table(title=f"Found {len(cves)} CVEs")
        table.add_column("CVE ID", style="cyan")
        table.add_column("CVSS", justify="right", style="red")
        table.add_column("Severity", style="yellow")
        table.add_column("Description", style="dim", width=50)
        
        for cve in cves:
            table.add_row(
                cve['cve_id'],
                str(cve['cvss_score']) if cve['cvss_score'] else 'N/A',
                cve['cvss_severity'] or 'N/A',
                cve['description'][:50] + '...'
            )
        
        console.print(table)
    else:
        console.print("[yellow]No CVEs found[/yellow]")
    
    # Test 2: Get specific CVE
    console.print("\n[bold]Test 2: Get CVE-2021-44228 (Log4Shell)[/bold]")
    
    with console.status("[green]Fetching CVE...", spinner="dots"):
        cve = client.get_cve_by_id('CVE-2021-44228')
    
    if cve:
        console.print(f"\n[bold cyan]{cve['cve_id']}[/bold cyan]")
        console.print(f"CVSS Score: [red]{cve['cvss_score']}[/red]")
        console.print(f"Severity: [yellow]{cve['cvss_severity']}[/yellow]")
        console.print(f"Published: {cve['published_date']}")
        console.print(f"\nDescription:\n[dim]{cve['description']}[/dim]")
    else:
        console.print("[yellow]CVE not found[/yellow]")
    
    console.print("\n[bold green]✅ NVD client test completed![/bold green]\n")


if __name__ == "__main__":
    logger.add("logs/nvd.log", rotation="10 MB")
    main()