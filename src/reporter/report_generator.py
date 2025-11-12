"""
Report Generator - TXT format only
Generate vulnerability scan reports in plain text format
"""
from pathlib import Path
from datetime import datetime
from typing import Dict, List
from loguru import logger
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from config.settings import REPORT_CONFIG


class ReportGenerator:
    """Generate vulnerability scan reports in TXT format"""
    
    def __init__(self, output_dir: Path = None):
        """Initialize report generator"""
        self.output_dir = output_dir or REPORT_CONFIG['output_dir']
        self.output_dir = Path(self.output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        
        logger.info(f"Report generator initialized, output: {self.output_dir}")
    
    def generate_report(self, scan_data: Dict) -> Path:
        """Generate TXT report"""
        scan_data = self._add_metadata(scan_data)
        content = self._format_text(scan_data)
        
        filename = self._get_filename()
        file_path = self.output_dir / filename
        
        with open(file_path, 'w', encoding='utf-8') as f:
            f.write(content)
        
        logger.success(f"Report saved: {file_path}")
        return file_path
    
    def _add_metadata(self, scan_data: Dict) -> Dict:
        """Add metadata to scan data"""
        if 'metadata' not in scan_data:
            scan_data['metadata'] = {}
        
        scan_data['metadata'].update({
            'generated_at': datetime.now().isoformat(),
            'generator': 'VulnerabilityScanner v1.0'
        })
        
        return scan_data
    
    def _format_text(self, scan_data: Dict) -> str:
        """Format scan data as plain text"""
        lines = []
        lines.append("=" * 80)
        lines.append("VULNERABILITY SCAN REPORT")
        lines.append("=" * 80)
        lines.append("")
        
        # Metadata
        meta = scan_data.get('metadata', {})
        lines.append(f"Generated: {meta.get('generated_at', 'N/A')}")
        lines.append(f"Generator: {meta.get('generator', 'N/A')}")
        lines.append("")
        
        # Scan info
        target = scan_data.get('target', 'N/A')
        target_ip = scan_data.get('target_ip', target)
        scan_type = scan_data.get('scan_type', 'N/A')
        
        # Get duration from metadata (orchestrator) or root (workflow test)
        scan_duration = meta.get('duration_seconds', scan_data.get('scan_duration', 0))
        
        lines.append(f"Target: {target} ({target_ip})")
        lines.append(f"Scan Type: {scan_type}")
        lines.append(f"Scan Duration: {scan_duration:.2f}s")
        lines.append("")
        
        # Summary
        lines.append("-" * 80)
        lines.append("SUMMARY")
        lines.append("-" * 80)
        
        # Support both formats: hosts array OR direct services
        services = scan_data.get('services', [])
        risk_assessment = scan_data.get('risk_assessment', {})
        
        if services:
            # Direct format (from workflow test)
            total_vulns = risk_assessment.get('total_vulnerabilities', 0)
            critical = risk_assessment.get('critical_count', 0)
            high = risk_assessment.get('high_count', 0)
            medium = risk_assessment.get('medium_count', 0)
            low = risk_assessment.get('low_count', 0)
            
            lines.append(f"Total Services: {len(services)}")
            lines.append(f"Vulnerable Services: {risk_assessment.get('vulnerable_services', 0)}")
        else:
            # Legacy format (hosts array)
            hosts = scan_data.get('hosts', [])
            summary = scan_data.get('summary', {})
            
            # Use pre-calculated summary if available
            if summary:
                total_vulns = summary.get('total_vulnerabilities', 0)
                critical = summary.get('critical_count', 0)
                high = summary.get('high_count', 0)
                medium = summary.get('medium_count', 0)
                low = summary.get('low_count', 0)
            else:
                # Fallback: calculate from host data
                total_vulns = 0
                all_vulns = []
                for host in hosts:
                    for service in host.get('services', []):
                        service_vulns = service.get('vulnerabilities', [])
                        total_vulns += len(service_vulns)
                        all_vulns.extend(service_vulns)
                
                critical = len([v for v in all_vulns if v.get('cvss_score', 0) >= 9.0])
                high = len([v for v in all_vulns if 7.0 <= v.get('cvss_score', 0) < 9.0])
                medium = len([v for v in all_vulns if 4.0 <= v.get('cvss_score', 0) < 7.0])
                low = len([v for v in all_vulns if 0 < v.get('cvss_score', 0) < 4.0])
            
            lines.append(f"Total Hosts Scanned: {len(hosts)}")
        
        lines.append(f"Total Vulnerabilities: {total_vulns}")
        lines.append(f"  Critical: {critical}")
        lines.append(f"  High:     {high}")
        lines.append(f"  Medium:   {medium}")
        lines.append(f"  Low:      {low}")
        lines.append("")
        
        # Risk Assessment
        if risk_assessment:
            lines.append("-" * 80)
            lines.append("RISK ASSESSMENT")
            lines.append("-" * 80)
            lines.append(f"Overall Risk Score: {risk_assessment.get('risk_score', 0)}/10.0")
            lines.append(f"Risk Level: {risk_assessment.get('risk_level', 'NONE')}")
            lines.append("")
            
            recommendations = risk_assessment.get('recommendations', [])
            if recommendations:
                lines.append("Recommendations:")
                for i, rec in enumerate(recommendations[:10], 1):
                    lines.append(f"  {i}. {rec}")
                lines.append("")
        
        # Detailed findings
        lines.append("-" * 80)
        lines.append("DETAILED FINDINGS")
        lines.append("-" * 80)
        lines.append("")
        
        # Handle direct services format
        if services:
            for svc in services:
                port = svc.get('port', 'N/A')
                service_name = svc.get('service_name', 'unknown')
                product = svc.get('product', 'Unknown')
                version = svc.get('version', 'Unknown')
                
                lines.append(f"Service: {service_name} (Port {port})")
                lines.append(f"  Product: {product} {version}")
                
                vulns = svc.get('vulnerabilities', [])
                if vulns:
                    lines.append(f"  Vulnerabilities: {len(vulns)}")
                    for vuln in vulns[:10]:  # Limit to first 10
                        cve_id = vuln.get('cve_id', 'N/A')
                        cvss = vuln.get('cvss_score', 'N/A')
                        severity = vuln.get('cvss_severity', 'N/A')
                        desc = vuln.get('description', 'No description')[:60]
                        
                        lines.append(f"    • {cve_id} - CVSS {cvss} ({severity})")
                        lines.append(f"      {desc}...")
                else:
                    lines.append(f"  No known vulnerabilities")
                lines.append("")
        else:
            # Handle hosts array format
            hosts = scan_data.get('hosts', [])
            for host in hosts:
                lines.append(f"Host: {host.get('ip', 'N/A')}")
                if host.get('hostname'):
                    lines.append(f"  Hostname: {host['hostname']}")
                if host.get('os'):
                    lines.append(f"  OS: {host['os']}")
                
                risk = host.get('risk_score', 0)
                level = host.get('risk_level', 'NONE')
                lines.append(f"  Risk Score: {risk} ({level})")
                lines.append("")
                
                services = host.get('services', [])
                for svc in services:
                    port = svc.get('port', 'N/A')
                    service = svc.get('service', 'unknown')
                    version = svc.get('version', '')
                    
                    lines.append(f"  Port {port}/{svc.get('protocol', 'tcp')} - {service} {version}")
                    
                    vulns = svc.get('vulnerabilities', [])
                    if vulns:
                        lines.append(f"    Vulnerabilities: {len(vulns)}")
                        for vuln in vulns:
                            cve = vuln.get('cve_id', 'N/A')
                            score = vuln.get('cvss_score', 0)
                            desc = vuln.get('description', 'No description')
                            
                            lines.append(f"      {cve} (CVSS: {score})")
                            lines.append(f"        {desc}")
                    else:
                        lines.append("    No known vulnerabilities")
                    lines.append("")
                
                lines.append("")
        
        # Footer
        lines.append("=" * 80)
        lines.append("END OF REPORT")
        lines.append("=" * 80)
        
        return "\n".join(lines)
    
    def _get_filename(self) -> str:
        """Generate unique filename"""
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        return f"vuln_scan_{timestamp}.txt"
    
    def generate_summary(self, scan_data: Dict) -> str:
        """Generate quick summary for terminal display"""
        hosts = scan_data.get('hosts', [])
        total_vulns = sum(len(h.get('vulnerabilities', [])) for h in hosts)
        
        summary = f"Scanned {len(hosts)} host(s), found {total_vulns} vulnerability/vulnerabilities"
        return summary


def main():
    """Test report generator"""
    from rich.console import Console
    
    console = Console()
    console.print("\n[bold cyan]Report Generator Test[/bold cyan]\n")
    
    # Sample data
    sample_data = {
        'target': '192.168.1.100',
        'scan_time': datetime.now().isoformat(),
        'hosts': [
            {
                'ip': '192.168.1.100',
                'hostname': 'web-server',
                'os': 'Ubuntu 20.04',
                'risk_score': 8.5,
                'risk_level': 'HIGH',
                'services': [
                    {
                        'port': 80,
                        'protocol': 'tcp',
                        'service': 'apache',
                        'version': '2.4.41',
                        'vulnerabilities': [
                            {
                                'cve_id': 'CVE-2021-44228',
                                'cvss_score': 10.0,
                                'description': 'Apache Log4j RCE'
                            }
                        ]
                    }
                ],
                'vulnerabilities': []
            }
        ]
    }
    
    gen = ReportGenerator()
    report_path = gen.generate_report(sample_data)
    
    console.print(f"[green]Report generated: {report_path}[/green]")
    console.print(f"[green]Summary: {gen.generate_summary(sample_data)}[/green]")


if __name__ == '__main__':
    main()
