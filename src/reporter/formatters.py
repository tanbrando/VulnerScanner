"""
Report Formatters
Format scan data into different output formats
"""
import json
from datetime import datetime
from typing import Dict, List
from loguru import logger


class JSONFormatter:
    """Format reports as JSON"""
    
    def format(self, scan_data: Dict) -> str:
        """Format scan data as JSON"""
        return json.dumps(scan_data, indent=2, default=str)


class TextFormatter:
    """Format reports as plain text"""
    
    def format(self, scan_data: Dict) -> str:
        """Format scan data as text"""
        lines = []
        
        # Header
        lines.append("="*80)
        lines.append("VULNERABILITY SCAN REPORT")
        lines.append("="*80)
        lines.append("")
        
        # Metadata
        metadata = scan_data.get('metadata', {})
        lines.append(f"Generated: {metadata.get('generated_at', 'N/A')}")
        lines.append(f"Operator: {metadata.get('operator', 'N/A')}")
        lines.append(f"Target: {scan_data.get('target', 'N/A')}")
        lines.append("")
        
        # Summary
        summary = scan_data.get('summary', {})
        lines.append("-"*80)
        lines.append("EXECUTIVE SUMMARY")
        lines.append("-"*80)
        lines.append(f"Total Hosts Scanned: {summary.get('total_hosts', 0)}")
        lines.append(f"Total Services: {summary.get('total_services', 0)}")
        lines.append(f"Total Vulnerabilities: {summary.get('total_vulnerabilities', 0)}")
        lines.append("")
        lines.append("Vulnerability Breakdown:")
        lines.append(f"  🔴 Critical: {summary.get('critical_count', 0)}")
        lines.append(f"  🟠 High: {summary.get('high_count', 0)}")
        lines.append(f"  🟡 Medium: {summary.get('medium_count', 0)}")
        lines.append(f"  🟢 Low: {summary.get('low_count', 0)}")
        lines.append("")
        
        # Host details
        hosts = scan_data.get('hosts', [])
        for host in hosts:
            lines.append("-"*80)
            lines.append(f"HOST: {host.get('ip', 'N/A')}")
            lines.append("-"*80)
            lines.append(f"Hostname: {host.get('hostname', 'N/A')}")
            lines.append(f"OS: {host.get('os', 'N/A')}")
            lines.append(f"Risk Score: {host.get('risk_score', 0)}/10.0")
            lines.append(f"Risk Level: {host.get('risk_level', 'NONE')}")
            lines.append("")
            
            # Services
            services = host.get('services', [])
            for service in services:
                lines.append(f"  Port {service.get('port')}: {service.get('service')} {service.get('version', '')}")
                
                vulnerabilities = service.get('vulnerabilities', [])
                if vulnerabilities:
                    lines.append(f"  Vulnerabilities: {len(vulnerabilities)}")
                    
                    for vuln in vulnerabilities:
                        lines.append(f"    - {vuln.get('cve_id')}: {vuln.get('cvss_severity')} ({vuln.get('cvss_score')})")
                        lines.append(f"      {vuln.get('description', '')[:100]}...")
                else:
                    lines.append("  ✅ No vulnerabilities found")
                
                lines.append("")
        
        # Footer
        lines.append("="*80)
        lines.append("END OF REPORT")
        lines.append("="*80)
        
        return "\n".join(lines)
    
    def format_summary(self, scan_data: Dict) -> str:
        """Format quick summary"""
        summary = scan_data.get('summary', {})
        
        return f"""
Scan Summary:
  Hosts: {summary.get('total_hosts', 0)}
  Services: {summary.get('total_services', 0)}
  Vulnerabilities: {summary.get('total_vulnerabilities', 0)} (Critical: {summary.get('critical_count', 0)}, High: {summary.get('high_count', 0)})
"""


class HTMLFormatter:
    """Format reports as HTML"""
    
    def format(self, scan_data: Dict) -> str:
        """Format scan data as HTML"""
        
        html = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Vulnerability Scan Report</title>
    <style>
        {self._get_css()}
    </style>
</head>
<body>
    <div class="container">
        {self._generate_header(scan_data)}
        {self._generate_summary(scan_data)}
        {self._generate_hosts(scan_data)}
        {self._generate_footer(scan_data)}
    </div>
</body>
</html>
"""
        return html
    
    def _get_css(self) -> str:
        """Get CSS styles"""
        return """
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }
        
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            padding: 20px;
            color: #333;
        }
        
        .container {
            max-width: 1200px;
            margin: 0 auto;
            background: white;
            border-radius: 10px;
            box-shadow: 0 10px 40px rgba(0,0,0,0.2);
            overflow: hidden;
        }
        
        .header {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 40px;
            text-align: center;
        }
        
        .header h1 {
            font-size: 2.5em;
            margin-bottom: 10px;
        }
        
        .header .meta {
            opacity: 0.9;
            font-size: 0.9em;
        }
        
        .summary {
            padding: 30px;
            background: #f8f9fa;
            border-bottom: 3px solid #667eea;
        }
        
        .summary h2 {
            color: #667eea;
            margin-bottom: 20px;
        }
        
        .stats {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin-top: 20px;
        }
        
        .stat-card {
            background: white;
            padding: 20px;
            border-radius: 8px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
            text-align: center;
        }
        
        .stat-card h3 {
            font-size: 2em;
            margin-bottom: 10px;
        }
        
        .stat-card p {
            color: #666;
            font-size: 0.9em;
        }
        
        .severity-grid {
            display: grid;
            grid-template-columns: repeat(4, 1fr);
            gap: 15px;
            margin-top: 20px;
        }
        
        .severity-card {
            padding: 15px;
            border-radius: 8px;
            color: white;
            text-align: center;
        }
        
        .severity-critical { background: #dc3545; }
        .severity-high { background: #fd7e14; }
        .severity-medium { background: #ffc107; color: #333; }
        .severity-low { background: #28a745; }
        
        .host {
            padding: 30px;
            border-bottom: 1px solid #eee;
        }
        
        .host:last-child {
            border-bottom: none;
        }
        
        .host h2 {
            color: #667eea;
            margin-bottom: 15px;
            display: flex;
            align-items: center;
            gap: 10px;
        }
        
        .risk-badge {
            padding: 5px 15px;
            border-radius: 20px;
            font-size: 0.8em;
            font-weight: bold;
        }
        
        .risk-critical { background: #dc3545; color: white; }
        .risk-high { background: #fd7e14; color: white; }
        .risk-medium { background: #ffc107; color: #333; }
        .risk-low { background: #28a745; color: white; }
        .risk-none { background: #6c757d; color: white; }
        
        .host-info {
            background: #f8f9fa;
            padding: 15px;
            border-radius: 8px;
            margin-bottom: 20px;
        }
        
        .service {
            background: white;
            border: 1px solid #dee2e6;
            border-radius: 8px;
            padding: 20px;
            margin-bottom: 15px;
        }
        
        .service h3 {
            color: #495057;
            margin-bottom: 15px;
        }
        
        .vulnerability {
            background: #fff3cd;
            border-left: 4px solid #ffc107;
            padding: 15px;
            margin-bottom: 10px;
            border-radius: 4px;
        }
        
        .vulnerability.critical {
            background: #f8d7da;
            border-left-color: #dc3545;
        }
        
        .vulnerability.high {
            background: #ffe5cc;
            border-left-color: #fd7e14;
        }
        
        .vulnerability.medium {
            background: #fff3cd;
            border-left-color: #ffc107;
        }
        
        .vulnerability.low {
            background: #d4edda;
            border-left-color: #28a745;
        }
        
        .vuln-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 10px;
        }
        
        .vuln-id {
            font-weight: bold;
            color: #495057;
        }
        
        .cvss-score {
            background: #495057;
            color: white;
            padding: 3px 10px;
            border-radius: 15px;
            font-size: 0.9em;
        }
        
        .footer {
            background: #f8f9fa;
            padding: 20px;
            text-align: center;
            color: #666;
            font-size: 0.9em;
        }
        
        table {
            width: 100%;
            border-collapse: collapse;
            margin-top: 15px;
        }
        
        table th {
            background: #667eea;
            color: white;
            padding: 10px;
            text-align: left;
        }
        
        table td {
            padding: 10px;
            border-bottom: 1px solid #dee2e6;
        }
        
        table tr:hover {
            background: #f8f9fa;
        }
        """
    
    def _generate_header(self, scan_data: Dict) -> str:
        """Generate HTML header"""
        metadata = scan_data.get('metadata', {})
        
        return f"""
        <div class="header">
            <h1>🛡️ Vulnerability Scan Report</h1>
            <div class="meta">
                <p>Generated: {metadata.get('generated_at', 'N/A')}</p>
                <p>Target: {scan_data.get('target', 'N/A')}</p>
                <p>Operator: {metadata.get('operator', 'N/A')}</p>
            </div>
        </div>
        """
    
    def _generate_summary(self, scan_data: Dict) -> str:
        """Generate summary section"""
        summary = scan_data.get('summary', {})
        
        return f"""
        <div class="summary">
            <h2>📊 Executive Summary</h2>
            
            <div class="stats">
                <div class="stat-card">
                    <h3>{summary.get('total_hosts', 0)}</h3>
                    <p>Hosts Scanned</p>
                </div>
                <div class="stat-card">
                    <h3>{summary.get('total_services', 0)}</h3>
                    <p>Services Found</p>
                </div>
                <div class="stat-card">
                    <h3>{summary.get('total_vulnerabilities', 0)}</h3>
                    <p>Total Vulnerabilities</p>
                </div>
            </div>
            
            <div class="severity-grid">
                <div class="severity-card severity-critical">
                    <h3>{summary.get('critical_count', 0)}</h3>
                    <p>Critical</p>
                </div>
                <div class="severity-card severity-high">
                    <h3>{summary.get('high_count', 0)}</h3>
                    <p>High</p>
                </div>
                <div class="severity-card severity-medium">
                    <h3>{summary.get('medium_count', 0)}</h3>
                    <p>Medium</p>
                </div>
                <div class="severity-card severity-low">
                    <h3>{summary.get('low_count', 0)}</h3>
                    <p>Low</p>
                </div>
            </div>
        </div>
        """
    
    def _generate_hosts(self, scan_data: Dict) -> str:
        """Generate hosts section"""
        hosts = scan_data.get('hosts', [])
        html = ""
        
        for host in hosts:
            risk_level = host.get('risk_level', 'NONE').lower()
            
            html += f"""
            <div class="host">
                <h2>
                    🖥️ {host.get('ip', 'N/A')}
                    <span class="risk-badge risk-{risk_level}">{host.get('risk_level', 'NONE')}</span>
                </h2>
                
                <div class="host-info">
                    <p><strong>Hostname:</strong> {host.get('hostname', 'N/A')}</p>
                    <p><strong>OS:</strong> {host.get('os', 'N/A')}</p>
                    <p><strong>Risk Score:</strong> {host.get('risk_score', 0)}/10.0</p>
                </div>
                
                {self._generate_services(host.get('services', []))}
            </div>
            """
        
        return html
    
    def _generate_services(self, services: List[Dict]) -> str:
        """Generate services section"""
        html = ""
        
        for service in services:
            vulnerabilities = service.get('vulnerabilities', [])
            
            html += f"""
            <div class="service">
                <h3>🔌 Port {service.get('port')}: {service.get('service')} {service.get('version', '')}</h3>
                
                {self._generate_vulnerabilities(vulnerabilities)}
            </div>
            """
        
        return html
    
    def _generate_vulnerabilities(self, vulnerabilities: List[Dict]) -> str:
        """Generate vulnerabilities list"""
        if not vulnerabilities:
            return "<p>✅ No vulnerabilities found</p>"
        
        html = ""
        
        for vuln in vulnerabilities:
            severity = vuln.get('cvss_severity', 'NONE').lower()
            
            html += f"""
            <div class="vulnerability {severity}">
                <div class="vuln-header">
                    <span class="vuln-id">{vuln.get('cve_id', 'N/A')}</span>
                    <span class="cvss-score">CVSS: {vuln.get('cvss_score', 'N/A')}</span>
                </div>
                <p>{vuln.get('description', 'No description available')}</p>
            </div>
            """
        
        return html
    
    def _generate_footer(self, scan_data: Dict) -> str:
        """Generate footer"""
        return f"""
        <div class="footer">
            <p>Generated by VulnerabilityScanner v1.0</p>
            <p>Report Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
        </div>
        """