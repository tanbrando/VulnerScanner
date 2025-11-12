"""
Risk Calculator with Standard CVSS-based Scoring
Uses CVSS v3.1 base scores without custom multipliers
"""
from typing import List, Dict
from loguru import logger
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from config.settings import RISK_THRESHOLDS


class RiskCalculator:
    """Calculate risk scores based on CVSS v3.1 standard"""
    
    def __init__(self):
        """Initialize risk calculator"""
        self.thresholds = RISK_THRESHOLDS
        logger.info("Risk calculator initialized (CVSS v3.1 based)")
    
    def calculate_service_risk(self, vulnerabilities: List[Dict]) -> Dict:
        """
        Calculate risk for a single service using standard CVSS scoring
        
        Args:
            vulnerabilities: List of CVE dictionaries with cvss_score
            
        Returns:
            Risk assessment dictionary
        """
        if not vulnerabilities:
            return self._empty_risk()
        
        # Count by CVSS severity levels (standard thresholds)
        critical_count = len([v for v in vulnerabilities if v.get('cvss_score', 0) >= 9.0])
        high_count = len([v for v in vulnerabilities if 7.0 <= v.get('cvss_score', 0) < 9.0])
        medium_count = len([v for v in vulnerabilities if 4.0 <= v.get('cvss_score', 0) < 7.0])
        low_count = len([v for v in vulnerabilities if 0.1 <= v.get('cvss_score', 0) < 4.0])
        
        # Get highest CVSS score (represents worst-case scenario)
        cvss_scores = [v.get('cvss_score', 0) for v in vulnerabilities]
        max_cvss = max(cvss_scores) if cvss_scores else 0.0
        
        # Service risk score = Maximum CVSS score (no multipliers)
        # This is the standard approach: highest severity vulnerability determines risk
        risk_score = max_cvss
        
        # Determine risk level based on standard CVSS ranges
        risk_level = self._get_risk_level(risk_score)
        
        # Generate recommendations based on severity
        recommendations = self._generate_recommendations(risk_level, critical_count, high_count)
        
        return {
            'risk_score': round(risk_score, 1),
            'risk_level': risk_level,
            'total_vulnerabilities': len(vulnerabilities),
            'critical_count': critical_count,
            'high_count': high_count,
            'medium_count': medium_count,
            'low_count': low_count,
            'max_cvss': round(max_cvss, 1),
            'recommendations': recommendations
        }
    
    def calculate_host_risk(self, services: List[Dict]) -> Dict:
        """
        Calculate overall risk for a host
        Host risk = highest service risk (standard approach)
        
        Args:
            services: List of service dictionaries with vulnerabilities
            
        Returns:
            Host risk assessment dictionary
        """
        if not services:
            return self._empty_risk()
        
        # Aggregate all vulnerabilities
        all_vulnerabilities = []
        service_risks = []
        
        for service in services:
            vulns = service.get('vulnerabilities', [])
            all_vulnerabilities.extend(vulns)
            
            service_risk = self.calculate_service_risk(vulns)
            service_risks.append({
                'service': service.get('service_name', 'unknown'),
                'port': service.get('port'),
                'risk_score': service_risk['risk_score'],
                'risk_level': service_risk['risk_level']
            })
        
        # Count by severity
        critical_count = len([v for v in all_vulnerabilities if v.get('cvss_score', 0) >= 9.0])
        high_count = len([v for v in all_vulnerabilities if 7.0 <= v.get('cvss_score', 0) < 9.0])
        medium_count = len([v for v in all_vulnerabilities if 4.0 <= v.get('cvss_score', 0) < 7.0])
        low_count = len([v for v in all_vulnerabilities if 0.1 <= v.get('cvss_score', 0) < 4.0])
        
        # Host risk = Maximum service risk (standard practice)
        # A host is only as secure as its weakest service
        if service_risks:
            host_risk_score = max([sr['risk_score'] for sr in service_risks])
        else:
            host_risk_score = 0.0
        
        risk_level = self._get_risk_level(host_risk_score)
        vulnerable_service_count = len([sr for sr in service_risks if sr['risk_score'] > 0])
        
        return {
            'risk_score': round(host_risk_score, 1),
            'risk_level': risk_level,
            'total_vulnerabilities': len(all_vulnerabilities),
            'critical_count': critical_count,
            'high_count': high_count,
            'medium_count': medium_count,
            'low_count': low_count,
            'vulnerable_services': vulnerable_service_count,
            'total_services': len(services),
            'service_risks': service_risks,
            'recommendations': self._generate_host_recommendations(risk_level, critical_count, vulnerable_service_count)
        }
    
    def _get_risk_level(self, score: float) -> str:
        """
        Map CVSS score to risk level using CVSS v3.1 standard ratings:
        - 9.0-10.0: Critical
        - 7.0-8.9: High
        - 4.0-6.9: Medium
        - 0.1-3.9: Low
        - 0.0: None
        """
        if score >= 9.0:
            return 'CRITICAL'
        elif score >= 7.0:
            return 'HIGH'
        elif score >= 4.0:
            return 'MEDIUM'
        elif score > 0.0:
            return 'LOW'
        else:
            return 'NONE'
    
    def _generate_recommendations(self, risk_level: str, critical: int, high: int) -> List[str]:
        """Generate security recommendations based on risk level"""
        recommendations = []
        
        if risk_level == 'CRITICAL':
            recommendations.append("🚨 URGENT: Critical vulnerabilities detected!")
            if critical > 0:
                recommendations.append(f"Patch {critical} critical CVE(s) immediately")
            recommendations.append("Consider isolating affected service")
            recommendations.append("Review access logs for exploitation attempts")
        
        elif risk_level == 'HIGH':
            recommendations.append("⚠️  High severity vulnerabilities found")
            if high > 0:
                recommendations.append(f"Patch {high} high-severity CVE(s) within 7 days")
            recommendations.append("Review and restrict network access")
            recommendations.append("Enable security monitoring")
        
        elif risk_level == 'MEDIUM':
            recommendations.append("⚡ Medium risk - plan patching within 30 days")
            recommendations.append("Review vendor security advisories")
            recommendations.append("Apply security hardening best practices")
        
        elif risk_level == 'LOW':
            recommendations.append("✓ Low risk - schedule routine patching")
            recommendations.append("Keep system updated with latest patches")
        
        else:
            recommendations.append("✅ No known vulnerabilities detected")
            recommendations.append("Maintain regular security updates")
        
        return recommendations
    
    def _generate_host_recommendations(self, risk_level: str, critical: int, vuln_services: int) -> List[str]:
        """Generate host-level recommendations"""
        recommendations = self._generate_recommendations(risk_level, critical, 0)
        
        if vuln_services > 1:
            recommendations.append(f"📊 {vuln_services} vulnerable services detected on this host")
            recommendations.append("Prioritize patching based on service criticality")
            recommendations.append("Consider reducing attack surface by disabling unused services")
        
        return recommendations
    
    def _empty_risk(self) -> Dict:
        """Return empty risk assessment"""
        return {
            'risk_score': 0.0,
            'risk_level': 'NONE',
            'total_vulnerabilities': 0,
            'critical_count': 0,
            'high_count': 0,
            'medium_count': 0,
            'low_count': 0,
            'max_cvss': 0.0,
            'recommendations': ['No vulnerabilities found']
        }


def main():
    """Test risk calculator"""
    from rich.console import Console
    from rich.table import Table
    
    console = Console()
    console.print("\n[bold cyan]Risk Calculator Test (CVSS v3.1 Standard)[/bold cyan]\n")
    
    # Test data
    test_vulns = [
        {'cve_id': 'CVE-2021-44228', 'cvss_score': 10.0},
        {'cve_id': 'CVE-2021-45046', 'cvss_score': 9.0},
        {'cve_id': 'CVE-2020-1234', 'cvss_score': 7.5},
        {'cve_id': 'CVE-2019-5678', 'cvss_score': 5.3},
        {'cve_id': 'CVE-2018-9999', 'cvss_score': 3.1},
    ]
    
    calc = RiskCalculator()
    result = calc.calculate_service_risk(test_vulns)
    
    console.print(f"[yellow]Test Vulnerabilities:[/yellow] {len(test_vulns)}")
    console.print(f"[red]Risk Score:[/red] {result['risk_score']} ({result['risk_level']})")
    console.print(f"[red]Max CVSS:[/red] {result['max_cvss']}")
    console.print(f"\n[cyan]Severity Breakdown:[/cyan]")
    console.print(f"  Critical: {result['critical_count']}")
    console.print(f"  High: {result['high_count']}")
    console.print(f"  Medium: {result['medium_count']}")
    console.print(f"  Low: {result['low_count']}")
    
    console.print(f"\n[green]Recommendations:[/green]")
    for rec in result['recommendations']:
        console.print(f"  • {rec}")
    
    console.print("\n[bold green]✅ Risk calculation test completed![/bold green]\n")


if __name__ == '__main__':
    main()
