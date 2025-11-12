"""
Risk assessment utility functions
"""
from typing import List, Dict
from datetime import datetime


def get_severity_color(severity: str) -> str:
    """Get color for severity level"""
    colors = {
        'CRITICAL': 'red',
        'HIGH': 'orange',
        'MEDIUM': 'yellow',
        'LOW': 'green',
        'NONE': 'blue'
    }
    return colors.get(severity.upper(), 'white')


def get_risk_emoji(risk_level: str) -> str:
    """Get emoji for risk level"""
    emojis = {
        'CRITICAL': '🔴',
        'HIGH': '🟠',
        'MEDIUM': '🟡',
        'LOW': '🟢',
        'NONE': '⚪'
    }
    return emojis.get(risk_level.upper(), '❓')


def format_risk_report(risk_data: Dict) -> str:
    """Format risk data as readable report"""
    report = f"""
Risk Assessment Report
{'='*50}
Risk Score: {risk_data['risk_score']}/10.0
Risk Level: {risk_data['risk_level']}

Vulnerability Breakdown:
  Critical: {risk_data['critical_count']}
  High: {risk_data['high_count']}
  Medium: {risk_data['medium_count']}
  Low: {risk_data['low_count']}
  Total: {risk_data['total_vulnerabilities']}

Recommendations:
"""
    
    for i, rec in enumerate(risk_data['recommendations'], 1):
        report += f"  {i}. {rec}\n"
    
    return report


def compare_risks(risk1: Dict, risk2: Dict) -> str:
    """Compare two risk assessments"""
    diff = risk1['risk_score'] - risk2['risk_score']
    
    if diff > 0:
        return f"Risk increased by {abs(diff):.2f} points"
    elif diff < 0:
        return f"Risk decreased by {abs(diff):.2f} points"
    else:
        return "No change in risk"


def prioritize_services(services: List[Dict]) -> List[Dict]:
    """Sort services by risk score (highest first)"""
    return sorted(services, key=lambda x: x.get('risk_score', 0), reverse=True)