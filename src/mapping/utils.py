"""
CVE mapping utility functions
"""
from typing import List, Dict
from datetime import datetime


def calculate_risk_score(cves: List[Dict]) -> float:
    """
    Calculate overall risk score from CVEs
    
    Args:
        cves: List of CVE dictionaries
        
    Returns:
        Risk score (0-10)
    """
    if not cves:
        return 0.0
    
    # Weight recent CVEs higher
    now = datetime.now()
    scores = []
    
    for cve in cves:
        cvss = cve.get('cvss_score', 0)
        
        # Apply recency weight
        published = cve.get('published_date')
        if published and isinstance(published, datetime):
            days_old = (now - published).days
            if days_old < 30:
                weight = 1.5  # Recent vulnerabilities are more critical
            elif days_old < 180:
                weight = 1.2
            else:
                weight = 1.0
        else:
            weight = 1.0
        
        scores.append(cvss * weight)
    
    # Return highest score (capped at 10)
    return min(max(scores) if scores else 0, 10.0)


def categorize_severity(cvss_score: float) -> str:
    """Categorize CVSS score into severity level"""
    if cvss_score >= 9.0:
        return 'CRITICAL'
    elif cvss_score >= 7.0:
        return 'HIGH'
    elif cvss_score >= 4.0:
        return 'MEDIUM'
    elif cvss_score > 0:
        return 'LOW'
    else:
        return 'NONE'


def filter_cves_by_severity(cves: List[Dict], min_severity: str = 'LOW') -> List[Dict]:
    """Filter CVEs by minimum severity"""
    severity_order = ['NONE', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL']
    min_index = severity_order.index(min_severity.upper())
    
    filtered = []
    for cve in cves:
        severity = cve.get('cvss_severity', 'NONE').upper()
        if severity in severity_order:
            if severity_order.index(severity) >= min_index:
                filtered.append(cve)
    
    return filtered


def get_cve_summary(cves: List[Dict]) -> Dict:
    """Get summary statistics of CVEs"""
    return {
        'total': len(cves),
        'critical': len([c for c in cves if c.get('cvss_score', 0) >= 9.0]),
        'high': len([c for c in cves if 7.0 <= c.get('cvss_score', 0) < 9.0]),
        'medium': len([c for c in cves if 4.0 <= c.get('cvss_score', 0) < 7.0]),
        'low': len([c for c in cves if 0 < c.get('cvss_score', 0) < 4.0]),
        'none': len([c for c in cves if not c.get('cvss_score')]),
    }