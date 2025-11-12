"""
Scoring Engine
Advanced scoring with customizable rules
"""
from typing import List, Dict, Callable
from loguru import logger
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))


class ScoringEngine:
    """Advanced scoring engine with rules"""
    
    def __init__(self):
        """Initialize scoring engine"""
        self.rules = []
        self._load_default_rules()
        logger.info("Scoring engine initialized")
    
    def _load_default_rules(self):
        """Load default scoring rules"""
        
        # Rule 1: Bonus for public exploits
        self.add_rule(
            name="Public Exploit Available",
            condition=lambda vuln: 'exploit' in vuln.get('description', '').lower(),
            score_modifier=2.0,
            severity_boost=True
        )
        
        # Rule 2: Penalty for old vulnerabilities
        self.add_rule(
            name="Legacy Vulnerability",
            condition=lambda vuln: self._is_old_vulnerability(vuln),
            score_modifier=0.8,
            severity_boost=False
        )
        
        # Rule 3: Critical services bonus
        self.add_rule(
            name="Critical Service",
            condition=lambda service: service.get('port') in [22, 80, 443, 3389],
            score_modifier=1.5,
            severity_boost=True
        )
    
    def add_rule(self, name: str, condition: Callable, 
                 score_modifier: float, severity_boost: bool = False):
        """
        Add custom scoring rule
        
        Args:
            name: Rule name
            condition: Function that returns True if rule applies
            score_modifier: Multiplier for score (e.g., 1.5 = +50%)
            severity_boost: Whether to boost severity level
        """
        rule = {
            'name': name,
            'condition': condition,
            'score_modifier': score_modifier,
            'severity_boost': severity_boost
        }
        self.rules.append(rule)
        logger.debug(f"Added rule: {name}")
    
    def apply_rules(self, base_score: float, context: Dict) -> Dict:
        """
        Apply rules to modify risk score
        
        Args:
            base_score: Base risk score
            context: Context dictionary (vulnerabilities, service info, etc.)
            
        Returns:
            Dictionary with modified score and applied rules
        """
        modified_score = base_score
        applied_rules = []
        
        for rule in self.rules:
            try:
                # Check if rule applies
                should_apply = False
                
                # Try with vulnerabilities
                if 'vulnerabilities' in context:
                    for vuln in context['vulnerabilities']:
                        if rule['condition'](vuln):
                            should_apply = True
                            break
                
                # Try with service info
                if not should_apply and 'service' in context:
                    if rule['condition'](context['service']):
                        should_apply = True
                
                if should_apply:
                    modified_score *= rule['score_modifier']
                    applied_rules.append(rule['name'])
                    logger.debug(f"Applied rule: {rule['name']} (x{rule['score_modifier']})")
            
            except Exception as e:
                logger.error(f"Error applying rule {rule['name']}: {e}")
                continue
        
        # Cap at 10.0
        modified_score = min(modified_score, 10.0)
        
        return {
            'original_score': base_score,
            'modified_score': round(modified_score, 2),
            'applied_rules': applied_rules,
            'modification_factor': round(modified_score / base_score, 2) if base_score > 0 else 1.0
        }
    
    def _is_old_vulnerability(self, vuln: Dict) -> bool:
        """Check if vulnerability is old (>1 year)"""
        from datetime import datetime, timedelta
        
        published = vuln.get('published_date')
        if published and isinstance(published, datetime):
            age = (datetime.now() - published).days
            return age > 365
        
        return False


def main():
    """Test scoring engine"""
    from rich.console import Console
    from rich.table import Table
    from datetime import datetime, timedelta
    
    console = Console()
    
    console.print("\n[bold cyan]Scoring Engine Test[/bold cyan]\n")
    
    engine = ScoringEngine()
    
    # Test data
    test_context = {
        'service': {
            'service_name': 'ssh',
            'port': 22
        },
        'vulnerabilities': [
            {
                'cve_id': 'CVE-2021-1234',
                'cvss_score': 9.0,
                'description': 'Remote code execution with public exploit available',
                'published_date': datetime.now() - timedelta(days=30)
            },
            {
                'cve_id': 'CVE-2019-9999',
                'cvss_score': 7.5,
                'description': 'Information disclosure',
                'published_date': datetime.now() - timedelta(days=500)
            }
        ]
    }
    
    base_score = 7.5
    
    console.print(f"[bold]Base Score:[/bold] {base_score}/10.0\n")
    
    # Apply rules
    result = engine.apply_rules(base_score, test_context)
    
    console.print(f"[bold green]Modified Score:[/bold green] {result['modified_score']}/10.0")
    console.print(f"[bold]Modification Factor:[/bold] x{result['modification_factor']}\n")
    
    if result['applied_rules']:
        console.print("[bold]Applied Rules:[/bold]")
        for i, rule in enumerate(result['applied_rules'], 1):
            console.print(f"  {i}. ✓ {rule}")
    else:
        console.print("[dim]No rules applied[/dim]")
    
    console.print("\n[bold green]✅ Scoring engine test completed![/bold green]\n")


if __name__ == "__main__":
    logger.add("logs/scoring_engine.log", rotation="10 MB")
    main()