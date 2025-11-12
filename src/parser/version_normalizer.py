"""
Version Normalizer
Standardize version strings for CVE database lookup
"""
import re
from typing import Optional, Tuple
from loguru import logger


class VersionNormalizer:
    """Normalize version strings for consistent CVE matching"""
    
    def __init__(self):
        """Initialize version normalizer"""
        pass
    
    def normalize(self, version: str) -> str:
        """
        Normalize version string
        
        Args:
            version: Raw version string
            
        Returns:
            Normalized version string
        """
        if not version:
            return None
        
        # Remove leading 'v' or 'V'
        version = re.sub(r'^[vV]', '', version)
        
        # Replace common separators with dots
        version = re.sub(r'[-_]', '.', version)
        
        # Remove build metadata after '+'
        version = re.split(r'\+', version)[0]
        
        # Handle patch versions (e.g., 8.2p1 -> 8.2.1)
        version = re.sub(r'p(\d+)', r'.\1', version)
        
        # Remove trailing zeros from version parts
        # e.g., 1.18.0 can stay as is
        
        return version.strip()
    
    def split_version(self, version: str) -> Tuple[Optional[int], Optional[int], Optional[int]]:
        """
        Split version into major, minor, patch
        
        Args:
            version: Version string (e.g., "2.4.41")
            
        Returns:
            Tuple of (major, minor, patch)
        """
        if not version:
            return (None, None, None)
        
        normalized = self.normalize(version)
        parts = normalized.split('.')
        
        major = int(parts[0]) if len(parts) > 0 and parts[0].isdigit() else None
        minor = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None
        patch = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else None
        
        return (major, minor, patch)
    
    def compare_versions(self, version1: str, version2: str) -> int:
        """
        Compare two version strings
        
        Args:
            version1: First version
            version2: Second version
            
        Returns:
            -1 if version1 < version2
             0 if version1 == version2
             1 if version1 > version2
        """
        v1_parts = self.split_version(version1)
        v2_parts = self.split_version(version2)
        
        for i in range(3):
            v1 = v1_parts[i] if v1_parts[i] is not None else 0
            v2 = v2_parts[i] if v2_parts[i] is not None else 0
            
            if v1 < v2:
                return -1
            elif v1 > v2:
                return 1
        
        return 0
    
    def is_version_affected(self, current_version: str, 
                           min_version: str = None, 
                           max_version: str = None) -> bool:
        """
        Check if current version is within affected range
        
        Args:
            current_version: Version to check
            min_version: Minimum affected version (inclusive)
            max_version: Maximum affected version (inclusive)
            
        Returns:
            True if version is affected
        """
        if not current_version:
            return False
        
        if min_version:
            if self.compare_versions(current_version, min_version) < 0:
                return False
        
        if max_version:
            if self.compare_versions(current_version, max_version) > 0:
                return False
        
        return True
    
    def format_for_cve_search(self, product: str, version: str) -> str:
        """
        Format product and version for CVE search
        
        Args:
            product: Product name
            version: Version string
            
        Returns:
            Formatted search string
        """
        normalized_version = self.normalize(version) if version else ''
        product_clean = product.lower().strip() if product else ''
        
        return f"{product_clean} {normalized_version}".strip()


def main():
    """Test version normalizer"""
    from rich.console import Console
    from rich.table import Table
    
    console = Console()
    
    console.print("\n[bold cyan]Version Normalizer Test[/bold cyan]\n")
    
    normalizer = VersionNormalizer()
    
    # Test normalization
    test_versions = [
        'v2.4.41',
        'V1.18.0',
        '8.2p1',
        '5.7.33-0ubuntu0.18.04.1',
        '1.3.6',
        '10.0',
        '6.0.9+build123',
    ]
    
    table = Table(title="Version Normalization")
    table.add_column("Original", style="cyan")
    table.add_column("Normalized", style="green")
    table.add_column("Major.Minor.Patch", style="yellow")
    
    for version in test_versions:
        normalized = normalizer.normalize(version)
        major, minor, patch = normalizer.split_version(version)
        version_parts = f"{major}.{minor}.{patch}"
        
        table.add_row(version, normalized, version_parts)
    
    console.print(table)
    
    # Test comparison
    console.print("\n[bold]Version Comparisons:[/bold]")
    comparisons = [
        ('2.4.41', '2.4.50'),
        ('1.18.0', '1.18.0'),
        ('8.2p1', '8.1'),
    ]
    
    for v1, v2 in comparisons:
        result = normalizer.compare_versions(v1, v2)
        symbol = '<' if result < 0 else '=' if result == 0 else '>'
        console.print(f"  {v1} {symbol} {v2}")
    
    # Test affected range
    console.print("\n[bold]Affected Version Check:[/bold]")
    console.print(f"  Apache 2.4.41 affected by range 2.4.0 - 2.4.48: "
                 f"{normalizer.is_version_affected('2.4.41', '2.4.0', '2.4.48')}")
    console.print(f"  Apache 2.4.50 affected by range 2.4.0 - 2.4.48: "
                 f"{normalizer.is_version_affected('2.4.50', '2.4.0', '2.4.48')}")
    
    console.print("\n[bold green]✅ Version normalizer test completed![/bold green]\n")


if __name__ == "__main__":
    logger.add("logs/parser.log", rotation="10 MB")
    main()