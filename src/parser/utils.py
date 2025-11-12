"""
Parser utility functions
"""
import re
from typing import List, Dict


def clean_string(text: str) -> str:
    """Remove special characters and normalize whitespace"""
    if not text:
        return ''
    
    # Remove special characters
    text = re.sub(r'[^\w\s\.\-]', '', text)
    
    # Normalize whitespace
    text = ' '.join(text.split())
    
    return text.strip()


def extract_keywords(text: str) -> List[str]:
    """Extract keywords from text"""
    if not text:
        return []
    
    # Split and filter
    words = text.lower().split()
    
    # Remove common words
    stop_words = {'the', 'a', 'an', 'and', 'or', 'but', 'in', 'on', 'at', 'to', 'for'}
    keywords = [w for w in words if w not in stop_words and len(w) > 2]
    
    return keywords


def merge_service_info(nmap_data: Dict, parsed_data: Dict) -> Dict:
    """Merge Nmap data with parsed data"""
    merged = nmap_data.copy()
    
    if parsed_data.get('product'):
        merged['product'] = parsed_data['product']
    
    if parsed_data.get('version'):
        merged['version'] = parsed_data['version']
    
    if parsed_data.get('os'):
        merged['os'] = parsed_data['os']
    
    merged['confidence'] = parsed_data.get('confidence', 0)
    
    return merged