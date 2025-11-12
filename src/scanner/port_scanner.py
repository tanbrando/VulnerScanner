"""
Port Scanner using Scapy
Scans ports using SYN and TCP Connect methods
"""
import socket
import threading
from typing import List, Dict, Optional
from datetime import datetime
from loguru import logger
import sys
import os

try:
    from scapy.all import IP, TCP, sr1, conf
    conf.verb = 0  # Disable scapy verbose output
    
    # Suppress Scapy warnings
    import logging
    logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
    logging.getLogger("scapy").setLevel(logging.ERROR)
except ImportError:
    logger.error("Scapy not installed. Install with: pip install scapy")
    raise

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from config.settings import SCAN_CONFIG


class PortScanner:
    """Port scanner using Scapy (SYN and TCP Connect)"""
    
    def __init__(self, target: str, ports: List[int] = None, scan_type: str = 'connect'):
        """
        Initialize port scanner
        
        Args:
            target: IP address or hostname to scan
            ports: List of ports to scan (e.g., [80, 443, 22])
            scan_type: 'syn' for SYN scan (requires admin) or 'connect' for TCP Connect
        """
        self.target = target
        self.ports = ports or SCAN_CONFIG['ports']['common']
        self.scan_type = scan_type.lower()
        self.timeout = SCAN_CONFIG.get('timeout', 2)
        self.scan_results = None
        
        # Resolve hostname to IP
        try:
            self.target_ip = socket.gethostbyname(target)
        except socket.gaierror:
            logger.error(f"Cannot resolve hostname: {target}")
            self.target_ip = target
        
        logger.info(f"Port Scanner initialized for {self.target} ({self.target_ip})")
        logger.info(f"Scan type: {self.scan_type.upper()}")
        logger.info(f"Ports to scan: {len(self.ports)} ports")
    
    def scan(self) -> Dict:
        """Run port scan - Returns: Scan results dictionary"""
        logger.info(f"Starting {self.scan_type.upper()} scan on {self.target_ip}")
        start_time = datetime.now()
        
        try:
            open_ports = []
            
            if self.scan_type == 'syn':
                open_ports = self._syn_scan()
            else:
                open_ports = self._tcp_connect_scan()
            
            self.scan_results = self._process_results(open_ports)
            
            end_time = datetime.now()
            duration = (end_time - start_time).total_seconds()
            
            # Add duration to results
            self.scan_results['scan_duration'] = duration
            
            logger.success(f"Scan completed in {duration:.2f} seconds")
            logger.info(f"Found {len(open_ports)} open ports")
            
            return self.scan_results
            
        except Exception as e:
            logger.error(f"Scan failed: {e}")
            raise
    
    def _syn_scan(self) -> List[int]:
        """SYN scan (half-open scan) - requires admin/root privileges"""
        logger.debug("Performing SYN scan (requires admin privileges)")
        open_ports = []
        
        for port in self.ports:
            try:
                syn_packet = IP(dst=self.target_ip)/TCP(dport=port, flags='S')
                response = sr1(syn_packet, timeout=self.timeout, verbose=0)
                
                if response and response.haslayer(TCP):
                    if response[TCP].flags == 0x12:  # SYN-ACK
                        open_ports.append(port)
                        logger.debug(f"Port {port}: OPEN (SYN-ACK received)")
                        
                        rst_packet = IP(dst=self.target_ip)/TCP(dport=port, flags='R')
                        sr1(rst_packet, timeout=1, verbose=0)
                    elif response[TCP].flags == 0x14:  # RST-ACK
                        logger.debug(f"Port {port}: CLOSED")
                        
            except Exception as e:
                logger.debug(f"Port {port}: Error - {e}")
        
        return open_ports
    
    def _tcp_connect_scan(self) -> List[int]:
        """TCP Connect scan - completes full 3-way handshake"""
        logger.debug("Performing TCP Connect scan")
        open_ports = []
        threads = []
        lock = threading.Lock()
        
        def check_port(port: int):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            
            try:
                result = sock.connect_ex((self.target_ip, port))
                if result == 0:
                    with lock:
                        open_ports.append(port)
                    logger.debug(f"Port {port}: OPEN")
                else:
                    logger.debug(f"Port {port}: CLOSED")
            except Exception as e:
                logger.debug(f"Port {port}: Error - {e}")
            finally:
                sock.close()
        
        for port in self.ports:
            thread = threading.Thread(target=check_port, args=(port,))
            threads.append(thread)
            thread.start()
        
        for thread in threads:
            thread.join()
        
        return sorted(open_ports)
    
    def _process_results(self, open_ports: List[int]) -> Dict:
        """Process scan results into structured format"""
        results = {
            'target': self.target,
            'target_ip': self.target_ip,
            'scan_time': datetime.now().isoformat(),
            'scan_type': self.scan_type,
            'hostname': self._get_hostname(),
            'ports': [],
            'total_open_ports': len(open_ports),
            'status': 'up' if open_ports else 'filtered'
        }
        
        for port in open_ports:
            port_data = {
                'port': port,
                'protocol': 'tcp',
                'state': 'open',
                'service_name': self._guess_service(port),
                'service_product': '',
                'service_version': '',
            }
            results['ports'].append(port_data)
        
        return results
    
    def _get_hostname(self) -> Optional[str]:
        """Try to get hostname from IP"""
        try:
            hostname = socket.gethostbyaddr(self.target_ip)[0]
            return hostname
        except socket.herror:
            return None
    
    def _guess_service(self, port: int) -> str:
        """Guess service name based on port number"""
        common_services = {
            20: 'ftp-data', 21: 'ftp', 22: 'ssh', 23: 'telnet',
            25: 'smtp', 53: 'dns', 80: 'http', 110: 'pop3',
            143: 'imap', 443: 'https', 445: 'smb', 3306: 'mysql',
            3389: 'rdp', 5432: 'postgresql', 8080: 'http-proxy',
            8443: 'https-alt', 27017: 'mongodb', 6379: 'redis'
        }
        return common_services.get(port, 'unknown')
    
    def get_open_ports(self) -> List[int]:
        """Get list of open port numbers"""
        if not self.scan_results:
            return []
        return [port['port'] for port in self.scan_results.get('ports', [])]
    
    def get_services(self) -> List[Dict]:
        """Get list of detected services"""
        if not self.scan_results:
            return []
        return self.scan_results.get('ports', [])


def main():
    """Test port scanner"""
    import argparse
    from rich.console import Console
    from rich.table import Table
    
    parser = argparse.ArgumentParser(description='Scapy-based Port Scanner')
    parser.add_argument('target', help='Target IP or hostname')
    parser.add_argument('-p', '--ports', help='Comma-separated ports')
    parser.add_argument('-t', '--type', choices=['syn', 'connect'], default='connect')
    args = parser.parse_args()
    
    console = Console()
    
    if args.ports:
        ports = [int(p.strip()) for p in args.ports.split(',')]
    else:
        ports = SCAN_CONFIG['ports']['common']
    
    console.print(f"\n[bold cyan]Starting {args.type.upper()} scan on {args.target}[/bold cyan]\n")
    
    try:
        scanner = PortScanner(args.target, ports=ports, scan_type=args.type)
        results = scanner.scan()
        
        console.print(f"\n[bold green]Scan Results for {results['target']} ({results['target_ip']})[/bold green]\n")
        
        if results['hostname']:
            console.print(f"Hostname: {results['hostname']}")
        
        console.print(f"Status: {results['status']}")
        console.print(f"Open ports: {results['total_open_ports']}\n")
        
        if results['ports']:
            table = Table(show_header=True, header_style="bold magenta")
            table.add_column("Port", style="cyan")
            table.add_column("State", style="green")
            table.add_column("Service", style="yellow")
            
            for port_info in results['ports']:
                table.add_row(
                    str(port_info['port']),
                    port_info['state'],
                    port_info['service_name']
                )
            
            console.print(table)
        else:
            console.print("[yellow]No open ports found[/yellow]")
        
    except KeyboardInterrupt:
        console.print("\n[yellow]Scan interrupted[/yellow]")
    except Exception as e:
        console.print(f"\n[bold red]Error: {e}[/bold red]")


if __name__ == '__main__':
    main()
