"""
Host Discovery Scanner - Updated with hostname support
Finds alive hosts on the network using multiple methods
"""
import ipaddress
import socket
import platform
import subprocess
import logging
from typing import List, Dict, Tuple
from concurrent.futures import ThreadPoolExecutor, as_completed
from loguru import logger
from scapy.all import ARP, Ether, srp, ICMP, IP, sr1, TCP, conf
import sys
import os

# Suppress Scapy warnings
conf.verb = 0
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
logging.getLogger("scapy").setLevel(logging.ERROR)

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from config.settings import DISCOVERY_CONFIG


class HostDiscovery:
    """Host discovery class using multiple methods"""
    
    def __init__(self, target: str, method: str = 'icmp', timeout: int = 2, max_workers: int = 50):
        """
            target: IP address, hostname, or CIDR notation
            method: Discovery method ('icmp', 'arp', 'tcp', 'all')
            timeout: Timeout in seconds
            max_workers: Maximum concurrent threads
        """
        self.target = target
        self.method = method.lower()
        self.timeout = timeout
        self.max_workers = max_workers
        self.alive_hosts = []
        
        # Parse target to get IP list
        self.ip_list = self._parse_target(target)
        logger.info(f"Discovery target: {target} ({len(self.ip_list)} IPs)")
        logger.info(f"Method: {method}, Timeout: {timeout}s")
    
    def _parse_target(self, target: str) -> List[str]:
        """Parse target string to list of IP addresses"""
        try:
            # Try to resolve hostname first
            if not self._is_ip_address(target) and '/' not in target:
                logger.info(f"Resolving hostname: {target}")
                resolved_ip = socket.gethostbyname(target)
                logger.success(f"Resolved {target} → {resolved_ip}")
                return [resolved_ip]
            
            # Check if CIDR notation
            if '/' in target:
                network = ipaddress.ip_network(target, strict=False)
                return [str(ip) for ip in network.hosts()]
            else:
                # Single IP
                ipaddress.ip_address(target)  # Validate
                return [target]
                
        except socket.gaierror as e:
            logger.error(f"Hostname resolution failed: {target} - {e}")
            raise ValueError(f"Cannot resolve hostname: {target}")
        except ValueError as e:
            logger.error(f"Invalid target format: {target} - {e}")
            raise
    
    def _is_ip_address(self, value: str) -> bool:
        """Check if string is valid IP address"""
        try:
            ipaddress.ip_address(value)
            return True
        except ValueError:
            return False
    
    def scan(self) -> List[Dict[str, any]]:
        """
        Run discovery scan
        
        Returns:
            List of alive hosts with their info
        """
        logger.info(f"Starting host discovery for {len(self.ip_list)} IPs using {self.method} method")
        
        if self.method == 'icmp':
            results = self._icmp_scan()
        elif self.method == 'arp':
            results = self._arp_scan()
        elif self.method == 'tcp':
            results = self._tcp_scan()
        elif self.method == 'all':
            results = self._multi_method_scan()
        else:
            logger.error(f"Unknown method: {self.method}")
            return []
        
        self.alive_hosts = results
        logger.success(f"Discovery completed: {len(results)}/{len(self.ip_list)} hosts alive")
        
        return results
    
    def _icmp_scan(self) -> List[Dict[str, any]]:
        """ICMP Ping scan"""
        logger.info("Running ICMP ping scan...")
        alive_hosts = []
        
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {executor.submit(self._ping_host, ip): ip for ip in self.ip_list}
            
            for future in as_completed(futures):
                result = future.result()
                if result:
                    alive_hosts.append(result)
                    logger.debug(f"✓ {result['ip']} is alive (ICMP)")
        
        return alive_hosts
    
    def _ping_host(self, ip: str) -> Dict[str, any]:
        """Ping single host using system ping or scapy"""
        try:
            # Try system ping first (faster)
            if self._system_ping(ip):
                hostname = self._get_hostname(ip)
                return {
                    'ip': ip,
                    'hostname': hostname,
                    'method': 'icmp',
                    'is_alive': True
                }
            
            # Fallback to scapy ICMP
            packet = IP(dst=ip)/ICMP()
            response = sr1(packet, timeout=self.timeout, verbose=False)
            
            if response:
                hostname = self._get_hostname(ip)
                return {
                    'ip': ip,
                    'hostname': hostname,
                    'method': 'icmp',
                    'is_alive': True
                }
        except Exception as e:
            logger.debug(f"ICMP ping failed for {ip}: {e}")
        
        return None
    
    def _system_ping(self, ip: str) -> bool:
        """Use system ping command"""
        try:
            param = '-n' if platform.system().lower() == 'windows' else '-c'
            command = ['ping', param, '1', '-w' if platform.system().lower() == 'windows' else '-W', 
                      str(self.timeout), ip]
            
            result = subprocess.run(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=self.timeout + 1
            )
            
            return result.returncode == 0
        except:
            return False
    
    def _arp_scan(self) -> List[Dict[str, any]]:
        """ARP scan (works only on local network)"""
        logger.info("Running ARP scan...")
        alive_hosts = []
        
        try:
            # Use multi-threading for all ARP scans (more reliable than batch)
            with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
                futures = {executor.submit(self._arp_single, ip): ip for ip in self.ip_list}
                
                for future in as_completed(futures):
                    result = future.result()
                    if result:
                        alive_hosts.append(result)
                        logger.debug(f"✓ {result['ip']} ({result['mac']}) is alive (ARP)")
        
        except Exception as e:
            logger.error(f"ARP scan failed: {e}")
            logger.warning("ARP scan requires administrator/root privileges")
        
        return alive_hosts
    
    def _arp_single(self, ip: str) -> Dict[str, any]:
        """ARP scan for single IP"""
        try:
            arp_request = ARP(pdst=ip)
            broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
            arp_request_broadcast = broadcast / arp_request
            
            answered_list = srp(arp_request_broadcast, timeout=self.timeout, verbose=False)[0]
            
            if answered_list:
                element = answered_list[0]
                hostname = self._get_hostname(element[1].psrc)
                return {
                    'ip': element[1].psrc,
                    'mac': element[1].hwsrc,
                    'hostname': hostname,
                    'method': 'arp',
                    'is_alive': True
                }
        except:
            pass
        
        return None
    
    def _arp_scan_batch(self) -> List[Dict[str, any]]:
        """Batch ARP scan for entire subnet (faster for large networks)"""
        alive_hosts = []
        
        try:
            # For subnet scanning, use single broadcast for entire CIDR
            if len(self.ip_list) > 100:
                # Calculate network address from first IP
                import ipaddress
                first_ip = ipaddress.ip_address(self.ip_list[0])
                network = ipaddress.ip_network(f"{first_ip}/24", strict=False)
                target_range = str(network)
                
                logger.debug(f"Batch ARP scanning network: {target_range}")
                
                # Scan entire subnet at once
                arp_request = ARP(pdst=target_range)
                broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
                arp_request_broadcast = broadcast / arp_request
                
                answered_list = srp(arp_request_broadcast, timeout=self.timeout, verbose=False)[0]
                
                for sent, received in answered_list:
                    hostname = self._get_hostname(received.psrc)
                    host_info = {
                        'ip': received.psrc,
                        'mac': received.hwsrc,
                        'hostname': hostname,
                        'method': 'arp',
                        'is_alive': True
                    }
                    alive_hosts.append(host_info)
                    logger.debug(f"✓ {host_info['ip']} ({host_info['mac']}) is alive (ARP)")
            else:
                # For smaller ranges, use multi-threading
                with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
                    futures = {executor.submit(self._arp_single, ip): ip for ip in self.ip_list}
                    
                    for future in as_completed(futures):
                        result = future.result()
                        if result:
                            alive_hosts.append(result)
        except Exception as e:
            logger.error(f"Batch ARP scan failed: {e}")
        
        return alive_hosts
    
    def _tcp_scan(self, ports: List[int] = [80, 443, 22, 21, 3389]) -> List[Dict[str, any]]:
        """TCP SYN scan on common ports"""
        logger.info(f"Running TCP scan on ports {ports}...")
        alive_hosts = []
        
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {executor.submit(self._tcp_connect, ip, ports): ip for ip in self.ip_list}
            
            for future in as_completed(futures):
                result = future.result()
                if result:
                    alive_hosts.append(result)
                    logger.debug(f"✓ {result['ip']} is alive (TCP)")
        
        return alive_hosts
    
    def _tcp_connect(self, ip: str, ports: List[int]) -> Dict[str, any]:
        """Try TCP connection to common ports"""
        for port in ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(self.timeout)
                result = sock.connect_ex((ip, port))
                sock.close()
                
                if result == 0:
                    hostname = self._get_hostname(ip)
                    return {
                        'ip': ip,
                        'hostname': hostname,
                        'open_port': port,
                        'method': 'tcp',
                        'is_alive': True
                    }
            except:
                continue
        
        return None
    
    def _multi_method_scan(self) -> List[Dict[str, any]]:
        """Combine multiple methods for better accuracy"""
        logger.info("Running multi-method scan (ICMP + ARP + TCP)...")
        
        all_results = {}
        
        # Try ICMP first
        icmp_results = self._icmp_scan()
        for host in icmp_results:
            all_results[host['ip']] = host
        
        # Try ARP for remaining hosts
        remaining_ips = [ip for ip in self.ip_list if ip not in all_results]
        if remaining_ips:
            old_ip_list = self.ip_list
            self.ip_list = remaining_ips
            arp_results = self._arp_scan()
            self.ip_list = old_ip_list
            
            for host in arp_results:
                if host['ip'] not in all_results:
                    all_results[host['ip']] = host
        
        # Try TCP for remaining hosts
        remaining_ips = [ip for ip in self.ip_list if ip not in all_results]
        if remaining_ips:
            old_ip_list = self.ip_list
            self.ip_list = remaining_ips
            tcp_results = self._tcp_scan()
            self.ip_list = old_ip_list
            
            for host in tcp_results:
                if host['ip'] not in all_results:
                    all_results[host['ip']] = host
        
        return list(all_results.values())
    
    def _get_hostname(self, ip: str) -> str:
        """Resolve hostname from IP"""
        try:
            hostname = socket.gethostbyaddr(ip)[0]
            return hostname
        except:
            return None
    
    def get_alive_count(self) -> int:
        """Get count of alive hosts"""
        return len(self.alive_hosts)
    
    def get_alive_ips(self) -> List[str]:
        """Get list of alive IP addresses"""
        return [host['ip'] for host in self.alive_hosts]


def main():
    """Test discovery module"""
    import argparse
    from rich.console import Console
    from rich.table import Table
    
    console = Console()
    
    parser = argparse.ArgumentParser(description='Network Host Discovery')
    parser.add_argument('target', help='Target IP, hostname, or CIDR')
    parser.add_argument('-m', '--method', choices=['icmp', 'arp', 'tcp', 'all'], 
                       default='icmp', help='Discovery method')
    parser.add_argument('-t', '--timeout', type=int, default=2, help='Timeout in seconds')
    parser.add_argument('-w', '--workers', type=int, default=50, help='Max concurrent threads')
    
    args = parser.parse_args()
    
    # Configure logger
    logger.add("logs/discovery.log", rotation="10 MB")
    
    console.print(f"\n[bold cyan]Host Discovery Scanner[/bold cyan]")
    console.print(f"Target: [yellow]{args.target}[/yellow]")
    console.print(f"Method: [green]{args.method}[/green]\n")
    
    # Run discovery
    scanner = HostDiscovery(
        target=args.target,
        method=args.method,
        timeout=args.timeout,
        max_workers=args.workers
    )
    
    results = scanner.scan()
    
    # Display results
    if results:
        table = Table(title=f"\n✅ Alive Hosts ({len(results)} found)")
        table.add_column("IP Address", style="cyan")
        table.add_column("Hostname", style="green")
        table.add_column("Method", style="yellow")
        table.add_column("Extra Info", style="magenta")
        
        for host in results:
            extra = ""
            if 'mac' in host:
                extra = f"MAC: {host['mac']}"
            elif 'open_port' in host:
                extra = f"Port {host['open_port']} open"
            
            table.add_row(
                host['ip'],
                host.get('hostname', 'N/A'),
                host['method'],
                extra
            )
        
        console.print(table)
        console.print(f"\n[bold green]✅ Discovery completed: {len(results)} hosts alive[/bold green]\n")
    else:
        console.print("[bold red]❌ No alive hosts found[/bold red]\n")


if __name__ == "__main__":
    main()