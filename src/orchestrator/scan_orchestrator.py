"""
Scan Orchestrator
Coordinates the complete vulnerability scanning workflow
"""
from typing import List, Dict, Optional
from datetime import datetime
from pathlib import Path
from loguru import logger
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from src.discovery.scanner import HostDiscovery
from src.scanner.port_scanner import PortScanner
from src.scanner.service_detector import ServiceDetector
from src.parser.banner_parser import BannerParser
from src.parser.cpe_parser import CPEParser
from src.mapping.cve_matcher import CVEMatcher
from src.risk_assessor.risk_calculator import RiskCalculator
from src.reporter.report_generator import ReportGenerator
from src.storage.database import db
from src.storage.models import ScanJob, Host, Port, Vulnerability, HostRisk
from config.settings import SCAN_CONFIG, DATABASE


class ScanOrchestrator:
    """Main orchestrator for vulnerability scanning"""
    
    def __init__(self, target: str, ports: str = None, output_dir: Path = None, scan_type: str = 'connect'):
        """
        Initialize scan orchestrator
        
        Args:
            target: Target IP/CIDR (e.g., '192.168.1.0/24' or '192.168.1.1')
            ports: Port specification (e.g., '80,443,22' or 'common')
            output_dir: Report output directory
            scan_type: Scan type ('syn' requires admin, 'connect' for normal user)
        """
        self.target = target
        self.ports = ports or 'common'
        self.output_dir = output_dir
        self.scan_type = scan_type
        
        # Initialize components
        self.service_detector = ServiceDetector(timeout=3)
        self.banner_parser = BannerParser()
        self.cpe_parser = CPEParser()
        self.cve_matcher = CVEMatcher()  # NVD only now
        self.risk_calculator = RiskCalculator()
        self.report_generator = ReportGenerator(output_dir=output_dir)
        
        # Scan results storage
        self.scan_job_id = None
        self.discovered_hosts = []
        self.scan_results = {}
        
        logger.info(f"Orchestrator initialized for target: {target}")
        logger.info(f"Scan type: {scan_type.upper()}")
    
    def run_full_scan(self, discovery_method: str = 'icmp', 
                     save_to_db: bool = True,
                     generate_reports: bool = True) -> Dict:
        """
        Run complete vulnerability scan workflow
        
        Args:
            discovery_method: Host discovery method ('icmp', 'arp', 'tcp', 'all')
            save_to_db: Save results to database
            generate_reports: Generate report files
            
        Returns:
            Complete scan results dictionary
        """
        logger.info("="*80)
        logger.info("STARTING FULL VULNERABILITY SCAN")
        logger.info("="*80)
        
        start_time = datetime.now()
        
        try:
            # Step 1: Initialize database session
            if save_to_db:
                self._initialize_database()
                self._create_scan_job()
            
            # Step 2: Discovery
            logger.info("STEP 1: HOST DISCOVERY")
            self._run_discovery(discovery_method)
            
            if not self.discovered_hosts:
                logger.warning("No alive hosts found. Aborting scan.")
                return self._build_empty_result()
            
            # Step 3: Port Scanning & Service Detection
            logger.info("STEP 2: PORT SCANNING & SERVICE DETECTION")
            self._run_port_scanning()
            
            # Step 4: Banner Parsing & Version Detection
            logger.info("STEP 3: BANNER PARSING & VERSION DETECTION")
            self._parse_service_banners()
            
            # Step 5: CVE Mapping
            logger.info("STEP 4: CVE VULNERABILITY MAPPING")
            self._map_vulnerabilities()
            
            # Step 6: Risk Assessment
            logger.info("STEP 5: RISK ASSESSMENT")
            self._calculate_risks()
            
            # Step 7: Save to Database
            if save_to_db:
                logger.info("STEP 6: SAVING TO DATABASE")
                self._save_to_database()
            
            # Step 8: Generate Reports
            if generate_reports:
                logger.info("STEP 7: GENERATING REPORTS")
                report_files = self._generate_reports(start_time=start_time)
            else:
                report_files = {}
            
            # Build final results
            end_time = datetime.now()
            duration = (end_time - start_time).total_seconds()
            
            final_results = self._build_final_results(
                start_time=start_time,
                end_time=end_time,
                duration=duration,
                report_files=report_files
            )
            
            logger.success("="*80)
            logger.success(f"SCAN COMPLETED SUCCESSFULLY in {duration:.2f} seconds")
            logger.success("="*80)
            
            return final_results
            
        except Exception as e:
            logger.error(f"Scan failed: {e}", exc_info=True)
            raise
    
    def _initialize_database(self):
        """Initialize database connection"""
        try:
            db.db_type = DATABASE['type']
            db.connect()
            db.create_tables()
            logger.info("Database initialized")
        except Exception as e:
            logger.warning(f"Database initialization failed: {e}")
            logger.info("Continuing without database storage")
    
    def _create_scan_job(self):
        """Create scan job record in database"""
        try:
            session = db.get_session()
            
            job = ScanJob(
                target=self.target,
                status='running',
                started_at=datetime.now()
            )
            
            session.add(job)
            session.commit()
            
            self.scan_job_id = job.id
            logger.info(f"Created scan job #{self.scan_job_id}")
            
            session.close()
            
        except Exception as e:
            logger.error(f"Failed to create scan job: {e}")
    
    def _run_discovery(self, method: str = 'icmp'):
        """Run host discovery"""
        logger.info(f"Discovering hosts using {method} method...")
        
        discovery = HostDiscovery(
            target=self.target,
            method=method,
            timeout=2,
            max_workers=50
        )
        
        self.discovered_hosts = discovery.scan()
        
        logger.success(f"Found {len(self.discovered_hosts)} alive host(s)")
        
        for host in self.discovered_hosts:
            logger.info(f"  → {host['ip']} ({host.get('hostname', 'N/A')})")
    
    def _run_port_scanning(self):
        """Scan ports on discovered hosts using Scapy"""
        for host in self.discovered_hosts:
            ip = host['ip']
            logger.info(f"Scanning ports on {ip}...")
            
            try:
                # Parse ports
                if self.ports == 'common':
                    port_list = SCAN_CONFIG['ports']['common']
                elif self.ports == 'full':
                    port_list = list(SCAN_CONFIG['ports']['full'])
                else:
                    # Parse comma-separated ports
                    port_list = [int(p.strip()) for p in str(self.ports).split(',')]
                
                # Use Scapy scanner
                scanner = PortScanner(
                    target=ip,
                    ports=port_list,
                    scan_type=self.scan_type
                )
                
                scan_result = scanner.scan()
                
                # Store results
                self.scan_results[ip] = {
                    'host_info': host,
                    'scan_result': scan_result,
                    'services': [],
                    'vulnerabilities': {},
                    'risk_assessment': {}
                }
                
                port_count = len(scan_result.get('ports', []))
                if port_count > 0:
                    logger.success(f"  Found {port_count} open port(s) on {ip}")
                else:
                    logger.warning(f"  No open ports found on {ip}")
                    
            except Exception as e:
                logger.error(f"Port scan failed for {ip}: {e}")
                self.scan_results[ip] = {
                    'host_info': host,
                    'scan_result': {'status': 'error', 'error': str(e)},
                    'services': [],
                    'vulnerabilities': {},
                    'risk_assessment': {}
                }
    
    def _parse_service_banners(self):
        """Detect service versions using ServiceDetector"""
        for ip, data in self.scan_results.items():
            scan_result = data['scan_result']
            
            if scan_result.get('status') == 'error':
                continue
            
            ports = scan_result.get('ports', [])
            
            for port_info in ports:
                port = port_info['port']
                
                # Use ServiceDetector to get banner and version
                service_info = self.service_detector.detect_service(ip, port)
                
                if service_info:
                    # Parse detected service
                    parsed = self.banner_parser.parse(
                        banner=service_info.get('banner', ''),
                        service_name=service_info.get('service_name'),
                        port=port
                    )
                    
                    # Generate CPE
                    cpe = self.cpe_parser.extract_from_banner(parsed)
                    
                    # Store service info
                    service = {
                        'port': port,
                        'protocol': port_info.get('protocol', 'tcp'),
                        'state': port_info.get('state', 'open'),
                        'service_name': service_info.get('service_name', port_info.get('service_name')),
                        'product': service_info.get('product', parsed.get('product')),
                        'version': service_info.get('version', parsed.get('version')),
                        'os': parsed.get('os'),
                        'cpe': cpe,
                        'banner': service_info.get('banner', ''),
                        'confidence': parsed.get('confidence', 0)
                    }
                    
                    data['services'].append(service)
                    
                    logger.debug(f"  {ip}:{port} - {service['product']} {service['version']}")
                else:
                    # No service detected, use basic port info
                    service = {
                        'port': port,
                        'protocol': port_info.get('protocol', 'tcp'),
                        'state': port_info.get('state', 'open'),
                        'service_name': port_info.get('service_name'),
                        'product': None,
                        'version': None,
                        'os': None,
                        'cpe': None,
                        'banner': '',
                        'confidence': 0
                    }
                    
                    data['services'].append(service)
                    logger.debug(f"  {ip}:{port} - No service info detected")
    
    def _map_vulnerabilities(self):
        """Map services to CVE vulnerabilities"""
        for ip, data in self.scan_results.items():
            logger.info(f"Searching vulnerabilities for {ip}...")
            
            for service in data['services']:
                if not service.get('product'):
                    continue
                
                service_key = f"{service['port']}/{service['protocol']}"
                
                # Search CVEs
                cves = self.cve_matcher.find_vulnerabilities(
                    service_info=service,
                    limit=20
                )
                
                data['vulnerabilities'][service_key] = cves
                
                if cves:
                    logger.warning(f"  Port {service['port']}: Found {len(cves)} CVE(s)")
                else:
                    logger.success(f"  Port {service['port']}: No vulnerabilities found")
    
    def _calculate_risks(self):
        """Calculate risk scores for hosts"""
        for ip, data in self.scan_results.items():
            logger.info(f"Calculating risk for {ip}...")
            
            # Prepare services with vulnerabilities
            services_with_vulns = []
            
            for service in data['services']:
                service_key = f"{service['port']}/{service['protocol']}"
                vulns = data['vulnerabilities'].get(service_key, [])
                
                service_copy = service.copy()
                service_copy['vulnerabilities'] = vulns
                services_with_vulns.append(service_copy)
            
            # Calculate host risk
            if services_with_vulns:
                risk_assessment = self.risk_calculator.calculate_host_risk(services_with_vulns)
                data['risk_assessment'] = risk_assessment
                
                logger.info(f"  Risk Score: {risk_assessment['risk_score']}/10.0")
                logger.info(f"  Risk Level: {risk_assessment['risk_level']}")
            else:
                data['risk_assessment'] = self.risk_calculator._empty_risk()
    
    def _save_to_database(self):
        """Save scan results to database"""
        if not self.scan_job_id:
            logger.warning("No scan job ID, skipping database save")
            return
        
        try:
            session = db.get_session()
            
            # Update scan job
            job = session.query(ScanJob).filter_by(id=self.scan_job_id).first()
            if job:
                job.total_hosts = len(self.discovered_hosts)
                job.alive_hosts = len([h for h in self.discovered_hosts if h.get('is_alive')])
                job.status = 'completed'
                job.completed_at = datetime.now()
            
            # Save hosts
            for ip, data in self.scan_results.items():
                host_info = data['host_info']
                scan_result = data['scan_result']
                risk = data['risk_assessment']
                
                # Create host record
                host = Host(
                    scan_job_id=self.scan_job_id,
                    ip_address=ip,
                    hostname=host_info.get('hostname'),
                    is_alive=scan_result.get('status') == 'up',
                    os_guess=scan_result.get('os_guess')
                )
                session.add(host)
                session.flush()  # Get host.id
                
                # Save ports/services
                for service in data['services']:
                    service_key = f"{service['port']}/{service['protocol']}"
                    vulns = data['vulnerabilities'].get(service_key, [])
                    
                    port = Port(
                        host_id=host.id,
                        port_number=service['port'],
                        protocol=service['protocol'],
                        state=service['state'],
                        service_name=service['service_name'],
                        service_product=service['product'],
                        service_version=service['version'],
                        banner=service['banner']
                    )
                    session.add(port)
                    session.flush()  # Get port.id
                    
                    # Save vulnerabilities
                    for vuln in vulns:
                        vulnerability = Vulnerability(
                            port_id=port.id,
                            cve_id=vuln['cve_id'],
                            cvss_score=vuln.get('cvss_score'),
                            cvss_vector=vuln.get('cvss_vector'),
                            severity=vuln.get('cvss_severity'),
                            description=vuln.get('description'),
                            published_date=vuln.get('published_date'),
                            source=vuln.get('source', 'nvd')
                        )
                        session.add(vulnerability)
                
                # Save risk assessment
                if risk:
                    host_risk = HostRisk(
                        host_id=host.id,
                        risk_score=risk.get('risk_score', 0),
                        risk_level=risk.get('risk_level', 'NONE'),
                        critical_count=risk.get('critical_count', 0),
                        high_count=risk.get('high_count', 0),
                        medium_count=risk.get('medium_count', 0),
                        low_count=risk.get('low_count', 0)
                    )
                    session.add(host_risk)
            
            session.commit()
            logger.success("Results saved to database")
            session.close()
            
        except Exception as e:
            logger.error(f"Database save failed: {e}")
            session.rollback()
            session.close()
    
    def _generate_reports(self, start_time: datetime = None) -> Dict[str, Path]:
        """Generate scan reports in TXT format only"""
        report_data = self._prepare_report_data()
        
        # Add metadata with duration if start_time provided
        if start_time:
            duration = (datetime.now() - start_time).total_seconds()
            report_data['metadata'] = {
                'generated_at': datetime.now().isoformat(),
                'generator': 'VulnerabilityScanner v1.0',
                'duration_seconds': duration,
                'started_at': start_time.isoformat()
            }
        
        # Generate TXT report only (simplified)
        report_path = self.report_generator.generate_report(scan_data=report_data)
        
        logger.success(f"Generated report: {report_path}")
        
        return {'txt': report_path}
    
    def _prepare_report_data(self) -> Dict:
        """Prepare data for report generation"""
        hosts_data = []
        total_vulns = 0
        critical_count = 0
        high_count = 0
        medium_count = 0
        low_count = 0
        
        for ip, data in self.scan_results.items():
            host_info = data['host_info']
            scan_result = data['scan_result']
            risk = data['risk_assessment']
            
            services_data = []
            
            for service in data['services']:
                service_key = f"{service['port']}/{service['protocol']}"
                vulns = data['vulnerabilities'].get(service_key, [])
                
                total_vulns += len(vulns)
                
                # Count by severity
                for vuln in vulns:
                    score = vuln.get('cvss_score', 0)
                    if score >= 9.0:
                        critical_count += 1
                    elif score >= 7.0:
                        high_count += 1
                    elif score >= 4.0:
                        medium_count += 1
                    else:
                        low_count += 1
                
                services_data.append({
                    'port': service['port'],
                    'service': service['service_name'],
                    'product': service['product'],
                    'version': service['version'],
                    'vulnerabilities': vulns
                })
            
            hosts_data.append({
                'ip': ip,
                'hostname': host_info.get('hostname'),
                'os': scan_result.get('os_guess'),
                'risk_score': risk.get('risk_score', 0),
                'risk_level': risk.get('risk_level', 'NONE'),
                'services': services_data
            })
        
        return {
            'target': self.target,
            'scan_time': datetime.now().isoformat(),
            'hosts': hosts_data,
            'summary': {
                'total_hosts': len(self.discovered_hosts),
                'total_services': sum(len(d['services']) for d in self.scan_results.values()),
                'total_vulnerabilities': total_vulns,
                'critical_count': critical_count,
                'high_count': high_count,
                'medium_count': medium_count,
                'low_count': low_count
            }
        }
    
    def _build_final_results(self, start_time, end_time, duration, report_files) -> Dict:
        """Build final results dictionary"""
        return {
            'metadata': {
                'target': self.target,
                'started_at': start_time.isoformat(),
                'completed_at': end_time.isoformat(),
                'duration_seconds': duration,
                'scan_job_id': self.scan_job_id,
                'operator': 'tanbrando'
            },
            'discovery': {
                'total_hosts': len(self.discovered_hosts),
                'alive_hosts': len([h for h in self.discovered_hosts if h.get('is_alive', True)]),
                'hosts': self.discovered_hosts
            },
            'scan_results': self.scan_results,
            'summary': self._prepare_report_data()['summary'],
            'reports': {
                fmt: str(path) for fmt, path in report_files.items()
            }
        }
    
    def _build_empty_result(self) -> Dict:
        """Build empty result when no hosts found"""
        return {
            'metadata': {
                'target': self.target,
                'started_at': datetime.now().isoformat(),
                'completed_at': datetime.now().isoformat(),
                'duration_seconds': 0,
                'scan_job_id': self.scan_job_id,
                'operator': 'tanbrando'
            },
            'discovery': {
                'total_hosts': 0,
                'alive_hosts': 0,
                'hosts': []
            },
            'scan_results': {},
            'summary': {
                'total_hosts': 0,
                'total_services': 0,
                'total_vulnerabilities': 0,
                'critical_count': 0,
                'high_count': 0,
                'medium_count': 0,
                'low_count': 0
            },
            'reports': {}
        }


def main():
    """Test orchestrator"""
    from rich.console import Console
    from rich.progress import Progress
    import sys
    
    console = Console()
    
    console.print("""
╔═══════════════════════════════════════════════════════════╗
║         Vulnerability Scanner - Orchestrator              ║
╚═══════════════════════════════════════════════════════════╝
    """)
    
    # Get target from command line or use default
    if len(sys.argv) > 1:
        target = sys.argv[1]
    else:
        target = '127.0.0.1'  # Localhost for testing
    
    console.print(f"\n[bold cyan]Target:[/bold cyan] {target}")
    console.print(f"[bold cyan]Ports:[/bold cyan] Common (80,443,22,3306...)\n")
    
    # Initialize orchestrator
    orchestrator = ScanOrchestrator(
        target=target,
        ports='common'
    )
    
    # Run scan
    try:
        with Progress() as progress:
            task = progress.add_task("[cyan]Running vulnerability scan...", total=100)
            
            results = orchestrator.run_full_scan(
                discovery_method='icmp',
                save_to_db=True,
                generate_reports=True
            )
            
            progress.update(task, completed=100)
        
        # Display summary
        console.print("\n[bold green]✅ Scan Completed![/bold green]\n")
        
        summary = results['summary']
        console.print(f"[bold]Results:[/bold]")
        console.print(f"  Hosts: {summary['total_hosts']}")
        console.print(f"  Services: {summary['total_services']}")
        console.print(f"  Vulnerabilities: {summary['total_vulnerabilities']}")
        console.print(f"    🔴 Critical: {summary['critical_count']}")
        console.print(f"    🟠 High: {summary['high_count']}")
        console.print(f"    🟡 Medium: {summary['medium_count']}")
        console.print(f"    🟢 Low: {summary['low_count']}")
        
        if results['reports']:
            console.print(f"\n[bold]Reports Generated:[/bold]")
            for fmt, path in results['reports'].items():
                console.print(f"  📄 {fmt.upper()}: {path}")
        
        console.print("\n[bold green]🎉 Scan completed successfully![/bold green]\n")
        
    except KeyboardInterrupt:
        console.print("\n[yellow]⚠️  Scan interrupted by user[/yellow]\n")
    except Exception as e:
        console.print(f"\n[red]❌ Scan failed: {e}[/red]\n")
        raise


if __name__ == "__main__":
    logger.add("logs/orchestrator.log", rotation="10 MB")
    main()