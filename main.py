#!/usr/bin/env python3
"""
Network Vulnerability Scanner
Main CLI Entry Point

Usage:
    python main.py --target 192.168.1.0/24
    python main.py --target 192.168.1.1 --ports 80,443,22
    python main.py --interactive
"""
import sys
import os
import argparse
from pathlib import Path
from loguru import logger
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt, Confirm
from rich.table import Table
from rich import box
import webbrowser

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from src.orchestrator.scan_orchestrator import ScanOrchestrator
from config.settings import LOGGING

# Configure logger
logger.remove()  # Remove default handler
logger.add(
    LOGGING['log_dir'] / 'scanner.log',
    rotation=LOGGING['rotation'],
    retention=LOGGING['retention'],
    format=LOGGING['format'],
    level=LOGGING['level']
)
logger.add(sys.stderr, level='ERROR')  # Only errors to console

console = Console()


def print_banner():
    """Print application banner"""
    banner = """
╔═══════════════════════════════════════════════════════════════════════╗
║                                                                       ║
║     NETWORK VULNERABILITY SCANNER v1.0                                ║
║                                                                       ║
║   Advanced Automated Security Assessment Tool                         ║
║   Powered by NVD API | Developed by @tanbrando                        ║
║                                                                       ║
╚═══════════════════════════════════════════════════════════════════════╝
    """
    console.print(banner, style="bold cyan")


def print_help():
    """Print usage help"""
    help_text = """
[bold cyan]USAGE EXAMPLES:[/bold cyan]

  [yellow]# Scan single host[/yellow]
  python main.py --target 192.168.1.1

  [yellow]# Scan network range[/yellow]
  python main.py --target 192.168.1.0/24

  [yellow]# Scan specific ports[/yellow]
  python main.py --target 192.168.1.1 --ports 80,443,22,3306

  [yellow]# Scan with custom discovery method[/yellow]
  python main.py --target 192.168.1.0/24 --discovery tcp

  [yellow]# Interactive mode[/yellow]
  python main.py --interactive

  [yellow]# Skip database save[/yellow]
  python main.py --target 192.168.1.1 --no-db

  [yellow]# Custom output directory[/yellow]
  python main.py --target 192.168.1.1 --output /path/to/reports

[bold cyan]COMMON PORTS:[/bold cyan]
  • Web: 80, 443, 8080, 8443
  • SSH: 22
  • Database: 3306 (MySQL), 5432 (PostgreSQL), 27017 (MongoDB)
  • Remote: 3389 (RDP), 5900 (VNC)
"""
    console.print(Panel(help_text, title="Help", border_style="cyan"))


def interactive_mode():
    """Run scanner in interactive mode"""
    console.clear()
    print_banner()
    
    console.print("\n[bold cyan]Interactive Mode[/bold cyan]\n", style="bold")
    
    # Get target
    target = Prompt.ask(
        "[cyan]Enter target IP or CIDR[/cyan]",
        default="127.0.0.1"
    )
    
    # Get ports
    port_choice = Prompt.ask(
        "[cyan]Port selection[/cyan]",
        choices=["common", "full", "custom"],
        default="common"
    )
    
    if port_choice == "custom":
        ports = Prompt.ask("[cyan]Enter ports (e.g., 80,443,22)[/cyan]")
    else:
        ports = port_choice
    
    # Get discovery method
    discovery = Prompt.ask(
        "[cyan]Discovery method[/cyan]",
        choices=["icmp", "arp", "tcp", "all"],
        default="icmp"
    )
    
    # Confirm
    console.print("\n[bold]Scan Configuration:[/bold]")
    console.print(f"  Target: [yellow]{target}[/yellow]")
    console.print(f"  Ports: [yellow]{ports}[/yellow]")
    console.print(f"  Discovery: [yellow]{discovery}[/yellow]\n")
    
    if not Confirm.ask("Start scan?", default=True):
        console.print("[yellow]Scan cancelled[/yellow]")
        return
    
    # Run scan
    run_scan(
        target=target,
        ports=ports,
        discovery_method=discovery,
        save_to_db=True,
        generate_reports=True,
        output_dir=None
    )


def run_scan(target: str, ports: str, discovery_method: str,
             save_to_db: bool, generate_reports: bool, output_dir: Path = None):
    """
    Run vulnerability scan
    
    Args:
        target: Target IP/CIDR
        ports: Port specification
        discovery_method: Discovery method
        save_to_db: Save to database
        generate_reports: Generate reports
        output_dir: Output directory
    """
    from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn, TimeElapsedColumn
    
    console.print("\n" + "="*70 + "\n")
    
    # Show configuration
    config_table = Table(title="Scan Configuration", box=box.ROUNDED)
    config_table.add_column("Parameter", style="cyan", width=20)
    config_table.add_column("Value", style="yellow")
    
    config_table.add_row("Target", target)
    config_table.add_row("Ports", ports)
    config_table.add_row("Discovery Method", discovery_method)
    config_table.add_row("Save to Database", "Yes" if save_to_db else "No")
    config_table.add_row("Generate Reports", "Yes" if generate_reports else "No")
    
    console.print(config_table)
    console.print()
    
    # Initialize orchestrator
    try:
        orchestrator = ScanOrchestrator(
            target=target,
            ports=ports,
            output_dir=output_dir
        )
        
        # Run scan with progress
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
            TimeElapsedColumn(),
            console=console
        ) as progress:
            
            task = progress.add_task("[cyan]Scanning...", total=7)
            
            # Step tracking
            def update_step(step_name):
                console.print(f"  [dim]→ {step_name}...[/dim]")
                progress.advance(task)
            
            logger.info("Starting vulnerability scan")
            
            # Run scan
            results = orchestrator.run_full_scan(
                discovery_method=discovery_method,
                save_to_db=save_to_db,
                generate_reports=generate_reports
            )
            
            progress.update(task, completed=7)
        
        # Display results
        display_results(results)
        
        # Open HTML report
        if generate_reports and results.get('reports', {}).get('html'):
            html_path = results['reports']['html']
            
            if Confirm.ask("\n[cyan]Open HTML report in browser?[/cyan]", default=True):
                webbrowser.open(f'file://{Path(html_path).absolute()}')
                console.print(f"[green]Opened: {html_path}[/green]")
        
    except KeyboardInterrupt:
        console.print("\n[yellow]Scan interrupted by user[/yellow]")
        sys.exit(1)
    except Exception as e:
        console.print(f"\n[red]Scan failed: {e}[/red]")
        logger.error(f"Scan failed: {e}", exc_info=True)
        sys.exit(1)


def display_results(results: dict):
    """Display scan results in terminal"""
    console.print("\n" + "="*70)
    console.print("\n[bold green]SCAN COMPLETED SUCCESSFULLY[/bold green]\n")
    
    # Metadata
    metadata = results.get('metadata', {})
    duration = metadata.get('duration_seconds', 0)
    
    console.print(f"[dim]Duration: {duration:.2f} seconds[/dim]")
    console.print(f"[dim]Completed at: {metadata.get('completed_at', 'N/A')}[/dim]\n")
    
    # Summary table
    summary = results.get('summary', {})
    
    summary_table = Table(title="Scan Summary", box=box.DOUBLE_EDGE, show_header=True)
    summary_table.add_column("Metric", style="cyan", width=25)
    summary_table.add_column("Count", justify="right", style="bold yellow", width=10)
    
    summary_table.add_row(
        "Total Hosts",
        str(summary.get('total_hosts', 0))
    )
    summary_table.add_row(
        "Total Services",
        str(summary.get('total_services', 0))
    )
    summary_table.add_row(
        "Total Vulnerabilities",
        str(summary.get('total_vulnerabilities', 0))
    )
    
    console.print(summary_table)
    
    # Vulnerability breakdown
    vuln_table = Table(title="Vulnerability Breakdown", box=box.ROUNDED)
    vuln_table.add_column("Severity", style="bold")
    vuln_table.add_column("Count", justify="right", style="bold")
    
    critical = summary.get('critical_count', 0)
    high = summary.get('high_count', 0)
    medium = summary.get('medium_count', 0)
    low = summary.get('low_count', 0)
    
    vuln_table.add_row(
        "Critical",
        str(critical)
    )
    vuln_table.add_row(
        "High",
        str(high)
    )
    vuln_table.add_row(
        "Medium",
        str(medium)
    )
    vuln_table.add_row(
        "Low",
        str(low)
    )
    
    console.print("\n")
    console.print(vuln_table)
    
    # Host details
    scan_results = results.get('scan_results', {})
    
    if scan_results:
        console.print("\n[bold]Host Details:[/bold]\n")
        
        for ip, data in scan_results.items():
            risk = data.get('risk_assessment', {})
            risk_level = risk.get('risk_level', 'NONE')
            risk_score = risk.get('risk_score', 0)
            
            risk_color = {
                'CRITICAL': 'red',
                'HIGH': 'orange1',
                'MEDIUM': 'yellow',
                'LOW': 'green',
                'NONE': 'dim'
            }.get(risk_level, 'white')
            
            hostname = data.get('host_info', {}).get('hostname', 'N/A')
            
            console.print(
                f"[{risk_color}]{ip}[/{risk_color}] "
                f"({hostname}) - Risk: [{risk_color}]{risk_level} ({risk_score:.1f}/10)[/{risk_color}]"
            )
            
            # Services
            services = data.get('services', [])
            for service in services:
                service_key = f"{service['port']}/{service['protocol']}"
                vulns = data.get('vulnerabilities', {}).get(service_key, [])
                
                # Safe string formatting
                product = service.get('product') or 'unknown'
                version = service.get('version') or ''
                
                vuln_count = len(vulns)
                vuln_text = f"[red]{vuln_count} CVE(s)[/red]" if vuln_count > 0 else "[green]No vulnerabilities[/green]"
                
                console.print(
                    f"  • Port {service['port']:5d}: "
                    f"{product:15s} {version:10s} - {vuln_text}"
                )
    
    # Reports
    reports = results.get('reports', {})
    
    if reports:
        console.print("\n[bold]Generated Reports:[/bold]\n")
        
        for fmt, path in reports.items():
            console.print(f"{fmt.upper():5s}: [cyan]{path}[/cyan]")
    
    console.print("\n" + "="*70 + "\n")


def main():
    """Main entry point"""
    parser = argparse.ArgumentParser(
        description='Network Vulnerability Scanner',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py --target 192.168.1.1
  python main.py --target 192.168.1.0/24 --ports common
  python main.py --interactive
        """
    )
    
    parser.add_argument(
        '-t', '--target',
        help='Target IP address or CIDR notation (e.g., 192.168.1.0/24)'
    )
    
    parser.add_argument(
        '-p', '--ports',
        default='common',
        help='Ports to scan: "common", "full", or custom (e.g., "80,443,22")'
    )
    
    parser.add_argument(
        '-d', '--discovery',
        choices=['icmp', 'arp', 'tcp', 'all'],
        default='icmp',
        help='Host discovery method'
    )
    
    parser.add_argument(
        '-o', '--output',
        help='Output directory for reports'
    )
    
    parser.add_argument(
        '--no-db',
        action='store_true',
        help='Skip saving to database'
    )
    
    parser.add_argument(
        '--no-reports',
        action='store_true',
        help='Skip generating reports'
    )
    
    parser.add_argument(
        '-i', '--interactive',
        action='store_true',
        help='Run in interactive mode'
    )
    
    parser.add_argument(
        '--help-extended',
        action='store_true',
        help='Show extended help with examples'
    )
    
    args = parser.parse_args()
    
    # Clear screen and show banner
    console.clear()
    print_banner()
    
    # Show extended help
    if args.help_extended:
        print_help()
        return
    
    # Interactive mode
    if args.interactive:
        interactive_mode()
        return
    
    # Validate target
    if not args.target:
        console.print("[red]Error: --target is required[/red]\n")
        parser.print_help()
        sys.exit(1)
    
    # Run scan
    run_scan(
        target=args.target,
        ports=args.ports,
        discovery_method=args.discovery,
        save_to_db=not args.no_db,
        generate_reports=not args.no_reports,
        output_dir=Path(args.output) if args.output else None
    )


if __name__ == "__main__":
    main()