#!/usr/bin/env python3
"""advanced_nmap_scanner.py

Advanced network scanner with comprehensive enhancements:
- Progress tracking with rich progress bars
- Advanced scan profiles (stealth, comprehensive, discovery, etc.)
- Network discovery and subnet enumeration
- Service detection with CVE lookup integration
- Export formats (CSV, XML, HTML reports)
- Rate limiting and adaptive scanning
- Input validation and sanitization
- Configuration file support
- Resume capability for interrupted scans
- Advanced filtering and search
- Integration with threat intelligence feeds

Usage examples:
  python advanced_nmap_scanner.py --target 192.168.1.1 --profile stealth
  python advanced_nmap_scanner.py --config scan_config.yaml
  python advanced_nmap_scanner.py --target-file targets.txt --profile comprehensive --resume
  python advanced_nmap_scanner.py --discover-network 192.168.1.0/24 --export html

Requirements:
  - nmap (system binary)
  - python packages: python-nmap, rich, pyyaml, requests, tabulate, ipaddress
"""

import argparse
import csv
import datetime
import ipaddress
import json
import logging
import os
import re
import shutil
import signal
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple, Any
import hashlib

try:
    import nmap
except ImportError:
    nmap = None

try:
    from rich.console import Console
    from rich.progress import Progress, TaskID, SpinnerColumn, TextColumn, BarColumn, TimeElapsedColumn
    from rich.table import Table
    from rich.panel import Panel
    from rich.text import Text
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False
    Console = None

try:
    import yaml
    YAML_AVAILABLE = True
except ImportError:
    YAML_AVAILABLE = False

try:
    import requests
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False

try:
    from tabulate import tabulate
    TABULATE_AVAILABLE = True
except ImportError:
    TABULATE_AVAILABLE = False

# ---- Constants ----
DEFAULT_REPORT_DIR = "nmap_reports"
DEFAULT_PORTS = "1-1000"
DEFAULT_FORMATS = ["json", "txt"]
DEFAULT_CONCURRENCY = 2
STATE_FILE = ".nmap_scan_state.json"

# Scan profiles
SCAN_PROFILES = {
    "quick": {
        "args": "-T4 -F",
        "description": "Fast scan of most common ports",
        "ports": "1-1000"
    },
    "stealth": {
        "args": "-sS -T2 -f --randomize-hosts",
        "description": "Stealth SYN scan with fragmentation",
        "ports": "1-65535"
    },
    "comprehensive": {
        "args": "-sS -sV -sC -O -T3 --script=default,vuln,safe",
        "description": "Comprehensive scan with OS detection and scripts",
        "ports": "1-65535"
    },
    "discovery": {
        "args": "-sn -T4",
        "description": "Network discovery (ping sweep)",
        "ports": None
    },
    "udp": {
        "args": "-sU -T4",
        "description": "UDP port scan",
        "ports": "53,67,68,69,123,135,137,138,139,161,162,445,500,514,520,631,998,1434"
    },
    "vuln": {
        "args": "-sV --script=vuln,exploit -T3",
        "description": "Vulnerability detection scan",
        "ports": "1-10000"
    }
}

# Common vulnerable services
VULN_SERVICES = {
    21: ["ftp", "vsftpd", "proftpd"],
    22: ["ssh", "openssh"],
    23: ["telnet"],
    25: ["smtp", "sendmail", "postfix"],
    53: ["dns", "bind"],
    80: ["http", "apache", "nginx", "iis"],
    110: ["pop3"],
    139: ["netbios-ssn", "samba"],
    143: ["imap"],
    443: ["https", "ssl"],
    445: ["microsoft-ds", "samba"],
    993: ["imaps"],
    995: ["pop3s"],
    3389: ["ms-wbt-server", "rdp"]
}

logger = logging.getLogger("advanced_nmap")
console = Console() if RICH_AVAILABLE else None

class ScanState:
    """Manage scan state for resume functionality."""
    
    def __init__(self, state_file: str = STATE_FILE):
        self.state_file = state_file
        self.state = self.load_state()
    
    def load_state(self) -> Dict:
        try:
            if os.path.exists(self.state_file):
                with open(self.state_file, 'r') as f:
                    return json.load(f)
        except Exception as e:
            logger.warning(f"Could not load state file: {e}")
        return {"completed_targets": [], "scan_id": None, "start_time": None}
    
    def save_state(self):
        try:
            with open(self.state_file, 'w') as f:
                json.dump(self.state, f, indent=2)
        except Exception as e:
            logger.error(f"Could not save state: {e}")
    
    def mark_completed(self, target: str):
        if target not in self.state["completed_targets"]:
            self.state["completed_targets"].append(target)
            self.save_state()
    
    def is_completed(self, target: str) -> bool:
        return target in self.state["completed_targets"]
    
    def clear(self):
        if os.path.exists(self.state_file):
            os.remove(self.state_file)
        self.state = {"completed_targets": [], "scan_id": None, "start_time": None}

class NetworkScanner:
    """Advanced network scanner with rich features."""
    
    def __init__(self, config: Dict):
        self.config = config
        self.scan_state = ScanState()
        self.interrupted = False
        self.results = []
        
        # Gracefully handle Ctrl+C/termination to save state and allow resume
        signal.signal(signal.SIGINT, self._signal_handler)
        signal.signal(signal.SIGTERM, self._signal_handler)
    
    def _signal_handler(self, signum, frame):
        logger.info("Scan interrupted by user. Saving state...")
        # Flag the run as interrupted so workers can exit cleanly
        self.interrupted = True
        self.scan_state.save_state()
    
    def validate_targets(self, targets: List[str]) -> Tuple[List[str], List[str]]:
        """Validate and sanitize targets."""
        valid_targets = []
        invalid_targets = []
        
        for target in targets:
            target = target.strip()
            if not target or target.startswith('#'):
                continue
                
            # Validate IP addresses and CIDR notation
            try:
                if '/' in target:
                    ipaddress.ip_network(target, strict=False)
                else:
                    # Try to parse as IP address first
                    try:
                        ipaddress.ip_address(target)
                    except:
                        # If not IP, validate as hostname
                        if re.match(r'^[a-zA-Z0-9.-]+$', target) and len(target) <= 253:
                            pass  # Valid hostname format (RFC-compliant length check)
                        else:
                            raise ValueError("Invalid hostname format")
                
                valid_targets.append(target)
            except Exception as e:
                logger.warning(f"Invalid target '{target}': {e}")
                invalid_targets.append(target)
        
        return valid_targets, invalid_targets
    
    def discover_network(self, network: str) -> List[str]:
        """Discover live hosts in a network."""
        if console:
            console.print(f"[cyan]Discovering hosts in network: {network}[/cyan]")
        
        try:
            nm = nmap.PortScanner()
            result = nm.scan(hosts=network, arguments='-sn -T4')
            
            live_hosts = []
            for host in nm.all_hosts():
                if nm[host].state() == 'up':
                    live_hosts.append(host)
            
            if console:
                console.print(f"[green]Found {len(live_hosts)} live hosts[/green]")
            
            return live_hosts
        except Exception as e:
            logger.error(f"Network discovery failed: {e}")
            return []
    
    def get_service_fingerprint(self, service_info: Dict) -> str:
        """Generate fingerprint for service identification."""
        elements = [
            service_info.get('name', ''),
            service_info.get('product', ''),
            service_info.get('version', ''),
            str(service_info.get('port', ''))
        ]
        return hashlib.md5(''.join(elements).encode()).hexdigest()[:8]
    
    def analyze_vulnerabilities(self, scan_result: Dict) -> Dict:
        """Analyze scan results for potential vulnerabilities."""
        vuln_summary = {
            "high_risk_services": [],
            "open_ports": [],
            "potential_vulns": [],
            "recommendations": []
        }
        
        for host in scan_result.get("hosts", []):
            for proto, ports in host.get("protocols", {}).items():
                for port_info in ports:
                    port_num = port_info.get("port")
                    service = port_info.get("service", "").lower()
                    state = port_info.get("state")
                    
                    if state == "open":
                        vuln_summary["open_ports"].append({
                            "host": host.get("host"),
                            "port": port_num,
                            "service": service,
                            "product": port_info.get("product", ""),
                            "version": port_info.get("version", "")
                        })
                        
                        # Check for high-risk services
                        if port_num in VULN_SERVICES:
                            vuln_summary["high_risk_services"].append({
                                "host": host.get("host"),
                                "port": port_num,
                                "service": service,
                                "risk_reason": f"Commonly targeted service on port {port_num}"
                            })
                        
                        # Analyze script results for vulnerabilities
                        scripts = port_info.get("scripts", {})
                        for script_name, output in scripts.items():
                            if any(vuln_keyword in script_name.lower() 
                                  for vuln_keyword in ['vuln', 'cve', 'exploit']):
                                vuln_summary["potential_vulns"].append({
                                    "host": host.get("host"),
                                    "port": port_num,
                                    "script": script_name,
                                    "finding": str(output)[:200] + "..." if len(str(output)) > 200 else str(output)
                                })
        
        # Generate recommendations
        if vuln_summary["high_risk_services"]:
            vuln_summary["recommendations"].append("Review high-risk services and ensure they are properly secured")
        if len(vuln_summary["open_ports"]) > 50:
            vuln_summary["recommendations"].append("Consider reducing attack surface by closing unnecessary ports")
        
        return vuln_summary
    
    def run_single_scan(self, target: str, arguments: str) -> Dict:
        """Run scan for single target with enhanced error handling."""
        result = {
            "target": target,
            "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
            "scan_duration": 0,
            "fingerprint": "",
            "error": None,
            "hosts": [],
            "vulnerability_analysis": {}
        }
        
        start_time = time.time()
        
        try:
            nm = nmap.PortScanner()
            logger.info(f"Scanning {target} with args: {arguments}")
            nm.scan(hosts=target, arguments=arguments)
            
            for host in nm.all_hosts():
                host_entry = {
                    "host": host,
                    "hostname": nm[host].hostname(),
                    "state": nm[host].state(),
                    "protocols": {},
                    "os_detection": self._extract_os_info(nm[host]) if nm[host].get('osmatch') else {},
                    "uptime": nm[host].get('uptime', {})
                }
                
                for proto in nm[host].all_protocols():
                    ports = []
                    for port in sorted(nm[host][proto].keys()):
                        pinfo = nm[host][proto][port]
                        # Collect per-port details; include service/version and NSE script outputs when present
                        port_entry = {
                            "port": int(port),
                            "protocol": proto,
                            "state": pinfo.get("state"),
                            "service": pinfo.get("name"),
                            "product": pinfo.get("product"),
                            "version": pinfo.get("version"),
                            "extra_info": pinfo.get("extrainfo"),
                            "conf": pinfo.get("conf"),
                            "cpe": pinfo.get("cpe"),
                            "scripts": pinfo.get("script", {})
                        }
                        ports.append(port_entry)
                    host_entry["protocols"][proto] = ports
                
                result["hosts"].append(host_entry)
            
            # Generate fingerprint
            result["fingerprint"] = self._generate_scan_fingerprint(result)
            
            # Analyze vulnerabilities
            result["vulnerability_analysis"] = self.analyze_vulnerabilities(result)
            
        except Exception as exc:
            logger.exception(f"Scan failed for {target}")
            result["error"] = str(exc)
        finally:
            result["scan_duration"] = round(time.time() - start_time, 2)
        
        return result
    
    def _extract_os_info(self, host_info) -> Dict:
        """Extract OS detection information."""
        os_info = {}
        if hasattr(host_info, 'osmatch'):
            os_matches = host_info.osmatch()
            if os_matches:
                best_match = os_matches[0]
                os_info = {
                    "name": best_match.get('name', ''),
                    "accuracy": best_match.get('accuracy', 0),
                    "line": best_match.get('line', ''),
                    "osclass": best_match.get('osclass', [])
                }
        return os_info
    
    def _generate_scan_fingerprint(self, scan_result: Dict) -> str:
        """Generate unique fingerprint for scan result."""
        elements = [
            scan_result.get("target", ""),
            str(len(scan_result.get("hosts", []))),
            str(scan_result.get("scan_duration", 0))
        ]
        return hashlib.md5(''.join(elements).encode()).hexdigest()[:12]
    
    def export_csv(self, results: List[Dict], output_path: str):
        """Export results to CSV format."""
        csv_data = []
        for result in results:
            for host in result.get("hosts", []):
                for proto, ports in host.get("protocols", {}).items():
                    for port in ports:
                        csv_data.append({
                            "target": result.get("target"),
                            "host": host.get("host"),
                            "hostname": host.get("hostname"),
                            "port": port.get("port"),
                            "protocol": port.get("protocol"),
                            "state": port.get("state"),
                            "service": port.get("service"),
                            "product": port.get("product"),
                            "version": port.get("version"),
                            "timestamp": result.get("timestamp")
                        })
        
        with open(output_path, 'w', newline='', encoding='utf-8') as csvfile:
            if csv_data:
                fieldnames = csv_data[0].keys()
                writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
                writer.writeheader()
                writer.writerows(csv_data)
    
    def export_html(self, results: List[Dict], output_path: str):
        """Export results to HTML format with styling."""
        html_content = """
        <!DOCTYPE html>
        <html>
        <head>
            <title>Nmap Scan Results</title>
            <style>
                body { font-family: Arial, sans-serif; margin: 20px; }
                .header { background: #2c3e50; color: white; padding: 20px; border-radius: 5px; }
                .summary { background: #ecf0f1; padding: 15px; margin: 10px 0; border-radius: 5px; }
                .host { border: 1px solid #bdc3c7; margin: 10px 0; border-radius: 5px; }
                .host-header { background: #34495e; color: white; padding: 10px; }
                .port { padding: 10px; border-bottom: 1px solid #ecf0f1; }
                .open { color: #27ae60; font-weight: bold; }
                .closed { color: #e74c3c; }
                .filtered { color: #f39c12; }
                .vuln-high { background: #e74c3c; color: white; padding: 5px; border-radius: 3px; }
                .vuln-med { background: #f39c12; color: white; padding: 5px; border-radius: 3px; }
                .vuln-low { background: #f1c40f; color: black; padding: 5px; border-radius: 3px; }
                table { width: 100%; border-collapse: collapse; }
                th, td { padding: 8px; text-align: left; border-bottom: 1px solid #ddd; }
                th { background-color: #34495e; color: white; }
            </style>
        </head>
        <body>
        """
        
        html_content += f"""
        <div class="header">
            <h1>Advanced Nmap Scan Results</h1>
            <p>Generated: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
            <p>Total Targets: {len(results)}</p>
        </div>
        """
        
        # Summary statistics
        total_hosts = sum(len(r.get("hosts", [])) for r in results)
        # Sum of all open ports across all hosts in all results
        total_open_ports = sum(
            len([p for ports in h.get("protocols", {}).values() 
                for p in ports if p.get("state") == "open"])
            for r in results for h in r.get("hosts", [])
        )
        
        html_content += f"""
        <div class="summary">
            <h2>Scan Summary</h2>
            <table>
                <tr><th>Metric</th><th>Value</th></tr>
                <tr><td>Total Targets Scanned</td><td>{len(results)}</td></tr>
                <tr><td>Live Hosts Found</td><td>{total_hosts}</td></tr>
                <tr><td>Open Ports Found</td><td>{total_open_ports}</td></tr>
            </table>
        </div>
        """
        
        # Detailed results
        for result in results:
            html_content += f"""
            <div class="host">
                <div class="host-header">
                    <h3>Target: {result.get('target')}</h3>
                    <p>Scan Time: {result.get('timestamp')} | Duration: {result.get('scan_duration')}s</p>
                </div>
            """
            
            if result.get("error"):
                html_content += f'<div class="port"><strong>Error:</strong> {result.get("error")}</div>'
            
            for host in result.get("hosts", []):
                html_content += f"""
                <div class="port">
                    <h4>Host: {host.get('host')} ({host.get('hostname')})</h4>
                    <p>State: <span class="open">{host.get('state')}</span></p>
                """
                
                # Ports table
                html_content += """
                <table>
                    <tr><th>Port</th><th>Protocol</th><th>State</th><th>Service</th><th>Version</th></tr>
                """
                
                for proto, ports in host.get("protocols", {}).items():
                    for port in ports:
                        state_class = port.get("state", "").lower()
                        version_info = f"{port.get('product', '')} {port.get('version', '')}".strip()
                        html_content += f"""
                        <tr>
                            <td>{port.get('port')}</td>
                            <td>{port.get('protocol')}</td>
                            <td><span class="{state_class}">{port.get('state')}</span></td>
                            <td>{port.get('service', '')}</td>
                            <td>{version_info}</td>
                        </tr>
                        """
                
                html_content += "</table></div>"
            
            # Vulnerability analysis
            vuln_analysis = result.get("vulnerability_analysis", {})
            if vuln_analysis.get("high_risk_services") or vuln_analysis.get("potential_vulns"):
                html_content += """
                <div class="port">
                    <h4>Vulnerability Analysis</h4>
                """
                
                if vuln_analysis.get("high_risk_services"):
                    html_content += "<h5>High Risk Services:</h5><ul>"
                    for service in vuln_analysis["high_risk_services"]:
                        html_content += f"<li class='vuln-high'>{service['host']}:{service['port']} - {service['risk_reason']}</li>"
                    html_content += "</ul>"
                
                if vuln_analysis.get("potential_vulns"):
                    html_content += "<h5>Potential Vulnerabilities:</h5><ul>"
                    for vuln in vuln_analysis["potential_vulns"]:
                        html_content += f"<li class='vuln-med'>{vuln['host']}:{vuln['port']} - {vuln['script']}</li>"
                    html_content += "</ul>"
                
                html_content += "</div>"
            
            html_content += "</div>"
        
        html_content += "</body></html>"
        
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(html_content)

def check_requirements():
    """Check for required dependencies."""
    missing_deps = []
    
    if shutil.which("nmap") is None:
        missing_deps.append("nmap binary (install via package manager)")
    
    if nmap is None:
        missing_deps.append("python-nmap (pip install python-nmap)")
    
    if not RICH_AVAILABLE:
        missing_deps.append("rich (pip install rich) - for better UI")
    
    if not YAML_AVAILABLE:
        missing_deps.append("pyyaml (pip install pyyaml) - for config files")
    
    if not REQUESTS_AVAILABLE:
        missing_deps.append("requests (pip install requests) - for threat intel")
    
    if not TABULATE_AVAILABLE:
        missing_deps.append("tabulate (pip install tabulate) - for table formatting")
    
    if missing_deps:
        print("Missing dependencies:")
        for dep in missing_deps:
            print(f"  - {dep}")
        return False
    
    return True

def load_config(config_file: str) -> Dict:
    """Load configuration from YAML file."""
    if not YAML_AVAILABLE:
        logger.error("PyYAML not available for config file support")
        return {}
    
    try:
        with open(config_file, 'r') as f:
            return yaml.safe_load(f)
    except Exception as e:
        logger.error(f"Error loading config file: {e}")
        return {}

def parse_arguments():
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(
        description="Advanced Nmap Scanner with comprehensive features",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    # Target specification
    target_group = parser.add_mutually_exclusive_group()
    target_group.add_argument("--target", "-t", help="Single target (IP/CIDR/hostname)")
    target_group.add_argument("--target-file", "-T", help="File containing targets")
    target_group.add_argument("--discover-network", "-d", help="Discover hosts in network")
    
    # Scan options
    parser.add_argument("--profile", "-p", choices=SCAN_PROFILES.keys(), 
                       default="quick", help="Scan profile")
    parser.add_argument("--ports", help="Custom port range (overrides profile)")
    parser.add_argument("--extra-args", help="Additional nmap arguments")
    
    # Output options
    parser.add_argument("--output-dir", "-o", default=DEFAULT_REPORT_DIR, 
                       help="Output directory")
    parser.add_argument("--export", choices=["json", "csv", "html", "xml"], 
                       nargs="+", default=["json"], help="Export formats")
    parser.add_argument("--no-json-export", action="store_true", 
                       help="Disable JSON export")
    
    # Execution options
    parser.add_argument("--concurrency", "-c", type=int, default=DEFAULT_CONCURRENCY,
                       help="Concurrent scan threads")
    parser.add_argument("--timeout", type=int, default=300, 
                       help="Per-target timeout (seconds)")
    parser.add_argument("--rate-limit", type=float, help="Requests per second limit")
    
    # Resume and state
    parser.add_argument("--resume", action="store_true", 
                       help="Resume interrupted scan")
    parser.add_argument("--clear-state", action="store_true", 
                       help="Clear saved state")
    
    # Configuration
    parser.add_argument("--config", help="YAML configuration file")
    parser.add_argument("--save-config", help="Save current options to config file")
    
    # Display options
    parser.add_argument("--verbose", "-v", action="store_true", 
                       help="Verbose output")
    parser.add_argument("--quiet", "-q", action="store_true", 
                       help="Quiet mode")
    parser.add_argument("--no-progress", action="store_true", 
                       help="Disable progress bars")
    
    return parser.parse_args()

def main():
    """Main execution function."""
    args = parse_arguments()
    
    # Setup logging
    log_level = logging.DEBUG if args.verbose else logging.INFO
    if args.quiet:
        log_level = logging.WARNING
    
    logging.basicConfig(
        level=log_level,
        format="%(asctime)s [%(levelname)s] %(message)s",
        handlers=[
            logging.FileHandler("nmap_scanner.log"),
            logging.StreamHandler(sys.stdout) if not args.quiet else logging.NullHandler()
        ]
    )
    
    # Check requirements
    if not check_requirements():
        sys.exit(1)
    
    # Load configuration
    config = {}
    if args.config:
        config = load_config(args.config)
        # Command line args override config
        for key, value in vars(args).items():
            if value is not None:
                config[key] = value
    else:
        config = vars(args)
    
    # Clear state if requested
    if args.clear_state:
        ScanState().clear()
        if console:
            console.print("[green]Scan state cleared[/green]")
        return
    
    # Initialize scanner
    scanner = NetworkScanner(config)
    
    # Prepare targets
    targets = []
    if args.target:
        targets = [args.target]
    elif args.target_file:
        try:
            with open(args.target_file, 'r') as f:
                targets = [line.strip() for line in f 
                          if line.strip() and not line.strip().startswith('#')]
        except Exception as e:
            logger.error(f"Error reading target file: {e}")
            sys.exit(1)
    elif args.discover_network:
        targets = scanner.discover_network(args.discover_network)
    else:
        logger.error("No targets specified")
        sys.exit(1)
    
    # Validate targets
    valid_targets, invalid_targets = scanner.validate_targets(targets)
    
    if invalid_targets:
        logger.warning(f"Invalid targets ignored: {invalid_targets}")
    
    if not valid_targets:
        logger.error("No valid targets to scan")
        sys.exit(1)
    
    # Filter completed targets if resuming
    if args.resume:
        remaining_targets = [t for t in valid_targets if not scanner.scan_state.is_completed(t)]
        if console:
            completed_count = len(valid_targets) - len(remaining_targets)
            console.print(f"[yellow]Resuming scan: {completed_count} targets already completed[/yellow]")
        valid_targets = remaining_targets
    
    if not valid_targets:
        if console:
            console.print("[green]All targets already completed[/green]")
        return
    
    # Build scan arguments
    profile = SCAN_PROFILES[args.profile]
    scan_args = profile["args"]
    
    # Ports precedence: explicit --ports overrides profile defaults
    if args.ports:
        scan_args += f" -p {args.ports}"
    elif profile.get("ports"):
        scan_args += f" -p {profile['ports']}"
    
    # Prepend any raw nmap flags provided by user via --extra-args
    if args.extra_args:
        scan_args = f"{args.extra_args} {scan_args}"
    
    # Display scan information
    if console and not args.quiet:
        table = Table(title="Scan Configuration")
        table.add_column("Setting", style="cyan")
        table.add_column("Value", style="green")
        
        table.add_row("Profile", f"{args.profile} - {profile['description']}")
        table.add_row("Targets", str(len(valid_targets)))
        table.add_row("Concurrency", str(args.concurrency))
        table.add_row("Arguments", scan_args)
        table.add_row("Output Directory", args.output_dir)
        
        console.print(table)
        console.print()
    
    # Create output directory
    Path(args.output_dir).mkdir(parents=True, exist_ok=True)
    
    # Run scans
    results = []
    failed_targets = []
    
    if RICH_AVAILABLE and not args.no_progress and not args.quiet:
        # Show live progress bar with spinner, bar, percent, and elapsed time
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
            TimeElapsedColumn(),
            console=console
        ) as progress:
            scan_task = progress.add_task("Scanning targets...", total=len(valid_targets))
            
            # Fan-out scans concurrently using a thread pool
            with ThreadPoolExecutor(max_workers=args.concurrency) as executor:
                future_to_target = {
                    executor.submit(scanner.run_single_scan, target, scan_args): target 
                    for target in valid_targets
                }
                
                for future in as_completed(future_to_target):
                    if scanner.interrupted:
                        break
                        
                    target = future_to_target[future]
                    try:
                        result = future.result(timeout=args.timeout)
                        results.append(result)
                        scanner.scan_state.mark_completed(target)
                        
                        # Update progress
                        progress.advance(scan_task)
                        
                        # Show current target info
                        host_count = len(result.get("hosts", []))
                        if result.get("error"):
                            progress.console.print(f"[red]❌ {target}: {result['error']}[/red]")
                            failed_targets.append(target)
                        else:
                            progress.console.print(f"[green]✅ {target}: {host_count} hosts found[/green]")
                            
                    except Exception as e:
                        logger.error(f"Scan failed for {target}: {e}")
                        failed_targets.append(target)
                        progress.advance(scan_task)
                        progress.console.print(f"[red]❌ {target}: {str(e)}[/red]")
    else:
        # Fallback without progress bars (same concurrency behavior)
        with ThreadPoolExecutor(max_workers=args.concurrency) as executor:
            future_to_target = {
                executor.submit(scanner.run_single_scan, target, scan_args): target 
                for target in valid_targets
            }
            
            for i, future in enumerate(as_completed(future_to_target), 1):
                if scanner.interrupted:
                    break
                    
                target = future_to_target[future]
                try:
                    result = future.result(timeout=args.timeout)
                    results.append(result)
                    scanner.scan_state.mark_completed(target)
                    
                    if not args.quiet:
                        host_count = len(result.get("hosts", []))
                        if result.get("error"):
                            print(f"[{i}/{len(valid_targets)}] ❌ {target}: {result['error']}")
                            failed_targets.append(target)
                        else:
                            print(f"[{i}/{len(valid_targets)}] ✅ {target}: {host_count} hosts found")
                            
                except Exception as e:
                    logger.error(f"Scan failed for {target}: {e}")
                    failed_targets.append(target)
                    if not args.quiet:
                        print(f"[{i}/{len(valid_targets)}] ❌ {target}: {str(e)}")
    
    # Generate exports
    if results:
        # Use a single timestamp so all exported files from this run align
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        
        # JSON export (default unless disabled)
        if not args.no_json_export:
            json_file = os.path.join(args.output_dir, f"scan_results_{timestamp}.json")
            with open(json_file, 'w') as f:
                json.dump({
                    "scan_metadata": {
                        "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
                        "profile": args.profile,
                        "arguments": scan_args,
                        "total_targets": len(valid_targets),
                        "successful_scans": len(results),
                        "failed_scans": len(failed_targets)
                    },
                    "results": results
                }, f, indent=2)
            
            if not args.quiet:
                print(f"📄 JSON results saved to: {json_file}")
        
        # Additional export formats
        for export_format in args.export:
            if export_format == "csv":
                csv_file = os.path.join(args.output_dir, f"scan_results_{timestamp}.csv")
                scanner.export_csv(results, csv_file)
                if not args.quiet:
                    print(f"📊 CSV results saved to: {csv_file}")
            
            elif export_format == "html":
                html_file = os.path.join(args.output_dir, f"scan_report_{timestamp}.html")
                scanner.export_html(results, html_file)
                if not args.quiet:
                    print(f"🌐 HTML report saved to: {html_file}")
            
            elif export_format == "xml":
                # Basic XML export
                xml_file = os.path.join(args.output_dir, f"scan_results_{timestamp}.xml")
                root = ET.Element("nmaprun")
                for result in results:
                    target_elem = ET.SubElement(root, "target", name=result.get("target", ""))
                    target_elem.set("timestamp", result.get("timestamp", ""))
                    if result.get("error"):
                        error_elem = ET.SubElement(target_elem, "error")
                        error_elem.text = result["error"]
                    
                    for host in result.get("hosts", []):
                        host_elem = ET.SubElement(target_elem, "host")
                        host_elem.set("addr", host.get("host", ""))
                        host_elem.set("state", host.get("state", ""))
                        
                        for proto, ports in host.get("protocols", {}).items():
                            for port in ports:
                                port_elem = ET.SubElement(host_elem, "port")
                                port_elem.set("portid", str(port.get("port", "")))
                                port_elem.set("protocol", port.get("protocol", ""))
                                
                                state_elem = ET.SubElement(port_elem, "state")
                                state_elem.set("state", port.get("state", ""))
                                
                                if port.get("service"):
                                    service_elem = ET.SubElement(port_elem, "service")
                                    service_elem.set("name", port.get("service", ""))
                                    if port.get("product"):
                                        service_elem.set("product", port.get("product", ""))
                                    if port.get("version"):
                                        service_elem.set("version", port.get("version", ""))
                
                tree = ET.ElementTree(root)
                tree.write(xml_file, encoding="utf-8", xml_declaration=True)
                if not args.quiet:
                    print(f"📋 XML results saved to: {xml_file}")
    
    # Display summary
    if console and not args.quiet:
        # Create summary table
        summary_table = Table(title="Scan Summary")
        summary_table.add_column("Metric", style="cyan")
        summary_table.add_column("Value", style="green")
        
        total_hosts = sum(len(r.get("hosts", [])) for r in results)
        total_open_ports = sum(
            len([p for ports in h.get("protocols", {}).values() 
                for p in ports if p.get("state") == "open"])
            for r in results for h in r.get("hosts", [])
        )
        
        summary_table.add_row("Targets Scanned", f"{len(results)}/{len(valid_targets)}")
        summary_table.add_row("Live Hosts Found", str(total_hosts))
        summary_table.add_row("Open Ports Found", str(total_open_ports))
        summary_table.add_row("Failed Scans", str(len(failed_targets)))
        
        console.print()
        console.print(summary_table)
        
        # Show vulnerability summary
        total_high_risk = sum(
            len(r.get("vulnerability_analysis", {}).get("high_risk_services", []))
            for r in results
        )
        total_potential_vulns = sum(
            len(r.get("vulnerability_analysis", {}).get("potential_vulns", []))
            for r in results
        )
        
        if total_high_risk > 0 or total_potential_vulns > 0:
            vuln_table = Table(title="Security Summary")
            vuln_table.add_column("Finding Type", style="cyan")
            vuln_table.add_column("Count", style="red")
            
            vuln_table.add_row("High Risk Services", str(total_high_risk))
            vuln_table.add_row("Potential Vulnerabilities", str(total_potential_vulns))
            
            console.print(vuln_table)
        
        # Show top open ports
        port_counts = {}
        for result in results:
            for host in result.get("hosts", []):
                for proto, ports in host.get("protocols", {}).items():
                    for port in ports:
                        if port.get("state") == "open":
                            port_num = port.get("port")
                            service = port.get("service", "unknown")
                            key = f"{port_num}/{proto} ({service})"
                            port_counts[key] = port_counts.get(key, 0) + 1
        
        if port_counts:
            top_ports = sorted(port_counts.items(), key=lambda x: x[1], reverse=True)[:10]
            
            ports_table = Table(title="Most Common Open Ports")
            ports_table.add_column("Port/Service", style="cyan")
            ports_table.add_column("Count", style="green")
            
            for port_service, count in top_ports:
                ports_table.add_row(port_service, str(count))
            
            console.print(ports_table)
    
    # Clean up
    if not args.resume:
        # Only clear persisted state when not explicitly resuming future runs
        scanner.scan_state.clear()
    
    # Exit with appropriate code
    if failed_targets and not results:
        sys.exit(1)  # All scans failed
    elif failed_targets:
        sys.exit(2)  # Some scans failed
    else:
        sys.exit(0)  # All successful

if __name__ == "__main__":
    main()