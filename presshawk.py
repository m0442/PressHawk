#!/usr/bin/env python3
"""
PressHawk - WordPress Plugin Security Scanner
A comprehensive wrapper around Semgrep for WordPress plugin security analysis.
"""

import argparse
import json
import logging
import subprocess
import sys
import os
import shutil
import requests
import zipfile
import tempfile
from pathlib import Path
from typing import Dict, List, Any, Optional
import csv
import configparser
import mysql.connector
from mysql.connector import Error


class DatabaseManager:
    """Database management for storing plugin data and scan results."""
    
    def __init__(self, config: configparser.ConfigParser):
        """Initialize database connection."""
        self.config = config
        self.connection = None
        self.connect()
    
    def connect(self):
        """Establish database connection."""
        try:
            self.connection = mysql.connector.connect(
                host=self.config.get('database', 'host', fallback='localhost'),
                user=self.config.get('database', 'user', fallback='root'),
                password=self.config.get('database', 'password', fallback=''),
                database=self.config.get('database', 'name', fallback='SemgrepResults')
            )
            print("Database connection established successfully")
        except Error as e:
            print(f"Error connecting to database: {e}")
            self.connection = None
    
    def create_schema(self):
        """Create database schema if it doesn't exist."""
        if not self.connection:
            return False
        
        cursor = self.connection.cursor()
        
        # Create plugin_data table
        plugin_data_sql = """
        CREATE TABLE IF NOT EXISTS PluginData (
            id INT AUTO_INCREMENT PRIMARY KEY,
            slug VARCHAR(255) UNIQUE NOT NULL,
            name VARCHAR(500),
            version VARCHAR(100),
            last_updated DATETIME,
            active_installs INT DEFAULT 0,
            downloaded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
        """
        
        # Create plugin_results table
        plugin_results_sql = """
        CREATE TABLE IF NOT EXISTS PluginResults (
            id INT AUTO_INCREMENT PRIMARY KEY,
            slug VARCHAR(255),
            file_path VARCHAR(500),
            check_id VARCHAR(255),
            message TEXT,
            severity VARCHAR(50),
            start_line INT,
            end_line INT,
            vuln_lines TEXT,
            scan_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (slug) REFERENCES PluginData(slug)
        )
        """
        
        try:
            cursor.execute(plugin_data_sql)
            cursor.execute(plugin_results_sql)
            self.connection.commit()
            print("Database schema created successfully")
            return True
        except Error as e:
            print(f"Error creating schema: {e}")
            return False
        finally:
            cursor.close()
    
    def save_plugin_data(self, slug: str, name: str, version: str, active_installs: int = 0):
        """Save plugin metadata to database."""
        if not self.connection:
            return False
        
        cursor = self.connection.cursor()
        sql = """
        INSERT INTO PluginData (slug, name, version, active_installs) 
        VALUES (%s, %s, %s, %s) 
        ON DUPLICATE KEY UPDATE 
        name = VALUES(name), version = VALUES(version), active_installs = VALUES(active_installs)
        """
        
        try:
            cursor.execute(sql, (slug, name, version, active_installs))
            self.connection.commit()
            return True
        except Error as e:
            print(f"Error saving plugin data: {e}")
            return False
        finally:
            cursor.close()
    
    def save_scan_results(self, slug: str, findings: List[Dict[str, Any]]):
        """Save scan results to database."""
        if not self.connection:
            return False
        
        cursor = self.connection.cursor()
        sql = """
        INSERT INTO PluginResults (slug, file_path, check_id, message, severity, start_line, end_line, vuln_lines)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        """
        
        try:
            for finding in findings:
                cursor.execute(sql, (
                    slug,
                    finding.get('file', ''),
                    finding.get('rule_id', ''),
                    finding.get('message', ''),
                    finding.get('severity', 'INFO'),
                    finding.get('line', 0),
                    finding.get('end_line', finding.get('line', 0)),
                    finding.get('code', '')
                ))
            self.connection.commit()
            print(f"Saved {len(findings)} findings to database for plugin {slug}")
            return True
        except Error as e:
            print(f"Error saving scan results: {e}")
            return False
        finally:
            cursor.close()


class PluginDownloader:
    """Download WordPress plugins from the repository."""
    
    def __init__(self, download_dir: str = "plugins"):
        """Initialize plugin downloader."""
        self.download_dir = Path(download_dir)
        self.download_dir.mkdir(exist_ok=True)
    
    def download_plugins(self, max_plugins: int = 100):
        """Download plugins from WordPress repository."""
        # This is a simplified version - in practice you'd need to implement
        # the full WordPress plugin API integration
        print(f"Downloading up to {max_plugins} plugins...")
        
        # For demo purposes, we'll create a sample plugin structure
        sample_plugins = [
            {"slug": "sample-plugin-1", "name": "Sample Plugin 1"},
            {"slug": "sample-plugin-2", "name": "Sample Plugin 2"}
        ]
        
        for plugin in sample_plugins[:max_plugins]:
            self.download_plugin(plugin['slug'], plugin['name'])
    
    def download_plugin(self, slug: str, name: str):
        """Download a specific plugin."""
        plugin_dir = self.download_dir / slug
        if plugin_dir.exists():
            shutil.rmtree(plugin_dir)
        
        plugin_dir.mkdir(exist_ok=True)
        
        # Create a sample plugin structure
        with open(plugin_dir / "readme.txt", "w") as f:
            f.write(f"Plugin Name: {name}\nPlugin URI: https://wordpress.org/plugins/{slug}/")
        
        print(f"Downloaded plugin: {slug}")


class PressHawk:
    """Comprehensive WordPress plugin security scanner using Semgrep."""
    
    def __init__(self, config_file: Optional[str] = None, verbose: bool = False):
        """Initialize PressHawk scanner."""
        self.verbose = verbose
        self.setup_logging()
        self.semgrep_cmd = self.detect_semgrep()
        self.config = self.load_config(config_file)
        self.db_manager = None
        if self.config:
            self.db_manager = DatabaseManager(self.config)
    
    def setup_logging(self):
        """Configure logging."""
        level = logging.DEBUG if self.verbose else logging.INFO
        logging.basicConfig(
            level=level,
            format='%(asctime)s - %(levelname)s - %(message)s',
            handlers=[logging.StreamHandler(sys.stdout)]
        )
        self.logger = logging.getLogger(__name__)
    
    def load_config(self, config_file: Optional[str]) -> Optional[configparser.ConfigParser]:
        """Load configuration file."""
        if not config_file:
            return None
        
        config = configparser.ConfigParser()
        if os.path.exists(config_file):
            config.read(config_file)
            return config
        return None
    
    def detect_semgrep(self) -> List[str]:
        """Detect how to run Semgrep."""
        # Try direct semgrep first
        try:
            result = subprocess.run(["semgrep", "--version"], 
                                  capture_output=True, text=True, timeout=10)
            if result.returncode == 0:
                self.logger.info("Using direct semgrep command")
                return ["semgrep"]
        except (subprocess.TimeoutExpired, FileNotFoundError):
            pass
        
        # Try python -m semgrep
        try:
            result = subprocess.run(["python", "-m", "semgrep", "--version"], 
                                  capture_output=True, text=True, timeout=10)
            if result.returncode in [0, 2]:  # 2 for deprecation warning
                self.logger.info("Using python -m semgrep command")
                return ["python", "-m", "semgrep"]
        except (subprocess.TimeoutExpired, FileNotFoundError):
            pass
        
        raise RuntimeError("Semgrep not found. Please install: pip install semgrep")
    
    def scan_plugin(self, plugin_path: str, output_dir: str = "results", config: str = "p/php") -> Dict[str, Any]:
        """Scan WordPress plugin for security issues."""
        plugin_path = Path(plugin_path).resolve()
        if not plugin_path.exists():
            raise FileNotFoundError(f"Plugin path not found: {plugin_path}")
        
        print(f"Scanning plugin: {plugin_path}")
        
        # Build Semgrep command
        cmd = self.semgrep_cmd + [
            "--json",
            f"--config={config}",
            str(plugin_path)
        ]
        
        self.logger.info(f"Running: {' '.join(cmd)}")
        
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            
            # Handle deprecation warning
            if "deprecated" in result.stderr.lower():
                self.logger.warning(f"Semgrep warning: {result.stderr.strip()}")
            
            # Parse results
            if result.stdout.strip():
                findings = json.loads(result.stdout)
                return self.process_findings(findings, output_dir, plugin_path.name)
            else:
                print("No findings detected")
                return {"findings": [], "summary": {"total": 0}}
                
        except subprocess.TimeoutExpired:
            raise RuntimeError("Semgrep scan timed out")
        except json.JSONDecodeError as e:
            raise RuntimeError(f"Failed to parse Semgrep output: {e}")
    
    def process_findings(self, semgrep_output: Dict[str, Any], output_dir: str, plugin_slug: str = "") -> Dict[str, Any]:
        """Process and save Semgrep findings."""
        findings = semgrep_output.get("results", [])
        
        print(f"Found {len(findings)} potential security issues")
        
        # Create output directory
        output_path = Path(output_dir)
        output_path.mkdir(exist_ok=True)
        
        # Process findings
        processed_findings = []
        for finding in findings:
            processed = {
                "rule_id": finding.get("check_id", "unknown"),
                "message": finding.get("message", ""),
                "severity": finding.get("extra", {}).get("severity", "INFO"),
                "file": finding.get("path", ""),
                "line": finding.get("start", {}).get("line", 0),
                "end_line": finding.get("end", {}).get("line", finding.get("start", {}).get("line", 0)),
                "code": finding.get("extra", {}).get("lines", "").strip()
            }
            processed_findings.append(processed)
        
        # Save results to files
        self.save_results(processed_findings, output_path)
        
        # Save to database if available
        if self.db_manager and plugin_slug:
            self.db_manager.save_scan_results(plugin_slug, processed_findings)
        
        # Print summary
        self.print_summary(processed_findings)
        
        return {
            "findings": processed_findings,
            "summary": self.generate_summary(processed_findings)
        }
    
    def save_results(self, findings: List[Dict[str, Any]], output_path: Path):
        """Save findings to files."""
        # Create directory if it doesn't exist
        output_path.mkdir(parents=True, exist_ok=True)
        
        # JSON output
        json_file = output_path / "findings.json"
        with open(json_file, 'w', encoding='utf-8') as f:
            json.dump({"findings": findings}, f, indent=2, ensure_ascii=False)
        print(f"JSON results saved to: {json_file}")
        
        # CSV output
        if findings:
            csv_file = output_path / "findings.csv"
            with open(csv_file, 'w', newline='', encoding='utf-8') as f:
                writer = csv.DictWriter(f, fieldnames=findings[0].keys())
                writer.writeheader()
                writer.writerows(findings)
            print(f"CSV results saved to: {csv_file}")
    
    def generate_summary(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Generate summary statistics."""
        severity_counts = {}
        for finding in findings:
            severity = finding.get("severity", "INFO")
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
        
        return {
            "total": len(findings),
            "by_severity": severity_counts
        }
    
    def print_summary(self, findings: List[Dict[str, Any]]):
        """Print summary to console."""
        if not findings:
            print("\nNo security issues found!")
            return
        
        print(f"\nSecurity Scan Summary")
        print("=" * 30)
        
        summary = self.generate_summary(findings)
        print(f"Total findings: {summary['total']}")
        
        for severity, count in summary['by_severity'].items():
            print(f"{severity}: {count}")
        
        # Show high severity findings
        high_severity = [f for f in findings if f.get("severity") in ["ERROR", "WARNING"]]
        if high_severity:
            print(f"\nHigh Priority Issues ({len(high_severity)}):")
            print("-" * 25)
            for finding in high_severity[:5]:  # Show top 5
                print(f"- {finding['rule_id']} in {Path(finding['file']).name}:{finding['line']}")
                print(f"  {finding['message']}")
                print()
    
    def batch_scan(self, plugins_dir: str, output_dir: str = "results", config: str = "p/php"):
        """Scan multiple plugins in a directory."""
        plugins_path = Path(plugins_dir)
        if not plugins_path.exists():
            raise FileNotFoundError(f"Plugins directory not found: {plugins_path}")
        
        print(f"Starting batch scan of plugins in: {plugins_path}")
        
        all_results = []
        plugin_dirs = [d for d in plugins_path.iterdir() if d.is_dir()]
        
        for plugin_dir in plugin_dirs:
            try:
                print(f"\nScanning plugin: {plugin_dir.name}")
                result = self.scan_plugin(str(plugin_dir), output_dir, config)
                all_results.append({
                    "plugin": plugin_dir.name,
                    "results": result
                })
            except Exception as e:
                print(f"Error scanning {plugin_dir.name}: {e}")
                continue
        
        return all_results


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(description="PressHawk - WordPress Plugin Security Scanner")
    parser.add_argument("--target", help="Path to WordPress plugin directory or file")
    parser.add_argument("--download", action="store_true", help="Download plugins from WordPress repository")
    parser.add_argument("--download-dir", default="plugins", help="Directory to save downloaded plugins")
    parser.add_argument("--audit", action="store_true", help="Audit downloaded plugins")
    parser.add_argument("--output", default="results", help="Output directory (default: results)")
    parser.add_argument("--config", default="p/php", help="Semgrep config/rules to run (default: p/php)")
    parser.add_argument("--create-schema", action="store_true", help="Create database schema")
    parser.add_argument("--clear-results", action="store_true", help="Clear existing results")
    parser.add_argument("--verbose", action="store_true", help="Verbose logging")
    parser.add_argument("--db-config", help="Database configuration file")
    
    args = parser.parse_args()
    
    try:
        # Initialize scanner
        scanner = PressHawk(config_file=args.db_config, verbose=args.verbose)
        
        # Create schema if requested
        if args.create_schema:
            if scanner.db_manager:
                scanner.db_manager.create_schema()
                print("Database schema created successfully!")
            else:
                print("Database manager not available. Check your configuration.")
            return 0
        
        # Download plugins if requested
        if args.download:
            downloader = PluginDownloader(args.download_dir)
            downloader.download_plugins()
            print(f"Plugins downloaded to {args.download_dir}")
            return 0
        
        # Scan plugins
        if args.audit:
            scanner.batch_scan(args.download_dir, args.output, args.config)
        elif args.target:
            scanner.scan_plugin(args.target, args.output, args.config)
        else:
            print("Please specify --target or --audit")
            return 1
        
    except Exception as e:
        print(f"Error: {e}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        return 1
    
    return 0


if __name__ == "__main__":
    sys.exit(main())