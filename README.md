# PressHawk - WordPress Plugin Security Scanner

A comprehensive WordPress plugin security scanner using Semgrep. Developed based on the `wordpress-audit-automation` project with additional enhancements.

## Key Features:

- **Comprehensive Security Scanning** using Semgrep
- **Automatic Plugin Download** from WordPress repository
- **MySQL Database Support** for storing results (Under Testing yet)
- **Multiple Output Formats** (JSON, CSV)
- **Batch Scanning** for multiple plugins
- **Detailed Reports** with severity classification
- **Customizable Semgrep Rules**

## Quick Installation:

### 1. System Requirements:

- Python 3.7+
- MySQL Server (optional)
- Semgrep

### 2. Install Python Dependencies:

```bash
pip install -r requirements.txt
```

### 3. Install Semgrep:

```bash
pip install semgrep
```

### 4. Database Setup (optional):

```bash
# Copy configuration file
cp config.ini.sample config.ini

# Edit config.ini with database information
# Then create database tables
python presshawk.py --create-schema --db-config config.ini
```

## Usage Guide:

### Basic Scanning:

```bash
# Scan a single plugin
python presshawk.py --target /path/to/plugin --output results --verbose

# Example:
python presshawk.py --target my-plugin/ --output scan-results --verbose
```

### Plugin Download:

```bash
# Download plugins from WordPress repository
python presshawk.py --download --download-dir plugins --verbose

# Specify number of plugins (default: 100)
python presshawk.py --download --download-dir plugins --max-plugins 50
```

### Batch Scanning:

```bash
# Scan all downloaded plugins
python presshawk.py --audit --download-dir plugins --output results --verbose

# Scan with custom rules
python presshawk.py --audit --download-dir plugins --config "p/php,p/security" --verbose
```

### Database Management:

```bash
# Create database tables
python presshawk.py --create-schema --db-config config.ini --verbose

# Scan with database storage
python presshawk.py --target plugin/ --output results --db-config config.ini --verbose
```

### Advanced Options:

```bash
# Scan with custom Semgrep rules
python presshawk.py --target plugin/ --config "custom-rules.yml" --verbose

# Scan with custom timeout
python presshawk.py --target plugin/ --timeout 60 --verbose

# Clear previous results
python presshawk.py --target plugin/ --clear-results --verbose
```

## Project Structure:

```
PressHawk/
├── presshawk.py          # Main scanner file
├── config.ini.sample     # Configuration template
├── requirements.txt      # Python requirements
├── README.md            # This file
├── .gitignore          # Git excluded files
└── LICENSE             # MIT License
```

## Configuration File (config.ini):

```ini
[database]
host = localhost
user = root
password = your_password
name = presshawk_db

[settings]
semgrep_rules = p/php
download_dir = plugins
max_plugins = 100
timeout = 300
batch_size = 10
```

## Scan Outputs:

### 1. JSON File (findings.json):

```json
{
  "findings": [
    {
      "rule_id": "php.lang.security.xss.tainted-output",
      "message": "XSS vulnerability detected",
      "severity": "ERROR",
      "file": "plugin.php",
      "line": 25,
      "code": "echo $_GET['user_input'];"
    }
  ]
}
```

### 2. CSV File (findings.csv):

```csv
rule_id,message,severity,file,line,code
php.lang.security.xss.tainted-output,XSS vulnerability detected,ERROR,plugin.php,25,echo $_GET['user_input'];
```

## Practical Examples:

### Example 1: Scan Existing Plugin

```bash
# Scan plugin in wp-content/plugins/my-plugin
python presshawk.py --target wp-content/plugins/my-plugin --output security-report --verbose
```

### Example 2: Comprehensive Scan

```bash
# Download then scan all plugins
python presshawk.py --download --download-dir wordpress-plugins
python presshawk.py --audit --download-dir wordpress-plugins --output full-audit --verbose
```

### Example 3: Scan with Database

```bash
# Create database
python presshawk.py --create-schema --db-config config.ini

# Scan with result storage
python presshawk.py --target plugin/ --output results --db-config config.ini --verbose
```

## Troubleshooting:

### Issue: Semgrep not found

```bash
# Solution: Install Semgrep
pip install semgrep
```

### Issue: Database connection failed

```bash
# Ensure MySQL is running
# Check connection info in config.ini
```

### Issue: No results found

```bash
# Ensure PHP files exist in folder
# Try different Semgrep rules
python presshawk.py --target plugin/ --config "p/security" --verbose
```

## Supported Semgrep Rules:

- `p/php` - Basic PHP rules
- `p/security` - General security rules
- `p/owasp-top-ten` - OWASP Top 10 rules
- `p/wordpress` - WordPress specific rules

## License:

This project is licensed under the MIT License. See the `LICENSE` file for details.
