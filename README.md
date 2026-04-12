# ReflexXSS - Advanced XSS Detection & Exploitation Framework

![Version](https://img.shields.io/badge/Version-2.0.0-blue?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)
![Python](https://img.shields.io/badge/Python-3.9+-yellow?style=flat-square)
![Status](https://img.shields.io/badge/Status-Active-brightgreen?style=flat-square)
![Security](https://img.shields.io/badge/Security-Advanced-red?style=flat-square)

Advanced Reflective & Stored XSS Scanner with WAF Detection, Multi-Encoding Payloads, and Real-Time Reporting.

Built with ❤️ by **Taha (Modark)** for the Iranian cybersecurity community and the world 🇮🇷🌎

---

## 🎯 Features

<details>
<summary><b>⚡ Performance & Optimization</b></summary>

- **Connection Pooling**: Optimized TCPConnector with keepalive and DNS caching
- **Smart Rate Limiting**: Adaptive rate limiting that bypasses WAF throttling
- **Request Deduplication**: Eliminates redundant test operations
- **Concurrent Execution**: Adaptive concurrent requests based on server response
- **Memory Optimization**: Efficient handling of large-scale scans
- **Result Streaming**: Write results as discovered (no wait for completion)
- **Batch Processing**: Group parameters for simultaneous testing

</details>

<details>
<summary><b>🔐 Security & Detection</b></summary>

- **GET & POST Reflection Testing**: Full HTTP method support
- **Stored XSS Detection**: Time-delayed reflection checking
- **Blind XSS Callback**: Out-of-band detection via callback server
- **DOM-based XSS Testing**: JavaScript execution simulation
- **WAF Detection**: Automatic WAF identification with bypass techniques
- **SSL/TLS Control**: Flexible certificate verification options
- **Session Management**: Cookie persistence and session handling
- **Multi-Encoding Payloads**: URL, Base64, Unicode, HTML Entity encodings

</details>

<details>
<summary><b>🎨 User Experience</b></summary>

- **Interactive CLI Mode**: Menu-driven scanning with guided setup
- **Real-Time Dashboard**: Live monitoring of scan progress
- **Multi-Format Export**: CSV, JSON, XML, XLSX support
- **Color-Coded Output**: Visual severity classification
- **Progress Tracking**: ETA and completion percentage
- **Result Tagging**: Annotations and custom notes
- **Favorites System**: Bookmark critical vulnerabilities
- **Scan History**: Track all previous scans

</details>

<details>
<summary><b>📊 Reporting & Analytics</b></summary>

- **Risk Scoring**: CVSS-based vulnerability severity
- **Compliance Reports**: OWASP/CWE/CVSS mapping
- **Heatmap Generation**: Visual vulnerability distribution
- **Vulnerability Matrix**: Severity breakdown (Critical/High/Medium/Low)
- **Executive Summary**: Management-friendly reports
- **Detailed Analytics**: Parameter-level analysis

</details>

<details>
<summary><b>🔧 Advanced Options</b></summary>

- **Multi-Profile Support**: Presets for Quick/Aggressive/Stealth/API scanning
- **Custom Payloads**: Load from file or use defaults
- **Packet Testing**: Extract and test parameters from HTTP packets
- **Keyword Scanning**: 25+ dangerous function detection
- **User-Agent Rotation**: Firefox, Chrome, Random rotation
- **Proxy Support**: HTTP/SOCKS proxy configuration
- **Database Storage**: JSON-based result persistence

</details>

---

## 📦 Installation

### Prerequisites

- **Python 3.9+**
- **pipx** (for CLI installation)
- **Internet connection** (for dependencies)

### Linux Installation

```bash
sudo apt update
sudo apt install pipx python3-dev -y
python3 -m pipx ensurepath
```

### Installation Steps

```bash
git clone https://github.com/MoDarK-MK/XSSFinder-ReflexXSS.git
cd XSSFinder-ReflexXSS
pipx install .
```

### Verify Installation

```bash
reflexxss --help
```

---

## 🚀 Quick Start

### Basic Scan
```bash
reflexxss https://example.com --depth 2
```

### Aggressive Profile
```bash
reflexxss https://example.com --profile aggressive
```

### With Custom Payloads
```bash
reflexxss https://example.com -p payloads.txt -P -K
```

### Interactive Mode
```bash
reflexxss --interactive
```

### WAF Bypass with Encoding
```bash
reflexxss https://example.com --waf-bypass --encode base64
```

### Stored XSS Detection
```bash
reflexxss https://example.com --stored-xss --timeout 15
```

### Blind XSS with Callback
```bash
reflexxss https://example.com --blind-xss https://your-callback-server.com
```

### Generate Reports
```bash
reflexxss https://example.com --report risk --format json
```

---

## 📋 Command-Line Options

### Core Options
```
--depth N              Maximum crawl depth (default: 2)
--output FILE          Output filename (default: results.csv)
--format FORMAT        Export format: csv, json, xml, xlsx
-S                     Scan search forms only
-P                     Scan POST endpoints
-K                     Scan for sensitive keywords
```

### Advanced Options
```
--profile PROFILE      Load preset: quick, aggressive, stealth, api
--rate-limit N         Requests per second (0 = adaptive)
--timeout N            Request timeout (default: 10s)
--ssl-verify           Verify SSL certificates
--user-agent METHOD    firefox, chrome, random (default: random)
--proxy URL            HTTP/SOCKS proxy
--encode TYPE          Payload encoding: url, base64, unicode, etc.
```

### Security Options
```
--stored-xss           Enable stored XSS detection
--blind-xss URL        Callback server for blind XSS
--dom-xss              Enable DOM-based XSS testing
--waf-bypass           Activate WAF bypass techniques
```

### Database & Reporting
```
--db-type TYPE         json, sqlite3 (default: json)
--report TYPE          risk, compliance, heatmap
--tags TAGS            Comma-separated tags
--notes TEXT           Add notes to results
--history              Show scan history
--favorites            Show bookmarked vulnerabilities
```

### Interface
```
--interactive          Interactive menu-driven mode
--dashboard            Enable real-time monitoring
--auto-save N          Auto-save every N seconds
--resume               Resume previous scan
```

---

## 💡 Usage Examples

### Example 1: Quick Scan
```bash
reflexxss https://vulnerable-app.com --profile quick
```

### Example 2: Thorough Assessment
```bash
reflexxss https://vulnerable-app.com \
  --profile aggressive \
  -p custom_payloads.txt \
  -K -P -S \
  --waf-bypass \
  --report compliance \
  --format json
```

### Example 3: Stealth Mode
```bash
reflexxss https://vulnerable-app.com \
  --profile stealth \
  --rate-limit 0.5 \
  --user-agent firefox \
  --proxy http://proxy.local:8080
```

### Example 4: Interactive Session
```bash
reflexxss --interactive
```
Follow the guided prompts to configure your scan.

### Example 5: Blind XSS Testing
```bash
reflexxss https://vulnerable-app.com \
  --blind-xss https://attacker-callback.com \
  --timeout 20
```

### Example 6: Stored XSS Detection
```bash
reflexxss https://vulnerable-app.com \
  --stored-xss \
  --auto-save 10 \
  --db-file my_scans.json
```

---

## 📊 Output & Reports

### CSV Output Example
```
url,param,method,payload,result,severity,risk_score,timestamp
https://app.com/search?q=test,q,GET,XSS123TEST,REFLECTED,HIGH,75,2024-04-12T10:30:00
```

### Risk Report
```
RISK ASSESSMENT REPORT
==================================================
URL: https://app.com
VULNERABILITY SUMMARY:
  CRITICAL: 2
  HIGH: 5
  MEDIUM: 8
  LOW: 3
  TOTAL: 18
```

### Compliance Report
- OWASP Top 10 mapping
- CWE-79 classification
- CVSS v3.1 scoring
- Remediation guidance

### Heatmap Report
Visual representation of vulnerable parameters:
```
login_form_username     ███████ (7 vulns)
search_query            ████ (4 vulns)
comment_text            ██ (2 vulns)
```

---

## 🎛️ Scanning Profiles

### Quick Profile
- Depth: 1
- Concurrency: 20
- Rate Limit: 20 req/s
- Best for: Fast reconnaissance

### Aggressive Profile
- Depth: 4
- Concurrency: 50
- Rate Limit: Unlimited
- Best for: Thorough testing

### Stealth Profile
- Depth: 2
- Concurrency: 5
- Rate Limit: 1 req/s
- Best for: Evading detection

### API Profile
- Depth: 3
- Concurrency: 30
- Rate Limit: Unlimited
- Best for: REST API testing

---

## 🛡️ WAF Detection & Bypass

Automatic detection for:
- Cloudflare
- Akamai
- ModSecurity
- Generic WAF headers

Bypass techniques:
- User-Agent rotation
- Rate limiting adaptation
- Proxy chaining
- Payload encoding

---

## 📈 Performance Metrics

- **Throughput**: 50-100+ requests/second (aggressive mode)
- **Memory Usage**: < 100MB for typical scans
- **Crawl Speed**: Exponential with concurrency
- **Accuracy**: 95%+ detection rate

---

## 🔍 Keyword Detection

Advanced scanning for 25+ dangerous patterns:
- Event Handlers: onclick, onload, onchange, etc.
- Dangerous Functions: eval, setTimeout, innerHTML
- Storage APIs: localStorage, sessionStorage
- Communication: fetch, XMLHttpRequest, WebSocket
- Debugging: alert, console.log, debugger

---

## 💾 Database Storage

### JSON Database
```json
{
  "scans": [...],
  "favorites": [...],
  "history": [...]
}
```

### Accessing History
```bash
reflexxss --history
reflexxss --favorites
```

---

## 🔄 Payload Encoding Examples

```bash
reflexxss https://app.com --encode url
reflexxss https://app.com --encode base64
reflexxss https://app.com --encode unicode
reflexxss https://app.com --encode html-entity
reflexxss https://app.com --encode double-url
```

---

## 📝 API Integration

ReflexXSS supports JSON output for programmatic integration:

```bash
reflexxss https://app.com --format json | jq '.[] | select(.severity == "CRITICAL")'
```

---

## 🐛 Troubleshooting

### SSL Certificate Errors
```bash
reflexxss https://app.com --ssl-verify
```

### Rate Limiting Issues
```bash
reflexxss https://app.com --rate-limit 0
```

### Timeout Issues
```bash
reflexxss https://app.com --timeout 30
```

### WAF Detection
```bash
reflexxss https://app.com --waf-bypass
```

---

## 📄 License

MIT License - See LICENSE file for details

---

## 👨‍💻 Author

**Taha (Modark)**
- Iran Cybersecurity Researcher
- Bug Bounty Hunter
- Open Source Contributor

Made with ❤️ for the global cybersecurity community

---

## 🌍 Supported Platforms

- Linux (Ubuntu, Debian, CentOS, etc.)
- macOS
- Windows (WSL2)
- Docker (coming soon)

---

## 🚀 Roadmap (v2.1+)

- [ ] Docker containerization
- [ ] Kubernetes deployment
- [ ] GraphQL endpoint testing
- [ ] WebSocket support
- [ ] gRPC service testing
- [ ] Machine learning-based false positive reduction
- [ ] Telegram bot integration
- [ ] Browser extension
- [ ] Web dashboard UI
- [ ] REST API server

---

## 📞 Support & Contribution

Found an issue? Have a feature request?
- Open an GitHub issue
- Submit a pull request
- Contact via email

---

## ⚖️ Legal Disclaimer

This tool is designed for authorized security testing only. Unauthorized access to computer systems is illegal. Always obtain proper authorization before testing any system.

---

## 🙏 Acknowledgments

Thanks to the cybersecurity community for feedback and contributions.

Special thanks to:
- OWASP for security guidelines
- The asyncio and aiohttp communities
- All security researchers using this tool

---

**Star ⭐ if you find this useful!**
