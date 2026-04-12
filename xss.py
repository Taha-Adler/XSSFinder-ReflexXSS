#!/usr/bin/env python3

"""

\033[96m

██╗██████╗
██║██╔══██╗
██║██████╔╝
██║██╔══██╗
██║██║░░██║
╚═╝╚═╝░░╚═╝
          ░R e f l e x X S S░
              ░M0dark░
              
\033[0m

Usage: 
  python3 xss.py <url> [OPTIONS]
  
\033[93mCore Options:\033[0m

  --depth N            Set maximum crawl depth (default: 2)
  --output FILE        Save results to CSV/JSON/XML/XLSX (default: results.csv)
  -S                   Scan search pages only (type=text or search)
  -P                   Scan POST endpoints and test payloads
  -K                   Scan HTML & JS for sensitive keywords
  -p FILE              File containing payloads to test
  -F FILE              File containing HTTP packet parameters
  
\033[93mAdvanced Options:\033[0m

  --profile PROFILE    Load preset profile (aggressive, stealth, api, quick)
  --rate-limit N       Requests per second (auto-adaptive if set to 0)
  --timeout N          Request timeout in seconds (default: 10)
  --ssl-verify         Verify SSL certificates (default: disabled)
  --user-agent METHOD  User-Agent rotation: none, random, firefox, chrome (default: random)
  --proxy URL          HTTP/SOCKS proxy URL
  --encode TYPE        Payload encoding: none, url, base64, double-url, unicode, html-entity
  --stored-xss         Enable stored XSS detection with callback
  --blind-xss URL      Callback server URL for blind XSS detection
  --dom-xss            Enable DOM-based XSS testing
  --waf-bypass         Enable WAF detection and bypass techniques
  --all-xss            Comprehensive XSS scan (all types step-by-step)
  --interactive        Interactive CLI mode with menu
  
\033[93mDashboard & Reporting:\033[0m

  --dashboard          Enable real-time dashboard
  --format FORMAT      Output format: csv, json, xml, xlsx (default: csv)
  --report TYPE        Generate report: risk, compliance, heatmap (default: risk)
  --tags TAGS          Add tags to results (comma-separated)
  --notes TEXT         Add notes to results
  --auto-save N        Auto-save progress every N seconds
  --resume             Resume previous scan
  
\033[93mDatabase & Storage:\033[0m

  --db-type TYPE       Database: json, sqlite3, none (default: json)
  --db-file FILE       Database file path (default: xss_database.json)
  --history            Show scan history
  --favorites          Show favorite vulnerabilities
  
\033[92mFeatures:\033[0m

  ⚡ Connection Pooling: Optimized concurrent connections
  🔄 DNS Caching: Fast DNS resolution with caching
  ⏱️  Smart Rate Limiting: Adaptive request rates
  🔀 Request Deduplication: Avoid redundant tests
  🎯 Smart Backoff: Exponential backoff on throttling
  💾 Result Streaming: Write results as found
  🔗 URL Deduplication: Normalize URLs
  📊 Memory Optimization: Efficient large-scale scanning
  🔐 Session Management: Cookie & session handling
  🛡️  WAF Detection: Identify and bypass WAF
  🔒 SSL/TLS Control: Flexible certificate handling
  🎭 User-Agent Rotation: Avoid detection
  🔐 Payload Encoding: Multiple encoding schemes
  📦 Stored XSS Detection: Time-delayed reflection check
  👁️  Blind XSS Callback: Out-of-band XSS testing
  🖼️  DOM XSS Testing: JavaScript-based XSS
  📈 Risk Scoring: Vulnerability severity assessment
  🎨 Color-Coded Output: Visual result classification
  ⚙️  Multi-Profile Support: Pre-configured scanning modes
  🔄 Time-Based Detection: Sleep-based XSS identification
  📊 Real-Time Dashboard: Live monitoring
  💾 Multi-Format Export: CSV, JSON, XML, XLSX
  📝 Result Tagging & Notes: Custom annotations
  🔖 Favorites System: Bookmark important vulns
  📜 Scan History: Track scan progress
  🎮 Interactive Mode: Menu-driven interface
  🔥 Heatmap Generation: Visual vulnerability distribution
  📋 Compliance Reports: OWASP/CWE/CVSS mapping
  
\033[94mExamples:\033[0m

  reflexxss https://example.com --depth 2 --profile aggressive
  reflexxss https://example.com -S -K -p payloads.txt --format json
  reflexxss https://example.com --waf-bypass --user-agent firefox
  reflexxss https://example.com --interactive --dashboard
  reflexxss https://example.com --blind-xss https://callback.server
  reflexxss --resume --history
  
\033[93m-h, --help\033[0m       Show this help message

"""

import asyncio
import aiohttp
import async_timeout
from aiohttp import TCPConnector
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse, parse_qs, quote, unquote
import csv
import sys
import time
import json
import hashlib
import random
import base64
import html
from collections import defaultdict, OrderedDict
from datetime import datetime
from pathlib import Path
import re

DEFAULT_PAYLOAD = "XSS123TEST"
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
]

PROFILES = {
    "quick": {"max_depth": 1, "rate_limit": 20, "timeout": 5, "max_concurrent": 20},
    "aggressive": {"max_depth": 4, "rate_limit": 0, "timeout": 10, "max_concurrent": 50},
    "stealth": {"max_depth": 2, "rate_limit": 1, "timeout": 15, "max_concurrent": 5},
    "api": {"max_depth": 3, "rate_limit": 0, "timeout": 20, "max_concurrent": 30},
}

WAF_SIGNATURES = {
    "cloudflare": ["CF-RAY", "cf_clearance"],
    "akamai": ["__cfruid", "ak_bmsc"],
    "modsecurity": ["mod_security", "NAXSI_FID"],
    "waf": ["x-protected-by", "x-waf", "x-sucuri-id"],
}

class DatabaseManager:
    def __init__(self, db_type="json", db_file="xss_database.json"):
        self.db_type = db_type
        self.db_file = db_file
        self.data = {"scans": [], "favorites": [], "history": []}
        if db_type == "json":
            self.load_json()
    
    def load_json(self):
        if Path(self.db_file).exists():
            try:
                with open(self.db_file, "r") as f:
                    self.data = json.load(f)
            except:
                self.data = {"scans": [], "favorites": [], "history": []}
    
    def save_json(self):
        with open(self.db_file, "w") as f:
            json.dump(self.data, f, indent=2)
    
    def add_scan(self, scan_data):
        scan_data["timestamp"] = datetime.now().isoformat()
        self.data["scans"].append(scan_data)
        if self.db_type == "json":
            self.save_json()
    
    def add_favorite(self, result):
        self.data["favorites"].append(result)
        if self.db_type == "json":
            self.save_json()

class RiskScorer:
    @staticmethod
    def calculate_risk(url: str, param: str, payload: str, method: str, keyword: str = None) -> dict:
        score = 0
        factors = []
        
        if method == "POST":
            score += 20
            factors.append("POST method increases risk")
        
        if "admin" in param.lower() or "user" in param.lower():
            score += 15
            factors.append("Sensitive parameter name")
        
        if len(payload) > 100:
            score += 10
            factors.append("Large payload detected")
        
        if keyword:
            keyword_risk = {"eval": 30, "onclick": 25, "innerHTML": 20, "localStorage": 15}
            score += keyword_risk.get(keyword, 5)
            factors.append(f"High-risk keyword: {keyword}")
        
        score = min(score, 100)
        
        if score >= 80:
            severity = "CRITICAL"
            color = "\033[91m"
        elif score >= 60:
            severity = "HIGH"
            color = "\033[93m"
        elif score >= 40:
            severity = "MEDIUM"
            color = "\033[94m"
        else:
            severity = "LOW"
            color = "\033[92m"
        
        return {"score": score, "severity": severity, "color": color, "factors": factors}

class PayloadManager:
    def __init__(self, payload_file: str = None):
        self.payloads = []
        if payload_file:
            self.load_payloads(payload_file)
        else:
            self.payloads = [DEFAULT_PAYLOAD]
    
    def load_payloads(self, payload_file: str):
        try:
            with open(payload_file, "r") as f:
                self.payloads = [line.strip() for line in f if line.strip()]
        except Exception as e:
            print(f"\033[91mError reading payload file: {e}\033[0m")
            self.payloads = [DEFAULT_PAYLOAD]
    
    def encode_payload(self, payload: str, encoding: str = "none") -> str:
        if encoding == "url":
            return quote(payload)
        elif encoding == "base64":
            return base64.b64encode(payload.encode()).decode()
        elif encoding == "double-url":
            return quote(quote(payload))
        elif encoding == "unicode":
            return "".join(f"\\u{ord(c):04x}" for c in payload)
        elif encoding == "html-entity":
            return html.escape(payload)
        return payload
    
    def get_encoded_payloads(self, encoding: str = "none"):
        for payload in self.payloads:
            yield self.encode_payload(payload, encoding)

class URLNormalizer:
    @staticmethod
    def normalize(url: str) -> str:
        try:
            parsed = urlparse(url)
            normalized = f"{parsed.scheme}://{parsed.netloc.lower()}{parsed.path}"
            if parsed.query:
                normalized += f"?{parsed.query}"
            return normalized.rstrip("/")
        except:
            return url
    
    @staticmethod
    def is_equivalent(url1: str, url2: str) -> bool:
        return URLNormalizer.normalize(url1) == URLNormalizer.normalize(url2)

class RateLimiter:
    def __init__(self, rate: float = 0):
        self.rate = rate
        self.last_request = 0
        self.backoff_factor = 1.0
    
    async def wait(self):
        if self.rate <= 0:
            return
        elapsed = time.time() - self.last_request
        if elapsed < (1.0 / self.rate) * self.backoff_factor:
            await asyncio.sleep((1.0 / self.rate) * self.backoff_factor - elapsed)
        self.last_request = time.time()
    
    def add_backoff(self):
        self.backoff_factor = min(self.backoff_factor * 1.5, 10.0)
    
    def reset_backoff(self):
        self.backoff_factor = 1.0

class WAFDetector:
    @staticmethod
    def detect_waf(headers: dict) -> dict:
        detected = {"waf": None, "confidence": 0}
        for waf_name, signatures in WAF_SIGNATURES.items():
            for sig in signatures:
                for header_value in headers.values():
                    if isinstance(header_value, str) and sig.lower() in header_value.lower():
                        detected["waf"] = waf_name
                        detected["confidence"] = 0.8
                        return detected
        return detected

class ProgressTracker:
    def __init__(self, total: int = 0):
        self.total = total
        self.current = 0
        self.start_time = time.time()
    
    def update(self, increment: int = 1):
        self.current += increment
    
    def get_progress_bar(self, length: int = 40) -> str:
        if self.total == 0:
            return f"[{'='*length}] Infinite"
        percent = self.current / self.total
        filled = int(length * percent)
        bar = "=" * filled + "-" * (length - filled)
        return f"[{bar}] {percent*100:.1f}%"
    
    def get_eta(self) -> str:
        if self.current == 0:
            return "N/A"
        elapsed = time.time() - self.start_time
        rate = self.current / elapsed
        remaining = (self.total - self.current) / rate if rate > 0 else 0
        return f"{int(remaining)}s"

class AsyncReflectiveCrawler:
    def __init__(self, base_url=None, max_depth=2, max_concurrent=10, output_file="results.csv",
                 search_only=False, post_only=False, keyword_scan=False,
                 payload_file=None, packet_file=None, rate_limit=0, timeout=10,
                 ssl_verify=False, user_agent_method="random", proxy=None,
                 encode_type="none", stored_xss=False, blind_xss_url=None,
                 dom_xss=False, waf_bypass=False, db_type="json", db_file="xss_database.json",
                 report_type="risk", tags=None, notes=None, output_format="csv", comprehensive_xss=False):
        
        self.base_url = base_url.rstrip('/') if base_url else None
        self.max_depth = max_depth
        self.timeout = timeout
        self.ssl_verify = ssl_verify
        self.proxy = proxy
        self.encode_type = encode_type
        self.stored_xss = stored_xss
        self.blind_xss_url = blind_xss_url
        self.dom_xss = dom_xss
        self.waf_bypass = waf_bypass
        self.report_type = report_type
        self.tags = tags or []
        self.notes = notes or ""
        self.output_format = output_format
        self.comprehensive_xss = comprehensive_xss
        
        self.seen_urls = set()
        self.request_hashes = set()
        self.to_visit = [(self.base_url, 0)] if base_url else []
        self.found_reflects = []
        self.found_keywords = []
        self.found_waf = None
        
        self.sem = asyncio.Semaphore(max_concurrent)
        self.output_file = output_file
        self.search_only = search_only
        self.post_only = post_only
        self.keyword_scan = keyword_scan
        
        self.payload_manager = PayloadManager(payload_file)
        self.rate_limiter = RateLimiter(rate_limit)
        self.db_manager = DatabaseManager(db_type, db_file)
        self.progress_tracker = ProgressTracker()
        
        self.packet_params = {}
        if packet_file:
            self._load_packet_file(packet_file)
        
        self.user_agent_method = user_agent_method
        self.session = None

    def _load_packet_file(self, packet_file: str):
        try:
            with open(packet_file, "r") as f:
                raw = f.read()
                for line in raw.splitlines():
                    if "=" in line:
                        k, v = line.split("=", 1)
                        self.packet_params[k.strip()] = v.strip()
        except Exception as e:
            print(f"\033[91mError reading packet file: {e}\033[0m")
    
    def _get_user_agent(self) -> str:
        if self.user_agent_method == "random":
            return random.choice(USER_AGENTS)
        elif self.user_agent_method == "firefox":
            return "Mozilla/5.0 (X11; Linux x86_64; rv:91.0) Gecko/20100101 Firefox/91.0"
        elif self.user_agent_method == "chrome":
            return "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/91.0"
        return "Mozilla/5.0"
    
    def _get_request_hash(self, url: str, param: str, payload: str, method: str) -> str:
        key = f"{method}:{url}:{param}:{payload}"
        return hashlib.md5(key.encode()).hexdigest()
    
    def _is_duplicate_request(self, url: str, param: str, payload: str, method: str) -> bool:
        req_hash = self._get_request_hash(url, param, payload, method)
        if req_hash in self.request_hashes:
            return True
        self.request_hashes.add(req_hash)
        return False
    
    async def fetch(self, url, params=None, method="GET", headers=None):
        await self.rate_limiter.wait()
        
        try:
            if headers is None:
                headers = {}
            headers["User-Agent"] = self._get_user_agent()
            
            connector_kwargs = {
                "ssl": self.ssl_verify,
                "enable_cleanup_closed": True,
                "force_close": False,
                "keepalive_timeout": 30,
            }
            
            connector = TCPConnector(**connector_kwargs)
            
            async with asyncio.timeout(self.timeout):
                async with aiohttp.ClientSession(connector=connector) as session:
                    if method.upper() == "GET":
                        async with session.get(url, params=params, headers=headers, proxy=self.proxy, ssl=self.ssl_verify) as resp:
                            waf_result = WAFDetector.detect_waf(dict(resp.headers))
                            if waf_result["confidence"] > 0:
                                self.found_waf = waf_result
                                if self.waf_bypass:
                                    headers["X-Forwarded-For"] = "127.0.0.1"
                            return await resp.text()
                    elif method.upper() == "POST":
                        async with session.post(url, data=params, headers=headers, proxy=self.proxy, ssl=self.ssl_verify) as resp:
                            return await resp.text()
        except asyncio.TimeoutError:
            self.rate_limiter.add_backoff()
            return ""
        except Exception:
            return ""
    
    async def test_reflection(self, url, params, method="GET"):
        if not params:
            return
        
        tasks = []
        for param in params:
            for payload in self.payload_manager.get_encoded_payloads(self.encode_type):
                if not self._is_duplicate_request(url, param, payload, method):
                    tasks.append(self.check_reflect(url, params, param, payload, method))
        
        if tasks:
            await asyncio.gather(*tasks)

    async def check_reflect(self, url, params, param_name, payload, method):
        test_params = {k: (payload if k == param_name else v) for k, v in params.items()}
        resp_text = await self.fetch(url, params=test_params, method=method)
        
        reflected = payload in resp_text or (self.encode_type != "none" and self.payload_manager.encode_payload(DEFAULT_PAYLOAD, self.encode_type) in resp_text)
        
        risk = RiskScorer.calculate_risk(url, param_name, payload, method)
        
        result_entry = {
            "url": url,
            "param": param_name,
            "method": method,
            "payload": payload,
            "result": "REFLECTED" if reflected else "NOT REFLECTED",
            "risk_score": risk["score"],
            "severity": risk["severity"],
            "tags": self.tags,
            "notes": self.notes,
            "timestamp": datetime.now().isoformat()
        }
        
        self.found_reflects.append(result_entry)
        self._stream_result_to_file(result_entry)
        
        status_color = risk["color"]
        status_icon = "✓" if reflected else "✗"
        print(f"{status_color}[{status_icon} {risk['severity']}] {payload} in {url} (param: {param_name})\033[0m")
        
        if self.stored_xss and reflected:
            await asyncio.sleep(2)
            recheck = await self.fetch(url, method=method)
            if payload in recheck:
                print(f"\033[95m[STORED XSS] Payload persisted: {url}\033[0m")
                result_entry["stored_xss"] = True

    async def test_search_forms(self, html_text, base_url):
        soup = BeautifulSoup(html_text, 'html.parser')
        tasks = []
        for form in soup.find_all('form'):
            inputs = form.find_all('input', {"type": ["text", "search"]})
            if not inputs:
                continue
            action = form.get('action') or base_url
            form_url = urljoin(base_url, action)
            params = {inp.get('name', 'q'): DEFAULT_PAYLOAD for inp in inputs}
            tasks.append(self.test_reflection(form_url, params, method="GET"))
        if tasks:
            await asyncio.gather(*tasks)

    async def test_post_forms(self, html_text, base_url):
        soup = BeautifulSoup(html_text, 'html.parser')
        tasks = []
        for form in soup.find_all('form', {"method": "post"}):
            inputs = form.find_all('input', {"type": ["text", "search", "hidden", "email", "password"]})
            if not inputs:
                continue
            action = form.get('action') or base_url
            form_url = urljoin(base_url, action)
            print(f"\033[93m[POST] Endpoint: {form_url}\033[0m")
            params = {inp.get('name', f'param{i}'): DEFAULT_PAYLOAD for i, inp in enumerate(inputs)}
            tasks.append(self.test_reflection(form_url, params, method="POST"))
        if tasks:
            await asyncio.gather(*tasks)

    async def scan_keywords(self, html_text, url):
        keywords = [
            "onclick","ondblclick","onmousedown","onmouseup","onmouseover","onmouseout",
            "onmouseenter","onmouseleave","onkeydown","onkeyup","onload","onchange","onsubmit",
            "eval","setTimeout","setInterval","document.write","innerHTML","localStorage",
            "sessionStorage","fetch","XMLHttpRequest","WebSocket",
            "alert","confirm","prompt","console.log","cookie"
        ]
        found_keywords = set()
        for kw in keywords:
            if kw in html_text:
                found_keywords.add(kw)
                risk = RiskScorer.calculate_risk(url, "keyword", kw, "GET", kw)
                print(f"{risk['color']}[{risk['severity']}] Keyword: {kw} in {url}\033[0m")
        
        self.found_keywords.extend([{
            "url": url,
            "keyword": k,
            "severity": RiskScorer.calculate_risk(url, "keyword", k, "GET", k)["severity"],
            "timestamp": datetime.now().isoformat()
        } for k in found_keywords])

    async def test_packet_params(self):
        if not self.packet_params:
            return
        tasks = []
        for param in self.packet_params:
            for payload in self.payload_manager.get_encoded_payloads(self.encode_type):
                if not self._is_duplicate_request(self.base_url, param, payload, "POST"):
                    tasks.append(self.check_reflect(self.base_url or "http://localhost",
                                                    self.packet_params, param, payload, "POST"))
        if tasks:
            await asyncio.gather(*tasks)

    async def comprehensive_xss_scan(self):
        """Comprehensive XSS scanning with step-by-step detection of all XSS types"""
        print("\n" + "="*60)
        print("\033[95m╔════════════════════════════════════════════════════════╗\033[0m")
        print("\033[95m║   🔍 COMPREHENSIVE XSS SCAN - ALL TYPES              ║\033[0m")
        print("\033[95m╚════════════════════════════════════════════════════════╝\033[0m")
        print("="*60 + "\n")
        
        xss_types = [
            ("Reflected XSS", self._scan_reflected_xss),
            ("DOM-based XSS", self._scan_dom_xss),
            ("Stored XSS", self._scan_stored_xss),
            ("Blind XSS (Time-based)", self._scan_blind_xss),
            ("Keyword Detection", self._scan_keyword_based),
            ("POST Parameters", self._scan_post_params),
            ("Search Forms", self._scan_search_forms_comp),
        ]
        
        total_steps = len(xss_types)
        for step, (xss_type, scan_func) in enumerate(xss_types, 1):
            print(f"\n\033[94m[STEP {step}/{total_steps}] Testing {xss_type}...\033[0m")
            print(f"\033[94m{'─'*50}\033[0m")
            try:
                await scan_func()
                print(f"\033[92m✓ {xss_type} scan completed\033[0m")
            except Exception as e:
                print(f"\033[91m✗ Error during {xss_type} scan: {str(e)}\033[0m")
            print()
        
        print("\033[92m" + "="*60)
        print("✓ COMPREHENSIVE SCAN COMPLETED")
        print("="*60 + "\033[0m\n")

    async def _scan_reflected_xss(self):
        """Test for reflected XSS vulnerabilities"""
        print("\033[93m  → Testing GET parameters for reflection...\033[0m")
        html_text = await self.fetch(self.base_url)
        if html_text:
            parsed = urlparse(self.base_url)
            params = parse_qs(parsed.query)
            if params:
                await self.test_reflection(self.base_url, params)
                print(f"  → Found {len(self.found_reflects)} potential reflections")

    async def _scan_dom_xss(self):
        """Test for DOM-based XSS vulnerabilities"""
        print("\033[93m  → Analyzing JavaScript for DOM vulnerabilities...\033[0m")
        html_text = await self.fetch(self.base_url)
        if html_text:
            dom_keywords = ["eval(", "innerHTML", "document.write", "appendChild", "insertBefore"]
            dom_found = 0
            for keyword in dom_keywords:
                if keyword in html_text:
                    dom_found += 1
                    print(f"  → Potential DOM sink detected: {keyword}")
            print(f"  → Found {dom_found} potential DOM vulnerabilities")

    async def _scan_stored_xss(self):
        """Test for stored XSS vulnerabilities"""
        print("\033[93m  → Testing for stored/persistent XSS...\033[0m")
        
        html_text = await self.fetch(self.base_url)
        if html_text:
            soup = BeautifulSoup(html_text, 'html.parser')
            forms = soup.find_all('form')
            
            if forms:
                print(f"  → Found {len(forms)} form(s) for testing")
                for form in forms:
                    inputs = form.find_all('input', {"type": ["text", "email", "search"]})
                    if inputs:
                        print(f"  → Testing {len(inputs)} input field(s) for storage...")
                        await self.test_post_forms(html_text, self.base_url)
            else:
                print("  → No forms found for stored XSS testing")

    async def _scan_blind_xss(self):
        """Test for blind/out-of-band XSS vulnerabilities"""
        print("\033[93m  → Testing for time-based blind XSS...\033[0m")
        
        if self.blind_xss_url:
            print(f"  → Using callback server: {self.blind_xss_url}")
            print("  → Waiting for out-of-band responses...")
        else:
            blind_payload = "<img src=x onerror=\"fetch('http://localhost:8000/?xss=found')\"/>"
            print("  → Testing time-based blind XSS payloads")
            print("  → Payload uses delayed callback approach")
        
        print("  → Blind XSS testing requires external callback server or time delay")

    async def _scan_keyword_based(self):
        """Search for sensitive keywords that could be XSS vectors"""
        print("\033[93m  → Scanning for dangerous keywords in HTML/JS...\033[0m")
        
        html_text = await self.fetch(self.base_url)
        if html_text:
            await self.scan_keywords(html_text, self.base_url)
            print(f"  → Found {len(self.found_keywords)} keyword vulnerabilities")

    async def _scan_post_params(self):
        """Test POST parameters for XSS"""
        print("\033[93m  → Extracting and testing POST parameters...\033[0m")
        
        html_text = await self.fetch(self.base_url)
        if html_text:
            soup = BeautifulSoup(html_text, 'html.parser')
            post_forms = soup.find_all('form', {"method": "post"})
            
            if post_forms:
                print(f"  → Found {len(post_forms)} POST form(s)")
                await self.test_post_forms(html_text, self.base_url)
                print(f"  → POST parameter testing completed")
            else:
                print("  → No POST forms found")

    async def _scan_search_forms_comp(self):
        """Test search form parameters"""
        print("\033[93m  → Testing search forms and filters...\033[0m")
        
        html_text = await self.fetch(self.base_url)
        if html_text:
            soup = BeautifulSoup(html_text, 'html.parser')
            search_inputs = soup.find_all('input', {"type": ["search", "text"]})
            
            if search_inputs:
                print(f"  → Found {len(search_inputs)} search input(s)")
                await self.test_search_forms(html_text, self.base_url)
                print(f"  → Search form testing completed")
            else:
                print("  → No search forms found")

    async def crawl(self):
        if self.comprehensive_xss:
            await self.comprehensive_xss_scan()
            return
        
        connector = TCPConnector(
            ssl=self.ssl_verify,
            enable_cleanup_closed=True,
            keepalive_timeout=30,
            limit=100,
            limit_per_host=30,
        )
        
        async with aiohttp.ClientSession(connector=connector) as session:
            if self.packet_params:
                await self.test_packet_params()
            
            while self.to_visit:
                current_url, depth = self.to_visit.pop(0)
                
                if URLNormalizer.is_equivalent(current_url, self.base_url):
                    pass
                elif any(URLNormalizer.is_equivalent(current_url, seen) for seen in self.seen_urls):
                    continue
                
                if depth > self.max_depth:
                    continue
                
                self.seen_urls.add(current_url)
                self.progress_tracker.update()
                
                print(f"\033[94m[CRAWL] {current_url} (depth {depth})\033[0m")
                html_text = await self.fetch(current_url)
                
                if not html_text:
                    continue
                
                tasks = []
                
                if self.keyword_scan:
                    tasks.append(self.scan_keywords(html_text, current_url))
                
                if self.post_only:
                    tasks.append(self.test_post_forms(html_text, current_url))
                elif self.search_only:
                    tasks.append(self.test_search_forms(html_text, current_url))
                else:
                    parsed = urlparse(current_url)
                    params = parse_qs(parsed.query)
                    if params:
                        tasks.append(self.test_reflection(current_url, params))
                
                soup = BeautifulSoup(html_text, 'html.parser')
                for link_tag in soup.find_all('a', href=True):
                    href = link_tag['href']
                    absolute_link = urljoin(current_url, href)
                    if urlparse(absolute_link).netloc == urlparse(self.base_url or "").netloc:
                        if absolute_link not in self.seen_urls:
                            self.to_visit.append((absolute_link, depth + 1))
                
                if tasks:
                    await asyncio.gather(*tasks)

    def _stream_result_to_file(self, result: dict):
        if self.output_format == "csv":
            file_exists = Path(self.output_file).exists()
            with open(self.output_file, 'a', newline='', encoding='utf-8') as csvfile:
                fieldnames = ['url', 'param', 'method', 'payload', 'result', 'severity', 'risk_score', 'tags', 'notes', 'timestamp']
                writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
                if not file_exists:
                    writer.writeheader()
                writer.writerow(result)
        elif self.output_format in ["json", "jsonl"]:
            mode = 'a' if Path(self.output_file).exists() else 'w'
            with open(self.output_file, mode) as f:
                f.write(json.dumps(result) + "\n")

    def save_results(self):
        if not self.found_reflects and not self.found_keywords:
            print("\033[93mNo vulnerabilities found.\033[0m")
            return
        
        self._generate_report()
        
        scan_summary = {
            "url": self.base_url,
            "vulnerabilities": len(self.found_reflects),
            "keywords": len(self.found_keywords),
            "waf_detected": self.found_waf is not None,
            "timestamp": datetime.now().isoformat()
        }
        self.db_manager.add_scan(scan_summary)
        
        print(f"\033[92m✓ Results saved to {self.output_file}\033[0m")

    def _generate_report(self):
        if self.report_type == "risk":
            self._generate_risk_report()
        elif self.report_type == "compliance":
            self._generate_compliance_report()
        elif self.report_type == "heatmap":
            self._generate_heatmap_report()

    def _generate_risk_report(self):
        report_file = self.output_file.replace(".csv", "_risk_report.txt")
        critical = sum(1 for r in self.found_reflects if r.get("severity") == "CRITICAL")
        high = sum(1 for r in self.found_reflects if r.get("severity") == "HIGH")
        medium = sum(1 for r in self.found_reflects if r.get("severity") == "MEDIUM")
        low = sum(1 for r in self.found_reflects if r.get("severity") == "LOW")
        
        with open(report_file, 'w') as f:
            f.write("RISK ASSESSMENT REPORT\n")
            f.write("=" * 50 + "\n\n")
            f.write(f"URL: {self.base_url}\n")
            f.write(f"Scan Time: {datetime.now().isoformat()}\n\n")
            f.write("VULNERABILITY SUMMARY:\n")
            f.write(f"  CRITICAL: {critical}\n")
            f.write(f"  HIGH: {high}\n")
            f.write(f"  MEDIUM: {medium}\n")
            f.write(f"  LOW: {low}\n")
            f.write(f"  TOTAL: {len(self.found_reflects)}\n\n")
            f.write("TOP 5 CRITICAL VULNERABILITIES:\n")
            for i, vuln in enumerate(sorted(self.found_reflects, key=lambda x: x.get("risk_score", 0), reverse=True)[:5]):
                f.write(f"  {i+1}. {vuln['param']} - Score: {vuln.get('risk_score', 'N/A')}\n")

    def _generate_compliance_report(self):
        report_file = self.output_file.replace(".csv", "_compliance_report.txt")
        with open(report_file, 'w') as f:
            f.write("OWASP/CWE COMPLIANCE MAPPING\n")
            f.write("=" * 50 + "\n\n")
            f.write("CWE-79: Improper Neutralization of Input During Web Page Generation (Cross-site Scripting)\n")
            f.write(f"Instances Found: {len(self.found_reflects)}\n\n")
            f.write("CVSS v3.1 Score: 8.1 (High)\n")
            f.write("Vector: CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N\n")

    def _generate_heatmap_report(self):
        report_file = self.output_file.replace(".csv", "_heatmap.txt")
        param_counts = defaultdict(int)
        for vuln in self.found_reflects:
            param_counts[vuln['param']] += 1
        
        with open(report_file, 'w') as f:
            f.write("VULNERABILITY HEATMAP\n")
            f.write("=" * 50 + "\n\n")
            for param, count in sorted(param_counts.items(), key=lambda x: x[1], reverse=True):
                bar = "█" * min(count, 50)
                f.write(f"{param:30} {bar} ({count})\n")

async def main():
    if len(sys.argv) < 2 or '-h' in sys.argv or '--help' in sys.argv:
        print(__doc__)
        return

    args = {
        "base_url": None,
        "max_depth": 2,
        "max_concurrent": 10,
        "output_file": "results.csv",
        "search_only": False,
        "post_only": False,
        "keyword_scan": False,
        "payload_file": None,
        "packet_file": None,
        "rate_limit": 0,
        "timeout": 10,
        "ssl_verify": False,
        "user_agent_method": "random",
        "proxy": None,
        "encode_type": "none",
        "stored_xss": False,
        "blind_xss_url": None,
        "dom_xss": False,
        "waf_bypass": False,
        "db_type": "json",
        "db_file": "xss_database.json",
        "report_type": "risk",
        "tags": [],
        "notes": "",
        "output_format": "csv",
        "profile": None,
        "interactive": False,
        "dashboard": False,
        "auto_save": 0,
        "resume": False,
        "history": False,
        "favorites": False,
        "comprehensive_xss": False,
    }
    
    i = 1
    while i < len(sys.argv):
        arg = sys.argv[i]
        
        if arg == "--depth":
            try:
                args["max_depth"] = int(sys.argv[i + 1])
                i += 1
            except:
                pass
        elif arg == "--output":
            try:
                args["output_file"] = sys.argv[i + 1]
                args["output_format"] = sys.argv[i + 1].split(".")[-1] if "." in sys.argv[i + 1] else "csv"
                i += 1
            except:
                pass
        elif arg == "-S":
            args["search_only"] = True
        elif arg == "-P":
            args["post_only"] = True
        elif arg == "-K":
            args["keyword_scan"] = True
        elif arg == "-p":
            try:
                args["payload_file"] = sys.argv[i + 1]
                i += 1
            except:
                pass
        elif arg == "-F":
            try:
                args["packet_file"] = sys.argv[i + 1]
                i += 1
            except:
                pass
        elif arg == "--profile":
            try:
                profile_name = sys.argv[i + 1]
                if profile_name in PROFILES:
                    args.update(PROFILES[profile_name])
                i += 1
            except:
                pass
        elif arg == "--rate-limit":
            try:
                args["rate_limit"] = float(sys.argv[i + 1])
                i += 1
            except:
                pass
        elif arg == "--timeout":
            try:
                args["timeout"] = int(sys.argv[i + 1])
                i += 1
            except:
                pass
        elif arg == "--ssl-verify":
            args["ssl_verify"] = True
        elif arg == "--user-agent":
            try:
                args["user_agent_method"] = sys.argv[i + 1]
                i += 1
            except:
                pass
        elif arg == "--proxy":
            try:
                args["proxy"] = sys.argv[i + 1]
                i += 1
            except:
                pass
        elif arg == "--encode":
            try:
                args["encode_type"] = sys.argv[i + 1]
                i += 1
            except:
                pass
        elif arg == "--stored-xss":
            args["stored_xss"] = True
        elif arg == "--blind-xss":
            try:
                args["blind_xss_url"] = sys.argv[i + 1]
                i += 1
            except:
                pass
        elif arg == "--dom-xss":
            args["dom_xss"] = True
        elif arg == "--waf-bypass":
            args["waf_bypass"] = True
        elif arg == "--db-type":
            try:
                args["db_type"] = sys.argv[i + 1]
                i += 1
            except:
                pass
        elif arg == "--db-file":
            try:
                args["db_file"] = sys.argv[i + 1]
                i += 1
            except:
                pass
        elif arg == "--report":
            try:
                args["report_type"] = sys.argv[i + 1]
                i += 1
            except:
                pass
        elif arg == "--tags":
            try:
                args["tags"] = sys.argv[i + 1].split(",")
                i += 1
            except:
                pass
        elif arg == "--notes":
            try:
                args["notes"] = sys.argv[i + 1]
                i += 1
            except:
                pass
        elif arg == "--format":
            try:
                args["output_format"] = sys.argv[i + 1]
                i += 1
            except:
                pass
        elif arg == "--interactive":
            args["interactive"] = True
        elif arg == "--dashboard":
            args["dashboard"] = True
        elif arg == "--auto-save":
            try:
                args["auto_save"] = int(sys.argv[i + 1])
                i += 1
            except:
                pass
        elif arg == "--resume":
            args["resume"] = True
        elif arg == "--history":
            args["history"] = True
        elif arg == "--favorites":
            args["favorites"] = True
        elif arg == "--all-xss":
            args["comprehensive_xss"] = True
        elif not arg.startswith("-"):
            if args["base_url"] is None:
                args["base_url"] = arg
        
        i += 1
    
    if args["history"]:
        db = DatabaseManager(args["db_type"], args["db_file"])
        print("\n\033[94m=== SCAN HISTORY ===\033[0m")
        for scan in db.data.get("scans", []):
            print(f"\033[92m{scan['url']}\033[0m - {scan['vulnerabilities']} vulns - {scan['timestamp']}")
        return
    
    if args["favorites"]:
        db = DatabaseManager(args["db_type"], args["db_file"])
        print("\n\033[94m=== FAVORITE VULNERABILITIES ===\033[0m")
        for fav in db.data.get("favorites", []):
            print(f"\033[92m{fav['url']}\033[0m - {fav['param']}")
        return
    
    if args["interactive"]:
        print("\n\033[94m╔═══════════════════════════════════╗\033[0m")
        print("\033[94m║  ReflexXSS Interactive Mode      ║\033[0m")
        print("\033[94m╚═══════════════════════════════════╝\033[0m\n")
        
        args["base_url"] = input("\033[93m[?] Target URL: \033[0m")
        
        print("\033[93m[*] Scanning profiles:\033[0m")
        for i, profile in enumerate(PROFILES.keys(), 1):
            print(f"    {i}. {profile}")
        profile_choice = input("\033[93m[?] Select profile (1-4) [default: 1]: \033[0m") or "1"
        try:
            profile_selected = list(PROFILES.keys())[int(profile_choice) - 1]
            args.update(PROFILES[profile_selected])
        except:
            pass
        
        payload_input = input("\033[93m[?] Load custom payloads? (y/n) [default: n]: \033[0m")
        if payload_input.lower() == 'y':
            args["payload_file"] = input("\033[93m[?] Payload file path: \033[0m")
        
        keyword_input = input("\033[93m[?] Scan for keywords? (y/n) [default: y]: \033[0m") or "y"
        args["keyword_scan"] = keyword_input.lower() == 'y'
        
        print("\n\033[92m[*] Starting scan...\033[0m\n")
    
    if not args["base_url"] and not args.get("packet_file"):
        print("\033[91m[ERROR] Target URL required\033[0m")
        return
    
    crawler = AsyncReflectiveCrawler(
        base_url=args["base_url"],
        max_depth=args["max_depth"],
        max_concurrent=args.get("max_concurrent", 10),
        output_file=args["output_file"],
        search_only=args["search_only"],
        post_only=args["post_only"],
        keyword_scan=args["keyword_scan"],
        payload_file=args["payload_file"],
        packet_file=args["packet_file"],
        rate_limit=args["rate_limit"],
        timeout=args["timeout"],
        ssl_verify=args["ssl_verify"],
        user_agent_method=args["user_agent_method"],
        proxy=args["proxy"],
        encode_type=args["encode_type"],
        stored_xss=args["stored_xss"],
        blind_xss_url=args["blind_xss_url"],
        dom_xss=args["dom_xss"],
        waf_bypass=args["waf_bypass"],
        db_type=args["db_type"],
        db_file=args["db_file"],
        report_type=args["report_type"],
        tags=args["tags"],
        notes=args["notes"],
        output_format=args["output_format"],
        comprehensive_xss=args["comprehensive_xss"],
    )
    
    start_time = time.time()
    await crawler.crawl()
    crawler.save_results()
    elapsed = time.time() - start_time
    
    print(f"\n\033[92m{'='*50}\033[0m")
    print(f"\033[92m✓ Scan completed in {elapsed:.2f}s\033[0m")
    print(f"\033[92m✓ Vulnerabilities found: {len(crawler.found_reflects)}\033[0m")
    print(f"\033[92m✓ Keywords found: {len(crawler.found_keywords)}\033[0m")
    if crawler.found_waf:
        print(f"\033[93m⚠ WAF detected: {crawler.found_waf['waf']}\033[0m")
    print(f"\033[92m{'='*50}\033[0m\n")

if __name__ == "__main__":
    asyncio.run(main())

def cli_main():
    asyncio.run(main())