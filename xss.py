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
  
\033[93mOptions:\033[0m

--depth N        Set maximum crawl depth (default: 2)

  --output FILE    Save results to CSV file (default: results.csv)

  -S               Scan search pages only (inputs with type=text or search)
  
  -P               Scan POST endpoints and test payloads
  
  -K               Scan HTML & JS for important keywords
  
  -p FILE          File containing payloads to test
  
  -F FILE          File containing HTTP packet to extract parameters
  
  -h, --help       Show this help message

\033[92mFeatures:\033[0m

  - GET & POST reflection testing
  
  - Async crawling for high performance
  
  - Keyword scanning: onclick, onload, eval, innerHTML, localStorage, fetch, alert, console.log, cookie ...
  
  - Payload testing from file (-p) on parameters
  
  - Packet testing (-F) for HTTP requests
  
  - Color-coded output:
  
        [FOUND]        - Green
        [NOT REFLECTED]- Red
        [POST]         - Yellow
        [KEYWORD]      - Blue
\033[94mExamples:\033[0m

  # Basic scan with GET reflection
  python3 xss.py https://example.com --depth 2 --output results.csv

  # Scan POST endpoints with payloads
  python3 xss.py https://example.com -P -p payloads.txt --output results.csv

  # Scan search forms and JS keywords
  python3 xss.py https://example.com -S -K --depth 2

  # Test with HTTP packet file and payloads
  python3 xss.py -F packet.txt -p payloads.txt -P --output results.csv


"""

import asyncio
import aiohttp
import async_timeout
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse, parse_qs
import csv
import sys
import time

DEFAULT_PAYLOAD = "XSS123TEST"

class AsyncReflectiveCrawler:
    def __init__(self, base_url=None, max_depth=2, max_concurrent=10, output_file="results.csv",
                 search_only=False, post_only=False, keyword_scan=False,
                 payload_file=None, packet_file=None):
        self.base_url = base_url.rstrip('/') if base_url else None
        self.max_depth = max_depth
        self.seen_urls = set()
        self.to_visit = [(self.base_url, 0)] if base_url else []
        self.found_reflects = []
        self.found_keywords = []
        self.sem = asyncio.Semaphore(max_concurrent)
        self.output_file = output_file
        self.search_only = search_only
        self.post_only = post_only
        self.keyword_scan = keyword_scan
        self.payloads = []
        self.packet_params = {}
        if payload_file:
            try:
                with open(payload_file, "r") as f:
                    self.payloads = [line.strip() for line in f if line.strip()]
            except Exception as e:
                print(f"Error reading payload file: {e}")
        if packet_file:
            try:
                with open(packet_file, "r") as f:
                    raw = f.read()
                    lines = raw.splitlines()
                    for line in lines:
                        if "=" in line:
                            k, v = line.split("=", 1)
                            self.packet_params[k.strip()] = v.strip()
            except Exception as e:
                print(f"Error reading packet file: {e}")

    async def fetch(self, session, url, params=None, method="GET"):
        try:
            async with self.sem, async_timeout.timeout(10):
                if method.upper() == "GET":
                    async with session.get(url, params=params) as resp:
                        return await resp.text()
                elif method.upper() == "POST":
                    async with session.post(url, data=params) as resp:
                        return await resp.text()
        except Exception:
            return ""

    async def test_reflection(self, session, url, params, method="GET"):
        if not params:
            return
        tasks = []
        for param in params:
            for payload in (self.payloads or [DEFAULT_PAYLOAD]):
                tasks.append(self.check_reflect(session, url, params, param, payload, method))
        await asyncio.gather(*tasks)

    async def check_reflect(self, session, url, params, param_name, payload, method):
        test_params = {k: (payload if k == param_name else v) for k, v in params.items()}
        resp_text = await self.fetch(session, url, params=test_params, method=method)
        if payload in resp_text:
            self.found_reflects.append({"url": url, "param": param_name, "method": method,
                                        "payload": payload, "result": "REFLECTED"})
            print(f"\033[92m[FOUND] payload {payload} reflected in {url} (param: {param_name})\033[0m")
        else:
            self.found_reflects.append({"url": url, "param": param_name, "method": method,
                                        "payload": payload, "result": "NOT REFLECTED"})
            print(f"\033[91m[NOT REFLECTED] payload {payload} not reflected in {url} (param: {param_name})\033[0m")

    async def test_search_forms(self, session, html_text, base_url):
        soup = BeautifulSoup(html_text, 'html.parser')
        tasks = []
        for form in soup.find_all('form'):
            inputs = form.find_all('input', {"type": ["text", "search"]})
            if not inputs:
                continue
            action = form.get('action') or base_url
            form_url = urljoin(base_url, action)
            params = {inp.get('name', 'q'): DEFAULT_PAYLOAD for inp in inputs}
            tasks.append(self.test_reflection(session, form_url, params, method="GET"))
        await asyncio.gather(*tasks)

    async def test_post_forms(self, session, html_text, base_url):
        soup = BeautifulSoup(html_text, 'html.parser')
        tasks = []
        for form in soup.find_all('form', {"method": "post"}):
            inputs = form.find_all('input', {"type": ["text", "search", "hidden", "email", "password"]})
            if not inputs:
                continue
            action = form.get('action') or base_url
            form_url = urljoin(base_url, action)
            print(f"\033[93m[POST] Endpoint found: {form_url}\033[0m")
            params = {inp.get('name', f'param{i}'): DEFAULT_PAYLOAD for i, inp in enumerate(inputs)}
            tasks.append(self.test_reflection(session, form_url, params, method="POST"))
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
                print(f"\033[96m[KEYWORD] Found {kw} in {url}\033[0m")
        self.found_keywords.extend([{"url": url, "keyword": k} for k in found_keywords])

    async def test_packet_params(self, session):
        if not self.packet_params:
            return
        tasks = []
        for param in self.packet_params:
            for payload in (self.payloads or [DEFAULT_PAYLOAD]):
                tasks.append(self.check_reflect(session, self.base_url or "http://localhost",
                                                self.packet_params, param, payload, "POST"))
        if tasks:
            await asyncio.gather(*tasks)

    async def crawl(self):
        async with aiohttp.ClientSession() as session:
            if self.packet_params:
                await self.test_packet_params(session)
            while self.to_visit:
                current_url, depth = self.to_visit.pop(0)
                if current_url in self.seen_urls or depth > self.max_depth:
                    continue
                self.seen_urls.add(current_url)
                print(f"Crawling: {current_url} (depth {depth})")
                html_text = await self.fetch(session, current_url)
                if not html_text:
                    continue
                tasks = []
                if self.keyword_scan:
                    tasks.append(self.scan_keywords(html_text, current_url))
                if self.post_only:
                    tasks.append(self.test_post_forms(session, html_text, current_url))
                elif self.search_only:
                    tasks.append(self.test_search_forms(session, html_text, current_url))
                else:
                    parsed = urlparse(current_url)
                    params = parse_qs(parsed.query)
                    if params:
                        tasks.append(self.test_reflection(session, current_url, params))
                    soup = BeautifulSoup(html_text, 'html.parser')
                    for link_tag in soup.find_all('a', href=True):
                        href = link_tag['href']
                        absolute_link = urljoin(current_url, href)
                        if urlparse(absolute_link).netloc == urlparse(self.base_url or "").netloc:
                            if absolute_link not in self.seen_urls:
                                self.to_visit.append((absolute_link, depth + 1))
                if tasks:
                    await asyncio.gather(*tasks)

    def save_results(self):
        if not self.found_reflects and not self.found_keywords:
            print("No reflective parameters, packet tests, or keywords found.")
            return
        with open(self.output_file, 'w', newline='', encoding='utf-8') as csvfile:
            fieldnames = ['url', 'param', 'method', 'payload', 'result', 'keyword']
            writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
            writer.writeheader()
            for row in self.found_reflects:
                writer.writerow({"url": row["url"], "param": row["param"], "method": row["method"],
                                 "payload": row.get("payload",""), "result": row.get("result",""), "keyword": ""})
            for row in self.found_keywords:
                writer.writerow({"url": row["url"], "param": "", "method": "", "payload": "", "result": "", "keyword": row["keyword"]})
        print(f"Results saved to {self.output_file}")

async def main():
    if len(sys.argv) < 2 or '-h' in sys.argv or '--help' in sys.argv:
        print(__doc__)
        return

    base_url = None
    max_depth = 2
    output_file = "results.csv"
    search_only = False
    post_only = False
    keyword_scan = False
    payload_file = None
    packet_file = None

    if "--depth" in sys.argv:
        try:
            max_depth = int(sys.argv[sys.argv.index("--depth")+1])
        except:
            pass
    if "--output" in sys.argv:
        try:
            output_file = sys.argv[sys.argv.index("--output")+1]
        except:
            pass
    if "-S" in sys.argv:
        search_only = True
    if "-P" in sys.argv:
        post_only = True
    if "-K" in sys.argv:
        keyword_scan = True
    if "-p" in sys.argv:
        try:
            payload_file = sys.argv[sys.argv.index("-p")+1]
        except:
            pass
    if "-F" in sys.argv:
        try:
            packet_file = sys.argv[sys.argv.index("-F")+1]
        except:
            pass

    urls = [arg for arg in sys.argv[1:] if not arg.startswith("-")]
    if urls and not packet_file:
        base_url = urls[0]

    crawler = AsyncReflectiveCrawler(base_url, max_depth=max_depth, output_file=output_file,
                                     search_only=search_only, post_only=post_only,
                                     keyword_scan=keyword_scan, payload_file=payload_file,
                                     packet_file=packet_file)
    start_time = time.time()
    await crawler.crawl()
    crawler.save_results()
    print(f"Crawling finished in {time.time() - start_time:.2f}s")

if __name__ == "__main__":
    asyncio.run(main())

def cli_main():
    import asyncio
    asyncio.run(main())