# app/scanner/core.py
import asyncio
import aiohttp
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse
import tldextract
from app.scanner.manager import PluginManager
from typing import List

import random

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/115.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.5 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/115.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:109.0) Gecko/20100101 Firefox/116.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_5) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/116.0.0.0 Safari/537.36"
]

DEFAULT_USER_AGENT = "CyberSploit-Scout/0.1 (+https://example.invalid)"

class SimpleScanner:
    def __init__(self, plugin_manager: PluginManager, max_tasks=8, max_pages=30, timeout=10, evasion_enabled=False, delay=0.0):
        self.max_tasks = max_tasks
        self.max_pages = max_pages
        self.timeout = timeout
        self.evasion_enabled = evasion_enabled
        self.delay = delay
        self.seen = set()
        self.to_visit = asyncio.Queue()
        self.results = []
        self.plugin_manager = plugin_manager

    async def fetch(self, session, url):
        headers = {}
        if self.evasion_enabled:
            headers["User-Agent"] = random.choice(USER_AGENTS)
        
        # Merge with session headers if needed, but aiohttp request headers override session headers
        # We need to pass headers to session.get
        
        try:
            async with session.get(url, headers=headers, timeout=self.timeout, allow_redirects=True) as r:
                text = await r.text(errors="ignore")
                return {
                    "status": r.status,
                    "headers": dict(r.headers),
                    "text": text,
                    "url": str(r.url)
                }
        except Exception as e:
            return {"status": None, "headers": {}, "text": "", "url": url, "error": str(e)}

    def extract_links(self, base_url, html):
        soup = BeautifulSoup(html, "html.parser")
        links = set()
        for a in soup.find_all("a", href=True):
            href = a["href"].strip()
            if href.startswith("javascript:") or href.startswith("mailto:"):
                continue
            full = urljoin(base_url, href)
            parsed = urlparse(full)
            if parsed.scheme in ("http", "https"):
                links.add(full.split("#")[0])
        return links

    def same_domain(self, root, other):
        r = tldextract.extract(root)
        o = tldextract.extract(other)
        return (r.domain, r.suffix) == (o.domain, o.suffix)

    async def worker(self, session, root):
        while True:
            try:
                url = await asyncio.wait_for(self.to_visit.get(), timeout=3)
            except asyncio.TimeoutError:
                return


            if len(self.seen) > self.max_pages:
                self.to_visit.task_done()
                continue
            
            if self.delay > 0:
                await asyncio.sleep(self.delay)

            resp = await self.fetch(session, url)
            page_result = {"url": url, "meta": resp, "plugins": []}

            # Run plugins (support async and sync plugins)
            for p in self.plugin_manager.get_plugins():
                try:
                    out = p.run_async if getattr(p, "run_async", None) else p.run
                    if asyncio.iscoroutinefunction(out):
                        plug_out = await out(url, resp)
                    else:
                        # call sync wrapper
                        plug_out = out(url, resp)
                    page_result["plugins"].append(plug_out)
                except Exception as e:
                    page_result["plugins"].append({"error": f"plugin {p.name} failed: {e}"})

            self.results.append(page_result)

            if resp.get("text"):
                links = self.extract_links(url, resp["text"])
                for l in links:
                    if l not in self.seen and self.same_domain(root, l):
                        self.seen.add(l)
                        await self.to_visit.put(l)
            self.to_visit.task_done()

    async def scan(self, root_url):
        self.seen = set()
        self.results = []
        await self.to_visit.put(root_url)
        self.seen.add(root_url)
        connector = aiohttp.TCPConnector(limit=self.max_tasks)
        headers = {"User-Agent": DEFAULT_USER_AGENT}
        async with aiohttp.ClientSession(connector=connector, headers=headers) as session:
            workers = [asyncio.create_task(self.worker(session, root_url)) for _ in range(self.max_tasks)]
            await self.to_visit.join()
            for w in workers:
                w.cancel()
        return self.results

def run_scan_sync(url: str, plugin_manager: PluginManager, max_pages: int = 20, evasion_enabled: bool = False, delay: float = 0.0):
    scanner = SimpleScanner(
        plugin_manager=plugin_manager, 
        max_tasks=8, 
        max_pages=max_pages, 
        evasion_enabled=evasion_enabled, 
        delay=delay
    )
    return asyncio.run(scanner.scan(url))
