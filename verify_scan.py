import sys
import os
import asyncio

# Ensure app is in path
sys.path.insert(0, os.path.abspath(os.getcwd()))

from app.scanner.manager import PluginManager
from app.scanner.core import run_scan_sync

def test_scan():
    print("Initializing PluginManager...")
    pm = PluginManager()
    print(f"Loaded plugins: {[p.name for p in pm.get_plugins()]}")
    
    target = "http://127.0.0.1:9998"
    print(f"Scanning {target} with Evasion...")
    results = run_scan_sync(target, pm, max_pages=1, evasion_enabled=True, delay=1.0)
    
    print(f"Scan complete. Found {len(results)} pages.")
    
    if not results:
        print("ERROR: No results returned.")
        return

    page = results[0]
    plugins_run = [p.get("id") for p in page.get("plugins", [])]
    # Filter out failures
    plugins_run = [pid for pid in plugins_run if 'error' not in str(page.get("plugins"))] 
    
    print(f"Plugins run: {plugins_run}")
    
    # We expect all of these on our vulnerable local server
    expected_ids = ["crypto-002", "comp-001", "header-missing-001", "sens-001"]
    
    for eid in expected_ids:
        if eid in plugins_run:
            print(f"PASS: Found result for {eid}")
        else:
            # Example.com is HTTPS, so TLS should run.
            print(f"WARNING: Did not find result for {eid}")

    # Inspect component check details
    for p in page.get("plugins", []):
        if p.get("id") == "comp-001":
            print("Component Check Details:", p.get("details"))
        
        if p.get("id") == "sens-001":
            print("Sensitive File Check Details:", p.get("details"))
            
if __name__ == "__main__":
    test_scan()
