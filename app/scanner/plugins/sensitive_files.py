from app.scanner.plugins.base import PluginBase
import requests
from urllib.parse import urljoin

class SensitiveFileCheck(PluginBase):
    name = "sensitive_file_check"
    severity = "high"

    # List of sensitive files to check for
    SENSITIVE_FILES = [
        ".env",
        ".git/HEAD",
        "robots.txt",
        "sitemap.xml",
        ".DS_Store",
        "backup.sql",
        "config.php.bak",
        "web.config"
    ]

    def run(self, url: str, resp_meta: dict) -> dict:
        found_files = []
        
        # Ensure URL ends with a slash for proper joining if it's a directory, 
        # but usually we just join with the base URL.
        # If url is "http://example.com/page", checking "http://example.com/page/.env" might be wrong if page is a file.
        # But for simplicity, we will assume joining to the base URL provided.
        # Best practice: use the base root of the URL.
        
        parsed_url = requests.utils.urlparse(url)
        base_url = f"{parsed_url.scheme}://{parsed_url.netloc}"
        
        for filename in self.SENSITIVE_FILES:
            target_url = urljoin(base_url + "/", filename)
            try:
                # We use a distinct request here because we are checking for *existence* of other files,
                # not analyzing the main page response.
                # Use a short timeout to avoid hanging.
                res = requests.get(target_url, timeout=3, allow_redirects=False)
                
                # Check if it exists
                if res.status_code == 200:
                    # Basic False Positive checks
                    # 1. If checking .git/HEAD, it should look like a git HEAD
                    if filename == ".git/HEAD" and "ref:" not in res.text:
                        continue
                    
                    found_files.append({
                        "file": filename,
                        "url": target_url,
                        "status": "Exposed"
                    })
            except Exception as e:
                print(f"DEBUG: Error checking {target_url}: {e}")
                # Ignore connection errors for these checks
                pass

        issues = []
        if found_files:
            for f in found_files:
                issues.append(f"Sensitive file found: {f['file']} at {f['url']}")

        result = {
            "id": "sens-001",
            "title": "Sensitive File Exposure",
            "severity": "high" if found_files else "info",
            "description": "Checks for exposed sensitive files/directories.",
            "details": {
                "found_files": found_files,
                "issues": issues
            }
        }

        if not found_files:
             result["description"] = "No common sensitive files found."
        
        return result
