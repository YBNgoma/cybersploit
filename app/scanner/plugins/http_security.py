from app.scanner.plugins.base import PluginBase
from urllib.parse import urlparse

class HTTPSecurity(PluginBase):
    name = "http_security"
    severity = "medium"

    def run(self, url: str, resp_meta: dict) -> dict:
        parsed = urlparse(url)
        headers = {k.lower(): v for k, v in resp_meta.get("headers", {}).items()}
        cookies = headers.get("set-cookie", "")
        # Create a list if multiple set-cookie headers are merged or just one string
        # In aiohttp headers, multiple values might be comma separated or handled differently, but let's assume raw string for basic check
        
        result = {
            "id": "crypto-002",
            "title": "Protocol & Cookie Security",
            "severity": "low",
            "description": "Checks for insecure HTTP and cookie flags.",
            "details": {
                "issues": []
            }
        }
        
        issues = []
        
        # 1. Check Protocol
        if parsed.scheme == "http":
            issues.append("Using insecure HTTP protocol.")
            result["severity"] = "high"
            
        # 2. Check Cookie Flags
        if cookies:
            # Simple substring check for demo purposes. 
            # Ideally parse cookies properly, but this catches the obvious missing flags.
            if "secure" not in cookies.lower():
                issues.append("Cookies missing 'Secure' flag.")
                if result["severity"] != "high": result["severity"] = "medium"
                
            if "httponly" not in cookies.lower():
                issues.append("Cookies missing 'HttpOnly' flag.")
                if result["severity"] != "high": result["severity"] = "medium"

        result["details"]["issues"] = issues
        if issues:
            result["description"] = "Found security issues: " + "; ".join(issues)
        else:
            result["description"] = "Protocol and Set-Cookie headers appear secure."
            
        if not issues:
            result["severity"] = "info"

        return result
