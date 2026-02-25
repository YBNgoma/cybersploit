# app/scanner/plugins/header_checks.py
from app.scanner.plugins.base import PluginBase

SECURITY_HEADERS = {
    "strict-transport-security": "HSTS",
    "content-security-policy": "CSP",
    "x-frame-options": "X-Frame-Options",
    "x-content-type-options": "X-Content-Type-Options",
    "referrer-policy": "Referrer-Policy",
}

class HeaderChecks(PluginBase):
    name = "header_checks"
    severity = "low"

    def run(self, url: str, resp_meta: dict) -> dict:
        headers = {k.lower(): v for k, v in resp_meta.get("headers", {}).items()}
        missing = []
        for h in SECURITY_HEADERS:
            if h not in headers:
                missing.append(SECURITY_HEADERS[h])
        return {
            "id": "header-missing-001",
            "title": "Missing common security headers",
            "severity": "low" if missing else "info",
            "description": "Checks for presence of common security headers.",
            "details": {
                "missing_headers": missing,
                "server": headers.get("server")
            }
        }
