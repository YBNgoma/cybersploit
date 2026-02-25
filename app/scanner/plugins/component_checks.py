from app.scanner.plugins.base import PluginBase
import re

class ComponentChecks(PluginBase):
    name = "component_checks"
    severity = "medium"

    # Known vulnerable versions (Mock database)
    VULNERABLE_DB = {
        "jquery": ["1.8.3", "1.12.4", "2.2.4", "3.0.0"], # Examples
        "bootstrap": ["3.3.7", "4.0.0"],
        "wordpress": ["4.9", "5.0"],
        "apache": ["2.4.6"],
        "php": ["5.6", "7.0", "7.1", "7.2"]
    }

    def run(self, url: str, resp_meta: dict) -> dict:
        text = resp_meta.get("text", "")
        headers = {k.lower(): v for k, v in resp_meta.get("headers", {}).items()}
        
        found_components = []
        
        # 1. Detect jQuery
        # Look for script src="...jquery-x.y.z.js" or similar
        jquery_match = re.search(r"jquery[/-]([0-9]+\.[0-9]+\.[0-9]+)", text, re.IGNORECASE)
        if jquery_match:
            ver = jquery_match.group(1)
            found_components.append({"name": "jQuery", "version": ver})

        # 2. Detect Bootstrap
        bootstrap_match = re.search(r"bootstrap[/-]([0-9]+\.[0-9]+\.[0-9]+)", text, re.IGNORECASE)
        if bootstrap_match:
            ver = bootstrap_match.group(1)
            found_components.append({"name": "Bootstrap", "version": ver})

        # 3. Detect WordPress
        # <meta name="generator" content="WordPress 5.8.2" />
        wp_match = re.search(r"content=[\"']WordPress ([0-9]+\.[0-9]+(?:\.[0-9]+)?)[\"']", text, re.IGNORECASE)
        if wp_match:
            ver = wp_match.group(1)
            found_components.append({"name": "WordPress", "version": ver})
            
        # 4. Detect from Headers (Server, X-Powered-By)
        server = headers.get("server", "")
        if "apache" in server.lower():
             # Try to exact version: Apache/2.4.41
             ver_match = re.search(r"Apache/([0-9]+\.[0-9]+(?:\.[0-9]+)?)", server)
             ver = ver_match.group(1) if ver_match else "Unknown"
             found_components.append({"name": "Apache", "version": ver})
             
        powered_by = headers.get("x-powered-by", "")
        if "php" in powered_by.lower():
             # PhP/7.4.3
             ver_match = re.search(r"PHP/([0-9]+\.[0-9]+(?:\.[0-9]+)?)", powered_by, re.IGNORECASE)
             ver = ver_match.group(1) if ver_match else "Unknown"
             found_components.append({"name": "PHP", "version": ver})

        # Check vulnerability status
        issues = []
        high_severity = False
        
        for comp in found_components:
            name = comp["name"]
            ver = comp["version"]
            key = name.lower()
            
            status = "Safe/Unknown"
            risk = "None detected"
            
            # Simple check against our mock DB
            # In a real tool, this would use semantic versioning comparison
            vuln_list = self.VULNERABLE_DB.get(key, [])
            # Also check if major version matches vulnerable patterns if we want to be smarter
            # For now, simplistic match
            is_vuln = False
            if ver in vuln_list:
                is_vuln = True
            elif key == "jquery" and ver.startswith("1."): # All 1.x are pretty old
                is_vuln = True
                
            if is_vuln:
                status = "Outdated"
                risk = "Known security flaws"
                issues.append(f"{name} {ver} is outdated.")
                high_severity = True
                
            comp["status"] = status
            comp["risk"] = risk

        result = {
            "id": "comp-001",
            "title": "Vulnerable Components Check",
            "severity": "high" if high_severity else "info",
            "description": "Checks for outdated software components.",
            "details": {
                "components": found_components,
                "issues": issues
            }
        }
        
        if not found_components:
             result["description"] = "No specific vulnerable components identified."
        elif issues:
             result["description"] = f"Found {len(issues)} vulnerable component(s)."
        else:
             result["description"] = "Components detected but appear safe."
             
        return result
