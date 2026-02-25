# app/scanner/plugins/tls_check.py
from app.scanner.plugins.base import PluginBase
import ssl, socket
from datetime import datetime
from urllib.parse import urlparse

class TLSCheck(PluginBase):
    name = "tls_check"
    severity = "medium"

    def run(self, url: str, resp_meta: dict) -> dict:
        parsed = urlparse(url)
        host = parsed.hostname
        port = parsed.port or (443 if parsed.scheme == "https" else 443)
        result = {
            "id": "tls-001",
            "title": "TLS Certificate Check",
            "severity": "low",
            "description": "Checks TLS certificate expiry and basic TLS info.",
            "details": {}
        }
        if parsed.scheme != "https":
            result["severity"] = "info"
            result["details"]["note"] = "Target not https — TLS check skipped."
            return result

        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False # We want to inspect even if hostname mismatch, to report it
            ctx.verify_mode = ssl.CERT_NONE # We want to get the cert even if unrelated errors occur

            with socket.create_connection((host, port), timeout=6) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    peercert = ssock.getpeercert(binary_form=True) # Get binary for robust parsing if needed, but dict is easier
                    # Re-wrap to get dict form for standard fields or use separate call
                    # Standard getpeercert() returns {} if verify_mode is CERT_NONE, so we might need a different approach or just use default context for valid verification
                    
            # Better approach: 2 connections. One to check validity (strict), one to get info (relaxed).
            # Actually, let's stick to a standard connection first.
            
            ctx = ssl.create_default_context() 
            # If we want to inspect self-signed, we might need to catch SSLError
            
            peercert = {}
            tls_version = "Unknown"
            cipher = None
            
            try:
                with socket.create_connection((host, port), timeout=6) as sock:
                    with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                        peercert = ssock.getpeercert()
                        tls_version = ssock.version()
                        cipher = ssock.cipher()
            except ssl.SSLError as e:
                # Likely self-signed or expired, try to get info anyway
                result["details"]["ssl_error"] = str(e)
                # TODO: To really inspect invalid certs, we need to disable verification and try again
                try:
                    ctx_unverified = ssl.create_default_context()
                    ctx_unverified.check_hostname = False
                    ctx_unverified.verify_mode = ssl.CERT_NONE
                    with socket.create_connection((host, port), timeout=6) as sock:
                        with ctx_unverified.wrap_socket(sock, server_hostname=host) as ssock:
                             peercert = ssock.getpeercert() # Returns empty dict when CERT_NONE usually? No, it depends on python version. 
                             # Actually getpeercert(binary_form=False) returns empty dict if verification disabled. 
                             # limit: we might skip detailed inspection for invalid certs for now to keep it simple, 
                             # just flag as "Certificate Error"
                             if "verify failed" in str(e).lower():
                                 result["severity"] = "high"
                                 result["details"]["risk"] = "Certificate verification failed (Self-signed or invalid chain)"
                except Exception:
                    pass

            if not peercert and not result["details"].get("ssl_error"):
                 # Could not retrieve cert info
                 return result

            # parse cert dates
            not_before = peercert.get("notBefore")
            not_after = peercert.get("notAfter")
            fmt = "%b %d %H:%M:%S %Y %Z"
            
            nb_dt = None
            na_dt = None
            
            if not_before:
                try:
                    nb_dt = datetime.strptime(not_before, fmt)
                except:
                    pass
            
            if not_after:
                try:
                    na_dt = datetime.strptime(not_after, fmt)
                except:
                    pass

            now = datetime.utcnow()
            expired = False
            days_left = None
            if na_dt:
                delta = na_dt - now
                days_left = delta.days
                expired = delta.total_seconds() < 0

            # Signature check (limited availability in standard ssl module dict, usually usually need openssl or cryptography lib)
            # But let's check what we can. 
            # In standard python ssl, getpeercert() doesn't always have signature algorithm.
            # We will rely on cipher for Weak Encryption check.
            
            weak_ciphers = ["RC4", "DES", "MD5", "NULL"]
            cipher_name = cipher[0] if cipher else ""
            is_weak_cipher = any(w in cipher_name for w in weak_ciphers)

            result["details"].update({
                "subject": peercert.get("subject"),
                "issuer": peercert.get("issuer"),
                "notBefore": not_before,
                "notAfter": not_after,
                "days_left": days_left,
                "expired": expired,
                "tls_version": tls_version,
                "cipher": cipher_name
            })
            
            issues = []
            
            if expired:
                issues.append("Certificate Expired")
                result["severity"] = "high"
            
            if tls_version in ["TLSv1", "TLSv1.1"]:
                 issues.append(f"Weak TLS Version: {tls_version}")
                 result["severity"] = "high"
            
            if is_weak_cipher:
                issues.append(f"Weak Cipher: {cipher_name}")
                if result["severity"] != "high": result["severity"] = "medium"

            if result["details"].get("ssl_error"):
                 issues.append(result["details"]["ssl_error"])
                 result["severity"] = "high"
                 
            result["details"]["issues"] = issues
            
            # Populate description with issues
            if issues:
                result["description"] = "Cryptographic flaws detected: " + ", ".join(issues)
            else:
                result["description"] = "TLS configuration appears secure."

        except Exception as e:
            result["severity"] = "low"
            result["details"]["error"] = str(e)

        return result
