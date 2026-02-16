"""
Vulnerability Database - CVSS scoring, CWE mapping, OWASP classification, remediation.
Covers C8 (CVSS), C9 (CWE/OWASP), M10 (Compliance mapping).
"""
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class VulnInfo:
    """Complete vulnerability metadata."""
    cwe_id: str = ""
    cwe_name: str = ""
    cvss_score: float = 0.0
    cvss_vector: str = ""
    owasp_category: str = ""
    owasp_id: str = ""
    remediation: str = ""
    references: list[str] = field(default_factory=list)
    pci_dss: str = ""
    iso27001: str = ""
    nist: str = ""


# ═══════════════════════════════════════════════════════════════
# CWE + CVSS + OWASP + REMEDIATION DATABASE
# ═══════════════════════════════════════════════════════════════

VULN_DB: dict[str, VulnInfo] = {
    # ── SQL Injection ──
    "sqli": VulnInfo(
        cwe_id="CWE-89", cwe_name="SQL Injection",
        cvss_score=9.8, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        owasp_category="Injection", owasp_id="A03:2021",
        remediation="1) Parametrized queries/prepared statements kullanın\n"
                     "2) ORM (SQLAlchemy, Hibernate) kullanın\n"
                     "3) Input validation ve whitelist filtering uygulayın\n"
                     "4) DB kullanıcı yetkilerini minimum seviyeye indirin\n"
                     "5) WAF kuralları ekleyin",
        references=["https://owasp.org/www-community/attacks/SQL_Injection",
                     "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html"],
        pci_dss="6.5.1", iso27001="A.14.2.5", nist="SI-10",
    ),

    # ── XSS ──
    "xss": VulnInfo(
        cwe_id="CWE-79", cwe_name="Cross-Site Scripting",
        cvss_score=6.1, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        owasp_category="Injection", owasp_id="A03:2021",
        remediation="1) Output encoding (HTML entity encoding) uygulayın\n"
                     "2) Content-Security-Policy header ekleyin\n"
                     "3) HttpOnly ve Secure cookie flag'leri kullanın\n"
                     "4) DOM-based XSS için DOMPurify kullanın\n"
                     "5) Input validation uygulayın",
        references=["https://owasp.org/www-community/attacks/xss/"],
        pci_dss="6.5.7", iso27001="A.14.2.5", nist="SI-10",
    ),

    # ── LFI ──
    "lfi": VulnInfo(
        cwe_id="CWE-98", cwe_name="Local File Inclusion",
        cvss_score=8.6, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
        owasp_category="Security Misconfiguration", owasp_id="A05:2021",
        remediation="1) Dosya yollarını whitelist ile kısıtlayın\n"
                     "2) User input'u file path'lerde kullanmayın\n"
                     "3) chroot/jail environment kullanın\n"
                     "4) open_basedir (PHP) kısıtlayın",
        references=["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/11.1-Testing_for_Local_File_Inclusion"],
        pci_dss="6.5.1", iso27001="A.14.2.5", nist="SI-10",
    ),

    # ── SSTI ──
    "ssti": VulnInfo(
        cwe_id="CWE-1336", cwe_name="Server-Side Template Injection",
        cvss_score=9.8, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        owasp_category="Injection", owasp_id="A03:2021",
        remediation="1) User input'u template'lerde kullanmayın\n"
                     "2) Sandbox template engine kullanın\n"
                     "3) Logic-less template'ler tercih edin (Mustache)\n"
                     "4) Template engine'i güncelleyin",
        references=["https://portswigger.net/research/server-side-template-injection"],
        pci_dss="6.5.1", iso27001="A.14.2.5", nist="SI-10",
    ),

    # ── RCE / Command Injection ──
    "rce": VulnInfo(
        cwe_id="CWE-78", cwe_name="OS Command Injection",
        cvss_score=9.8, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        owasp_category="Injection", owasp_id="A03:2021",
        remediation="1) System command'ları çağırmaktan kaçının\n"
                     "2) API/library kullanın (subprocess yerine)\n"
                     "3) Whitelist input validation uygulayın\n"
                     "4) Shell metacharacter'ları escape edin\n"
                     "5) Least-privilege ile çalıştırın",
        references=["https://owasp.org/www-community/attacks/Command_Injection"],
        pci_dss="6.5.1", iso27001="A.14.2.5", nist="SI-10",
    ),

    # ── SSRF ──
    "ssrf": VulnInfo(
        cwe_id="CWE-918", cwe_name="Server-Side Request Forgery",
        cvss_score=7.5, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        owasp_category="SSRF", owasp_id="A10:2021",
        remediation="1) URL whitelist/allowlist kullanın\n"
                     "2) Private IP aralıklarını engelleyin\n"
                     "3) DNS rebinding koruması ekleyin\n"
                     "4) Outbound firewall rules uygulayın",
        references=["https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_(SSRF)/"],
        pci_dss="6.5.9", iso27001="A.13.1.1", nist="SC-7",
    ),

    # ── CSRF ──
    "csrf": VulnInfo(
        cwe_id="CWE-352", cwe_name="Cross-Site Request Forgery",
        cvss_score=6.5, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N",
        owasp_category="Broken Access Control", owasp_id="A01:2021",
        remediation="1) Anti-CSRF token kullanın (synchronizer token pattern)\n"
                     "2) SameSite cookie attribute kullanın\n"
                     "3) Origin/Referer header doğrulayın\n"
                     "4) Double submit cookie pattern uygulayın",
        references=["https://owasp.org/www-community/attacks/csrf"],
        pci_dss="6.5.9", iso27001="A.14.2.5", nist="SI-10",
    ),

    # ── CORS ──
    "cors": VulnInfo(
        cwe_id="CWE-942", cwe_name="Permissive CORS Policy",
        cvss_score=7.5, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        owasp_category="Security Misconfiguration", owasp_id="A05:2021",
        remediation="1) Access-Control-Allow-Origin'i wildcard (*) yapmayın\n"
                     "2) Trusted origin whitelist kullanın\n"
                     "3) credentials: true ile birlikte wildcard kullanmayın\n"
                     "4) Pre-flight cache süresini kısıtlayın",
        references=["https://portswigger.net/web-security/cors"],
        pci_dss="6.5.10", iso27001="A.14.1.2", nist="AC-4",
    ),

    # ── SSL/TLS ──
    "ssl": VulnInfo(
        cwe_id="CWE-326", cwe_name="Inadequate Encryption Strength",
        cvss_score=5.9, cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        owasp_category="Cryptographic Failures", owasp_id="A02:2021",
        remediation="1) TLS 1.2+ zorunlu kılın (TLS 1.0/1.1 devre dışı)\n"
                     "2) Strong cipher suite'leri kullanın\n"
                     "3) HSTS header ekleyin\n"
                     "4) Certificate pinning uygulayın\n"
                     "5) Perfect Forward Secrecy (PFS) aktif edin",
        references=["https://owasp.org/Top10/A02_2021-Cryptographic_Failures/"],
        pci_dss="4.1", iso27001="A.10.1.1", nist="SC-13",
    ),

    # ── Open Redirect ──
    "open_redirect": VulnInfo(
        cwe_id="CWE-601", cwe_name="URL Redirection to Untrusted Site",
        cvss_score=4.7, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:N/I:L/A:N",
        owasp_category="Broken Access Control", owasp_id="A01:2021",
        remediation="1) Redirect URL'lerini whitelist ile kısıtlayın\n"
                     "2) User input'u redirect'te kullanmayın\n"
                     "3) Relative URL'ler kullanın\n"
                     "4) Redirect confirmation page ekleyin",
        references=["https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html"],
        pci_dss="6.5.10", iso27001="A.14.2.5", nist="SI-10",
    ),

    # ── IDOR ──
    "idor": VulnInfo(
        cwe_id="CWE-639", cwe_name="Insecure Direct Object Reference",
        cvss_score=7.5, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        owasp_category="Broken Access Control", owasp_id="A01:2021",
        remediation="1) Indirect reference map kullanın\n"
                     "2) Her erişimde authorization check yapın\n"
                     "3) UUID/GUID kullanın (sequential ID yerine)\n"
                     "4) Row-level security uygulayın",
        references=["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References"],
        pci_dss="6.5.4", iso27001="A.9.4.1", nist="AC-3",
    ),

    # ── JWT ──
    "jwt": VulnInfo(
        cwe_id="CWE-347", cwe_name="Improper Verification of Cryptographic Signature",
        cvss_score=8.6, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
        owasp_category="Identification and Authentication Failures", owasp_id="A07:2021",
        remediation="1) 'none' algorithm'ı reddedin\n"
                     "2) RS256 kullanın (HS256 yerine public key'lerde)\n"
                     "3) Token expiration (exp) zorunlu kılın\n"
                     "4) Audience (aud) ve issuer (iss) doğrulayın\n"
                     "5) Secret key'i güçlü ve uzun tutun",
        references=["https://portswigger.net/web-security/jwt"],
        pci_dss="6.5.10", iso27001="A.9.2.3", nist="IA-5",
    ),

    # ── XXE ──
    "xxe": VulnInfo(
        cwe_id="CWE-611", cwe_name="Improper Restriction of XML External Entity Reference",
        cvss_score=7.5, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        owasp_category="Security Misconfiguration", owasp_id="A05:2021",
        remediation="1) XML external entity'leri devre dışı bırakın\n"
                     "2) DTD processing'i kapatın\n"
                     "3) JSON formatı tercih edin\n"
                     "4) Input validation uygulayın",
        references=["https://owasp.org/www-community/vulnerabilities/XML_External_Entity_(XXE)_Processing"],
        pci_dss="6.5.1", iso27001="A.14.2.5", nist="SI-10",
    ),

    # ── File Upload ──
    "file_upload": VulnInfo(
        cwe_id="CWE-434", cwe_name="Unrestricted Upload of File with Dangerous Type",
        cvss_score=9.8, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        owasp_category="Security Misconfiguration", owasp_id="A05:2021",
        remediation="1) File extension whitelist uygulayın\n"
                     "2) MIME type doğrulama yapın\n"
                     "3) Upload edilen dosyaları webroot dışında saklayın\n"
                     "4) Dosya adını rastgele değiştirin\n"
                     "5) Antivirus tarama ekleyin",
        references=["https://owasp.org/www-community/vulnerabilities/Unrestricted_File_Upload"],
        pci_dss="6.5.8", iso27001="A.14.2.5", nist="SI-10",
    ),

    # ── CRLF Injection ──
    "crlf": VulnInfo(
        cwe_id="CWE-93", cwe_name="CRLF Injection",
        cvss_score=6.1, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        owasp_category="Injection", owasp_id="A03:2021",
        remediation="1) User input'tan \\r\\n karakterlerini strip edin\n"
                     "2) Output encoding uygulayın\n"
                     "3) HTTP response header'larına user input koymayın",
        references=["https://owasp.org/www-community/vulnerabilities/CRLF_Injection"],
        pci_dss="6.5.1", iso27001="A.14.2.5", nist="SI-10",
    ),

    # ── Host Header Injection ──
    "host_header": VulnInfo(
        cwe_id="CWE-644", cwe_name="Improper Neutralization of HTTP Headers",
        cvss_score=6.1, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        owasp_category="Security Misconfiguration", owasp_id="A05:2021",
        remediation="1) Host header'ı whitelist ile doğrulayın\n"
                     "2) Absolute URL kullanın (Host header'a bağımlı olmayın)\n"
                     "3) X-Forwarded-Host header'ına güvenmeyin",
        references=["https://portswigger.net/web-security/host-header"],
        pci_dss="6.5.10", iso27001="A.14.2.5", nist="SI-10",
    ),

    # ── HTTP Methods ──
    "http_methods": VulnInfo(
        cwe_id="CWE-749", cwe_name="Exposed Dangerous Method or Function",
        cvss_score=5.3, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
        owasp_category="Security Misconfiguration", owasp_id="A05:2021",
        remediation="1) Gereksiz HTTP method'larını devre dışı bırakın (PUT, DELETE, TRACE, OPTIONS)\n"
                     "2) Web sunucu konfigürasyonunda sadece GET/POST izin verin\n"
                     "3) TRACE method'unu kesinlikle kapatın",
        references=["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/06-Test_HTTP_Methods"],
        pci_dss="6.5.10", iso27001="A.14.1.2", nist="CM-7",
    ),

    # ── HTTP Request Smuggling ──
    "smuggling": VulnInfo(
        cwe_id="CWE-444", cwe_name="HTTP Request/Response Smuggling",
        cvss_score=7.5, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
        owasp_category="Security Misconfiguration", owasp_id="A05:2021",
        remediation="1) Backend ve frontend'in Content-Length/Transfer-Encoding tutarlılığını sağlayın\n"
                     "2) HTTP/2 end-to-end kullanın\n"
                     "3) Proxy'lerde ambiguous request'leri reject edin",
        references=["https://portswigger.net/web-security/request-smuggling"],
        pci_dss="6.5.10", iso27001="A.14.1.2", nist="SC-7",
    ),

    # ── Subdomain Takeover ──
    "subdomain_takeover": VulnInfo(
        cwe_id="CWE-913", cwe_name="Improper Control of Dynamically-Identified Variables",
        cvss_score=7.5, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
        owasp_category="Security Misconfiguration", owasp_id="A05:2021",
        remediation="1) Kullanılmayan DNS CNAME kayıtlarını temizleyin\n"
                     "2) Cloud service'leri kaldırdığınızda DNS'i de güncelleyin\n"
                     "3) Düzenli DNS audit yapın",
        references=["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/10-Test_for_Subdomain_Takeover"],
        pci_dss="6.5.10", iso27001="A.13.1.1", nist="CM-8",
    ),

    # ── GraphQL ──
    "graphql": VulnInfo(
        cwe_id="CWE-200", cwe_name="Exposure of Sensitive Information",
        cvss_score=5.3, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        owasp_category="Security Misconfiguration", owasp_id="A05:2021",
        remediation="1) Introspection'ı production'da kapatın\n"
                     "2) Query depth limiting uygulayın\n"
                     "3) Rate limiting ekleyin\n"
                     "4) Field-level authorization uygulayın",
        references=["https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html"],
        pci_dss="6.5.10", iso27001="A.14.2.5", nist="AC-3",
    ),

    # ── Deserialization ──
    "deserialization": VulnInfo(
        cwe_id="CWE-502", cwe_name="Deserialization of Untrusted Data",
        cvss_score=9.8, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        owasp_category="Software and Data Integrity Failures", owasp_id="A08:2021",
        remediation="1) Untrusted data'yı deserialize etmeyin\n"
                     "2) JSON gibi data-only format tercih edin\n"
                     "3) Whitelist class filtering uygulayın\n"
                     "4) Integrity check (HMAC) kullanın",
        references=["https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/"],
        pci_dss="6.5.1", iso27001="A.14.2.5", nist="SI-10",
    ),

    # ── Missing Security Headers ──
    "headers": VulnInfo(
        cwe_id="CWE-693", cwe_name="Protection Mechanism Failure",
        cvss_score=4.3, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
        owasp_category="Security Misconfiguration", owasp_id="A05:2021",
        remediation="1) X-Frame-Options: DENY ekleyin\n"
                     "2) X-Content-Type-Options: nosniff ekleyin\n"
                     "3) Strict-Transport-Security ekleyin\n"
                     "4) Content-Security-Policy ekleyin\n"
                     "5) X-XSS-Protection: 0 (modern tarayıcılar için)\n"
                     "6) Referrer-Policy: strict-origin-when-cross-origin",
        references=["https://owasp.org/www-project-secure-headers/"],
        pci_dss="6.5.10", iso27001="A.14.1.2", nist="SC-8",
    ),

    # ── Information Disclosure ──
    "info": VulnInfo(
        cwe_id="CWE-200", cwe_name="Exposure of Sensitive Information",
        cvss_score=5.3, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        owasp_category="Security Misconfiguration", owasp_id="A05:2021",
        remediation="1) Hata mesajlarında teknik detay göstermeyin\n"
                     "2) Server header'ını gizleyin\n"
                     "3) Version bilgisini kaldırın\n"
                     "4) Debug mode'u production'da kapatın",
        references=["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/08-Testing_for_Error_Handling/"],
        pci_dss="6.5.5", iso27001="A.14.1.2", nist="SI-11",
    ),

    # ── Clickjacking ──
    "clickjacking": VulnInfo(
        cwe_id="CWE-1021", cwe_name="Improper Restriction of Rendered UI Layers",
        cvss_score=4.3, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
        owasp_category="Security Misconfiguration", owasp_id="A05:2021",
        remediation="1) X-Frame-Options: DENY header ekleyin\n"
                     "2) CSP frame-ancestors 'none' kullanın\n"
                     "3) Frame-busting JavaScript ekleyin",
        references=["https://owasp.org/www-community/attacks/Clickjacking"],
        pci_dss="6.5.10", iso27001="A.14.1.2", nist="SC-18",
    ),

    # ── Nuclei Generic ──
    "nuclei": VulnInfo(
        cwe_id="CWE-16", cwe_name="Configuration",
        cvss_score=5.0, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        owasp_category="Security Misconfiguration", owasp_id="A05:2021",
        remediation="Nuclei template'ine göre spesifik remediation uygulayın.",
        references=["https://nuclei.projectdiscovery.io/"],
        pci_dss="6.5.10", iso27001="A.14.2.5", nist="CM-6",
    ),

    # ── Brute Force ──
    "brute_force": VulnInfo(
        cwe_id="CWE-307", cwe_name="Improper Restriction of Excessive Authentication Attempts",
        cvss_score=7.5, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        owasp_category="Identification and Authentication Failures", owasp_id="A07:2021",
        remediation="1) Account lockout policy uygulayın\n"
                     "2) Rate limiting ekleyin\n"
                     "3) CAPTCHA kullanın\n"
                     "4) Multi-factor authentication (MFA) zorunlu kılın\n"
                     "5) Progressive delay uygulayın",
        references=["https://owasp.org/www-community/attacks/Brute_force_attack"],
        pci_dss="8.1.6", iso27001="A.9.4.2", nist="AC-7",
    ),

    # ── Cache Poisoning ──
    "cache_poison": VulnInfo(
        cwe_id="CWE-349", cwe_name="Acceptance of Extraneous Untrusted Data With Trusted Data",
        cvss_score=6.5, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:L",
        owasp_category="Security Misconfiguration", owasp_id="A05:2021",
        remediation="1) Cache key'lerine Host header'ı dahil edin\n"
                     "2) X-Forwarded-Host gibi unkeyed header'ları ignore edin\n"
                     "3) Cache poisoning test'leri düzenli yapın",
        references=["https://portswigger.net/research/practical-web-cache-poisoning"],
        pci_dss="6.5.10", iso27001="A.14.1.2", nist="SC-7",
    ),

    # ── WebSocket ──
    "websocket": VulnInfo(
        cwe_id="CWE-1385", cwe_name="Missing Origin Validation in WebSockets",
        cvss_score=6.5, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
        owasp_category="Security Misconfiguration", owasp_id="A05:2021",
        remediation="1) Origin header doğrulayın\n"
                     "2) Authentication token kullanın\n"
                     "3) Rate limiting uygulayın\n"
                     "4) Input validation yapın",
        references=["https://portswigger.net/web-security/websockets"],
        pci_dss="6.5.10", iso27001="A.14.1.2", nist="SC-8",
    ),

    # ── Race Condition ──
    "race_condition": VulnInfo(
        cwe_id="CWE-362", cwe_name="Concurrent Execution Using Shared Resource with Improper Synchronization",
        cvss_score=5.9, cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N",
        owasp_category="Software and Data Integrity Failures", owasp_id="A08:2021",
        remediation="1) Atomic operations kullanın\n"
                     "2) Database locking uygulayın\n"
                     "3) Idempotency key kullanın\n"
                     "4) Mutex/Semaphore kullanın",
        references=["https://portswigger.net/research/smashing-the-state-machine"],
        pci_dss="6.5.6", iso27001="A.14.2.5", nist="SI-16",
    ),

    # ── Cloud Misconfiguration ──
    "cloud_misconfig": VulnInfo(
        cwe_id="CWE-16", cwe_name="Configuration",
        cvss_score=7.5, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        owasp_category="Security Misconfiguration", owasp_id="A05:2021",
        remediation="1) S3 bucket'ları private yapın\n"
                     "2) Public access block'ları aktif edin\n"
                     "3) Cloud security posture management (CSPM) kullanın\n"
                     "4) IAM policy'leri least-privilege tutun",
        references=["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/11-Test_Cloud_Infrastructure"],
        pci_dss="6.5.10", iso27001="A.14.1.2", nist="AC-6",
    ),

    # ── DNS Zone Transfer ──
    "dns": VulnInfo(
        cwe_id="CWE-200", cwe_name="Exposure of Sensitive Information",
        cvss_score=5.3, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        owasp_category="Security Misconfiguration", owasp_id="A05:2021",
        remediation="1) Zone transfer'ı kısıtlayın (sadece secondary DNS'ler)\n"
                     "2) DNSSEC uygulayın\n"
                     "3) DNS kayıtlarını audit edin",
        references=["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/02-Test_Application_Platform_Configuration"],
        pci_dss="6.5.10", iso27001="A.13.1.1", nist="SC-20",
    ),
}


def enrich_finding(category: str, severity_override: str = "") -> VulnInfo:
    """Get VulnInfo for a finding category. Returns fallback if not found."""
    info = VULN_DB.get(category.lower(), VulnInfo(
        cwe_id="CWE-0", cwe_name="Unknown",
        owasp_category="Unknown", owasp_id="N/A",
        remediation="Manuel güvenlik değerlendirmesi yapılmalı.",
    ))
    return info


def get_compliance_summary(findings: list[dict]) -> dict:
    """Generate compliance mapping summary for all findings (M10)."""
    pci_dss = {}
    iso27001 = {}
    nist = {}
    owasp = {}

    for f in findings:
        cat = f.get("category", "").lower()
        info = VULN_DB.get(cat)
        if not info:
            continue

        # PCI DSS
        if info.pci_dss:
            pci_dss.setdefault(info.pci_dss, []).append(f.get("title", cat))
        # ISO 27001
        if info.iso27001:
            iso27001.setdefault(info.iso27001, []).append(f.get("title", cat))
        # NIST
        if info.nist:
            nist.setdefault(info.nist, []).append(f.get("title", cat))
        # OWASP
        if info.owasp_id:
            owasp.setdefault(f"{info.owasp_id} - {info.owasp_category}", []).append(f.get("title", cat))

    return {
        "pci_dss": pci_dss,
        "iso27001": iso27001,
        "nist": nist,
        "owasp_top10": owasp,
    }
