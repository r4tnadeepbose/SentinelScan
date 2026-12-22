"""Security standard mappings for ScanForge findings.

These are lightweight heuristics/mappings to enrich findings with common
references (OWASP Top 10, CWE, MITRE ATT&CK, ASVS, WSTG, MASVS).
They do NOT replace scanner-native metadata.
"""

from __future__ import annotations

# OWASP Top 10:2025 (latest)
OWASP_TOP10_2025 = {
    "A01": "A01:2025 - Broken Access Control",
    "A02": "A02:2025 - Security Misconfiguration",
    "A03": "A03:2025 - Software Supply Chain Failures",
    "A04": "A04:2025 - Cryptographic Failures",
    "A05": "A05:2025 - Injection",
    "A06": "A06:2025 - Insecure Design",
    "A07": "A07:2025 - Authentication Failures",
    "A08": "A08:2025 - Software or Data Integrity Failures",
    "A09": "A09:2025 - Security Logging & Alerting Failures",
    "A10": "A10:2025 - Mishandling of Exceptional Conditions",
}

# Back-compat alias (older code/imports)
OWASP_TOP10_2021 = OWASP_TOP10_2025

# Common CWE -> OWASP Top 10:2025 (heuristic, based on 2025 category CWE lists + common cases)
CWE_TO_OWASP = {
    # A01:2025 Broken Access Control (includes SSRF)
    "CWE-22": "A01", "CWE-23": "A01", "CWE-35": "A01", "CWE-36": "A01", "CWE-59": "A01", "CWE-61": "A01",
    "CWE-65": "A01", "CWE-200": "A01", "CWE-201": "A01", "CWE-219": "A01", "CWE-264": "A01", "CWE-275": "A01",
    "CWE-276": "A01", "CWE-281": "A01", "CWE-282": "A01", "CWE-283": "A01", "CWE-284": "A01", "CWE-285": "A01",
    "CWE-352": "A01", "CWE-359": "A01", "CWE-377": "A01", "CWE-379": "A01", "CWE-402": "A01", "CWE-424": "A01",
    "CWE-425": "A01", "CWE-441": "A01", "CWE-497": "A01", "CWE-538": "A01", "CWE-540": "A01", "CWE-548": "A01",
    "CWE-552": "A01", "CWE-566": "A01", "CWE-601": "A01", "CWE-615": "A01", "CWE-639": "A01", "CWE-651": "A01",
    "CWE-668": "A01", "CWE-706": "A01", "CWE-732": "A01", "CWE-749": "A01", "CWE-862": "A01", "CWE-863": "A01",
    "CWE-913": "A01", "CWE-918": "A01", "CWE-922": "A01", "CWE-1275": "A01",

    # A02:2025 Security Misconfiguration
    "CWE-2": "A02", "CWE-5": "A02", "CWE-11": "A02", "CWE-13": "A02", "CWE-15": "A02", "CWE-16": "A02",
    "CWE-260": "A02", "CWE-315": "A02", "CWE-489": "A02", "CWE-520": "A02", "CWE-526": "A02", "CWE-537": "A02",
    "CWE-541": "A02", "CWE-547": "A02", "CWE-611": "A02", "CWE-614": "A02", "CWE-776": "A02", "CWE-942": "A02",
    "CWE-1004": "A02", "CWE-1032": "A02", "CWE-1174": "A02",

    # A03:2025 Software Supply Chain Failures
    "CWE-447": "A03", "CWE-1035": "A03", "CWE-1104": "A03", "CWE-1329": "A03", "CWE-1357": "A03", "CWE-1395": "A03",

    # A04:2025 Cryptographic Failures
    "CWE-261": "A04", "CWE-296": "A04", "CWE-310": "A04", "CWE-319": "A04", "CWE-320": "A04", "CWE-321": "A04",
    "CWE-322": "A04", "CWE-323": "A04", "CWE-324": "A04", "CWE-325": "A04", "CWE-326": "A04", "CWE-327": "A04",
    "CWE-328": "A04", "CWE-329": "A04", "CWE-330": "A04", "CWE-331": "A04", "CWE-332": "A04", "CWE-334": "A04",
    "CWE-335": "A04", "CWE-336": "A04", "CWE-337": "A04", "CWE-338": "A04", "CWE-340": "A04", "CWE-342": "A04",
    "CWE-347": "A04", "CWE-523": "A04", "CWE-720": "A04", "CWE-757": "A04", "CWE-759": "A04", "CWE-760": "A04",
    "CWE-780": "A04", "CWE-916": "A04", "CWE-1240": "A04", "CWE-1241": "A04",

    # A05:2025 Injection
    "CWE-20": "A05", "CWE-74": "A05", "CWE-75": "A05", "CWE-76": "A05", "CWE-77": "A05", "CWE-78": "A05",
    "CWE-79": "A05", "CWE-80": "A05", "CWE-83": "A05", "CWE-86": "A05", "CWE-87": "A05", "CWE-88": "A05",
    "CWE-89": "A05", "CWE-90": "A05", "CWE-91": "A05", "CWE-93": "A05", "CWE-94": "A05", "CWE-95": "A05",
    "CWE-96": "A05", "CWE-97": "A05", "CWE-98": "A05", "CWE-99": "A05", "CWE-100": "A05", "CWE-103": "A05",
    "CWE-104": "A05", "CWE-112": "A05", "CWE-113": "A05", "CWE-114": "A05", "CWE-115": "A05", "CWE-116": "A05",
    "CWE-129": "A05", "CWE-138": "A05", "CWE-159": "A05", "CWE-184": "A05", "CWE-470": "A05", "CWE-471": "A05",
    "CWE-493": "A05", "CWE-500": "A05", "CWE-564": "A05", "CWE-610": "A05", "CWE-643": "A05", "CWE-644": "A05",
    "CWE-652": "A05", "CWE-917": "A05", "CWE-943": "A05", "CWE-1336": "A05",

    # A06:2025 Insecure Design
    "CWE-73": "A06", "CWE-183": "A06", "CWE-256": "A06", "CWE-257": "A06", "CWE-266": "A06", "CWE-269": "A06",
    "CWE-286": "A06", "CWE-311": "A06", "CWE-312": "A06", "CWE-313": "A06", "CWE-316": "A06", "CWE-362": "A06",
    "CWE-382": "A06", "CWE-419": "A06", "CWE-430": "A06", "CWE-434": "A06", "CWE-436": "A06", "CWE-444": "A06",
    "CWE-451": "A06", "CWE-454": "A06", "CWE-472": "A06", "CWE-501": "A06", "CWE-522": "A06", "CWE-525": "A06",
    "CWE-539": "A06", "CWE-579": "A06", "CWE-598": "A06", "CWE-602": "A06", "CWE-628": "A06", "CWE-642": "A06",
    "CWE-646": "A06", "CWE-650": "A06", "CWE-653": "A06", "CWE-656": "A06", "CWE-657": "A06", "CWE-676": "A06",
    "CWE-693": "A06", "CWE-799": "A06", "CWE-807": "A06", "CWE-840": "A06", "CWE-841": "A06", "CWE-927": "A06",
    "CWE-1021": "A06", "CWE-1022": "A06", "CWE-1125": "A06", "CWE-1173": "A06",

    # A07:2025 Authentication Failures
    "CWE-255": "A07", "CWE-258": "A07", "CWE-259": "A07", "CWE-287": "A07", "CWE-288": "A07", "CWE-289": "A07",
    "CWE-290": "A07", "CWE-291": "A07", "CWE-293": "A07", "CWE-294": "A07", "CWE-295": "A07", "CWE-297": "A07",
    "CWE-298": "A07", "CWE-299": "A07", "CWE-300": "A07", "CWE-302": "A07", "CWE-303": "A07", "CWE-304": "A07",
    "CWE-305": "A07", "CWE-306": "A07", "CWE-307": "A07", "CWE-308": "A07", "CWE-309": "A07", "CWE-346": "A07",
    "CWE-350": "A07", "CWE-384": "A07", "CWE-521": "A07", "CWE-613": "A07", "CWE-620": "A07", "CWE-640": "A07",
    "CWE-798": "A07", "CWE-940": "A07", "CWE-941": "A07", "CWE-1216": "A07", "CWE-1390": "A07", "CWE-1391": "A07",
    "CWE-1392": "A07", "CWE-1393": "A07",

    # A08:2025 Software or Data Integrity Failures
    "CWE-345": "A08", "CWE-353": "A08", "CWE-426": "A08", "CWE-427": "A08", "CWE-494": "A08", "CWE-502": "A08",
    "CWE-506": "A08", "CWE-509": "A08", "CWE-565": "A08", "CWE-784": "A08", "CWE-829": "A08", "CWE-830": "A08",
    "CWE-915": "A08", "CWE-926": "A08",

    # A09:2025 Security Logging & Alerting Failures
    "CWE-117": "A09", "CWE-221": "A09", "CWE-223": "A09", "CWE-532": "A09", "CWE-778": "A09",

    # A10:2025 Mishandling of Exceptional Conditions
    "CWE-209": "A10", "CWE-215": "A10", "CWE-234": "A10", "CWE-235": "A10", "CWE-248": "A10", "CWE-252": "A10",
    "CWE-274": "A10", "CWE-280": "A10", "CWE-369": "A10", "CWE-390": "A10", "CWE-391": "A10", "CWE-394": "A10",
    "CWE-396": "A10", "CWE-397": "A10", "CWE-460": "A10", "CWE-476": "A10", "CWE-478": "A10", "CWE-484": "A10",
    "CWE-550": "A10", "CWE-636": "A10", "CWE-703": "A10", "CWE-754": "A10", "CWE-755": "A10", "CWE-756": "A10",
}

# Keyword heuristics when CWE is missing (OWASP Top 10:2025)
KEYWORD_OWASP = [
    (["sql injection", "sqli", "xss", "cross-site scripting", "command injection", "os command", "ssti", "template injection", "xxe", "ldap injection", "xpath injection", "code injection", "eval("], "A05"),
    (["ssrf", "server-side request forgery", "server side request forgery"], "A01"),
    (["deserial", "pickle", "unsafe yaml", "yaml.load", "object injection"], "A08"),
    (["hardcoded", "secret", "password", "api key", "token", "private key", "credential", "weak crypto", "md5", "sha1", "weak cipher", "cleartext", "plaintext", "encrypt the underlying", "encryption at rest", "unencrypted", "rds database instances encrypt", "tls", "ssl"], "A04"),
    (["access control", "idor", "bola", "broken access", "authorization bypass", "privilege escalation", "permission", "public read", "publicly accessible", "publicly_accessible", "public access block", "iam policy", "iam policies", "wildcard principal"], "A01"),
    (["brute force", "lockout", "authentication bypass", "session fixation", "session hijack", "jwt", "password policy", "default credential", "default password", "mfa", "weak password"], "A07"),
    (["debug", "misconfig", "default config", "open port", "security group", "publicly exposed", "0.0.0.0/0", "directory listing", "verbose error", "root container", "privileged container", "allowprivilegeescalation", "running as root"], "A02"),
    (["outdated", "vulnerable dependency", "vulnerable component", "cve-", "supply chain", "end of life", "unmaintained"], "A03"),
    (["logging", "monitoring", "audit log", "log injection", "without logging", "alerting"], "A09"),
    (["insecure design", "threat model", "business logic"], "A06"),
    (["exception handling", "stack trace", "null pointer", "unhandled exception", "fail open", "error message containing sensitive"], "A10"),
    # softer fallbacks
    (["sql", "injection"], "A05"),
    (["encrypt", "certificate", "crypto"], "A04"),
    (["auth", "login", "session"], "A07"),
    (["iam", "policy", "permission", "privilege", "public"], "A01"),
]

# MITRE ATT&CK (high-level heuristic mapping by category/keyword)
KEYWORD_MITRE = [
    (["secret", "token", "password", "credential", "api key"], ["T1552 - Unsecured Credentials", "T1078 - Valid Accounts"]),
    (["sql injection", "command injection", "xss", "injection", "eval"], ["T1190 - Exploit Public-Facing Application", "T1059 - Command and Scripting Interpreter"]),
    (["deserial", "pickle", "unsafe yaml"], ["T1059 - Command and Scripting Interpreter"]),
    (["ssrf"], ["T1190 - Exploit Public-Facing Application", "T1090 - Proxy"]),
    (["public", "acl", "iam", "privilege", "access control"], ["T1078 - Valid Accounts", "T1068 - Exploitation for Privilege Escalation"]),
    (["misconfig", "security group", "open ssh", "0.0.0.0/0"], ["T1046 - Network Service Discovery", "T1133 - External Remote Services"]),
    (["crypto", "md5", "weak cipher"], ["T1600 - Weaken Encryption"]),
    (["vulnerable", "cve-", "outdated"], ["T1195 - Supply Chain Compromise", "T1190 - Exploit Public-Facing Application"]),
]

# OWASP ASVS 5.0.0 (May 2025): ~350 requirements, 17 chapters, levels L1/L2/L3.
ASVS_VERSION = "5.0.0"
ASVS5_CHAPTERS = {
    1: "V1 Encoding and Sanitization", 2: "V2 Validation and Business Logic", 3: "V3 Web Frontend Security",
    4: "V4 API and Web Service", 5: "V5 File Handling", 6: "V6 Authentication", 7: "V7 Session Management",
    8: "V8 Authorization", 9: "V9 Self-contained Tokens", 10: "V10 OAuth and OIDC", 11: "V11 Cryptography",
    12: "V12 Secure Communication", 13: "V13 Configuration", 14: "V14 Data Protection",
    15: "V15 Secure Coding and Architecture", 16: "V16 Security Logging and Error Handling", 17: "V17 WebRTC",
}

# Generic OWASP Top 10:2025 -> ASVS 5.0 chapter fallback.
ASVS_REFS = {
    "A01": "ASVS v5.0.0 V8 Authorization / V1.3.6 SSRF / V2.3 Business Logic Security",
    "A02": "ASVS v5.0.0 V13 Configuration / V3 Web Frontend Security",
    "A03": "ASVS v5.0.0 V15.1-V15.2 Security Architecture and Dependencies (SBOM/remediation timeframes)",
    "A04": "ASVS v5.0.0 V11 Cryptography / V12 Secure Communication / V14 Data Protection",
    "A05": "ASVS v5.0.0 V1 Encoding and Sanitization / V2.2 Input Validation",
    "A06": "ASVS v5.0.0 V15 Secure Coding and Architecture / V2 Validation and Business Logic",
    "A07": "ASVS v5.0.0 V6 Authentication / V7 Session Management",
    "A08": "ASVS v5.0.0 V1.5 Safe Deserialization / V15 Secure Coding and Architecture",
    "A09": "ASVS v5.0.0 V16 Security Logging and Error Handling",
    "A10": "ASVS v5.0.0 V16.5 Error Handling / V2.2 Input Validation / V10.4.2 Fail Closed",
}

# Specific keyword -> ASVS 5.0 requirement (id, level, chapter). Ordered: most specific first.
# (keywords, requirement_id_without_version, level, chapter_no)
ASVS5_SPECIFIC_REFS = [
    (["algorithm none", "alg=none", "alg none", "'none' algorithm"], "9.1.2", "L1", 9),
    (["zip slip", "symlink"], "5.3.3", "L3", 5),
    (["ldap injection"], "1.2.6", "L2", 1),
    (["xpath injection"], "1.2.7", "L2", 1),
    (["sql injection", "sqli", "raw query", "sql string", "parameterized quer", "database injection", "nosql injection"], "1.2.4", "L1", 1),
    (["command injection", "os command", "shell=true", "shell = true", "subprocess"], "1.2.5", "L1", 1),
    (["server-side request forgery", "ssrf"], "1.3.6", "L2", 1),
    (["template injection"], "1.3.7", "L2", 1),
    (["eval(", "dynamic code execution", "code injection", "spel"], "1.3.2", "L1", 1),
    (["xxe", "xml external entit", "external entit", "dtd"], "1.5.1", "L1", 1),
    (["deserial", "pickle", "unsafe yaml", "yaml.load", "unmarshal"], "1.5.2", "L2", 1),
    (["cross-site scripting", "xss", "output encoding", "html encoding", "javascript injection"], "1.2.1", "L1", 1),
    (["csv injection", "formula injection"], "1.2.10", "L3", 1),
    (["redos", "regex denial", "exponential backtracking", "catastrophic backtracking"], "1.3.12", "L3", 1),
    (["mass assignment"], "15.3.3", "L2", 15),
    (["prototype pollution"], "15.3.6", "L2", 15),
    (["type juggling", "type confusion"], "15.3.5", "L2", 15),
    (["http parameter pollution"], "15.3.7", "L2", 15),
    (["csrf", "cross-site request forgery", "cross site request forgery"], "3.5.1", "L1", 3),
    (["access-control-allow-origin", "cors misconfig", "cors"], "3.4.2", "L1", 3),
    (["strict-transport-security", "hsts"], "3.4.1", "L1", 3),
    (["content-security-policy", "content security policy", "csp header"], "3.4.3", "L2", 3),
    (["x-content-type-options", "nosniff", "mime sniff"], "3.4.4", "L2", 3),
    (["httponly", "samesite", "__host-", "__secure-", "cookie"], "3.3.1", "L1", 3),
    (["graphql", "introspection quer"], "4.3.2", "L2", 4),
    (["websocket", "wss"], "4.4.1", "L1", 4),
    (["content-type header", "content-type mismatch"], "4.1.1", "L1", 4),
    (["http request smuggling", "request smuggling", "response splitting", "header injection"], "4.2.1", "L2", 4),
    (["file upload", "upload of malicious", "unrestricted file"], "5.2.2", "L1", 5),
    (["path traversal", "directory traversal", "local file inclusion", "lfi", "remote file inclusion", "rfi"], "5.3.2", "L1", 5),
    (["hardcoded secret", "hardcoded password", "hardcoded credential", "api key", "api_key", "private key", "secret_key", "client_secret", "secret in source", "credential in code"], "13.3.1", "L2", 13),
    (["secret management", "secrets in source code", "secrets in build artifact"], "13.3.1", "L2", 13),
    (["debug mode", "debug=true", "debug enabled"], "13.4.2", "L2", 13),
    ([".git", "source control metadata", "directory listing", "trace method"], "13.4.1", "L1", 13),
    (["default credential", "default password", "default user", "admin/admin", "root/root"], "6.3.2", "L1", 6),
    (["password length", "password policy", "minimum password", "weak password"], "6.2.1", "L1", 6),
    (["credential stuffing", "brute force", "account lockout", "lockout"], "6.3.1", "L1", 6),
    (["multi-factor", "mfa", "two-factor", "2fa"], "6.3.3", "L2", 6),
    (["session fixation", "session hijack", "session token", "session management"], "7.2.4", "L1", 7),
    (["idor", "bola", "broken object level", "insecure direct object"], "8.2.2", "L1", 8),
    (["function-level access", "authorization bypass", "broken access control", "access control"], "8.2.1", "L1", 8),
    (["jwt signature", "token signature", "self-contained token", "saml assertion"], "9.1.1", "L1", 9),
    (["oauth redirect", "redirect uri"], "10.4.1", "L1", 10),
    (["ecb", "pkcs#1", "pkcs1", "weak padding"], "11.3.1", "L1", 11),
    (["md5", "sha1", "sha-1"], "11.4.1", "L1", 11),
    (["password hashing", "password storage", "bcrypt", "argon2", "pbkdf", "kdf"], "11.4.2", "L2", 11),
    (["weak crypto", "weak encryption", "insecure cipher", "des cipher", "rc4"], "11.3.2", "L1", 11),
    (["tls 1.0", "tls 1.1", "sslv", "ssl ", "weak tls", "cipher suite"], "12.1.1", "L1", 12),
    (["sensitive data in url", "sensitive data in query", "api key in url", "token in url", "session token in url", "cache sensitive"], "14.2.1", "L1", 14),
    (["browser storage", "localstorage", "sessionstorage", "indexeddb"], "14.3.3", "L2", 14),
    (["sbom", "outdated component", "vulnerable component", "dependency vulnerability", "cve-"], "15.2.1", "L1", 15),
    (["stack trace", "error handling", "verbose error", "information leakage in error"], "16.5.1", "L2", 16),
    (["security logging", "audit log", "login attempt", "authentication logging", "failed authorization"], "16.3.1", "L2", 16),
    (["input validation", "positive validation", "allowlist validation"], "2.2.1", "L1", 2),
    (["business logic", "race condition", "toctou"], "2.3.1", "L1", 2),
    (["privileged container", "running as root", "runasuser", "allowprivilegeescalation"], "15.2.5", "L3", 15),
]

# OWASP WSTG v4.2 test IDs.
WSTG_VERSION = "4.2"
WSTG_REFS = {
    "A01": "WSTG v4.2 ATHZ-02 Bypassing Authorization Schema / INPV-19 SSRF",
    "A02": "WSTG v4.2 CONF-06 HTTP Methods incl. Method Overriding / CONF-07 HSTS / INFO-03 Metafiles",
    "A03": "WSTG v4.2 INFO-08 Fingerprint Web Application Framework / Dependency & Patch Management",
    "A04": "WSTG v4.2 CRYP-01 Weak TLS / CRYP-04 Weak Encryption",
    "A05": "WSTG v4.2 INPV Input Validation (INPV-11.1 LFI, INPV-08 SSI, INPV-13 Format String)",
    "A06": "WSTG v4.2 BUSL Business Logic (BUSL-04 Process Timing, BUSL-09 Malicious File Upload)",
    "A07": "WSTG v4.2 ATHN-03 Weak Lockout / ATHN-01 Credentials over Encrypted Channel / SESS-03 Fixation / SESS-09 Hijacking",
    "A08": "WSTG v4.2 BUSL-09 Malicious File Upload / INPV Deserialization & Integrity checks",
    "A09": "WSTG v4.2 ERRH-01 Improper Error Handling (stack traces merged in v4.2)",
    "A10": "WSTG v4.2 ERRH-01 Improper Error Handling / APIT-01 API Testing",
}

WSTG42_EXTRA = {
    "graphql": "WSTG v4.2 APIT-01 GraphQL API Testing (new in v4.2)",
    "dom clobbering": "WSTG v4.2 CLNT-01 DOM XSS (sources/sinks)",
    "dom-based xss": "WSTG v4.2 CLNT-01 DOM XSS",
    "information leakage": "WSTG v4.2 INFO-05 Review Webpage Content for Information Leakage",
}

MASVS_REFS = {
    "A01": "MASVS v2 (MASVS-AUTH / MASVS-PLATFORM / MASVS-NETWORK)",
    "A02": "MASVS v2 (MASVS-PLATFORM / MASVS-NETWORK / MASVS-STORAGE)",
    "A03": "MASVS v2 (MASVS-CODE: dependency hygiene / SBOM)",
    "A04": "MASVS v2 (MASVS-CRYPTO / MASVS-NETWORK)",
    "A05": "MASVS v2 (MASVS-CODE / MASVS-PLATFORM)",
    "A06": "MASVS v2 (MASVS-RESILIENCE / MASVS-ARCH)",
    "A07": "MASVS v2 (MASVS-AUTH / MASVS-STORAGE)",
    "A08": "MASVS v2 (MASVS-CODE / MASVS-RESILIENCE)",
    "A09": "MASVS v2 (MASVS-PRIVACY / logging best practices)",
    "A10": "MASVS v2 (MASVS-CODE / MASVS-RESILIENCE)",
}


def _extract_cwe_ids(text: str) -> list[str]:
    import re
    if not text:
        return []
    return [f"CWE-{m}" for m in re.findall(r"CWE[-_ ]?(\d+)", text, flags=re.IGNORECASE)]


def enrich_finding_dict(f: dict) -> dict:
    """Add OWASP/MITRE/ASVS/WSTG/MASVS references to a finding dict in-place."""
    cwe = str(f.get("cwe") or "")
    cwes = _extract_cwe_ids(cwe) + _extract_cwe_ids(str(f.get("rule_id") or "")) + _extract_cwe_ids(str(f.get("title") or ""))
    seen = set(); cwes2 = []
    for c in cwes:
        if c not in seen:
            seen.add(c); cwes2.append(c)
    cwes = cwes2

    owasp_id = ""
    for c in cwes:
        if c in CWE_TO_OWASP:
            owasp_id = CWE_TO_OWASP[c]
            break

    hay = " ".join([
        str(f.get("title") or ""), str(f.get("message") or ""), str(f.get("rule_id") or ""),
        str(f.get("tool") or ""), str(f.get("category") or ""), cwe,
    ]).lower()

    if not owasp_id:
        for keywords, aid in KEYWORD_OWASP:
            if any(k in hay for k in keywords):
                owasp_id = aid
                break

    if not owasp_id and str(f.get("category") or "").lower() == "secrets":
        owasp_id = "A07"  # Authentication Failures (credential exposure)

    mitre = []
    for keywords, techniques in KEYWORD_MITRE:
        if any(k in hay for k in keywords):
            for t in techniques:
                if t not in mitre:
                    mitre.append(t)
    if not mitre and str(f.get("category") or "").lower() == "secrets":
        mitre = ["T1552 - Unsecured Credentials", "T1078 - Valid Accounts"]

    asvs_id = ""
    asvs_level = ""
    asvs_chapter = ""
    for keywords, req_id, level, ch_no in ASVS5_SPECIFIC_REFS:
        if any(k in hay for k in keywords):
            asvs_id = f"v{ASVS_VERSION}-{req_id}"
            asvs_level = level
            asvs_chapter = ASVS5_CHAPTERS.get(ch_no, "")
            break

    wstg = WSTG_REFS.get(owasp_id, "") if owasp_id else ""
    for kw, ref in WSTG42_EXTRA.items():
        if kw in hay:
            wstg = ref
            break
    if not wstg and asvs_chapter:
        _ch_fallback = {
            "V1": "WSTG v4.2 INPV Input Validation Testing",
            "V3": "WSTG v4.2 CONF Configuration Testing / CLNT Client-Side Testing",
            "V4": "WSTG v4.2 APIT-01 GraphQL API Testing / INPV-19 SSRF",
            "V9": "WSTG v4.2 SESS Session Management Testing",
            "V12": "WSTG v4.2 CRYP-01 Weak Transport Layer Security",
            "V13": "WSTG v4.2 CONF-06 HTTP Methods / INFO-05 Information Leakage",
        }
        wstg = _ch_fallback.get(asvs_chapter.split()[0], "")

    f["cwe_ids"] = cwes
    f["owasp_top10"] = OWASP_TOP10_2025.get(owasp_id, "") if owasp_id else ""
    f["owasp_id"] = owasp_id or ""
    f["mitre_attack"] = mitre
    f["asvs_version"] = ASVS_VERSION if (asvs_id or owasp_id) else ""
    f["asvs_id"] = asvs_id
    f["asvs_level"] = asvs_level
    f["asvs_chapter"] = asvs_chapter
    if asvs_id:
        f["asvs"] = f"ASVS {asvs_id} ({asvs_level}) - {asvs_chapter}"
    elif owasp_id:
        f["asvs"] = ASVS_REFS.get(owasp_id, "")
        import re as _re
        m = _re.search(r"\bV(\d+)\b", f["asvs"])
        if m:
            f["asvs_chapter"] = ASVS5_CHAPTERS.get(int(m.group(1)), "")
    else:
        f["asvs"] = ""
    f["wstg"] = wstg
    f["wstg_version"] = WSTG_VERSION if wstg else ""
    f["masvs"] = MASVS_REFS.get(owasp_id, "") if owasp_id else ""
    return f

