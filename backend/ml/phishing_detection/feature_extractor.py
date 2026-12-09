
import re
import ipaddress
from urllib.parse import urlparse


SUSPICIOUS_WORDS = [
    "login",
    "verify",
    "account",
    "update",
    "secure",
    "signin",
    "banking",
    "password",
    "confirm",
    "wallet"
]


def extract_features(url):

    url = str(url).strip()

    if not url:
        raise ValueError("URL cannot be empty")

    # Add a scheme if one is missing
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url

    parsed = urlparse(url)

    hostname = parsed.hostname or ""
    path = parsed.path or ""
    query = parsed.query or ""

    # Check whether hostname is an IP address
    try:
        ipaddress.ip_address(hostname)
        has_ip = 1
    except ValueError:
        has_ip = 0

    features = {

        "url_length": len(url),

        "hostname_length": len(hostname),

        "path_length": len(path),

        "query_length": len(query),

        "dot_count": url.count("."),

        "hyphen_count": url.count("-"),

        "at_count": url.count("@"),

        "question_count": url.count("?"),

        "equal_count": url.count("="),

        "ampersand_count": url.count("&"),

        "underscore_count": url.count("_"),

        "percent_count": url.count("%"),

        "digit_count": sum(c.isdigit() for c in url),

        "subdomain_count": max(
            0, len(hostname.split(".")) - 2
        ),

        "https_used": int(parsed.scheme.lower() == "https"),

        "ip_address_used": has_ip,

        "suspicious_word_count": sum(
            word in url.lower()
            for word in SUSPICIOUS_WORDS
        )
    }

    return features
