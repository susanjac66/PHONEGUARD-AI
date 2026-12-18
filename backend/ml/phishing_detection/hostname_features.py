
import ipaddress
from urllib.parse import urlparse

import tldextract


# Prevent automatic network requests for the Public Suffix List.
extract_domain = tldextract.TLDExtract(
    suffix_list_urls=()
)

TRUSTED_BRANDS = [
    "google",
    "microsoft",
    "apple",
    "amazon",
    "facebook",
    "instagram",
    "paypal",
    "netflix",
    "whatsapp",
    "linkedin",
]


def extract_hostname_features(url):
    url = str(url).strip()

    if not url:
        raise ValueError("URL cannot be empty.")

    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower().strip(".")

    if not hostname:
        raise ValueError("Invalid hostname.")

    try:
        ipaddress.ip_address(hostname)
        hostname_is_ip = 1
    except ValueError:
        hostname_is_ip = 0

    domain_info = extract_domain(hostname)

    registered_domain = (
        f"{domain_info.domain}.{domain_info.suffix}"
        if domain_info.domain and domain_info.suffix
        else hostname
    )

    subdomain = domain_info.subdomain.lower()

    brand_keyword_present = int(
        any(brand in hostname for brand in TRUSTED_BRANDS)
    )

    brand_in_registered_domain = int(
        any(
            brand in domain_info.domain.lower()
            for brand in TRUSTED_BRANDS
        )
    )

    suspicious_subdomain = int(
        any(
            brand in subdomain
            for brand in TRUSTED_BRANDS
        )
    )

    return {
        "brand_keyword_present": brand_keyword_present,
        "brand_in_registered_domain": brand_in_registered_domain,
        "suspicious_subdomain": suspicious_subdomain,
        "hostname_is_ip": hostname_is_ip,
    }
