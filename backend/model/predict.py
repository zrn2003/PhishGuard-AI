import os
import re
import socket
import ipaddress
from datetime import datetime
from urllib.parse import urlparse, parse_qs

import joblib
import numpy as np
import pandas as pd
import requests
import tldextract
import torch
import torch.nn as nn
import whois
from bs4 import BeautifulSoup

# Define paths relative to this file
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(BASE_DIR, 'phishing_model.pt')
SCALER_PATH = os.path.join(BASE_DIR, 'scaler.pkl')
FEATURE_COLUMNS_PATH = os.path.join(BASE_DIR, 'feature_columns.pkl')
SAFE_BROWSING_API_KEY = os.getenv("SAFE_BROWSING_API_KEY")

# Load scaler and feature names
scaler = joblib.load(SCALER_PATH)
feature_names = joblib.load(FEATURE_COLUMNS_PATH)


class PhishingNet(nn.Module):
    """Architecture matching train.py (fc4 outputs 2 class logits)."""
    def __init__(self, input_dim):
        super(PhishingNet, self).__init__()
        self.fc1 = nn.Linear(input_dim, 128)
        self.fc2 = nn.Linear(128, 64)
        self.fc3 = nn.Linear(64, 32)
        self.fc4 = nn.Linear(32, 2)
        self.dropout = nn.Dropout(0.4)
        self.relu = nn.ReLU()
        self.batch_norm1 = nn.BatchNorm1d(128)
        self.batch_norm2 = nn.BatchNorm1d(64)
        self.batch_norm3 = nn.BatchNorm1d(32)

    def forward(self, x):
        x = self.relu(self.batch_norm1(self.fc1(x)))
        x = self.dropout(x)
        x = self.relu(self.batch_norm2(self.fc2(x)))
        x = self.dropout(x)
        x = self.relu(self.batch_norm3(self.fc3(x)))
        x = self.dropout(x)
        x = self.fc4(x)
        return x


def is_safe_url(url: str) -> bool:
    """SSRF protection: Ensure URL scheme is http/https and resolved IP is public."""
    try:
        parsed = urlparse(url)
        if parsed.scheme not in ('http', 'https'):
            return False
        hostname = parsed.hostname
        if not hostname:
            return False
        ip_str = socket.gethostbyname(hostname)
        ip = ipaddress.ip_address(ip_str)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return False
        return True
    except Exception:
        return False


def get_domain_age_and_reg(domain):
    """Retrieve domain age and registration duration using python-whois safely."""
    try:
        w = whois.whois(domain)
        if not w or w.creation_date is None:
            return -1, -1

        creation_date = w.creation_date
        if isinstance(creation_date, list):
            creation_date = creation_date[0]

        expiration_date = getattr(w, 'expiration_date', None)
        if isinstance(expiration_date, list):
            expiration_date = expiration_date[0]

        age = -1
        if isinstance(creation_date, datetime):
            age = (datetime.now() - creation_date).days

        reg_len = -1
        if isinstance(expiration_date, datetime) and isinstance(creation_date, datetime):
            reg_len = (expiration_date - creation_date).days
        elif isinstance(expiration_date, datetime):
            reg_len = (expiration_date - datetime.now()).days

        return age, reg_len
    except Exception:
        return -1, -1


def get_ssl_certificate(url):
    """Check SSL certificate validity with SSRF protection."""
    if not is_safe_url(url):
        return -1
    try:
        resp = requests.get(url, verify=True, timeout=3)
        return 1 if resp.status_code < 400 else 0
    except requests.exceptions.SSLError:
        return -1
    except Exception:
        return 0


def check_dns_record(domain):
    """Check if domain resolves to a valid DNS record."""
    try:
        socket.gethostbyname(domain)
        return 1
    except Exception:
        return -1


def extract_features(url: str):
    """
    Extract the 30 UCI features expected by the trained PhishingNet model.
    UCI encoding:
      1: Legitimate indicator
      0: Suspicious indicator
     -1: Phishing indicator
    """
    try:
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url

        parsed = urlparse(url)
        extracted = tldextract.extract(url)
        registered_domain = extracted.registered_domain or parsed.netloc
        domain = registered_domain

        # 1. UsingIP: Phishing if IP address used instead of domain name
        has_ip = 1 if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", parsed.netloc.split(':')[0]) else 0
        using_ip = -1 if has_ip else 1

        # 2. LongURL: <54 -> 1 (Legitimate), 54-75 -> 0 (Suspicious), >75 -> -1 (Phishing)
        url_len = len(url)
        if url_len < 54:
            long_url = 1
        elif 54 <= url_len <= 75:
            long_url = 0
        else:
            long_url = -1

        # 3. ShortURL: URL shortening services
        shorteners = ['bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly', 'is.gd', 'buff.ly', 'adf.ly']
        short_url = -1 if any(s in parsed.netloc for s in shorteners) else 1

        # 4. Symbol@: Phishing if '@' in URL
        symbol_at = -1 if '@' in url else 1

        # 5. Redirecting//: Phishing if '//' appears in the path
        redirecting = -1 if '//' in parsed.path else 1

        # 6. PrefixSuffix-: Phishing if '-' in domain name
        prefix_suffix = -1 if '-' in extracted.domain else 1

        # 7. SubDomains: <=1 -> 1, 2 -> 0, >2 -> -1
        subdomain_parts = [p for p in extracted.subdomain.split('.') if p]
        num_subdomains = len(subdomain_parts)
        if num_subdomains <= 1:
            subdomains = 1
        elif num_subdomains == 2:
            subdomains = 0
        else:
            subdomains = -1

        # 8. HTTPS: Scheme and SSL validity
        has_https = parsed.scheme == 'https'
        ssl_val = get_ssl_certificate(url) if has_https else -1
        if has_https and ssl_val == 1:
            https_feature = 1
        elif has_https and ssl_val == 0:
            https_feature = 0
        else:
            https_feature = -1

        # 9. DomainRegLen & 24. AgeofDomain
        domain_age_days, reg_len_days = get_domain_age_and_reg(domain)
        domain_reg_len = 1 if reg_len_days > 365 else -1
        age_of_domain = 1 if domain_age_days >= 180 else -1

        # 10. Favicon: Default to 0 (neutral) if uninspected
        favicon = 0

        # 11. NonStdPort: Phishing if non-standard port
        non_std_port = -1 if parsed.port and parsed.port not in (80, 443, 8080) else 1

        # 12. HTTPSDomainURL: Phishing if 'https' token in domain name
        https_domain_url = -1 if 'https' in extracted.domain.lower() else 1

        # 13-23. Content features: default to 0 (neutral) unless inspected
        request_url = 0
        anchor_url = 0
        links_in_scripts = 0
        server_form_handler = 0
        info_email = -1 if 'mailto:' in url else 1
        abnormal_url = -1 if (has_ip or (domain and domain not in url)) else 1
        website_forwarding = 0
        status_bar_cust = 0
        disable_right_click = 0
        using_popup_window = 0
        iframe_redirection = 0

        # If suspicious patterns detected in URL, adjust heuristics
        if has_ip or '-' in extracted.domain or len(subdomain_parts) > 1:
            anchor_url = -1
            request_url = -1
            server_form_handler = -1

        # Optional page fetch with SSRF check
        if is_safe_url(url):
            try:
                resp = requests.get(url, timeout=3)
                if resp.status_code == 200:
                    soup = BeautifulSoup(resp.text, 'html.parser')
                    if 'mailto:' in resp.text.lower():
                        info_email = -1
                    if soup.find_all('iframe'):
                        iframe_redirection = -1
                    if 'event.button==2' in resp.text or 'event.button == 2' in resp.text:
                        disable_right_click = -1
                    forms = soup.find_all('form')
                    for f in forms:
                        action = f.get('action', '').strip()
                        if action in ('', 'about:blank'):
                            server_form_handler = -1
                            break
            except Exception:
                pass

        # 25. DNSRecording
        dns_recording = check_dns_record(parsed.netloc.split(':')[0])

        # 26-30. External Authority / Reputation (default to 0 neutral)
        website_traffic = 0
        page_rank = 0
        google_index = 0
        links_pointing = 0
        stats_report = 0

        # Map to UCI feature names
        uci_features = {
            'UsingIP': using_ip,
            'LongURL': long_url,
            'ShortURL': short_url,
            'Symbol@': symbol_at,
            'Redirecting//': redirecting,
            'PrefixSuffix-': prefix_suffix,
            'SubDomains': subdomains,
            'HTTPS': https_feature,
            'DomainRegLen': domain_reg_len,
            'Favicon': favicon,
            'NonStdPort': non_std_port,
            'HTTPSDomainURL': https_domain_url,
            'RequestURL': request_url,
            'AnchorURL': anchor_url,
            'LinksInScriptTags': links_in_scripts,
            'ServerFormHandler': server_form_handler,
            'InfoEmail': info_email,
            'AbnormalURL': abnormal_url,
            'WebsiteForwarding': website_forwarding,
            'StatusBarCust': status_bar_cust,
            'DisableRightClick': disable_right_click,
            'UsingPopupWindow': using_popup_window,
            'IframeRedirection': iframe_redirection,
            'AgeofDomain': age_of_domain,
            'DNSRecording': dns_recording,
            'WebsiteTraffic': website_traffic,
            'PageRank': page_rank,
            'GoogleIndex': google_index,
            'LinksPointingToPage': links_pointing,
            'StatsReport': stats_report,
        }

        # Friendly metadata for UI/explanations
        readable_meta = {
            'UrlLength': url_len,
            'HasIpAddress': has_ip,
            'HasHttps': 1 if has_https else 0,
            'SSLValid': ssl_val,
            'DomainAge': domain_age_days,
            'BrandInSubdomain': 1 if any(b in extracted.subdomain.lower() for b in ['paypal', 'ebay', 'google', 'amazon', 'apple', 'microsoft']) else 0,
            'SuspiciousKeyword': 1 if any(k in url.lower() for k in ['secure', 'login', 'verify', 'account', 'banking', 'update']) else 0
        }

        return uci_features, readable_meta

    except Exception:
        return None, None


def predict_url(url: str):
    """Inference endpoint: evaluates URL with PhishingNet and generates risk indicators."""
    uci_features, readable_meta = extract_features(url)
    if uci_features is None:
        return {
            "url": url,
            "classification": "error",
            "error": "Error extracting features from URL",
            "security_score": 100,
            "explanations": ["Error analyzing URL."],
            "risk_level": "High"
        }

    # Prepare input tensor aligned with trained feature columns
    features_df = pd.DataFrame([uci_features])[feature_names]
    features_scaled = scaler.transform(features_df).astype(np.float32)
    features_tensor = torch.tensor(features_scaled)

    # Load model and run inference
    model = PhishingNet(len(feature_names))
    model.load_state_dict(torch.load(MODEL_PATH, weights_only=True))
    model.eval()

    with torch.no_grad():
        logits = model(features_tensor)
        probs = torch.softmax(logits, dim=1)
        phishing_prob = probs[0, 1].item()  # Class 1 is Phishing
        is_phishing = bool(phishing_prob > 0.5)

    # Construct explainable heuristic indicators
    explanations = []
    base_score = 0

    if readable_meta.get('HasIpAddress'):
        explanations.append("URL uses an IP address directly, which is a common phishing indicator.")
        base_score += 25
    if not readable_meta.get('HasHttps') or readable_meta.get('SSLValid') == -1:
        explanations.append("Lacks a valid SSL/TLS certificate (HTTPS).")
        base_score += 20
    if 0 <= readable_meta.get('DomainAge', -1) < 90:
        explanations.append(f"Domain is very newly registered ({readable_meta['DomainAge']} days old).")
        base_score += 20
    if readable_meta.get('BrandInSubdomain'):
        explanations.append("Contains a recognized brand name in a subdomain, a frequent impersonation tactic.")
        base_score += 25
    if readable_meta.get('SuspiciousKeyword'):
        explanations.append("URL contains sensitive authentication keywords (e.g. login, verify, account).")
        base_score += 15

    if is_phishing:
        explanations.append(f"Deep neural network detected phishing patterns (Model Confidence: {phishing_prob * 100:.1f}%).")
        security_score = min(100, int(max(base_score, phishing_prob * 100)))
    else:
        if not explanations:
            explanations.append("No common phishing patterns or deceptive domain structures detected.")
        security_score = min(100, int(base_score * 0.4 + phishing_prob * 30))

    if security_score >= 70 or (is_phishing and phishing_prob > 0.75):
        risk_level = "High"
    elif security_score >= 40 or is_phishing:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    return {
        "url": url,
        "classification": "Phishing" if is_phishing else "Legitimate",
        "is_phishing": is_phishing,
        "confidence": phishing_prob if is_phishing else 1.0 - phishing_prob,
        "security_score": security_score,
        "explanations": explanations,
        "features": {**uci_features, **readable_meta},
        "risk_level": risk_level
    }