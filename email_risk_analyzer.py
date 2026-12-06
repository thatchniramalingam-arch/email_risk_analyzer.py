import re


def analyze_email(subject: str, body: str) -> tuple[str, int, list[str]]:
    """Scans an email's subject and body for phishing and social engineering indicators."""
    score = 0
    flags = []
    full_text = f"{subject}\n{body}".lower()

    # 1. Detect Urgent or Threatening Language
    urgent_patterns = [
        r"\burgent\b",
        r"\bimmediately\b",
        r"\baction required\b",
        r"\baccount suspended\b",
        r"\baccount will be closed\b",
        r"\bverify within 24 hours\b",
        r"\bunauthorized login\b",
        r"\bfinal warning\b",
    ]
    matched_urgent = [p.strip(r"\b") for p in urgent_patterns if re.search(p, full_text)]
    if matched_urgent:
        score += 2
        flags.append(f"Urgent/threatening tone detected: {', '.join(matched_urgent)}")

    # 2. Detect Requests for Sensitive Data
    sensitive_patterns = [
        r"\bpassword\b",
        r"\botp\b",
        r"\bone[- ]time password\b",
        r"\bcredit card\b",
        r"\bcvv\b",
        r"\bbank account\b",
        r"\bssn\b",
        r"\bpin\b",
        r"\bverify your identity\b",
    ]
    matched_sensitive = [p.strip(r"\b") for p in sensitive_patterns if re.search(p, full_text)]
    if matched_sensitive:
        score += 3
        flags.append(f"Requests sensitive information: {', '.join(matched_sensitive)}")

    # 3. Inspect Embedded URLs and Suspicious Link Patterns
    urls = re.findall(r"https?://[^\s<>\"']+", body, flags=re.IGNORECASE)
    if urls:
        for url in urls:
            url_lower = url.lower()
            # Check for raw IP address links (e.g., http://192.168.1.1/login)
            if re.search(r"https?://\d{1,3}(?:\.\d{1,3}){3}", url_lower):
                score += 3
                flags.append(f"Suspicious raw IP address link found: {url}")
            # Check for URL shorteners often used to hide destinations
            elif any(short in url_lower for short in ("bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy")):
                score += 2
                flags.append(f"Shortened URL hides true destination: {url}")
            # Check for unencrypted HTTP links
            elif url_lower.startswith("http://"):
                score += 2
                flags.append(f"Unencrypted HTTP link detected: {url}")
            # Check for lookalike login/verification paths
            elif any(word in url_lower for word in ("login", "verify", "secure", "update-account")):
                score += 1
                flags.append(f"Link points to credential/verification page: {url}")

    # 4. Detect Generic Greetings (common in mass phishing)
    if re.search(r"\b(dear customer|dear user|dear valued member|dear account holder)\b", full_text):
        score += 1
        flags.append("Generic greeting used instead of your actual name.")

    # Classify Overall Risk Level
    if score == 0:
        risk_level = "LOW RISK (Likely Safe)"
    elif score <= 3:
        risk_level = "MODERATE RISK (Proceed with Caution)"
    else:
        risk_level = "HIGH RISK (Potential Phishing / Unsafe)"

    return risk_level, score, flags


def main():
    print("--- Email Risk Analyzer ---")
    subject = input("Enter Email Subject: ").strip()

    print("Enter Email Body (type 'END' on a new line when finished):")
    lines = []
    while True:
        line = input()
        if line.strip().upper() == "END":
            break
        lines.append(line)

    body = "\n".join(lines).strip()

    if not subject and not body:
        print("Error: Email content cannot be empty.")
        return

    risk_level, score, flags = analyze_email(subject, body)

    print("\n" + "=" * 45)
    print(f"Risk Assessment : {risk_level}")
    print(f"Risk Score      : {score}")
    print("=" * 45)

    if flags:
        print("\nDetected Warning Signs:")
        for flag in flags:
            print(f"- {flag}")
    else:
        print("\nNo suspicious patterns, links, or sensitive prompts detected.")


if __name__ == "__main__":
    main()
