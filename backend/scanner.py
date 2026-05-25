def scan_url(url):

    reasons = []
    score = 0
    url_lower = url.lower()

    if "login" in url_lower:
        reasons.append("Contains keyword 'login'")
        score += 1

    if "bank" in url_lower:
        reasons.append("Contains keyword 'bank'")
        score += 1

    if "free" in url_lower:
        reasons.append("Contains keyword 'free'")
        score += 1

    if len(url) > 75:
        reasons.append("URL length is unusually long")
        score += 1

    if not url_lower.startswith("https"):
        reasons.append("URL does not use HTTPS")
        score += 1

    if score >= 2:
        risk = "High Risk ⚠️"
    else:
        risk = "Safe ✅"

    return {
        "url": url,
        "risk": risk,
        "score": score,
        "explanation": reasons
    }
