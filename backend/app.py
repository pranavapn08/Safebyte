import os
import io
import urllib.parse
from flask import Flask, request, jsonify
from flask_cors import CORS
import joblib
import numpy as np
import pandas as pd
import pefile
import xgboost as xgb
import hashlib

from google import genai
from duckduckgo_search import DDGS
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)
CORS(app)

# ================= AI & SEARCH SETUP =================
api_key = os.environ.get("GEMINI_API_KEY")
if api_key:
    api_key = api_key.strip().strip('"').strip("'")
    try:
        ai_client = genai.Client(api_key=api_key)
        print("Google Gemini API configured successfully!")
    except Exception as e:
        ai_client = None
        print(f"WARNING: Failed to initialize Gemini API client: {e}")
else:
    ai_client = None
    print("WARNING: GEMINI_API_KEY environment variable not set. AI explanations will be disabled.")

def analyze_with_ai(target, ml_prediction, ml_risk_score, traits, is_url=True):
    """
    Robust AI analysis logic with model fallback. 
    Handles both URL verification (brand spoofing) and File analysis (technical indicators).
    """
    if not ai_client:
        return ml_risk_score, ml_prediction, "AI analysis is currently disabled (API key missing)."

    # Quota-friendly models first
    models_to_try = [
        'gemini-2.0-flash-lite', 
        'gemini-flash-lite-latest', 
        'gemini-2.0-flash', 
        'gemini-2.5-flash'
    ]
    
    clean_prediction = ml_prediction.replace("⚠️", "").replace("🟡", "").replace("✅", "").strip()
    
    if is_url:
        prompt = f"""You are a cybersecurity expert. Analyze this URL: '{target}'.
The ML model gave it a risk score of {ml_risk_score}% and labeled it '{clean_prediction}'.
Indicators found: {', '.join(traits) if traits else 'None'}.

YOUR TASK: Verify this result. Look specifically for brand spoofing (e.g., 'amazon.co.something.shop').
1. If the URL is actually a malicious fake or phishing attempt, you MUST OVERRULE the ML.
2. If it is a fake, your response MUST start with: "This is not a safe URL. The safe URL is [official URL]." Then explain why.
3. If the URL is genuinely safe, briefly confirm why.

Reply with ONLY your explanation text."""
    else:
        prompt = f"""You are a cybersecurity expert. Analyze this file: '{target}'.
ML Result: {clean_prediction} (Risk Score: {ml_risk_score}%).
Technical findings: {', '.join(traits) if traits else 'Generic scan'}.

YOUR TASK: Explain concisely what these findings mean to a user.
1. If the risk is high, explain the danger clearly.
2. Provide a 2-3 sentence summary only.

Reply with ONLY your explanation text."""

    for model in models_to_try:
        try:
            response = ai_client.models.generate_content(model=model, contents=prompt).text.strip()
            
            final_score = ml_risk_score
            final_prediction = ml_prediction
            
            if is_url and "This is not a safe URL" in response:
                final_score = max(final_score, 99.0)
                final_prediction = "Phishing ⚠️"
                
            return final_score, final_prediction, response
            
        except Exception as e:
            err_str = str(e)
            if any(q in err_str or q in err_str.lower() for q in ['429', 'RESOURCE_EXHAUSTED', 'quota']):
                print(f"[{model}] Quota exceeded, trying next...")
                continue
            print(f"Gemini AI Error ({model}): {e}")
            break
            
    return ml_risk_score, ml_prediction, f"The ML model classified this as '{clean_prediction}' (Score: {ml_risk_score}%). AI detail is temporarily unavailable due to API rate limits."


def find_legitimate_url(suspicious_url):
    try:
        parsed = urllib.parse.urlparse(suspicious_url if "://" in suspicious_url else "http://" + suspicious_url)
        domain = parsed.netloc
        if not domain:
            domain = suspicious_url
            
        # Find the most recognizable brand name in the domain
        # e.g. 'www.amazon.co.jp.infotoop.shop' -> 'amazon'
        parts = domain.replace("www.", "").split(".")
        brand_guess = parts[0] if parts else domain
        
        results = DDGS().text(f"{brand_guess} official website", max_results=1)
        
        if results and len(results) > 0:
            suggested_url = results[0]['href']
            if suggested_url.lower() not in suspicious_url.lower():
                return suggested_url
        return None
    except Exception as e:
        print(f"DuckDuckGo Search Error: {e}")
        return None


print("Loading models...")

try:
    text_model = joblib.load("url_text_model.pkl")
    vectorizer = joblib.load("vectorizer.pkl")
    file_model = joblib.load("file_model.pkl")
    print("All models loaded successfully!")
except Exception as e:
    print(f"Error loading models: {e}")

# ================= URL PREDICTION =================

@app.route("/predict-url", methods=["POST"])
def predict_url():
    try:
        data = request.get_json()
        url = data.get("url")

        if not url:
            return jsonify({"error": "No URL provided"}), 400

        url = url.lower()
        
        # Normalize URL to match training format (strip protocol/www)
        normalized_url = url
        for prefix in ['https://', 'http://', 'ftp://']:
            if normalized_url.startswith(prefix):
                normalized_url = normalized_url[len(prefix):]
                break
        if normalized_url.startswith('www.'):
            normalized_url = normalized_url[4:]
        
        url_vec = vectorizer.transform([normalized_url])

        phishing_prob = text_model.predict_proba(url_vec)[0][1]
        ml_risk_score = round(phishing_prob * 100, 2)

        if ml_risk_score > 85:
            ml_level = "Phishing ⚠️"
        elif ml_risk_score > 70:
            ml_level = "Suspicious 🟡"
        else:
            ml_level = "Safe ✅"

        feature_names = vectorizer.get_feature_names_out()
        coefficients = text_model.coef_[0]
        url_array = url_vec.toarray()[0]

        important_features = []
        for i in range(len(url_array)):
            if url_array[i] > 0:
                weight = coefficients[i] * url_array[i]
                if weight > 0:
                    important_features.append((feature_names[i], weight))

        important_features = sorted(important_features, key=lambda x: x[1], reverse=True)
        top_patterns = [f"'{word}' (impact score: +{weight:.2f})" for word, weight in important_features[:5]]

        # ===== HEURISTIC RISK SCORE BOOSTING =====
        heuristic_bonus = 0
        parsed = urllib.parse.urlparse(url if "://" in url else "http://" + url)
        domain = parsed.netloc or url

        # 0. ALLOWLIST: hard-cap well-known trusted TLDs with short, clean domains
        trusted_domains = [
            'google.com', 'youtube.com', 'facebook.com', 'twitter.com', 'x.com',
            'instagram.com', 'linkedin.com', 'apple.com', 'microsoft.com', 'amazon.com',
            'netflix.com', 'github.com', 'reddit.com', 'wikipedia.org', 'stackoverflow.com',
            'whatsapp.com', 'paypal.com', 'ebay.com', 'adobe.com', 'dropbox.com', 'zoom.us',
        ]
        clean_domain = domain.replace('www.', '')
        if any(clean_domain == td or clean_domain.endswith('.' + td) for td in trusted_domains):
            # This is a known-safe major domain, override ML entirely
            ml_risk_score = max(ml_risk_score * 0.05, 1.0)
            ml_level = "Safe ✅"
        else:
            # 1. Suspicious TLDs (these are near-universally abused for phishing)
            suspicious_tlds = ['.ru', '.tk', '.gq', '.ml', '.cf', '.ga', '.xyz', '.shop', '.top', '.click', '.icu', '.buzz', '.info', '.biz', '.link']
            if any(domain.endswith(tld) for tld in suspicious_tlds):
                heuristic_bonus += 30

            # 2. Excessive subdomains (e.g. amazon.co.jp.infotoop.shop)
            parts = domain.replace("www.", "").split(".")
            if len(parts) > 3:
                heuristic_bonus += 25

            # 3. Brand impersonation — a trusted brand name in domain but real TLD is different
            major_brands = ['amazon', 'paypal', 'google', 'apple', 'netflix', 'microsoft', 'facebook', 'instagram', 'bank', 'ebay', 'steam']
            for brand in major_brands:
                if brand in clean_domain and not (clean_domain == brand + '.com' or clean_domain.startswith(brand + '.')):
                    heuristic_bonus += 35
                    break

            # 4. IP address as hostname
            import re
            if re.match(r'^\d{1,3}(\.\d{1,3}){3}$', domain.split(':')[0]):
                heuristic_bonus += 40

            # 5. Suspicious keywords in path (only small bonus)
            path = (parsed.path or '').lower()
            for kw in ['verify', 'update', 'confirm', 'banking', 'signin', 'wallet', 'secure-login', 'account-update']:
                if kw in path:
                    heuristic_bonus += 5

            # Combine: 60% ML model weight + heuristic boost
            combined_score = (ml_risk_score * 0.6) + heuristic_bonus
            ml_risk_score = round(min(combined_score, 99.0), 2)

            # Reclassify after boost
            if ml_risk_score > 70:
                ml_level = "Phishing ⚠️"
            elif ml_risk_score > 40:
                ml_level = "Suspicious 🟡"
            else:
                ml_level = "Safe ✅"


        # ===== GENERATE AI EXPLANATION & SUGGESTED URL =====
        final_risk_score, final_level, ai_explanation = analyze_with_ai(url, ml_level, ml_risk_score, top_patterns, is_url=True)
        
        suggested_url = None
        if final_risk_score > 60:
            suggested_url = find_legitimate_url(url)

        return jsonify({
            "risk_score": final_risk_score,
            "prediction": final_level,
            "confidence": final_risk_score,
            "important_words": top_patterns,
            "ai_explanation": ai_explanation,
            "suggested_url": suggested_url
        })

    except Exception as e:
        return jsonify({"error": str(e)}), 500


def scan_generic_file(file_bytes, filename):
    """
    Fallback heuristical static scanner for generic (non-PE) files.
    Calculates entropy, checks extensions, and scans raw strings.
    """
    reasons = []
    score = 0
    
    filename_lower = filename.lower()
    
    # 1. Suspicious extensions / double extensions
    suspicious_exts = [".bat", ".vbs", ".ps1", ".cmd", ".sh", ".js"]
    if any(filename_lower.endswith(ext) for ext in suspicious_exts):
        reasons.append(f"Suspicious file extension found in '{filename}'")
        score += 30
    
    if filename_lower.count(".") > 1:
        reasons.append("File has multiple extensions (possible spoofing)")
        score += 20
        
    # 2. Entropy check (High entropy = likely packed/encrypted/obfuscated payload)
    if not file_bytes:
        entropy = 0
    else:
        # Calculate Shannon entropy
        byte_counts = np.bincount(np.frombuffer(file_bytes, dtype=np.uint8), minlength=256)
        probs = byte_counts[byte_counts > 0] / len(file_bytes)
        entropy = -np.sum(probs * np.log2(probs))
        
        if entropy > 7.5:
            reasons.append(f"Very high file entropy ({entropy:.2f}) - Could be encrypted or compressed payload")
            score += 40
        elif entropy > 7.0:
            reasons.append(f"High file entropy ({entropy:.2f})")
            score += 20
            
    # 3. Keyword scanning
    # Convert some bytes to string (ignore errors) to look for plaintext scripts
    # Look at first 100KB to avoid massive memory usage on large files
    try:
        head_text = file_bytes[:100000].decode('ascii', errors='ignore').lower()
        
        keywords = {
            "powershell": 25,
            "cmd.exe": 25,
            "eval(": 20,
            "wscript.shell": 30,
            "javascript:": 15,
            "autoopen": 20, # Word Macro
            "wscript.network": 30
        }
        
        for kw, weight in keywords.items():
            if kw in head_text:
                reasons.append(f"Contains suspicious keyword/script: '{kw}'")
                score += weight
    except Exception:
        pass
        
    risk_score = min(score, 100)
    
    if risk_score > 70:
        level = "Malware ⚠️"
    elif risk_score > 30:
        level = "Suspicious 🟡"
    else:
        level = "Safe ✅"
        
    return risk_score, level, reasons

def extract_pe_features(file_bytes):
    """ Extract features from PE file bytes using pefile to match model expectations """
    pe = pefile.PE(data=file_bytes)
    
    # We will compute the average values across sections
    sections = pe.sections
    if not sections:
        raise ValueError("No sections found in PE file")
        
    size_of_data_sum = sum([section.SizeOfRawData for section in sections])
    virtual_address_sum = sum([section.VirtualAddress for section in sections])
    entropy_sum = sum([section.get_entropy() for section in sections])
    virtual_size_sum = sum([section.Misc_VirtualSize for section in sections])
    
    num_sections = len(sections)
    
    return {
        "size_of_data": size_of_data_sum / num_sections,
        "virtual_address": virtual_address_sum / num_sections,
        "entropy": entropy_sum / num_sections,
        "virtual_size": virtual_size_sum / num_sections
    }

@app.route("/predict-file", methods=["POST"])
def predict_file():
    try:
        if 'file' not in request.files:
            return jsonify({"error": "No file uploaded"}), 400
            
        file = request.files['file']
        if file.filename == '':
            return jsonify({"error": "No file selected"}), 400
            
        file_bytes = file.read()
        file_sha256 = hashlib.sha256(file_bytes).hexdigest()
        
        # Calculate global entropy
        byte_counts = np.bincount(np.frombuffer(file_bytes, dtype=np.uint8), minlength=256)
        probs = byte_counts[byte_counts > 0] / len(file_bytes)
        global_entropy = -np.sum(probs * np.log2(probs))

        try:
            # 1. Try treating as Windows PE (Exe/DLL)
            features = extract_pe_features(file_bytes)
            # ...
            
            # Predict using XGBoost
            df_features = pd.DataFrame([features])
            prediction = file_model.predict(df_features)[0]
            malware_prob = file_model.predict_proba(df_features)[0][1]
            
            risk_score = round(malware_prob * 100, 2)
            
            if risk_score > 85:
                level = "Malware ⚠️"
            elif risk_score > 60:
                level = "Suspicious 🟡"
            else:
                level = "Safe ✅"

            # XAI: Extract SHAP feature contributions natively from XGBoost
            contribs = file_model.get_booster().predict(xgb.DMatrix(df_features), pred_contribs=True)[0]
            feature_impacts = list(zip(df_features.columns, contribs[:-1]))
            # Sort by absolute impact to find the most influential features
            feature_impacts.sort(key=lambda x: abs(x[1]), reverse=True)
            
            top_factors = []
            for feat, impact in feature_impacts[:3]:
                direction = "increased risk" if impact > 0 else "decreased risk"
                weight = round(float(abs(impact)), 2)
                top_factors.append(f"{feat.replace('_', ' ').title()} (impact: {weight}, {direction})")

            # Feed explicit factors to the AI explanation generator
            final_risk, final_level, ai_explanation = analyze_with_ai(file.filename, level, risk_score, top_factors, is_url=False)

            return jsonify({
                "risk_score": final_risk,
                "prediction": final_level,
                "confidence": final_risk,
                "file_size": len(file_bytes),
                "file_hash": file_sha256,
                "entropy": round(global_entropy, 2),
                "features_extracted": features,
                "scan_type": "pe_ml_model",
                "technical_traits": top_factors,
                "ai_explanation": ai_explanation
            })
            
        except pefile.PEFormatError:
            # 2. Not a PE file (e.g. PDF, TXT, DOCX)! Use generic heuristical scanner
            risk_score, level, reasons = scan_generic_file(file_bytes, file.filename)
            
            final_risk, final_level, ai_explanation = analyze_with_ai(file.filename, level, risk_score, reasons, is_url=False)
            
            return jsonify({
                "risk_score": final_risk,
                "prediction": final_level,
                "confidence": final_risk,
                "file_size": len(file_bytes),
                "file_hash": file_sha256,
                "entropy": round(global_entropy, 2),
                "scan_type": "generic_heuristics",
                "reasons": reasons,
                "ai_explanation": ai_explanation
            })
            
        except Exception as pe_err:
            return jsonify({"error": f"Failed to extract features: {pe_err}"}), 400
        
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/")
def home():
    return "SafeByte AI Backend Running 🚀"


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
