# 🛡️ SafeByte AI — File Signature Based Malware Detector

SafeByte is an AI-powered cybersecurity tool that detects **malware in files** and **phishing in URLs** using machine learning and Google's Gemini AI. It features a clean web interface where users can upload suspicious files or paste URLs to get instant threat analysis.

---

## ✨ Features

- 🔍 **File Malware Detection** — Upload a file and SafeByte analyzes it for malicious patterns using a trained ML model (XGBoost)
- 🌐 **URL Phishing Detection** — Paste any URL to check if it's a phishing attempt
- 🤖 **AI-Powered Explanations** — Uses Google Gemini AI to explain threats in plain English
- 📊 **Detailed Analysis** — Shows confidence scores and threat breakdown
- 🖥️ **Simple Web Interface** — Easy to use frontend built with HTML, CSS, and JavaScript

---

## 🛠️ Tech Stack

| Layer | Technology |
|---|---|
| Frontend | HTML, CSS, JavaScript |
| Backend | Python, Flask |
| ML Model | XGBoost, Scikit-learn |
| AI | Google Gemini API |
| File Analysis | pefile, pandas, numpy |

---

## 🚀 Getting Started

### Prerequisites
- Python 3.8 or higher
- A Google Gemini API key ([get one here](https://aistudio.google.com/))

### 1. Clone the Repository

```bash
git clone https://github.com/pranavapn08/Safebyte.git
cd Safebyte
```

### 2. Backend Setup

Navigate to the backend folder and install dependencies:

```bash
cd backend
pip install flask flask-cors pandas scikit-learn numpy joblib pefile xgboost duckduckgo-search python-dotenv google-genai
```

Create a `.env` file inside the `backend` folder:

```
GEMINI_API_KEY=your_gemini_api_key_here
```

Start the backend server:

```bash
python app.py
```

The server will run at `http://127.0.0.1:5000`

---

### 3. Frontend Setup

Open a **new terminal** and navigate to the frontend folder:

```bash
cd frontend
```

**Option A — Open directly (easiest):**
Simply open `index.html` in your browser.

**Option B — Run with local server (recommended):**

```bash
python -m http.server 8000
```

Then open your browser and go to `http://localhost:8000`

---

## 📂 Project Structure

```
Safebyte/
├── backend/
│   ├── app.py              # Flask server
│   ├── model/              # Trained ML model files
│   └── .env                # Your API key (do NOT upload this!)
├── frontend/
│   ├── index.html          # Main web page
│   ├── style.css           # Styling
│   └── script.js           # Frontend logic
└── README.md
```

---

## 🛠️ Troubleshooting

- **CORS Errors** — Make sure the backend is running before using the frontend
- **AI Error** — Check that your `.env` file has a valid `GEMINI_API_KEY` and restart the backend after any changes
- **Model not found** — Ensure the model files are present inside the `backend/model/` folder

---

## ⚠️ Security Note

Never upload your `.env` file or API keys to GitHub. Add `.env` to your `.gitignore` file to keep it safe.

---

## 👨‍💻 Author

Made by [pranavapn08](https://github.com/pranavapn08)
