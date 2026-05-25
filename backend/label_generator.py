import pandas as pd

# load dataset
df = pd.read_csv("phishing_url_dataset.csv.csv")

# suspicious keywords
suspicious_words = ["login", "bank", "free", "win", "password", "verify", "secure"]

def generate_label(url):
    url = str(url).lower()
    for word in suspicious_words:
        if word in url:
            return "phishing"
    return "legitimate"

# add label column
df["label"] = df["url"].apply(generate_label)

# save new dataset
df = pd.read_csv("phishing_url_dataset.csv.csv")

print("✅ Labeled dataset created successfully!")
