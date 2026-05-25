import logging
import pandas as pd
import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.model_selection import train_test_split
from sklearn.linear_model import LogisticRegression
from sklearn.utils import shuffle
import os

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

def normalize_url(url):
    """Strip protocol and www so model learns domain/path patterns only."""
    url = str(url).lower().strip()
    for prefix in ['https://', 'http://', 'ftp://']:
        if url.startswith(prefix):
            url = url[len(prefix):]
            break
    if url.startswith('www.'):
        url = url[4:]
    return url

def train_url_model():
    logger.info("Loading massive datasets...")
    try:
        # Load massive phishing dataset (235k rows)
        df_phish = pd.read_csv("phishing_url_dataset.csv.csv", on_bad_lines="skip")
        # Ensure we only get the URL and Label columns, and standardize label to 1 if they aren't
        if 'label' in df_phish.columns and 'URL' in df_phish.columns:
             df_phish = df_phish[['URL', 'label']].rename(columns={'URL': 'url'})
        
        # Load massive legitimate dataset (1M rows)
        df_legit = pd.read_csv("top-1m.csv", header=None, names=["rank", "url"])
        df_legit["label"] = 0
        df_legit = df_legit.drop("rank", axis=1)
        
        # We will subsample to ensure balanced training with a massive amount of data
        # Let's target up to 200,000 samples per class to fit reasonably in memory
        target_samples = 200000
        
        # In phishing_url_dataset.csv.csv:
        # 1 = Safe (Legitimate)
        # 0 = Phishing
        # So we want to extract the rows where label == 0, and then relabel them to 1 (our backend convention is 1 = phishing)
        phish_samples = df_phish[df_phish['label'] == 0].copy()
        phish_samples = phish_samples.sample(n=min(target_samples, len(phish_samples)), random_state=42)
        phish_samples['label'] = 1  # Standardize for our model (1 = Phishing)
        
        legit_samples = df_legit.sample(n=len(phish_samples), random_state=42) # match the phishing size perfectly
        
        # Merge datasets
        df = pd.concat([phish_samples, legit_samples], ignore_index=True)
        
        # Clean data
        df = df.dropna()
        df = df.drop_duplicates()
        df = shuffle(df, random_state=42)
        
        logger.info(f"Label distribution after massive merge and balancing:\n{df['label'].value_counts()}")
        
        # CRITICAL: normalize all URLs to strip protocol/www so the model
        # learns domain-level patterns, not 'https://' as a phishing signal
        X = df["url"].apply(normalize_url)
        y = df["label"]
        
        logger.info("Vectorizing URLs using character-level TF-IDF (This may take a few minutes)...")
        # Reduced max features slightly for huge datasets to save RAM
        vectorizer = TfidfVectorizer(
            analyzer="char",
            ngram_range=(3, 5),
            max_features=25000 
        )
        X_vec = vectorizer.fit_transform(X)
        
        logger.info("Splitting data into train and test sets...")
        X_train, X_test, y_train, y_test = train_test_split(
            X_vec, y, test_size=0.2, random_state=42, stratify=y
        )
        
        logger.info("Training Logistic Regression model on massive dataset...")
        model = LogisticRegression(max_iter=3000, n_jobs=-1, random_state=42)
        model.fit(X_train, y_train)
        
        accuracy = model.score(X_test, y_test)
        logger.info(f"Model Accuracy on Massive Test Set: {accuracy:.4f}")
        
        logger.info("Saving models...")
        joblib.dump(model, "url_text_model.pkl")
        joblib.dump(vectorizer, "vectorizer.pkl")
        
        logger.info("Massive URL model and vectorizer saved successfully as pkl files.")
        
    except Exception as e:
        logger.error(f"Error during training massive URL model: {e}")
        raise

if __name__ == "__main__":
    train_url_model()
