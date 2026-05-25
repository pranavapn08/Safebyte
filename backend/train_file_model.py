import logging
import pandas as pd
import joblib
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, confusion_matrix, classification_report
from imblearn.over_sampling import SMOTE
import xgboost as xgb

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

def train_file_model():
    logger.info("Loading dataset 'pe_section_headers.csv'...")
    try:
        df = pd.read_csv("pe_section_headers.csv")
        logger.info("Dataset loaded successfully.")
        
        # Remove unwanted column (hash)
        if "hash" in df.columns:
            df = df.drop("hash", axis=1)
        
        # Separate features and label
        if "malware" not in df.columns:
            raise ValueError("Target column 'malware' not found in dataset")
            
        X = df.drop("malware", axis=1)
        y = df["malware"]
        
        logger.info(f"Target distribution before SMOTE:\n{y.value_counts()}")
        
        logger.info("Splitting data into train and test sets...")
        # Apply stratification to maintain the same class proportion in train and test splits
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=42, stratify=y
        )
        
        logger.info("Applying SMOTE to balance the training set...")
        smote = SMOTE(random_state=42)
        X_train_resampled, y_train_resampled = smote.fit_resample(X_train, y_train)
        
        logger.info(f"Target distribution after SMOTE (Train Set):\n{y_train_resampled.value_counts()}")
        
        logger.info("Training XGBoost Classifier model...")
        model = xgb.XGBClassifier(
            n_estimators=300, 
            learning_rate=0.1, 
            max_depth=6, 
            random_state=42,
            n_jobs=-1,
            eval_metric="logloss"
        )
        model.fit(X_train_resampled, y_train_resampled)
        
        logger.info("Model training completed.")
            
        # Test accuracy
        logger.info("Evaluating model on test dataset...")
        y_pred = model.predict(X_test)
        accuracy = accuracy_score(y_test, y_pred)
        
        logger.info(f"Accuracy: {accuracy:.4f}")
        logger.info(f"\nConfusion Matrix:\n{confusion_matrix(y_test, y_pred)}")
        logger.info(f"\nClassification Report:\n{classification_report(y_test, y_pred)}")
        
        logger.info("Saving model...")
        joblib.dump(model, "file_model.pkl")
        
        logger.info("Model saved successfully as file_model.pkl.")
        
    except Exception as e:
        logger.error(f"Error during training File model: {e}")
        raise

if __name__ == "__main__":
    train_file_model()