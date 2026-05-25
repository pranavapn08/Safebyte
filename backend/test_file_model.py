import joblib
import pandas as pd
import logging

logging.basicConfig(level=logging.INFO, format='%(levelname)s: %(message)s')
logger = logging.getLogger(__name__)

# Load model
try:
    model = joblib.load("file_model.pkl")
    logger.info("Model loaded successfully.")
except Exception as e:
    logger.error(f"Failed to load model: {e}")
    exit(1)

# Create sample with proper column names
sample_data = pd.DataFrame([{
    "size_of_data": 443392,
    "virtual_address": 4096,
    "entropy": 6.52,
    "virtual_size": 442984
}])

# Predict
try:
    prediction = model.predict(sample_data)
    if prediction[0] == 1:
        logger.warning("MALWARE FILE DETECTED")
    else:
        logger.info("SAFE FILE")
except Exception as e:
    logger.error(f"Prediction failed: {e}")