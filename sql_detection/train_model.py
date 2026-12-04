import os
import pickle
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.compose import ColumnTransformer
from django.conf import settings
from .models import SQLInjectionLog
import logging

logging.basicConfig(level=logging.INFO)

def prepare_training_data():
    """Prepare training data from SQLInjectionLog entries"""
    try:
        # Get both suspicious and non-suspicious queries
        suspicious_logs = SQLInjectionLog.objects.filter(is_suspicious=True)
        non_suspicious_logs = SQLInjectionLog.objects.filter(is_suspicious=False)
        
        # Balance the dataset
        non_suspicious_logs = non_suspicious_logs[:len(suspicious_logs)]
        
        # Combine and prepare data
        all_logs = list(suspicious_logs) + list(non_suspicious_logs)
        
        # Extract features
        X = [log.query for log in all_logs]
        y = [1 if log.is_suspicious else 0 for log in all_logs]
        
        return X, y
    except Exception as e:
        logging.error(f"Error preparing training data: {str(e)}")
        raise

def train_model():
    """Train a machine learning model for SQL injection detection"""
    try:
        # Prepare data
        X, y = prepare_training_data()
        
        # Split data
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=42, stratify=y
        )
        
        # Create pipeline
        pipeline = Pipeline([
            ('tfidf', TfidfVectorizer(
                ngram_range=(1, 3),
                max_features=5000,
                analyzer='char_wb',  # Character-level n-grams
                lowercase=True
            )),
            ('scaler', StandardScaler(with_mean=False)),
            ('classifier', RandomForestClassifier(
                n_estimators=100,
                max_depth=10,
                random_state=42,
                class_weight='balanced'
            ))
        ])
        
        # Train model
        pipeline.fit(X_train, y_train)
        
        # Evaluate model
        y_pred = pipeline.predict(X_test)
        report = classification_report(y_test, y_pred)
        logging.info("\nModel Evaluation:\n" + report)
        
        # Save model components separately
        model_dir = os.path.join(settings.BASE_DIR, 'sql_detection', 'models')
        os.makedirs(model_dir, exist_ok=True)
        
        # Save vectorizer
        vectorizer_path = os.path.join(model_dir, 'vectorizer.pkl')
        with open(vectorizer_path, 'wb') as f:
            pickle.dump(pipeline.named_steps['tfidf'], f)
        
        # Save model
        model_path = os.path.join(model_dir, 'model.pkl')
        with open(model_path, 'wb') as f:
            pickle.dump(pipeline.named_steps['classifier'], f)
        
        logging.info(f"Model components saved to {model_dir}")
        return pipeline
    except Exception as e:
        logging.error(f"Error training model: {str(e)}")
        raise

if __name__ == '__main__':
    try:
        train_model()
        logging.info("Model training completed successfully")
    except Exception as e:
        logging.error(f"Failed to train model: {str(e)}")
