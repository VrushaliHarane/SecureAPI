"""
Example Script: Using Pre-Trained Models for API Vulnerability Detection

This script demonstrates how to load and use the pre-trained ML models
to detect vulnerabilities in REST API requests.
"""

import joblib
import numpy as np
import json
import sys
from pathlib import Path

# Add parent directory to path to import feature_extraction
sys.path.append(str(Path(__file__).parent))

try:
    from feature_extraction import APIFeatureExtractor
except ImportError:
    print("Error: feature_extraction.py not found. Make sure it's in the same directory.")
    sys.exit(1)


class VulnerabilityDetector:
    """
    Wrapper class for using pre-trained vulnerability detection models
    """
    
    def __init__(self, model_dir='models'):
        """
        Initialize detector with pre-trained models
        
        Args:
            model_dir: Directory containing model files
        """
        self.model_dir = Path(model_dir)
        self.extractor = APIFeatureExtractor()
        
        # Load models
        print("Loading pre-trained models...")
        self.rf_model = self._load_model('random_forest_20251112_014912.pkl')
        self.xgb_model = self._load_model('xgboost_20251112_014912.pkl')
        self.lr_model = self._load_model('logistic_regression_20251112_014912.pkl')
        self.scaler = self._load_model('scaler_20251112_014912.pkl')
        print("✓ Models loaded successfully!\n")
    
    def _load_model(self, filename):
        """Load a model file"""
        filepath = self.model_dir / filename
        if not filepath.exists():
            raise FileNotFoundError(f"Model file not found: {filepath}")
        return joblib.load(filepath)
    
    def predict(self, request, response, model='random_forest'):
        """
        Predict if an API request is vulnerable
        
        Args:
            request: Dict with keys: method, path, url, headers, body
            response: Dict with keys: status_code, response_time, body, headers
            model: Which model to use ('random_forest', 'xgboost', 'logistic_regression')
        
        Returns:
            Dict with prediction, confidence, and features
        """
        # Extract features
        features = self.extractor.extract_all_features(request, response)
        
        # Convert to array
        feature_array = np.array(list(features.values())).reshape(1, -1)
        
        # Scale features
        scaled_features = self.scaler.transform(feature_array)
        
        # Select model
        if model == 'random_forest':
            clf = self.rf_model
        elif model == 'xgboost':
            clf = self.xgb_model
        elif model == 'logistic_regression':
            clf = self.lr_model
        else:
            raise ValueError(f"Unknown model: {model}")
        
        # Predict
        prediction = clf.predict(scaled_features)[0]
        probability = clf.predict_proba(scaled_features)[0]
        
        return {
            'vulnerable': bool(prediction == 1),
            'confidence': float(max(probability)),
            'vulnerability_score': float(probability[1]),
            'safe_score': float(probability[0]),
            'model': model,
            'features': features
        }
    
    def predict_all_models(self, request, response):
        """
        Get predictions from all three models
        """
        results = {}
        for model_name in ['random_forest', 'xgboost', 'logistic_regression']:
            results[model_name] = self.predict(request, response, model_name)
        return results


def example_safe_request():
    """Example of a safe API request"""
    return {
        'request': {
            'method': 'GET',
            'path': '/api/v1/users/123',
            'url': 'https://api.example.com/api/v1/users/123',
            'headers': {
                'Content-Type': 'application/json',
                'Authorization': 'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...',
                'User-Agent': 'Mozilla/5.0'
            },
            'body': ''
        },
        'response': {
            'status_code': 200,
            'response_time': 0.15,
            'body': '{"id": 123, "name": "John Doe"}',
            'headers': {
                'Content-Type': 'application/json',
                'X-Content-Type-Options': 'nosniff',
                'X-Frame-Options': 'DENY',
                'Cache-Control': 'no-cache'
            }
        }
    }


def example_sql_injection_attack():
    """Example of SQL injection attack"""
    return {
        'request': {
            'method': 'GET',
            'path': '/api/users',
            'url': 'https://api.example.com/api/users?id=1 OR 1=1--',
            'headers': {
                'Content-Type': 'application/json',
                'User-Agent': 'sqlmap/1.0'
            },
            'body': ''
        },
        'response': {
            'status_code': 500,
            'response_time': 0.85,
            'body': 'SQL syntax error near "OR 1=1"',
            'headers': {
                'Content-Type': 'text/html'
            }
        }
    }


def print_result(result, description=""):
    """Pretty print detection result"""
    if description:
        print(f"\n{'='*70}")
        print(f"Test: {description}")
        print('='*70)
    
    status = "🚨 VULNERABLE" if result['vulnerable'] else "✅ SAFE"
    print(f"\nPrediction: {status}")
    print(f"Model: {result['model']}")
    print(f"Confidence: {result['confidence']:.1%}")
    print(f"Vulnerability Score: {result['vulnerability_score']:.1%}")


def main():
    """Main demonstration"""
    print("\n" + "="*70)
    print("ML-SecureAPI: Pre-Trained Model Demo")
    print("="*70)
    
    # Initialize detector
    detector = VulnerabilityDetector()
    
    # Test cases
    test_cases = [
        (example_safe_request(), "Normal Safe Request"),
        (example_sql_injection_attack(), "SQL Injection Attack"),
    ]
    
    # Run tests
    for data, description in test_cases:
        result = detector.predict(
            data['request'], 
            data['response'], 
            model='random_forest'
        )
        print_result(result, description)
    
    print("\n" + "="*70 + "\n")


if __name__ == "__main__":
    try:
        main()
    except FileNotFoundError as e:
        print(f"\n❌ Error: {e}")
        print("\nMake sure model files are in the 'models/' directory.")
