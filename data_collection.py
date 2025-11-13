"""
Data Collection Script
Collects API traffic data and generates synthetic vulnerable/safe requests for training
"""

import json
import random
import time
import requests
from typing import List, Dict, Any
from pathlib import Path
from datetime import datetime
import pandas as pd
from feature_extraction import APIFeatureExtractor
from config import RAW_DATA_DIR, PROCESSED_DATA_DIR, VULNERABILITY_TYPES


class APIDataCollector:
    """Collect and generate API traffic data"""
    
    def __init__(self):
        self.feature_extractor = APIFeatureExtractor()
        self.collected_data = []
        
    def generate_synthetic_data(self, num_samples: int = 1000) -> List[Dict]:
        """
        Generate synthetic API requests for training
        Mix of vulnerable and safe requests
        """
        print(f"Generating {num_samples} synthetic API samples...")
        
        synthetic_data = []
        
        # Generate safe requests (60%)
        num_safe = int(num_samples * 0.6)
        for _ in range(num_safe):
            synthetic_data.append(self._generate_safe_request())
        
        # Generate vulnerable requests (40%)
        vulnerability_types = [
            'injection',
            'broken_authentication',
            'excessive_data_exposure',
            'security_misconfiguration',
            'broken_function_level_authorization'
        ]
        
        num_vulnerable = num_samples - num_safe
        for _ in range(num_vulnerable):
            vuln_type = random.choice(vulnerability_types)
            synthetic_data.append(self._generate_vulnerable_request(vuln_type))
        
        # Shuffle data
        random.shuffle(synthetic_data)
        
        print(f"Generated {len(synthetic_data)} samples")
        return synthetic_data
    
    def _generate_safe_request(self) -> Dict:
        """Generate a safe API request"""
        methods = ['GET', 'POST', 'PUT', 'DELETE']
        resources = ['users', 'products', 'orders', 'customers', 'items']
        
        resource = random.choice(resources)
        method = random.choice(methods)
        
        # Build safe path
        path = f'/api/v1/{resource}'
        if random.random() > 0.5:
            path += f'/{random.randint(1, 1000)}'
        
        request = {
            'method': method,
            'path': path,
            'url': f'https://api.example.com{path}',
            'headers': {
                'Content-Type': 'application/json',
                'Authorization': 'Bearer valid_token_12345',
                'User-Agent': 'Mozilla/5.0'
            },
            'body': json.dumps({
                'name': 'John Doe',
                'email': 'john@example.com',
                'age': random.randint(18, 80)
            }) if method in ['POST', 'PUT', 'PATCH'] else ''
        }
        
        response = {
            'status_code': 200 if method == 'GET' else (201 if method == 'POST' else 200),
            'response_time': random.uniform(0.05, 0.3),
            'body': json.dumps({
                'id': random.randint(1, 10000),
                'status': 'success',
                'data': {'message': 'Operation successful'}
            }),
            'headers': {
                'Content-Type': 'application/json',
                'Cache-Control': 'no-cache'
            }
        }
        
        return {
            'request': request,
            'response': response,
            'label': 'safe',
            'vulnerability_type': 'none'
        }
    
    def _generate_vulnerable_request(self, vuln_type: str) -> Dict:
        """Generate a vulnerable API request"""
        
        if vuln_type == 'injection':
            return self._generate_sql_injection_request()
        elif vuln_type == 'broken_authentication':
            return self._generate_broken_auth_request()
        elif vuln_type == 'excessive_data_exposure':
            return self._generate_data_exposure_request()
        elif vuln_type == 'security_misconfiguration':
            return self._generate_misconfiguration_request()
        elif vuln_type == 'broken_function_level_authorization':
            return self._generate_broken_authorization_request()
        else:
            return self._generate_safe_request()
    
    def _generate_sql_injection_request(self) -> Dict:
        """Generate SQL injection attempt"""
        sql_payloads = [
            "' OR '1'='1",
            "admin'--",
            "' UNION SELECT NULL--",
            "1; DROP TABLE users--",
            "' OR 1=1--"
        ]
        
        payload = random.choice(sql_payloads)
        
        request = {
            'method': 'GET',
            'path': f'/api/v1/users?id={payload}',
            'url': f'https://api.example.com/api/v1/users?id={payload}',
            'headers': {
                'Content-Type': 'application/json',
                'User-Agent': 'sqlmap/1.0'
            },
            'body': ''
        }
        
        response = {
            'status_code': 500,
            'response_time': random.uniform(0.5, 2.0),
            'body': json.dumps({
                'error': 'SQL syntax error',
                'message': 'You have an error in your SQL syntax near OR 1=1',
                'traceback': 'File "db.py", line 42, in execute_query'
            }),
            'headers': {
                'Content-Type': 'application/json'
            }
        }
        
        return {
            'request': request,
            'response': response,
            'label': 'vulnerable',
            'vulnerability_type': 'injection'
        }
    
    def _generate_broken_auth_request(self) -> Dict:
        """Generate broken authentication attempt"""
        request = {
            'method': 'GET',
            'path': '/api/v1/admin/users',
            'url': 'https://api.example.com/api/v1/admin/users',
            'headers': {
                'Content-Type': 'application/json',
                # Missing or invalid authentication
            },
            'body': ''
        }
        
        response = {
            'status_code': 200,  # Should be 401 but misconfigured
            'response_time': random.uniform(0.1, 0.5),
            'body': json.dumps({
                'users': [
                    {'id': 1, 'username': 'admin', 'email': 'admin@example.com'},
                    {'id': 2, 'username': 'user1', 'email': 'user1@example.com'}
                ]
            }),
            'headers': {
                'Content-Type': 'application/json'
            }
        }
        
        return {
            'request': request,
            'response': response,
            'label': 'vulnerable',
            'vulnerability_type': 'broken_authentication'
        }
    
    def _generate_data_exposure_request(self) -> Dict:
        """Generate excessive data exposure"""
        request = {
            'method': 'GET',
            'path': '/api/v1/users/123',
            'url': 'https://api.example.com/api/v1/users/123',
            'headers': {
                'Content-Type': 'application/json',
                'Authorization': 'Bearer valid_token'
            },
            'body': ''
        }
        
        response = {
            'status_code': 200,
            'response_time': random.uniform(0.1, 0.4),
            'body': json.dumps({
                'id': 123,
                'username': 'john_doe',
                'email': 'john@example.com',
                # Sensitive data that shouldn't be exposed
                'password_hash': '$2b$12$KIXxLVQy5dasZcSxNWKP3O',
                'ssn': '123-45-6789',
                'credit_card': '4532123456789012',
                'api_key': 'sk_live_51H8x2y3z4a5b6c7d8e9f0',
                'internal_id': 'INT_12345'
            }),
            'headers': {
                'Content-Type': 'application/json'
            }
        }
        
        return {
            'request': request,
            'response': response,
            'label': 'vulnerable',
            'vulnerability_type': 'excessive_data_exposure'
        }
    
    def _generate_misconfiguration_request(self) -> Dict:
        """Generate security misconfiguration"""
        request = {
            'method': 'GET',
            'path': '/.env',
            'url': 'https://api.example.com/.env',
            'headers': {
                'User-Agent': 'Mozilla/5.0'
            },
            'body': ''
        }
        
        response = {
            'status_code': 200,  # Should be 404 or 403
            'response_time': random.uniform(0.05, 0.2),
            'body': 'DB_PASSWORD=admin123\nAPI_KEY=secret_key_12345\nJWT_SECRET=my_secret',
            'headers': {
                'Content-Type': 'text/plain'
            }
        }
        
        return {
            'request': request,
            'response': response,
            'label': 'vulnerable',
            'vulnerability_type': 'security_misconfiguration'
        }
    
    def _generate_broken_authorization_request(self) -> Dict:
        """Generate broken function level authorization"""
        request = {
            'method': 'DELETE',
            'path': '/api/v1/admin/users/456',  # Admin endpoint
            'url': 'https://api.example.com/api/v1/admin/users/456',
            'headers': {
                'Content-Type': 'application/json',
                'Authorization': 'Bearer regular_user_token'  # Regular user token
            },
            'body': ''
        }
        
        response = {
            'status_code': 200,  # Should be 403 but misconfigured
            'response_time': random.uniform(0.2, 0.6),
            'body': json.dumps({
                'message': 'User deleted successfully'
            }),
            'headers': {
                'Content-Type': 'application/json'
            }
        }
        
        return {
            'request': request,
            'response': response,
            'label': 'vulnerable',
            'vulnerability_type': 'broken_function_level_authorization'
        }
    
    def collect_from_target(self, target_url: str, endpoints: List[str]) -> List[Dict]:
        """
        Collect real API traffic from a target (for testing environments only)
        Use with permission!
        """
        print(f"Collecting data from {target_url}...")
        
        collected = []
        for endpoint in endpoints:
            try:
                start_time = time.time()
                response = requests.get(f"{target_url}{endpoint}", timeout=5)
                response_time = time.time() - start_time
                
                request_data = {
                    'method': 'GET',
                    'path': endpoint,
                    'url': f"{target_url}{endpoint}",
                    'headers': dict(response.request.headers),
                    'body': ''
                }
                
                response_data = {
                    'status_code': response.status_code,
                    'response_time': response_time,
                    'body': response.text,
                    'headers': dict(response.headers)
                }
                
                collected.append({
                    'request': request_data,
                    'response': response_data,
                    'label': 'unknown',  # Needs manual labeling
                    'vulnerability_type': 'unknown'
                })
                
                time.sleep(0.1)  # Rate limiting
                
            except Exception as e:
                print(f"Error collecting {endpoint}: {e}")
        
        return collected
    
    def save_raw_data(self, data: List[Dict], filename: str = None):
        """Save collected data to JSON file"""
        if filename is None:
            filename = f"api_data_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        
        filepath = RAW_DATA_DIR / filename
        with open(filepath, 'w') as f:
            json.dump(data, f, indent=2)
        
        print(f"Saved {len(data)} samples to {filepath}")
        return filepath
    
    def extract_features_and_save(self, data: List[Dict], output_file: str = None):
        """Extract features from collected data and save as CSV"""
        if output_file is None:
            output_file = f"features_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
        
        print("Extracting features...")
        
        features_list = []
        labels = []
        vuln_types = []
        
        for sample in data:
            try:
                features = self.feature_extractor.extract_all_features(
                    sample['request'],
                    sample['response']
                )
                features_list.append(features)
                labels.append(1 if sample['label'] == 'vulnerable' else 0)
                vuln_types.append(sample['vulnerability_type'])
            except Exception as e:
                print(f"Error extracting features: {e}")
                continue
        
        # Create DataFrame
        df = pd.DataFrame(features_list)
        df['label'] = labels
        df['vulnerability_type'] = vuln_types
        
        # Save to CSV
        filepath = PROCESSED_DATA_DIR / output_file
        df.to_csv(filepath, index=False)
        
        print(f"Saved features for {len(df)} samples to {filepath}")
        print(f"\nFeature extraction complete!")
        print(f"Total features: {len(df.columns) - 2}")
        print(f"Vulnerable samples: {sum(labels)}")
        print(f"Safe samples: {len(labels) - sum(labels)}")
        
        return filepath


def main():
    """Main data collection workflow"""
    collector = APIDataCollector()
    
    # Generate synthetic data
    print("=" * 60)
    print("ML-SecureAPI Data Collection")
    print("=" * 60)
    
    num_samples = 1000
    data = collector.generate_synthetic_data(num_samples)
    
    # Save raw data
    raw_file = collector.save_raw_data(data)
    
    # Extract features and save
    features_file = collector.extract_features_and_save(data)
    
    print("\n" + "=" * 60)
    print("Data collection complete!")
    print(f"Raw data: {raw_file}")
    print(f"Features: {features_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()
