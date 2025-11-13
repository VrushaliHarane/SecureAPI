"""
Real Dataset Data Collection
Uses CSIC-2010 HTTP Dataset for REST API vulnerability detection
"""

import pandas as pd
import numpy as np
import json
import re
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Tuple
from urllib.parse import urlparse, parse_qs
from feature_extraction import APIFeatureExtractor
from config import RAW_DATA_DIR, PROCESSED_DATA_DIR

class RealDatasetCollector:
    """
    Collects and processes real REST API vulnerability data from CSIC-2010 dataset
    """
    
    def __init__(self):
        self.extractor = APIFeatureExtractor()
        
    def download_csic2010_instructions(self):
        """
        Provides instructions for downloading CSIC-2010 dataset
        """
        instructions = """
        ========================================================================
        CSIC-2010 HTTP Dataset Download Instructions
        ========================================================================
        
        The CSIC-2010 dataset is a publicly available dataset for web attack detection.
        
        Option 1: Download from Kaggle
        --------------------------------
        1. Visit: https://www.kaggle.com/datasets/ispangler/csic-2010-web-application-attacks
        2. Click "Download" button
        3. Extract the files to: {raw_dir}
        
        Option 2: Download from Original Source
        ----------------------------------------
        1. Visit: https://www.isi.csic.es/dataset/
        2. Download the dataset files
        3. Extract to: {raw_dir}
        
        Expected Files:
        ---------------
        - normalTrafficTraining.txt (Training data - normal traffic)
        - normalTrafficTest.txt (Test data - normal traffic)
        - anomalousTrafficTest.txt (Test data - attack traffic)
        
        Dataset Statistics:
        -------------------
        - Normal requests: ~36,000
        - Anomalous requests: ~25,000
        - Attack types: SQL Injection, XSS, Buffer Overflow, Path Traversal, etc.
        
        After downloading, place files in: {raw_dir}
        Then run: python run_pipeline.py --collect --dataset csic2010
        ========================================================================
        """.format(raw_dir=RAW_DATA_DIR)
        
        print(instructions)
        return instructions
    
    def parse_http_request(self, raw_request: str) -> Dict:
        """
        Parse raw HTTP request from CSIC-2010 format into structured dict
        
        Example CSIC-2010 format:
        GET /tienda1/publico/vaciar.jsp?id=3&nombre=Vino&precio=100 HTTP/1.1
        User-Agent: Mozilla/5.0
        Pragma: no-cache
        Cache-control: no-cache
        Accept: text/html
        Host: localhost:8080
        Cookie: JSESSIONID=...
        """
        request_dict = {
            'method': 'GET',
            'path': '/',
            'url': '',
            'headers': {},
            'body': '',
            'query_string': ''
        }
        
        try:
            lines = raw_request.strip().split('\n')
            
            # Parse request line (first line)
            if lines:
                request_line_parts = lines[0].split()
                if len(request_line_parts) >= 2:
                    request_dict['method'] = request_line_parts[0]
                    full_path = request_line_parts[1]
                    
                    # Split path and query string
                    if '?' in full_path:
                        request_dict['path'], request_dict['query_string'] = full_path.split('?', 1)
                    else:
                        request_dict['path'] = full_path
            
            # Parse headers
            body_start = False
            body_lines = []
            
            for line in lines[1:]:
                line = line.strip()
                if not line:
                    body_start = True
                    continue
                    
                if body_start:
                    body_lines.append(line)
                else:
                    # Parse header
                    if ':' in line:
                        key, value = line.split(':', 1)
                        request_dict['headers'][key.strip()] = value.strip()
            
            # Parse body
            if body_lines:
                request_dict['body'] = '\n'.join(body_lines)
            
            # Construct URL
            host = request_dict['headers'].get('Host', 'localhost')
            request_dict['url'] = f"http://{host}{request_dict['path']}"
            if request_dict['query_string']:
                request_dict['url'] += '?' + request_dict['query_string']
                
        except Exception as e:
            print(f"Error parsing request: {e}")
        
        return request_dict
    
    def create_mock_response(self, is_attack: bool) -> Dict:
        """
        Create mock response data since CSIC-2010 only has requests
        """
        if is_attack:
            # Simulate vulnerable response
            return {
                'status_code': np.random.choice([200, 500, 403]),
                'response_time': np.random.uniform(0.8, 2.0),
                'body': 'SQL syntax error' if np.random.random() > 0.5 else 'Access denied',
                'headers': {
                    'Content-Type': 'text/html',
                    'Server': 'Apache/2.4.41'
                }
            }
        else:
            # Simulate normal response
            return {
                'status_code': 200,
                'response_time': np.random.uniform(0.05, 0.3),
                'body': '{"success": true}',
                'headers': {
                    'Content-Type': 'application/json',
                    'Server': 'Apache/2.4.41',
                    'X-Content-Type-Options': 'nosniff',
                    'X-Frame-Options': 'DENY'
                }
            }
    
    def load_csic2010_dataset(self, dataset_dir: Path = None) -> List[Dict]:
        """
        Load and parse CSIC-2010 dataset
        
        Returns:
            List of dicts with 'request', 'response', 'label'
        """
        if dataset_dir is None:
            dataset_dir = RAW_DATA_DIR
        
        dataset_dir = Path(dataset_dir)
        
        # Expected files
        normal_train = dataset_dir / "normalTrafficTraining.txt"
        normal_test = dataset_dir / "normalTrafficTest.txt"
        anomalous_test = dataset_dir / "anomalousTrafficTest.txt"
        
        # Check if files exist
        missing_files = []
        for file in [normal_train, normal_test, anomalous_test]:
            if not file.exists():
                missing_files.append(file.name)
        
        if missing_files:
            print(f"\n❌ Missing CSIC-2010 dataset files: {missing_files}")
            print(f"\nExpected location: {dataset_dir}")
            self.download_csic2010_instructions()
            raise FileNotFoundError(f"CSIC-2010 dataset files not found in {dataset_dir}")
        
        print(f"\n✓ Found CSIC-2010 dataset files in {dataset_dir}")
        
        # Load data
        data = []
        
        # Load normal training data
        print("Loading normal training data...")
        data.extend(self._load_csic_file(normal_train, is_attack=False))
        
        # Load normal test data
        print("Loading normal test data...")
        data.extend(self._load_csic_file(normal_test, is_attack=False))
        
        # Load anomalous test data
        print("Loading anomalous test data...")
        data.extend(self._load_csic_file(anomalous_test, is_attack=True))
        
        print(f"\n✓ Loaded {len(data)} total samples from CSIC-2010 dataset")
        
        # Calculate statistics
        attack_count = sum(1 for d in data if d['label'] == 1)
        normal_count = len(data) - attack_count
        print(f"  Normal requests: {normal_count}")
        print(f"  Attack requests: {attack_count}")
        
        return data
    
    def _load_csic_file(self, filepath: Path, is_attack: bool) -> List[Dict]:
        """
        Load and parse a single CSIC-2010 file
        """
        data = []
        
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()
        
        # Split into individual requests (separated by blank lines)
        requests = content.split('\n\n')
        
        for raw_request in requests:
            raw_request = raw_request.strip()
            if not raw_request:
                continue
            
            # Parse request
            request = self.parse_http_request(raw_request)
            
            # Create mock response
            response = self.create_mock_response(is_attack)
            
            # Create data sample
            data.append({
                'request': request,
                'response': response,
                'label': 1 if is_attack else 0,
                'vulnerability_type': self._detect_attack_type(request) if is_attack else 'Safe'
            })
        
        return data
    
    def _detect_attack_type(self, request: Dict) -> str:
        """
        Detect the type of attack based on request content
        """
        url = request['url'].lower()
        query = request.get('query_string', '').lower()
        body = request.get('body', '').lower()
        
        full_content = url + ' ' + query + ' ' + body
        
        # SQL Injection patterns
        sql_patterns = ['select', 'union', 'insert', 'update', 'delete', 'drop', 
                       'or 1=1', 'or 1 = 1', '-- ', 'information_schema']
        if any(pattern in full_content for pattern in sql_patterns):
            return 'SQL_Injection'
        
        # XSS patterns
        xss_patterns = ['<script', 'javascript:', 'onerror=', 'onload=', '<img']
        if any(pattern in full_content for pattern in xss_patterns):
            return 'XSS'
        
        # Path Traversal
        if '../' in full_content or '..\\' in full_content:
            return 'Path_Traversal'
        
        # Buffer Overflow (long strings)
        if len(query) > 500 or len(body) > 1000:
            return 'Buffer_Overflow'
        
        # CRLF Injection
        if '%0d%0a' in full_content or '\\r\\n' in full_content:
            return 'CRLF_Injection'
        
        return 'Unknown_Attack'
    
    def extract_features_from_real_data(self, data: List[Dict]) -> pd.DataFrame:
        """
        Extract features from real dataset
        """
        print(f"\nExtracting features from {len(data)} samples...")
        
        features_list = []
        
        for i, sample in enumerate(data):
            if (i + 1) % 1000 == 0:
                print(f"  Processed {i + 1}/{len(data)} samples...")
            
            try:
                features = self.extractor.extract_all_features(
                    sample['request'],
                    sample['response']
                )
                features['label'] = sample['label']
                features['vulnerability_type'] = sample['vulnerability_type']
                features_list.append(features)
            except Exception as e:
                print(f"Error extracting features for sample {i}: {e}")
                continue
        
        df = pd.DataFrame(features_list)
        print(f"\n✓ Extracted {len(df)} feature vectors with {len(df.columns)} features")
        
        return df
    
    def save_processed_data(self, df: pd.DataFrame, filename: str = None) -> Path:
        """
        Save processed features to CSV
        """
        if filename is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"csic2010_features_{timestamp}.csv"
        
        filepath = PROCESSED_DATA_DIR / filename
        df.to_csv(filepath, index=False)
        
        print(f"\n✓ Saved features to {filepath}")
        return filepath
    
    def process_csic2010_pipeline(self, dataset_dir: Path = None) -> Path:
        """
        Complete pipeline: load CSIC-2010 → extract features → save
        """
        print("\n" + "="*70)
        print("Processing CSIC-2010 Dataset")
        print("="*70)
        
        # Load dataset
        data = self.load_csic2010_dataset(dataset_dir)
        
        # Extract features
        df = self.extract_features_from_real_data(data)
        
        # Save
        filepath = self.save_processed_data(df)
        
        # Print statistics
        print("\n" + "="*70)
        print("Dataset Statistics")
        print("="*70)
        print(f"Total samples: {len(df)}")
        print(f"Features: {len(df.columns) - 2}")  # Exclude label and vulnerability_type
        print(f"\nClass distribution:")
        print(df['label'].value_counts())
        print(f"\nVulnerability type distribution:")
        print(df['vulnerability_type'].value_counts())
        print("="*70)
        
        return filepath


if __name__ == "__main__":
    # Example usage
    collector = RealDatasetCollector()
    
    # Option 1: Show download instructions
    # collector.download_csic2010_instructions()
    
    # Option 2: Process dataset (if already downloaded)
    try:
        features_file = collector.process_csic2010_pipeline()
        print(f"\n✓ Ready for training! Use: python training_pipeline.py {features_file}")
    except FileNotFoundError:
        print("\n⚠️  Please download the CSIC-2010 dataset first (see instructions above)")
