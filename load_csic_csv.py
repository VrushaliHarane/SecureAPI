"""
CSIC-2010 CSV Loader
Loads CSIC-2010 dataset from CSV format (instead of .txt files)
"""

import pandas as pd
import numpy as np
from pathlib import Path
from datetime import datetime
from feature_extraction import APIFeatureExtractor
from config import RAW_DATA_DIR, PROCESSED_DATA_DIR


class CSICCSVLoader:
    """
    Loads and processes CSIC-2010 dataset from CSV format
    """
    
    def __init__(self):
        self.extractor = APIFeatureExtractor()
    
    def load_csv(self, csv_path: str = None) -> pd.DataFrame:
        """
        Load CSIC-2010 dataset from CSV file
        
        Args:
            csv_path: Path to CSV file. If None, looks in data/raw/ directory
        
        Returns:
            DataFrame with processed data
        """
        # Find CSV file
        if csv_path is None:
            csv_path = self._find_csv_file()
        
        csv_path = Path(csv_path)
        
        if not csv_path.exists():
            raise FileNotFoundError(f"CSV file not found: {csv_path}")
        
        print(f"\n{'='*70}")
        print(f"Loading CSIC-2010 Dataset from CSV")
        print(f"{'='*70}")
        print(f"File: {csv_path}")
        print(f"Size: {csv_path.stat().st_size / 1024 / 1024:.2f} MB")
        
        # Load CSV
        print("\nReading CSV file...")
        df = pd.read_csv(csv_path)
        
        print(f"✓ Loaded {len(df)} rows")
        print(f"\nColumns found: {list(df.columns)}")
        
        return df
    
    def _find_csv_file(self) -> Path:
        """Find CSIC CSV file in data/raw directory"""
        raw_dir = Path(RAW_DATA_DIR)
        
        # Look for CSV files with 'csic' in name
        csv_files = list(raw_dir.glob("*csic*.csv")) + list(raw_dir.glob("*CSIC*.csv"))
        
        if not csv_files:
            # Try any CSV file
            csv_files = list(raw_dir.glob("*.csv"))
        
        if not csv_files:
            print(f"\n❌ No CSV files found in {raw_dir}")
            print("\nPlease place your CSIC CSV file in the data/raw/ directory")
            print("Example: data/raw/csic_2010.csv")
            raise FileNotFoundError(f"No CSV files in {raw_dir}")
        
        # Use first CSV file found
        return csv_files[0]
    
    def identify_columns(self, df: pd.DataFrame) -> dict:
        """
        Identify which columns contain request, label, etc.
        
        Returns:
            Dictionary mapping field names to column names
        """
        columns = df.columns.tolist()
        column_map = {}
        
        print(f"\n{'='*70}")
        print("Identifying Column Structure")
        print(f"{'='*70}")
        
        # Find label/class column
        label_candidates = ['label', 'class', 'target', 'anomalous', 'attack', 'malicious']
        for col in columns:
            if any(candidate in col.lower() for candidate in label_candidates):
                column_map['label'] = col
                print(f"✓ Label column: {col}")
                break
        
        # Find request/URL/method columns
        request_candidates = ['request', 'url', 'method', 'path', 'query', 'payload']
        for col in columns:
            if any(candidate in col.lower() for candidate in request_candidates):
                if 'request' not in column_map:
                    column_map['request'] = col
                    print(f"✓ Request column: {col}")
        
        # Find method column specifically
        method_candidates = ['method', 'http_method', 'request_method']
        for col in columns:
            if any(candidate in col.lower() for candidate in method_candidates):
                column_map['method'] = col
                print(f"✓ Method column: {col}")
                break
        
        # Find URL/path column
        url_candidates = ['url', 'path', 'uri', 'endpoint']
        for col in columns:
            if any(candidate in col.lower() for candidate in url_candidates):
                column_map['url'] = col
                print(f"✓ URL column: {col}")
                break
        
        print(f"{'='*70}")
        
        if not column_map:
            print("\n⚠️  Could not automatically identify columns.")
            print("Please specify column names manually.")
            print("\nAvailable columns:")
            for i, col in enumerate(columns):
                print(f"  {i}: {col}")
        
        return column_map
    
    def parse_request_from_csv(self, row: pd.Series, column_map: dict) -> dict:
        """
        Parse request data from CSV row
        
        Args:
            row: DataFrame row
            column_map: Mapping of field names to column names
        
        Returns:
            Request dictionary
        """
        request = {
            'method': 'GET',
            'path': '/',
            'url': '',
            'headers': {},
            'body': '',
            'query_string': ''
        }
        
        # Get method
        if 'method' in column_map:
            request['method'] = str(row[column_map['method']]).upper()
        elif 'request' in column_map:
            # Try to extract from request string
            req_str = str(row[column_map['request']])
            if req_str.startswith(('GET', 'POST', 'PUT', 'DELETE')):
                request['method'] = req_str.split()[0]
        
        # Get URL/path
        if 'url' in column_map:
            url = str(row[column_map['url']])
            request['url'] = url
            
            # Parse path and query
            if '?' in url:
                request['path'], request['query_string'] = url.split('?', 1)
            else:
                request['path'] = url.split('://')[-1].split('/', 1)[-1] if '://' in url else url
        elif 'request' in column_map:
            # Parse from full request string
            req_str = str(row[column_map['request']])
            parts = req_str.split()
            if len(parts) >= 2:
                full_path = parts[1]
                if '?' in full_path:
                    request['path'], request['query_string'] = full_path.split('?', 1)
                else:
                    request['path'] = full_path
                request['url'] = full_path
        
        # Add any other columns as headers
        for col in row.index:
            if col not in column_map.values() and pd.notna(row[col]):
                request['headers'][col] = str(row[col])
        
        return request
    
    def create_mock_response(self, is_attack: bool) -> dict:
        """Create mock response based on attack status"""
        if is_attack:
            return {
                'status_code': np.random.choice([500, 403, 400]),
                'response_time': np.random.uniform(0.5, 2.0),
                'body': 'Error occurred',
                'headers': {'Content-Type': 'text/html'}
            }
        else:
            return {
                'status_code': 200,
                'response_time': np.random.uniform(0.05, 0.3),
                'body': '{"success": true}',
                'headers': {
                    'Content-Type': 'application/json',
                    'X-Content-Type-Options': 'nosniff',
                    'Cache-Control': 'no-cache'
                }
            }
    
    def detect_attack_type(self, request: dict) -> str:
        """Detect type of attack from request"""
        content = (request['url'] + ' ' + request.get('query_string', '') + 
                   ' ' + request.get('body', '')).lower()
        
        if any(pattern in content for pattern in ['select', 'union', 'insert', 'or 1=1', '--']):
            return 'SQL_Injection'
        elif any(pattern in content for pattern in ['<script', 'javascript:', 'onerror=']):
            return 'XSS'
        elif '../' in content or '..\\' in content:
            return 'Path_Traversal'
        elif '%0d%0a' in content:
            return 'CRLF_Injection'
        else:
            return 'Unknown_Attack'
    
    def process_csv_to_features(self, csv_path: str = None) -> pd.DataFrame:
        """
        Complete pipeline: Load CSV → Extract features → Save
        
        Args:
            csv_path: Path to CSV file
        
        Returns:
            DataFrame with extracted features
        """
        # Load CSV
        df = self.load_csv(csv_path)
        
        # Identify columns
        column_map = self.identify_columns(df)
        
        if 'label' not in column_map:
            print("\n⚠️  Warning: Could not identify label column")
            print("Assuming last column is the label")
            column_map['label'] = df.columns[-1]
        
        # Extract features
        print(f"\n{'='*70}")
        print("Extracting Features")
        print(f"{'='*70}")
        
        features_list = []
        
        for idx, row in df.iterrows():
            if (idx + 1) % 1000 == 0:
                print(f"  Processed {idx + 1}/{len(df)} samples...")
            
            try:
                # Parse request
                request = self.parse_request_from_csv(row, column_map)
                
                # Get label
                label_value = row[column_map['label']]
                
                # Convert label to 0/1
                if isinstance(label_value, str):
                    is_attack = label_value.lower() in ['anomalous', 'attack', 'malicious', '1', 'true']
                else:
                    is_attack = bool(int(label_value))
                
                # Create mock response
                response = self.create_mock_response(is_attack)
                
                # Extract features
                features = self.extractor.extract_all_features(request, response)
                features['label'] = 1 if is_attack else 0
                features['vulnerability_type'] = self.detect_attack_type(request) if is_attack else 'Safe'
                
                features_list.append(features)
                
            except Exception as e:
                print(f"  Error processing row {idx}: {e}")
                continue
        
        # Create DataFrame
        features_df = pd.DataFrame(features_list)
        
        print(f"\n✓ Extracted features for {len(features_df)} samples")
        print(f"  Total features: {len(features_df.columns) - 2}")  # Exclude label and type
        
        # Print statistics
        print(f"\n{'='*70}")
        print("Dataset Statistics")
        print(f"{'='*70}")
        print(f"Total samples: {len(features_df)}")
        print(f"\nClass distribution:")
        print(features_df['label'].value_counts())
        print(f"\nVulnerability types:")
        print(features_df['vulnerability_type'].value_counts())
        print(f"{'='*70}")
        
        # Save
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_file = PROCESSED_DATA_DIR / f"csic2010_csv_features_{timestamp}.csv"
        features_df.to_csv(output_file, index=False)
        
        print(f"\n✓ Saved features to: {output_file}")
        
        return features_df, output_file


def main():
    """Main function"""
    print("\n" + "="*70)
    print("CSIC-2010 CSV Dataset Processor")
    print("="*70)
    
    loader = CSICCSVLoader()
    
    try:
        # Process CSV
        features_df, output_file = loader.process_csv_to_features()
        
        print(f"\n{'='*70}")
        print("✅ SUCCESS! Dataset processed successfully")
        print(f"{'='*70}")
        print(f"\nNext steps:")
        print(f"1. Train models:")
        print(f"   python training_pipeline.py {output_file}")
        print(f"\n2. Or use the main pipeline:")
        print(f"   python run_pipeline.py --train --features-file {output_file}")
        print(f"{'='*70}\n")
        
    except FileNotFoundError as e:
        print(f"\n❌ Error: {e}")
        print(f"\nPlease place your CSIC CSV file in: data/raw/")
        print(f"Example: data/raw/csic_2010.csv")
    except Exception as e:
        print(f"\n❌ Error: {e}")
        import traceback
        traceback.print_exc()


if __name__ == "__main__":
    main()
