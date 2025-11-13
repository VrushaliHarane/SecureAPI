#!/usr/bin/env python3
"""
Process CSIC-2010 CSV and Train Models
Specifically designed for the Kaggle CSIC CSV format
"""

import pandas as pd
import numpy as np
import joblib
from pathlib import Path
from datetime import datetime
import re

# ML libraries
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score, f1_score, roc_auc_score

try:
    import xgboost as xgb
    XGBOOST_AVAILABLE = True
except ImportError:
    XGBOOST_AVAILABLE = False
    print("⚠️  XGBoost not available")

try:
    from imblearn.over_sampling import SMOTE
    SMOTE_AVAILABLE = True
except ImportError:
    SMOTE_AVAILABLE = False
    print("⚠️  SMOTE not available")


class CSICRealDataProcessor:
    """Process real CSIC-2010 CSV format from Kaggle"""
    
    def __init__(self):
        self.models_dir = Path('models')
        self.results_dir = Path('results')
        
        for d in [self.models_dir, self.results_dir]:
            d.mkdir(parents=True, exist_ok=True)
    
    def load_csv(self, csv_path):
        """Load CSIC CSV"""
        print(f"\n{'='*70}")
        print("Loading CSIC-2010 Dataset")
        print(f"{'='*70}")
        print(f"File: {csv_path}")
        
        df = pd.read_csv(csv_path)
        print(f"✓ Loaded {len(df)} rows")
        print(f"✓ Columns: {len(df.columns)}")
        
        # Check class distribution
        label_col = df.columns[0]  # First column is classification
        print(f"\nClass Distribution:")
        print(df[label_col].value_counts())
        
        return df
    
    def extract_features(self, df):
        """Extract security-relevant features from HTTP headers"""
        
        print(f"\n{'='*70}")
        print("Extracting Security Features")
        print(f"{'='*70}")
        
        features = pd.DataFrame()
        
        # Get label (first column)
        label_col = df.columns[0]
        y = df[label_col].apply(lambda x: 0 if x == 'Normal' else 1)
        
        print("Extracting features...")
        
        # 1. Method-based features
        print("  • HTTP method features")
        features['method_get'] = (df['Method'] == 'GET').astype(int)
        features['method_post'] = (df['Method'] == 'POST').astype(int)
        
        # 2. URL-based features
        print("  • URL features")
        urls = df['URL'].fillna('')
        
        features['url_length'] = urls.str.len()
        features['url_has_query'] = urls.str.contains(r'\?').astype(int)
        features['query_param_count'] = urls.str.count('&') + urls.str.contains(r'\?').astype(int)
        features['url_depth'] = urls.str.count('/')
        
        # 3. SQL Injection indicators
        print("  • SQL injection patterns")
        sql_patterns = ['union', 'select', 'insert', 'update', 'delete', 'drop', 
                       'or 1=1', '\'', '--', 'information_schema']
        features['sql_score'] = 0
        for pattern in sql_patterns:
            features['sql_score'] += urls.str.lower().str.contains(pattern, regex=False).astype(int)
        
        # 4. XSS indicators
        print("  • XSS patterns")
        xss_patterns = ['<script', 'javascript:', 'onerror', 'onload', 'alert(', '<img']
        features['xss_score'] = 0
        for pattern in xss_patterns:
            features['xss_score'] += urls.str.lower().str.contains(pattern, regex=False).astype(int)
        
        # 5. Path Traversal
        print("  • Path traversal patterns")
        features['path_traversal'] = (urls.str.contains(r'\.\./') | urls.str.contains(r'\.\.\\') ).astype(int)
        
        # 6. Special characters (abnormal amount suggests attack)
        print("  • Special character analysis")
        features['special_char_count'] = urls.str.count(r'[^a-zA-Z0-9/\.\-_]')
        features['percent_encoding'] = urls.str.count('%')
        
        # 7. User-Agent features
        print("  • User-Agent features")
        user_agents = df['User-Agent'].fillna('')
        features['has_user_agent'] = (user_agents != '').astype(int)
        features['user_agent_length'] = user_agents.str.len()
        features['suspicious_ua'] = user_agents.str.lower().str.contains(
            'sqlmap|nikto|nmap|scanner|bot', regex=True
        ).astype(int)
        
        # 8. Cookie features
        print("  • Cookie features")
        cookies = df['cookie'].fillna('')
        features['has_cookie'] = (cookies != '').astype(int)
        features['cookie_length'] = cookies.str.len()
        
        # 9. Content features
        print("  • Content features")
        content = df['content'].fillna('')
        features['content_length'] = content.str.len()
        features['has_content'] = (content != '').astype(int)
        
        # Content-based attacks
        features['content_sql_score'] = 0
        for pattern in sql_patterns:
            features['content_sql_score'] += content.str.lower().str.contains(pattern, regex=False).astype(int)
        
        features['content_xss_score'] = 0
        for pattern in xss_patterns:
            features['content_xss_score'] += content.str.lower().str.contains(pattern, regex=False).astype(int)
        
        # 10. Header features
        print("  • HTTP header features")
        features['has_pragma'] = df['Pragma'].notna().astype(int)
        features['has_cache_control'] = df['Cache-Control'].notna().astype(int)
        features['connection_close'] = (df['connection'] == 'close').astype(int)
        
        # 11. Encoding indicators
        print("  • Encoding features")
        accept_encoding = df['Accept-encoding'].fillna('')
        features['accepts_gzip'] = accept_encoding.str.contains('gzip').astype(int)
        
        # 12. Content-Type features
        content_type = df['content-type'].fillna('')
        features['content_type_form'] = content_type.str.contains('form').astype(int)
        
        # 13. Length anomalies
        print("  • Anomaly detection features")
        features['abnormal_url_length'] = (features['url_length'] > 200).astype(int)
        features['abnormal_content_length'] = (features['content_length'] > 1000).astype(int)
        
        # 14. Combined risk score
        features['risk_score'] = (
            features['sql_score'] * 2 +
            features['xss_score'] * 2 +
            features['path_traversal'] * 3 +
            features['content_sql_score'] * 2 +
            features['content_xss_score'] * 2 +
            features['suspicious_ua'] * 2
        )
        
        print(f"\n✓ Extracted {len(features.columns)} features from {len(features)} samples")
        
        return features, y
    
    def train_models(self, X, y):
        """Train models"""
        
        print(f"\n{'='*70}")
        print("Training Models on REAL CSIC-2010 Data")
        print(f"{'='*70}")
        
        # Split
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=42, stratify=y
        )
        
        print(f"\nData Split:")
        print(f"  Training: {len(X_train)} samples")
        print(f"  Testing: {len(X_test)} samples")
        print(f"  Test Normal: {(y_test==0).sum()}")
        print(f"  Test Attack: {(y_test==1).sum()}")
        
        # Scale
        scaler = StandardScaler()
        X_train_scaled = scaler.fit_transform(X_train)
        X_test_scaled = scaler.transform(X_test)
        
        # SMOTE
        if SMOTE_AVAILABLE:
            try:
                print("\nApplying SMOTE...")
                smote = SMOTE(random_state=42)
                X_train_scaled, y_train = smote.fit_resample(X_train_scaled, y_train)
                print(f"After SMOTE: {len(X_train_scaled)} samples")
            except:
                print("SMOTE failed, continuing without it...")
        
        results = {}
        
        # Random Forest
        print(f"\n{'='*70}")
        print("Training Random Forest")
        print(f"{'='*70}")
        
        rf = RandomForestClassifier(
            n_estimators=100,
            max_depth=20,
            min_samples_split=5,
            random_state=42,
            n_jobs=-1
        )
        
        rf.fit(X_train_scaled, y_train)
        rf_pred = rf.predict(X_test_scaled)
        rf_proba = rf.predict_proba(X_test_scaled)[:, 1]
        
        rf_acc = accuracy_score(y_test, rf_pred)
        rf_f1 = f1_score(y_test, rf_pred)
        rf_auc = roc_auc_score(y_test, rf_proba)
        
        print(f"\nRandom Forest Results:")
        print(f"  Accuracy: {rf_acc:.4f} ({rf_acc*100:.2f}%)")
        print(f"  F1-Score: {rf_f1:.4f}")
        print(f"  ROC-AUC: {rf_auc:.4f}")
        
        print(f"\nClassification Report:")
        print(classification_report(y_test, rf_pred, target_names=['Normal', 'Attack']))
        
        print(f"\nConfusion Matrix:")
        cm = confusion_matrix(y_test, rf_pred)
        print(cm)
        print(f"  True Negatives: {cm[0,0]}")
        print(f"  False Positives: {cm[0,1]}")
        print(f"  False Negatives: {cm[1,0]}")
        print(f"  True Positives: {cm[1,1]}")
        
        results['random_forest'] = {
            'model': rf,
            'accuracy': rf_acc,
            'f1': rf_f1,
            'auc': rf_auc,
            'predictions': rf_pred
        }
        
        # XGBoost
        if XGBOOST_AVAILABLE:
            print(f"\n{'='*70}")
            print("Training XGBoost")
            print(f"{'='*70}")
            
            xgb_model = xgb.XGBClassifier(
                n_estimators=100,
                max_depth=10,
                learning_rate=0.1,
                random_state=42,
                n_jobs=-1,
                use_label_encoder=False,
                eval_metric='logloss'
            )
            
            xgb_model.fit(X_train_scaled, y_train)
            xgb_pred = xgb_model.predict(X_test_scaled)
            xgb_proba = xgb_model.predict_proba(X_test_scaled)[:, 1]
            
            xgb_acc = accuracy_score(y_test, xgb_pred)
            xgb_f1 = f1_score(y_test, xgb_pred)
            xgb_auc = roc_auc_score(y_test, xgb_proba)
            
            print(f"\nXGBoost Results:")
            print(f"  Accuracy: {xgb_acc:.4f} ({xgb_acc*100:.2f}%)")
            print(f"  F1-Score: {xgb_f1:.4f}")
            print(f"  ROC-AUC: {xgb_auc:.4f}")
            
            print(f"\nClassification Report:")
            print(classification_report(y_test, xgb_pred, target_names=['Normal', 'Attack']))
            
            results['xgboost'] = {
                'model': xgb_model,
                'accuracy': xgb_acc,
                'f1': xgb_f1,
                'auc': xgb_auc,
                'predictions': xgb_pred
            }
        
        # Logistic Regression (baseline)
        print(f"\n{'='*70}")
        print("Training Logistic Regression (Baseline)")
        print(f"{'='*70}")
        
        lr = LogisticRegression(max_iter=1000, random_state=42)
        lr.fit(X_train_scaled, y_train)
        lr_pred = lr.predict(X_test_scaled)
        lr_proba = lr.predict_proba(X_test_scaled)[:, 1]
        
        lr_acc = accuracy_score(y_test, lr_pred)
        lr_f1 = f1_score(y_test, lr_pred)
        lr_auc = roc_auc_score(y_test, lr_proba)
        
        print(f"\nLogistic Regression Results:")
        print(f"  Accuracy: {lr_acc:.4f} ({lr_acc*100:.2f}%)")
        print(f"  F1-Score: {lr_f1:.4f}")
        print(f"  ROC-AUC: {lr_auc:.4f}")
        
        results['logistic_regression'] = {
            'model': lr,
            'accuracy': lr_acc,
            'f1': lr_f1,
            'auc': lr_auc,
            'predictions': lr_pred
        }
        
        # Save models
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        joblib.dump(scaler, self.models_dir / f'scaler_{timestamp}.pkl')
        joblib.dump(rf, self.models_dir / f'random_forest_{timestamp}.pkl')
        if XGBOOST_AVAILABLE:
            joblib.dump(xgb_model, self.models_dir / f'xgboost_{timestamp}.pkl')
        joblib.dump(lr, self.models_dir / f'logistic_regression_{timestamp}.pkl')
        
        print(f"\n✓ Models saved to {self.models_dir}/")
        
        return results
    
    def run(self, csv_path):
        """Run complete pipeline"""
        
        print(f"\n{'='*70}")
        print("CSIC-2010 Real Dataset Training Pipeline")
        print(f"{'='*70}")
        
        # Load
        df = self.load_csv(csv_path)
        
        # Extract features
        X, y = self.extract_features(df)
        
        # Train
        results = self.train_models(X, y)
        
        # Summary
        print(f"\n{'='*70}")
        print("FINAL RESULTS")
        print(f"{'='*70}")
        
        print(f"\nModel Comparison:")
        print(f"{'Model':<25} {'Accuracy':<12} {'F1-Score':<12} {'ROC-AUC'}")
        print("-" * 70)
        
        for name, result in results.items():
            print(f"{name:<25} {result['accuracy']:.4f} ({result['accuracy']*100:5.2f}%) "
                  f"{result['f1']:.4f}       {result['auc']:.4f}")
        
        best_model = max(results.items(), key=lambda x: x[1]['f1'])
        
        print(f"\n{'='*70}")
        print("INTERPRETATION")
        print(f"{'='*70}")
        
        best_acc = best_model[1]['accuracy']
        best_name = best_model[0]
        
        print(f"\nBest Model: {best_name}")
        print(f"  Accuracy: {best_acc*100:.2f}%")
        print(f"  F1-Score: {best_model[1]['f1']:.4f}")
        
        if 0.85 <= best_acc <= 0.95:
            print(f"\n✅ EXCELLENT! Accuracy in realistic range (85-95%)")
            print(f"   This is expected for real CSIC-2010 data")
            print(f"   Your results are academically credible!")
        elif best_acc > 0.95:
            print(f"\n⚠️  Accuracy > 95% is unusually high")
            print(f"   Real data typically gives 85-95%")
            print(f"   But with 61K samples, high accuracy is possible")
        else:
            print(f"\n⚠️  Accuracy < 85% - May need tuning")
        
        print(f"\n{'='*70}")
        print(f"✅ Training Complete!")
        print(f"   Trained on REAL CSIC-2010 data (61K samples)")
        print(f"   Models saved and ready to use")
        print(f"{'='*70}\n")
        
        return results


def main():
    """Main function"""
    
    # File path
    csv_path = 'data/raw/csic_database.csv'
    
    # Check if file exists
    if not Path(csv_path).exists():
        print(f"❌ Error: File not found: {csv_path}")
        return
    
    # Run pipeline
    processor = CSICRealDataProcessor()
    results = processor.run(csv_path)


if __name__ == "__main__":
    main()