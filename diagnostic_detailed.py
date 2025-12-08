#!/usr/bin/env python3
"""
Diagnostic: Check what features are extracted and what model predicts
"""

import joblib
import numpy as np
import glob
import os

def find_latest_model_file(model_dir, base_name):
    """Find the latest model file"""
    exact_path = os.path.join(model_dir, f'{base_name}.pkl')
    if os.path.exists(exact_path):
        return exact_path
    pattern = os.path.join(model_dir, f'{base_name}_*.pkl')
    matching_files = glob.glob(pattern)
    if matching_files:
        return max(matching_files, key=os.path.getmtime)
    return None

# Load models
print("="*70)
print("DIAGNOSTIC: Feature Extraction & Model Prediction")
print("="*70)

xgb_path = find_latest_model_file('models', 'xgboost')
scaler_path = find_latest_model_file('models', 'scaler')

print(f"\nLoading:")
print(f"  XGBoost: {xgb_path}")
print(f"  Scaler: {scaler_path}")

model = joblib.load(xgb_path)
scaler = joblib.load(scaler_path)

print(f"\n✓ Models loaded!")
print(f"  Scaler expects {scaler.n_features_in_} features")

# Feature extraction (matching training script)
def extract_features(method, url, headers_str, body):
    features = {}
    url_lower = url.lower()
    
    # 1. Method (2 features)
    features['method_get'] = 1 if method.upper() == 'GET' else 0
    features['method_post'] = 1 if method.upper() == 'POST' else 0
    
    # 2. URL (4 features)
    features['url_length'] = len(url)
    features['url_has_query'] = 1 if '?' in url else 0
    if '?' in url:
        query_part = url.split('?')[1] if len(url.split('?')) > 1 else ''
        features['query_param_count'] = query_part.count('&') + 1 if query_part else 0
    else:
        features['query_param_count'] = 0
    features['url_depth'] = url.count('/')
    
    # 3. SQL (1 feature)
    sql_patterns = ['union', 'select', 'insert', 'update', 'delete', 'drop', 
                   'or 1=1', "'", '--', 'information_schema']
    sql_score = sum(1 for pattern in sql_patterns if pattern in url_lower)
    features['sql_score'] = sql_score
    
    # 4. XSS (1 feature)
    xss_patterns = ['<script', 'javascript:', 'onerror', 'onload', 'alert(', '<img']
    xss_score = sum(1 for pattern in xss_patterns if pattern in url_lower)
    features['xss_score'] = xss_score
    
    # 5. Path traversal (1 feature)
    features['path_traversal'] = 1 if ('../' in url or '..\\' in url) else 0
    
    # 6. Special chars (2 features)
    import re
    features['special_char_count'] = len(re.findall(r'[^a-zA-Z0-9/.\-_]', url))
    features['percent_encoding'] = url.count('%')
    
    # 7. User-Agent (3 features)
    headers_dict = {}
    for line in headers_str.split('\n'):
        if ':' in line:
            key, value = line.split(':', 1)
            headers_dict[key.strip().lower()] = value.strip()
    
    user_agent = headers_dict.get('user-agent', '')
    features['has_user_agent'] = 1 if user_agent else 0
    features['user_agent_length'] = len(user_agent)
    suspicious_ua_patterns = ['sqlmap', 'nikto', 'nmap', 'scanner', 'bot']
    features['suspicious_ua'] = 1 if any(p in user_agent.lower() for p in suspicious_ua_patterns) else 0
    
    # 8. Cookie (2 features)
    cookie = headers_dict.get('cookie', '')
    features['has_cookie'] = 1 if cookie else 0
    features['cookie_length'] = len(cookie)
    
    # 9. Content (4 features)
    content = body if body else ''
    features['content_length'] = len(content)
    features['has_content'] = 1 if content else 0
    
    content_lower = content.lower()
    features['content_sql_score'] = sum(1 for pattern in sql_patterns if pattern in content_lower)
    features['content_xss_score'] = sum(1 for pattern in xss_patterns if pattern in content_lower)
    
    # 10. Headers (3 features)
    features['has_pragma'] = 1 if 'pragma' in headers_dict else 0
    features['has_cache_control'] = 1 if 'cache-control' in headers_dict else 0
    connection = headers_dict.get('connection', '')
    features['connection_close'] = 1 if connection.lower() == 'close' else 0
    
    # 11. Encoding (1 feature)
    accept_encoding = headers_dict.get('accept-encoding', '')
    features['accepts_gzip'] = 1 if 'gzip' in accept_encoding.lower() else 0
    
    # 12. Content-Type (1 feature)
    content_type = headers_dict.get('content-type', '')
    features['content_type_form'] = 1 if 'form' in content_type.lower() else 0
    
    # 13. Anomalies (2 features)
    features['abnormal_url_length'] = 1 if features['url_length'] > 200 else 0
    features['abnormal_content_length'] = 1 if features['content_length'] > 1000 else 0
    
    # 14. Risk score (1 feature)
    features['risk_score'] = (
        features['sql_score'] * 2 +
        features['xss_score'] * 2 +
        features['path_traversal'] * 3 +
        features['content_sql_score'] * 2 +
        features['content_xss_score'] * 2 +
        features['suspicious_ua'] * 2
    )
    
    return features

# Test cases
tests = [
    {
        'name': 'NORMAL REQUEST',
        'method': 'GET',
        'url': 'https://api.example.com/users/123',
        'headers': 'User-Agent: Mozilla/5.0',
        'body': ''
    },
    {
        'name': 'SQL INJECTION',
        'method': 'GET',
        'url': "https://api.example.com/users?id=1' OR '1'='1",
        'headers': 'User-Agent: Mozilla/5.0',
        'body': ''
    },
]

for test in tests:
    print("\n" + "="*70)
    print(f"TEST: {test['name']}")
    print("="*70)
    
    features_dict = extract_features(test['method'], test['url'], test['headers'], test['body'])
    
    # Convert to array
    feature_order = [
        'method_get', 'method_post',
        'url_length', 'url_has_query', 'query_param_count', 'url_depth',
        'sql_score', 'xss_score', 'path_traversal',
        'special_char_count', 'percent_encoding',
        'has_user_agent', 'user_agent_length', 'suspicious_ua',
        'has_cookie', 'cookie_length',
        'content_length', 'has_content', 'content_sql_score', 'content_xss_score',
        'has_pragma', 'has_cache_control', 'connection_close',
        'accepts_gzip', 'content_type_form',
        'abnormal_url_length', 'abnormal_content_length',
        'risk_score'
    ]
    
    features_array = np.array([[features_dict.get(f, 0) for f in feature_order]])
    
    print(f"\nExtracted Features:")
    print(f"  Feature count: {len(features_array[0])}")
    
    # Show important features
    print(f"\nKey Security Features:")
    print(f"  method_get: {features_dict['method_get']}")
    print(f"  url_length: {features_dict['url_length']}")
    print(f"  sql_score: {features_dict['sql_score']}")
    print(f"  xss_score: {features_dict['xss_score']}")
    print(f"  path_traversal: {features_dict['path_traversal']}")
    print(f"  risk_score: {features_dict['risk_score']}")
    print(f"  special_char_count: {features_dict['special_char_count']}")
    
    # Show ALL features
    print(f"\nAll Feature Values:")
    for i, fname in enumerate(feature_order):
        print(f"  {i+1:2d}. {fname:25s} = {features_array[0][i]}")
    
    # Scale
    features_scaled = scaler.transform(features_array)
    
    print(f"\nScaled features (first 10): {features_scaled[0][:10]}")
    
    # Predict
    prediction = model.predict(features_scaled)[0]
    probabilities = model.predict_proba(features_scaled)[0]
    
    print(f"\n{'='*70}")
    print(f"PREDICTION:")
    print(f"{'='*70}")
    print(f"  Raw prediction: {prediction}")
    print(f"  Is Attack: {prediction == 1}")
    print(f"  Normal Probability: {probabilities[0]:.4f} ({probabilities[0]*100:.2f}%)")
    print(f"  Attack Probability: {probabilities[1]:.4f} ({probabilities[1]*100:.2f}%)")
    print(f"  Confidence: {max(probabilities):.4f}")
    
    if prediction == 1:
        if 'NORMAL' in test['name']:
            print(f"\n  ❌ FALSE POSITIVE - Normal request flagged as attack!")
        else:
            print(f"\n  ✅ CORRECT - Attack detected")
    else:
        if 'NORMAL' in test['name']:
            print(f"\n  ✅ CORRECT - Normal request allowed")
        else:
            print(f"\n  ❌ FALSE NEGATIVE - Attack missed!")

print("\n" + "="*70)
print("ANALYSIS:")
print("="*70)

print("\n1. Check if feature values make sense:")
print("   - Normal request should have low sql_score, xss_score, risk_score")
print("   - Attack should have high scores")

print("\n2. Check if probabilities differ:")
print("   - If both show same probability → model/scaler issue")
print("   - If probabilities differ but wrong → model overfitted/underfitted")

print("\n3. Next steps:")
print("   - If features look good but predictions wrong → retrain model")
print("   - If features look wrong → fix feature extraction")
print("   - If probabilities identical → scaler/model corrupted")
