"""
ML-SecureAPI Configuration
Configuration for data collection and training pipeline
"""

import os
from pathlib import Path

# Project Structure
BASE_DIR = Path(__file__).parent
DATA_DIR = BASE_DIR / "data"
RAW_DATA_DIR = DATA_DIR / "raw"
PROCESSED_DATA_DIR = DATA_DIR / "processed"
MODELS_DIR = BASE_DIR / "models"
LOGS_DIR = BASE_DIR / "logs"
RESULTS_DIR = BASE_DIR / "results"

# Create directories
for dir_path in [DATA_DIR, RAW_DATA_DIR, PROCESSED_DATA_DIR, 
                  MODELS_DIR, LOGS_DIR, RESULTS_DIR]:
    dir_path.mkdir(parents=True, exist_ok=True)

# Data Collection Configuration
COLLECTION_CONFIG = {
    'timeout': 30,
    'max_retries': 3,
    'rate_limit_delay': 0.1,
}

# Feature Categories (Focused on Request, Response, and REST features)
FEATURE_CONFIG = {
    'request_features': [
        'method_type',
        'path_depth',
        'path_length',
        'query_param_count',
        'query_param_length',
        'header_count',
        'content_length',
        'has_authentication',
        'has_api_key',
        'request_body_size',
        'special_chars_count',
        'sql_keywords_count',
        'script_tags_count',
        'path_traversal_patterns',
        'numeric_params',
        'string_params',
    ],
    'response_features': [
        'status_code',
        'response_time',
        'response_size',
        'response_header_count',
        'contains_error_message',
        'contains_stack_trace',
        'sensitive_data_exposed',
        'redirect_count',
        'cache_control_present',
    ],
    'rest_features': [
        'endpoint_complexity',
        'resource_depth',
        'uses_versioning',
        'follows_rest_conventions',
        'crud_operation',
        'idempotent_method',
        'stateless_request',
        'content_negotiation',
    ]
}

# Vulnerability Labels (OWASP API Security Top 10)
VULNERABILITY_TYPES = [
    'broken_object_level_authorization',
    'broken_authentication',
    'excessive_data_exposure',
    'lack_of_resources_rate_limiting',
    'broken_function_level_authorization',
    'mass_assignment',
    'security_misconfiguration',
    'injection',
    'improper_assets_management',
    'insufficient_logging',
    'safe'  # Non-vulnerable requests
]

# Training Configuration
TRAINING_CONFIG = {
    'test_size': 0.2,
    'validation_size': 0.1,
    'random_state': 42,
    'cv_folds': 5,
    'models': ['random_forest', 'xgboost', 'logistic_regression'],
    'use_smote': True,  # Handle imbalanced data
}

# Model Hyperparameters
MODEL_PARAMS = {
    'random_forest': {
        'n_estimators': [100, 200, 300],
        'max_depth': [10, 20, 30, None],
        'min_samples_split': [2, 5, 10],
    },
    'xgboost': {
        'n_estimators': [100, 200],
        'max_depth': [3, 5, 7],
        'learning_rate': [0.01, 0.1, 0.3],
    },
    'logistic_regression': {
        'C': [0.1, 1, 10],
        'penalty': ['l1', 'l2'],
        'solver': ['liblinear', 'saga'],
    }
}

# Explainability Configuration
EXPLAINABILITY_CONFIG = {
    'use_shap': True,
    'use_lime': True,
    'num_samples_explain': 100,
    'shap_num_features': 20,
}
