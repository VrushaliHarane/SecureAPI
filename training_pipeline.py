"""
Training Pipeline
Trains ML models for API vulnerability detection with explainability
"""

import pandas as pd
import numpy as np
import json
import matplotlib.pyplot as plt
import seaborn as sns
from pathlib import Path
from datetime import datetime
from typing import Dict, Tuple, Any

# ML libraries
from sklearn.model_selection import train_test_split, GridSearchCV, cross_val_score
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    classification_report, confusion_matrix, roc_auc_score,
    precision_recall_curve, roc_curve, accuracy_score, f1_score
)
from imblearn.over_sampling import SMOTE

# XGBoost
try:
    import xgboost as xgb
    XGBOOST_AVAILABLE = True
except ImportError:
    XGBOOST_AVAILABLE = False
    print("XGBoost not available. Install with: pip install xgboost --break-system-packages")

# Explainability libraries
try:
    import shap
    SHAP_AVAILABLE = True
except ImportError:
    SHAP_AVAILABLE = False
    print("SHAP not available. Install with: pip install shap --break-system-packages")

try:
    import lime
    import lime.lime_tabular
    LIME_AVAILABLE = True
except ImportError:
    LIME_AVAILABLE = False
    print("LIME not available. Install with: pip install lime --break-system-packages")

from config import (
    PROCESSED_DATA_DIR, MODELS_DIR, RESULTS_DIR,
    TRAINING_CONFIG, MODEL_PARAMS
)


class APIVulnerabilityTrainer:
    """Train and evaluate ML models for API vulnerability detection"""
    
    def __init__(self, data_path: str = None):
        self.data_path = data_path
        self.models = {}
        self.results = {}
        self.scaler = StandardScaler()
        self.feature_names = None
        self.X_train = None
        self.X_test = None
        self.y_train = None
        self.y_test = None
        
    def load_data(self, data_path: str = None) -> Tuple[pd.DataFrame, pd.Series]:
        """Load and prepare training data"""
        if data_path:
            self.data_path = data_path
        
        print(f"Loading data from {self.data_path}...")
        df = pd.read_csv(self.data_path)
        
        # Separate features and labels
        X = df.drop(['label', 'vulnerability_type'], axis=1)
        y = df['label']
        
        self.feature_names = X.columns.tolist()
        
        print(f"Loaded {len(df)} samples with {len(X.columns)} features")
        print(f"Class distribution:\n{y.value_counts()}")
        
        return X, y
    
    def prepare_data(self, X: pd.DataFrame, y: pd.Series, 
                    use_smote: bool = True) -> None:
        """Split and prepare data for training"""
        
        # Train-test split
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, 
            test_size=TRAINING_CONFIG['test_size'],
            random_state=TRAINING_CONFIG['random_state'],
            stratify=y
        )
        
        # Handle imbalanced data with SMOTE
        if use_smote and TRAINING_CONFIG['use_smote']:
            print("Applying SMOTE for balanced training...")
            try:
                smote = SMOTE(random_state=TRAINING_CONFIG['random_state'])
                X_train, y_train = smote.fit_resample(X_train, y_train)
                print(f"After SMOTE: {len(X_train)} training samples")
            except Exception as e:
                print(f"SMOTE failed: {e}. Continuing without SMOTE.")
        
        # Scale features
        X_train_scaled = self.scaler.fit_transform(X_train)
        X_test_scaled = self.scaler.transform(X_test)
        
        self.X_train = pd.DataFrame(X_train_scaled, columns=self.feature_names)
        self.X_test = pd.DataFrame(X_test_scaled, columns=self.feature_names)
        self.y_train = y_train.reset_index(drop=True)
        self.y_test = y_test.reset_index(drop=True)
        
        print(f"Train set: {len(self.X_train)} samples")
        print(f"Test set: {len(self.X_test)} samples")
    
    def train_random_forest(self, use_grid_search: bool = False) -> Dict:
        """Train Random Forest classifier"""
        print("\n" + "="*60)
        print("Training Random Forest...")
        print("="*60)
        
        if use_grid_search:
            rf = RandomForestClassifier(random_state=TRAINING_CONFIG['random_state'])
            grid_search = GridSearchCV(
                rf, MODEL_PARAMS['random_forest'],
                cv=TRAINING_CONFIG['cv_folds'],
                scoring='f1',
                n_jobs=-1
            )
            grid_search.fit(self.X_train, self.y_train)
            model = grid_search.best_estimator_
            print(f"Best parameters: {grid_search.best_params_}")
        else:
            model = RandomForestClassifier(
                n_estimators=200,
                max_depth=20,
                random_state=TRAINING_CONFIG['random_state'],
                n_jobs=-1
            )
            model.fit(self.X_train, self.y_train)
        
        self.models['random_forest'] = model
        results = self.evaluate_model(model, 'Random Forest')
        self.results['random_forest'] = results
        
        return results
    
    def train_xgboost(self, use_grid_search: bool = False) -> Dict:
        """Train XGBoost classifier"""
        if not XGBOOST_AVAILABLE:
            print("XGBoost not available, skipping...")
            return {}
        
        print("\n" + "="*60)
        print("Training XGBoost...")
        print("="*60)
        
        if use_grid_search:
            xgb_model = xgb.XGBClassifier(
                random_state=TRAINING_CONFIG['random_state'],
                use_label_encoder=False,
                eval_metric='logloss'
            )
            grid_search = GridSearchCV(
                xgb_model, MODEL_PARAMS['xgboost'],
                cv=TRAINING_CONFIG['cv_folds'],
                scoring='f1',
                n_jobs=-1
            )
            grid_search.fit(self.X_train, self.y_train)
            model = grid_search.best_estimator_
            print(f"Best parameters: {grid_search.best_params_}")
        else:
            model = xgb.XGBClassifier(
                n_estimators=200,
                max_depth=5,
                learning_rate=0.1,
                random_state=TRAINING_CONFIG['random_state'],
                use_label_encoder=False,
                eval_metric='logloss'
            )
            model.fit(self.X_train, self.y_train)
        
        self.models['xgboost'] = model
        results = self.evaluate_model(model, 'XGBoost')
        self.results['xgboost'] = results
        
        return results
    
    def train_logistic_regression(self, use_grid_search: bool = False) -> Dict:
        """Train Logistic Regression classifier"""
        print("\n" + "="*60)
        print("Training Logistic Regression...")
        print("="*60)
        
        if use_grid_search:
            lr = LogisticRegression(
                random_state=TRAINING_CONFIG['random_state'],
                max_iter=1000
            )
            grid_search = GridSearchCV(
                lr, MODEL_PARAMS['logistic_regression'],
                cv=TRAINING_CONFIG['cv_folds'],
                scoring='f1',
                n_jobs=-1
            )
            grid_search.fit(self.X_train, self.y_train)
            model = grid_search.best_estimator_
            print(f"Best parameters: {grid_search.best_params_}")
        else:
            model = LogisticRegression(
                C=1.0,
                random_state=TRAINING_CONFIG['random_state'],
                max_iter=1000
            )
            model.fit(self.X_train, self.y_train)
        
        self.models['logistic_regression'] = model
        results = self.evaluate_model(model, 'Logistic Regression')
        self.results['logistic_regression'] = results
        
        return results
    
    def evaluate_model(self, model: Any, model_name: str) -> Dict:
        """Evaluate model performance"""
        
        # Predictions
        y_pred = model.predict(self.X_test)
        y_pred_proba = model.predict_proba(self.X_test)[:, 1]
        
        # Metrics
        accuracy = accuracy_score(self.y_test, y_pred)
        f1 = f1_score(self.y_test, y_pred)
        roc_auc = roc_auc_score(self.y_test, y_pred_proba)
        
        print(f"\n{model_name} Results:")
        print(f"Accuracy: {accuracy:.4f}")
        print(f"F1-Score: {f1:.4f}")
        print(f"ROC-AUC: {roc_auc:.4f}")
        
        print(f"\nClassification Report:")
        print(classification_report(self.y_test, y_pred, 
                                   target_names=['Safe', 'Vulnerable']))
        
        # Confusion Matrix
        cm = confusion_matrix(self.y_test, y_pred)
        
        results = {
            'model_name': model_name,
            'accuracy': accuracy,
            'f1_score': f1,
            'roc_auc': roc_auc,
            'confusion_matrix': cm.tolist(),
            'classification_report': classification_report(
                self.y_test, y_pred, target_names=['Safe', 'Vulnerable'], output_dict=True
            ),
            'predictions': y_pred.tolist(),
            'prediction_probabilities': y_pred_proba.tolist()
        }
        
        return results
    
    def train_all_models(self, use_grid_search: bool = False):
        """Train all configured models"""
        print("\n" + "="*60)
        print("Training All Models")
        print("="*60)
        
        self.train_random_forest(use_grid_search)
        
        if XGBOOST_AVAILABLE:
            self.train_xgboost(use_grid_search)
        
        self.train_logistic_regression(use_grid_search)
        
        # Compare models
        self.compare_models()
    
    def compare_models(self):
        """Compare performance of all models"""
        print("\n" + "="*60)
        print("Model Comparison")
        print("="*60)
        
        comparison = []
        for model_name, results in self.results.items():
            comparison.append({
                'Model': results['model_name'],
                'Accuracy': f"{results['accuracy']:.4f}",
                'F1-Score': f"{results['f1_score']:.4f}",
                'ROC-AUC': f"{results['roc_auc']:.4f}"
            })
        
        df_comparison = pd.DataFrame(comparison)
        print(df_comparison.to_string(index=False))
        
        # Save comparison
        comparison_file = RESULTS_DIR / f"model_comparison_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
        df_comparison.to_csv(comparison_file, index=False)
        print(f"\nComparison saved to {comparison_file}")
    
    def explain_with_shap(self, model_name: str = 'random_forest', num_samples: int = 100):
        """Generate SHAP explanations"""
        if not SHAP_AVAILABLE:
            print("SHAP not available. Install with: pip install shap --break-system-packages")
            return
        
        print(f"\nGenerating SHAP explanations for {model_name}...")
        
        model = self.models.get(model_name)
        if model is None:
            print(f"Model {model_name} not found!")
            return
        
        # Use subset for faster computation
        X_sample = self.X_test.head(num_samples)
        
        try:
            # Create explainer
            explainer = shap.TreeExplainer(model)
            shap_values = explainer.shap_values(X_sample)
            
            # Summary plot
            plt.figure(figsize=(10, 8))
            if isinstance(shap_values, list):
                shap_values = shap_values[1]  # Get values for vulnerable class
            shap.summary_plot(shap_values, X_sample, show=False)
            plot_path = RESULTS_DIR / f"shap_summary_{model_name}.png"
            plt.savefig(plot_path, bbox_inches='tight', dpi=150)
            plt.close()
            print(f"SHAP summary plot saved to {plot_path}")
            
        except Exception as e:
            print(f"SHAP explanation failed: {e}")
    
    def explain_with_lime(self, model_name: str = 'random_forest', num_samples: int = 5):
        """Generate LIME explanations"""
        if not LIME_AVAILABLE:
            print("LIME not available. Install with: pip install lime --break-system-packages")
            return
        
        print(f"\nGenerating LIME explanations for {model_name}...")
        
        model = self.models.get(model_name)
        if model is None:
            print(f"Model {model_name} not found!")
            return
        
        try:
            # Create explainer
            explainer = lime.lime_tabular.LimeTabularExplainer(
                self.X_train.values,
                feature_names=self.feature_names,
                class_names=['Safe', 'Vulnerable'],
                mode='classification'
            )
            
            # Explain a few predictions
            for i in range(min(num_samples, len(self.X_test))):
                exp = explainer.explain_instance(
                    self.X_test.iloc[i].values,
                    model.predict_proba,
                    num_features=10
                )
                
                fig = exp.as_pyplot_figure()
                plot_path = RESULTS_DIR / f"lime_explanation_{model_name}_sample_{i}.png"
                plt.savefig(plot_path, bbox_inches='tight', dpi=150)
                plt.close()
            
            print(f"LIME explanations saved to {RESULTS_DIR}")
            
        except Exception as e:
            print(f"LIME explanation failed: {e}")
    
    def save_models(self):
        """Save trained models"""
        import joblib
        
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        
        for model_name, model in self.models.items():
            model_path = MODELS_DIR / f"{model_name}_{timestamp}.pkl"
            joblib.dump(model, model_path)
            print(f"Saved {model_name} to {model_path}")
        
        # Save scaler
        scaler_path = MODELS_DIR / f"scaler_{timestamp}.pkl"
        joblib.dump(self.scaler, scaler_path)
        print(f"Saved scaler to {scaler_path}")
    
    def save_results(self):
        """Save all results to JSON"""
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        results_path = RESULTS_DIR / f"training_results_{timestamp}.json"
        
        with open(results_path, 'w') as f:
            json.dump(self.results, f, indent=2)
        
        print(f"Results saved to {results_path}")
    
    def plot_feature_importance(self, model_name: str = 'random_forest', top_n: int = 20):
        """Plot feature importance"""
        model = self.models.get(model_name)
        if model is None or not hasattr(model, 'feature_importances_'):
            print(f"Cannot plot feature importance for {model_name}")
            return
        
        # Get feature importances
        importances = model.feature_importances_
        indices = np.argsort(importances)[::-1][:top_n]
        
        plt.figure(figsize=(10, 8))
        plt.title(f'Top {top_n} Feature Importances - {model_name}')
        plt.barh(range(top_n), importances[indices])
        plt.yticks(range(top_n), [self.feature_names[i] for i in indices])
        plt.xlabel('Importance')
        plt.tight_layout()
        
        plot_path = RESULTS_DIR / f"feature_importance_{model_name}.png"
        plt.savefig(plot_path, bbox_inches='tight', dpi=150)
        plt.close()
        
        print(f"Feature importance plot saved to {plot_path}")


def main():
    """Main training pipeline"""
    print("="*60)
    print("ML-SecureAPI Training Pipeline")
    print("="*60)
    
    # Find latest features file
    feature_files = list(PROCESSED_DATA_DIR.glob("features_*.csv"))
    if not feature_files:
        print("No feature files found! Run data_collection.py first.")
        return
    
    latest_file = max(feature_files, key=lambda p: p.stat().st_mtime)
    print(f"Using dataset: {latest_file}")
    
    # Initialize trainer
    trainer = APIVulnerabilityTrainer(latest_file)
    
    # Load and prepare data
    X, y = trainer.load_data()
    trainer.prepare_data(X, y)
    
    # Train all models
    trainer.train_all_models(use_grid_search=False)
    
    # Generate explanations
    print("\n" + "="*60)
    print("Generating Explainability Visualizations")
    print("="*60)
    
    if 'random_forest' in trainer.models:
        trainer.plot_feature_importance('random_forest')
        trainer.explain_with_shap('random_forest', num_samples=100)
        trainer.explain_with_lime('random_forest', num_samples=3)
    
    # Save everything
    trainer.save_models()
    trainer.save_results()
    
    print("\n" + "="*60)
    print("Training Complete!")
    print("="*60)
    print(f"Models saved to: {MODELS_DIR}")
    print(f"Results saved to: {RESULTS_DIR}")


if __name__ == "__main__":
    main()
