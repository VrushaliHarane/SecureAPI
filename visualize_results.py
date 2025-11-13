"""
Results Visualization and Analysis
Generate comprehensive visualizations of training results
"""

import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
from pathlib import Path
import json
from sklearn.metrics import confusion_matrix
from config import RESULTS_DIR, PROCESSED_DATA_DIR

# Set style
sns.set_style('whitegrid')
plt.rcParams['figure.figsize'] = (12, 8)


class ResultsVisualizer:
    """Visualize and analyze training results"""
    
    def __init__(self, results_file: str = None):
        self.results_file = results_file
        self.results = None
        
        if results_file and Path(results_file).exists():
            with open(results_file, 'r') as f:
                self.results = json.load(f)
    
    def load_latest_results(self):
        """Load the most recent results file"""
        result_files = list(RESULTS_DIR.glob("training_results_*.json"))
        if not result_files:
            print("No results files found!")
            return False
        
        latest_file = max(result_files, key=lambda p: p.stat().st_mtime)
        print(f"Loading results from: {latest_file}")
        
        with open(latest_file, 'r') as f:
            self.results = json.load(f)
        
        return True
    
    def plot_model_comparison(self):
        """Create bar chart comparing all models"""
        if not self.results:
            print("No results loaded!")
            return
        
        models = []
        metrics = {'Accuracy': [], 'F1-Score': [], 'ROC-AUC': []}
        
        for model_name, result in self.results.items():
            models.append(result['model_name'])
            metrics['Accuracy'].append(result['accuracy'])
            metrics['F1-Score'].append(result['f1_score'])
            metrics['ROC-AUC'].append(result['roc_auc'])
        
        # Create subplot
        fig, axes = plt.subplots(1, 3, figsize=(15, 5))
        
        for idx, (metric_name, values) in enumerate(metrics.items()):
            axes[idx].bar(models, values, color=['#1f77b4', '#ff7f0e', '#2ca02c'][:len(models)])
            axes[idx].set_title(f'{metric_name} Comparison', fontsize=14, fontweight='bold')
            axes[idx].set_ylabel(metric_name, fontsize=12)
            axes[idx].set_ylim([0, 1.0])
            axes[idx].tick_params(axis='x', rotation=45)
            
            # Add value labels on bars
            for i, v in enumerate(values):
                axes[idx].text(i, v + 0.02, f'{v:.3f}', ha='center', fontsize=10)
        
        plt.tight_layout()
        save_path = RESULTS_DIR / 'model_comparison_plot.png'
        plt.savefig(save_path, dpi=150, bbox_inches='tight')
        print(f"Model comparison plot saved to {save_path}")
        plt.close()
    
    def plot_confusion_matrices(self):
        """Plot confusion matrices for all models"""
        if not self.results:
            print("No results loaded!")
            return
        
        num_models = len(self.results)
        fig, axes = plt.subplots(1, num_models, figsize=(6*num_models, 5))
        
        if num_models == 1:
            axes = [axes]
        
        for idx, (model_name, result) in enumerate(self.results.items()):
            cm = np.array(result['confusion_matrix'])
            
            sns.heatmap(cm, annot=True, fmt='d', cmap='Blues', 
                       xticklabels=['Safe', 'Vulnerable'],
                       yticklabels=['Safe', 'Vulnerable'],
                       ax=axes[idx])
            axes[idx].set_title(f'{result["model_name"]}\nConfusion Matrix', 
                              fontsize=12, fontweight='bold')
            axes[idx].set_ylabel('True Label', fontsize=11)
            axes[idx].set_xlabel('Predicted Label', fontsize=11)
        
        plt.tight_layout()
        save_path = RESULTS_DIR / 'confusion_matrices.png'
        plt.savefig(save_path, dpi=150, bbox_inches='tight')
        print(f"Confusion matrices saved to {save_path}")
        plt.close()
    
    def plot_classification_reports(self):
        """Visualize classification reports"""
        if not self.results:
            print("No results loaded!")
            return
        
        for model_name, result in self.results.items():
            report = result['classification_report']
            
            # Extract metrics
            classes = ['Safe', 'Vulnerable']
            metrics = ['precision', 'recall', 'f1-score']
            
            data = []
            for cls in classes:
                if cls in report:
                    data.append([
                        report[cls]['precision'],
                        report[cls]['recall'],
                        report[cls]['f1-score']
                    ])
            
            # Create heatmap
            fig, ax = plt.subplots(figsize=(8, 4))
            sns.heatmap(data, annot=True, fmt='.3f', cmap='RdYlGn',
                       xticklabels=metrics, yticklabels=classes,
                       vmin=0, vmax=1, ax=ax)
            ax.set_title(f'{result["model_name"]} - Classification Metrics', 
                        fontsize=14, fontweight='bold')
            
            plt.tight_layout()
            save_path = RESULTS_DIR / f'classification_report_{model_name}.png'
            plt.savefig(save_path, dpi=150, bbox_inches='tight')
            plt.close()
        
        print(f"Classification report plots saved to {RESULTS_DIR}")
    
    def plot_feature_distributions(self, data_file: str = None):
        """Plot distributions of key features"""
        if data_file is None:
            # Find latest feature file
            feature_files = list(PROCESSED_DATA_DIR.glob("features_*.csv"))
            if not feature_files:
                print("No feature files found!")
                return
            data_file = max(feature_files, key=lambda p: p.stat().st_mtime)
        
        df = pd.read_csv(data_file)
        
        # Select important features to visualize
        important_features = [
            'path_depth', 'query_param_count', 'sql_keywords_count',
            'status_code', 'response_time', 'sensitive_data_exposed',
            'special_chars_count', 'has_authentication'
        ]
        
        # Filter to available features
        available_features = [f for f in important_features if f in df.columns]
        
        if not available_features:
            print("No important features found in dataset")
            return
        
        # Create subplots
        n_features = len(available_features)
        n_cols = 3
        n_rows = (n_features + n_cols - 1) // n_cols
        
        fig, axes = plt.subplots(n_rows, n_cols, figsize=(15, 4*n_rows))
        axes = axes.flatten() if n_rows > 1 else [axes] if n_cols == 1 else axes
        
        for idx, feature in enumerate(available_features):
            ax = axes[idx]
            
            # Plot by label
            for label in df['label'].unique():
                data = df[df['label'] == label][feature]
                label_name = 'Vulnerable' if label == 1 else 'Safe'
                ax.hist(data, alpha=0.6, label=label_name, bins=30)
            
            ax.set_xlabel(feature.replace('_', ' ').title(), fontsize=10)
            ax.set_ylabel('Count', fontsize=10)
            ax.legend()
            ax.grid(True, alpha=0.3)
        
        # Hide empty subplots
        for idx in range(len(available_features), len(axes)):
            axes[idx].set_visible(False)
        
        plt.suptitle('Feature Distributions by Label', fontsize=16, fontweight='bold')
        plt.tight_layout()
        
        save_path = RESULTS_DIR / 'feature_distributions.png'
        plt.savefig(save_path, dpi=150, bbox_inches='tight')
        print(f"Feature distributions saved to {save_path}")
        plt.close()
    
    def generate_summary_report(self):
        """Generate a text summary report"""
        if not self.results:
            print("No results loaded!")
            return
        
        report = []
        report.append("="*70)
        report.append("ML-SecureAPI Training Results Summary")
        report.append("="*70)
        report.append("")
        
        # Model performance
        report.append("Model Performance:")
        report.append("-"*70)
        
        for model_name, result in self.results.items():
            report.append(f"\n{result['model_name']}:")
            report.append(f"  Accuracy:  {result['accuracy']:.4f}")
            report.append(f"  F1-Score:  {result['f1_score']:.4f}")
            report.append(f"  ROC-AUC:   {result['roc_auc']:.4f}")
            
            # Confusion matrix
            cm = np.array(result['confusion_matrix'])
            tn, fp, fn, tp = cm.ravel()
            report.append(f"  True Positives:  {tp}")
            report.append(f"  True Negatives:  {tn}")
            report.append(f"  False Positives: {fp}")
            report.append(f"  False Negatives: {fn}")
        
        # Best model
        report.append("\n" + "-"*70)
        best_model = max(self.results.items(), 
                        key=lambda x: x[1]['f1_score'])
        report.append(f"\nBest Model (by F1-Score): {best_model[1]['model_name']}")
        report.append(f"F1-Score: {best_model[1]['f1_score']:.4f}")
        
        report.append("\n" + "="*70)
        
        # Save report
        report_text = "\n".join(report)
        print(report_text)
        
        report_path = RESULTS_DIR / 'summary_report.txt'
        with open(report_path, 'w') as f:
            f.write(report_text)
        
        print(f"\nSummary report saved to {report_path}")
    
    def generate_all_visualizations(self):
        """Generate all available visualizations"""
        print("\nGenerating all visualizations...")
        print("="*60)
        
        if not self.results:
            if not self.load_latest_results():
                return
        
        self.plot_model_comparison()
        self.plot_confusion_matrices()
        self.plot_classification_reports()
        self.plot_feature_distributions()
        self.generate_summary_report()
        
        print("\n" + "="*60)
        print("All visualizations generated!")
        print(f"Check {RESULTS_DIR} for outputs")
        print("="*60)


def main():
    """Main visualization workflow"""
    visualizer = ResultsVisualizer()
    visualizer.generate_all_visualizations()


if __name__ == "__main__":
    main()
