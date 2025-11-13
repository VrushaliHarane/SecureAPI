"""
ML-SecureAPI Main Runner
Orchestrates the entire data collection, training, and visualization pipeline
"""

import sys
import argparse
from pathlib import Path

# Import pipeline components
from data_collection import APIDataCollector
from training_pipeline import APIVulnerabilityTrainer
from visualize_results import ResultsVisualizer
from config import PROCESSED_DATA_DIR, RESULTS_DIR


def run_data_collection(num_samples: int = 1000):
    """Run data collection phase"""
    print("\n" + "="*70)
    print("PHASE 1: Data Collection")
    print("="*70)
    
    collector = APIDataCollector()
    
    # Generate synthetic data
    data = collector.generate_synthetic_data(num_samples)
    
    # Save raw data
    raw_file = collector.save_raw_data(data)
    
    # Extract features and save
    features_file = collector.extract_features_and_save(data)
    
    print(f"\n✓ Data collection complete!")
    print(f"  Features file: {features_file}")
    
    return features_file


def run_training(features_file: str = None, use_grid_search: bool = False):
    """Run training phase"""
    print("\n" + "="*70)
    print("PHASE 2: Model Training")
    print("="*70)
    
    # Find features file if not provided
    if features_file is None:
        feature_files = list(PROCESSED_DATA_DIR.glob("features_*.csv"))
        if not feature_files:
            print("❌ No feature files found! Run data collection first.")
            return None
        features_file = max(feature_files, key=lambda p: p.stat().st_mtime)
    
    print(f"Using features file: {features_file}")
    
    # Initialize trainer
    trainer = APIVulnerabilityTrainer(features_file)
    
    # Load and prepare data
    X, y = trainer.load_data()
    trainer.prepare_data(X, y)
    
    # Train all models
    trainer.train_all_models(use_grid_search=use_grid_search)
    
    # Generate explanations
    print("\n" + "-"*70)
    print("Generating Explainability Visualizations...")
    print("-"*70)
    
    if 'random_forest' in trainer.models:
        trainer.plot_feature_importance('random_forest')
        trainer.explain_with_shap('random_forest', num_samples=100)
        trainer.explain_with_lime('random_forest', num_samples=3)
    
    # Save everything
    trainer.save_models()
    trainer.save_results()
    
    print(f"\n✓ Training complete!")
    print(f"  Models saved to: {trainer.models.keys()}")
    
    return trainer


def run_visualization():
    """Run visualization phase"""
    print("\n" + "="*70)
    print("PHASE 3: Results Visualization")
    print("="*70)
    
    visualizer = ResultsVisualizer()
    visualizer.generate_all_visualizations()
    
    print(f"\n✓ Visualization complete!")
    print(f"  Check {RESULTS_DIR} for all outputs")


def run_full_pipeline(num_samples: int = 1000, use_grid_search: bool = False):
    """Run the complete pipeline"""
    print("\n" + "="*70)
    print("ML-SecureAPI - Complete Pipeline")
    print("="*70)
    print(f"Configuration:")
    print(f"  Samples: {num_samples}")
    print(f"  Grid Search: {use_grid_search}")
    print("="*70)
    
    # Phase 1: Data Collection
    features_file = run_data_collection(num_samples)
    
    # Phase 2: Training
    trainer = run_training(str(features_file), use_grid_search)
    
    if trainer is None:
        print("❌ Training failed!")
        return
    
    # Phase 3: Visualization
    run_visualization()
    
    # Final summary
    print("\n" + "="*70)
    print("PIPELINE COMPLETE! 🎉")
    print("="*70)
    print("\nGenerated Files:")
    print(f"  📊 Features: {PROCESSED_DATA_DIR}")
    print(f"  🤖 Models: {trainer.models.keys()}")
    print(f"  📈 Results: {RESULTS_DIR}")
    print("\nNext Steps:")
    print("  1. Check the summary_report.txt for detailed results")
    print("  2. Review visualizations in the results directory")
    print("  3. Examine SHAP/LIME explanations for model interpretability")
    print("="*70)


def main():
    """Main entry point with CLI"""
    parser = argparse.ArgumentParser(
        description='ML-SecureAPI: ML-driven REST API Vulnerability Detection',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Run full pipeline with default settings (1000 samples)
  python run_pipeline.py --full
  
  # Run full pipeline with more samples
  python run_pipeline.py --full --samples 5000
  
  # Run only data collection
  python run_pipeline.py --collect --samples 2000
  
  # Run only training (uses existing data)
  python run_pipeline.py --train
  
  # Run training with grid search (slower but better results)
  python run_pipeline.py --train --grid-search
  
  # Run only visualization (uses existing results)
  python run_pipeline.py --visualize
        """
    )
    
    # Pipeline phases
    parser.add_argument('--full', action='store_true',
                       help='Run complete pipeline (collect, train, visualize)')
    parser.add_argument('--collect', action='store_true',
                       help='Run only data collection')
    parser.add_argument('--train', action='store_true',
                       help='Run only training')
    parser.add_argument('--visualize', action='store_true',
                       help='Run only visualization')
    
    # Configuration
    parser.add_argument('--samples', type=int, default=1000,
                       help='Number of samples to generate (default: 1000)')
    parser.add_argument('--grid-search', action='store_true',
                       help='Use grid search for hyperparameter tuning (slower)')
    parser.add_argument('--features-file', type=str,
                       help='Path to features CSV file (for training only)')
    
    args = parser.parse_args()
    
    # If no phase specified, show help
    if not (args.full or args.collect or args.train or args.visualize):
        parser.print_help()
        print("\n💡 Tip: Use --full to run the complete pipeline")
        sys.exit(0)
    
    try:
        if args.full:
            run_full_pipeline(args.samples, args.grid_search)
        else:
            if args.collect:
                run_data_collection(args.samples)
            
            if args.train:
                run_training(args.features_file, args.grid_search)
            
            if args.visualize:
                run_visualization()
    
    except KeyboardInterrupt:
        print("\n\n⚠️  Pipeline interrupted by user")
        sys.exit(1)
    except Exception as e:
        print(f"\n❌ Error: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
