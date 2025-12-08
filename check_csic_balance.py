#!/usr/bin/env python3
"""
Check CSIC Dataset Balance
"""

import pandas as pd
from pathlib import Path

csv_path = 'data/raw/csic_database.csv'

if not Path(csv_path).exists():
    print(f"❌ File not found: {csv_path}")
    print("\nPlease check:")
    print("  1. Is the file in data/raw/?")
    print("  2. Is it named csic_database.csv?")
    print("  3. Try: ls -lh data/raw/")
    exit(1)

print("="*70)
print("CSIC Dataset Analysis")
print("="*70)

# Load
df = pd.read_csv(csv_path)

print(f"\n📊 Dataset Info:")
print(f"  Total samples: {len(df):,}")
print(f"  Columns: {len(df.columns)}")
print(f"  File size: {Path(csv_path).stat().st_size / 1024 / 1024:.1f} MB")

# Check first column (label)
label_col = df.columns[0]
print(f"\n🏷️  Label column: '{label_col}'")

# Class distribution
print(f"\n⚖️  Class Distribution:")
counts = df[label_col].value_counts()
for label, count in counts.items():
    pct = count / len(df) * 100
    print(f"  {label:15s}: {count:7,} ({pct:5.1f}%)")

# Calculate imbalance ratio
if len(counts) == 2:
    values = list(counts.values())
    ratio = max(values) / min(values)
    print(f"\n📐 Imbalance Ratio: {ratio:.2f}:1")
    
    if ratio > 3:
        print(f"  ⚠️  SEVERELY IMBALANCED! ({ratio:.1f}:1 is too high)")
        print(f"  This is why your model predicts everything as majority class!")
    elif ratio > 1.5:
        print(f"  ⚠️  Moderately imbalanced")
        print(f"  SMOTE should help, but might need tuning")
    else:
        print(f"  ✅ Well balanced!")

# Show sample data
print(f"\n📝 Sample Data (first 3 rows):")
print(df.head(3))

print(f"\n" + "="*70)
print("RECOMMENDATIONS:")
print("="*70)

if ratio > 3:
    print(f"""
Your dataset is SEVERELY imbalanced ({ratio:.1f}:1).

Solutions:
1. ✅ Use SMOTE to balance (your training script should do this)
2. ✅ Add class_weight='balanced' to XGBoost
3. ✅ Augment minority class with synthetic data
4. ✅ Use stratified sampling

Run training with:
  python process_and_train_csic.py

And check the output says:
  "After SMOTE: XXXXX samples"  ← Should be balanced
""")
else:
    print(f"""
Your dataset balance looks okay.

The model issue might be:
1. SMOTE failed during training
2. Model overfitted
3. Wrong hyperparameters

Try retraining:
  python process_and_train_csic.py
""")
