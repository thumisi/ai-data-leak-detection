import pandas as pd
from pathlib import Path
from sklearn.model_selection import train_test_split

# Locate the original dataset
BASE_DIR = Path(__file__).resolve().parent
DATASET_PATH = BASE_DIR / "datasets" / "context_dataset.csv"

# Create a folder for the split datasets
OUTPUT_DIR = BASE_DIR / "datasets" / "splits"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

# Load the dataset
df = pd.read_csv(DATASET_PATH)

# Check required columns
if not {"text", "label"}.issubset(df.columns):
    raise ValueError("Dataset must contain text and label columns.")

# Remove empty records
df = df.dropna(subset=["text", "label"]).copy()
df["text"] = df["text"].astype(str).str.strip()
df = df[df["text"] != ""].copy()

# Validate labels
df["label"] = pd.to_numeric(df["label"], errors="raise")

if set(df["label"].unique()) != {0, 1}:
    raise ValueError("Both labels 0 and 1 are required.")
df["label"] = df["label"].astype(int)
if df.groupby("text")["label"].nunique().gt(1).any():
    raise ValueError("A sentence has conflicting labels.")

# Remove duplicate sentences
df = df.drop_duplicates(subset=["text"]).reset_index(drop=True)

# Ensure both classes have enough examples
if df["label"].value_counts().min() < 5:
    raise ValueError("At least 5 examples per class are required.")

# Split: 60% training, 40% temporary
train_df, temp_df = train_test_split(
    df,
    test_size=0.40,
    random_state=42,
    stratify=df["label"]
)

# Split temporary data equally: 20% validation, 20% testing
validation_df, test_df = train_test_split(
    temp_df,
    test_size=0.50,
    random_state=42,
    stratify=temp_df["label"]
)

# Save all three datasets
train_df.to_csv(OUTPUT_DIR / "context_train.csv", index=False)
validation_df.to_csv(OUTPUT_DIR / "context_validation.csv", index=False)
test_df.to_csv(OUTPUT_DIR / "context_test.csv", index=False)

# Display results
print("Dataset preprocessing completed!")
print("\nTraining records:", len(train_df))
print("Validation records:", len(validation_df))
print("Testing records:", len(test_df))

print("\nTraining label distribution:")
print(train_df["label"].value_counts().sort_index())

print("\nValidation label distribution:")
print(validation_df["label"].value_counts().sort_index())

print("\nTesting label distribution:")
print(test_df["label"].value_counts().sort_index())

print("\nOutput folder:", OUTPUT_DIR)
