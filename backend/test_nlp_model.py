"""Evaluate a locally trained classifier on the held-out context examples."""
import argparse
from pathlib import Path


def main():
    from transformers import AutoModelForSequenceClassification, AutoTokenizer
    from backend.train_context_model import MODEL_DIR, evaluate, load_split

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model-dir", type=Path, default=MODEL_DIR)
    model_dir = parser.parse_args().model_dir
    if not (model_dir / "model.safetensors").is_file():
        parser.error("Run python -m backend.train_context_model first.")

    test = load_split("test")
    for name in ("train", "validation"):
        if set(test["text"]) & set(load_split(name)["text"]):
            raise ValueError(f"Test sentences overlap with the {name} split.")
    tokenizer = AutoTokenizer.from_pretrained(model_dir, local_files_only=True)
    model = AutoModelForSequenceClassification.from_pretrained(
        model_dir, local_files_only=True, use_safetensors=True,
    )
    print(f"Test results on {len(test)} held-out sentences")
    print(evaluate(model, tokenizer, test))


if __name__ == "__main__":
    main()
