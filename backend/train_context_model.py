"""Train a local binary classifier on the project's fictional context examples."""
import argparse
from pathlib import Path

import pandas as pd
import torch
from sklearn.metrics import classification_report
from transformers import AutoModelForSequenceClassification, AutoTokenizer

BASE_MODEL = "distilbert/distilroberta-base"
REVISION = "fb53ab8802853c8e4fbdbcd0529f21fc6f459b2b"
SPLITS = Path(__file__).resolve().parent / "datasets" / "splits"
MODEL_DIR = Path(__file__).resolve().parents[1] / "artifacts" / "nlp" / "context-model"
LABELS = {0: "general", 1: "sensitive"}
SEED = 42


def load_split(name):
    rows = pd.read_csv(SPLITS / f"context_{name}.csv")
    if rows["text"].isna().any() or set(rows["label"]) != {0, 1}:
        raise ValueError(f"Invalid {name} data. Check the text and binary labels.")
    return rows


def encode(tokenizer, texts):
    return tokenizer(
        texts.tolist(), padding=True, truncation=True, max_length=128, return_tensors="pt"
    )


def evaluate(model, tokenizer, rows):
    model.eval()
    with torch.inference_mode():
        predictions = model(**encode(tokenizer, rows["text"])).logits.argmax(dim=1)
    return classification_report(
        rows["label"], predictions.tolist(), labels=list(LABELS),
        target_names=list(LABELS.values()), zero_division=0,
    )


def train(output):
    if output.exists():
        raise FileExistsError(f"Choose a new output directory to preserve {output}.")
    training = load_split("train")
    validation = load_split("validation")
    if set(training["text"]) & set(validation["text"]):
        raise ValueError("Training and validation sentences must be separate.")

    torch.manual_seed(SEED)
    torch.set_num_threads(4)
    tokenizer = AutoTokenizer.from_pretrained(BASE_MODEL, revision=REVISION)
    model = AutoModelForSequenceClassification.from_pretrained(
        BASE_MODEL, revision=REVISION, use_safetensors=True, id2label=LABELS,
        label2id={name: index for index, name in LABELS.items()},
    )
    optimiser = torch.optim.AdamW(model.parameters(), lr=2e-5)
    inputs = encode(tokenizer, training["text"])
    labels = torch.tensor(training["label"].tolist(), dtype=torch.long)
    for epoch in range(3):
        model.train()
        for batch in torch.randperm(len(training)).split(6):
            optimiser.zero_grad()
            tokens = {key: value[batch] for key, value in inputs.items()}
            loss = model(**tokens, labels=labels[batch]).loss
            loss.backward()
            optimiser.step()
        print(f"Epoch {epoch + 1}/3 complete")
    print("Validation results")
    print(evaluate(model, tokenizer, validation))
    output.mkdir(parents=True, exist_ok=False)
    model.save_pretrained(output, safe_serialization=True)
    tokenizer.save_pretrained(output)
    print(f"Saved model and tokenizer locally in {output}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=MODEL_DIR)
    train(parser.parse_args().output_dir)
