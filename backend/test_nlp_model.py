
import torch
from transformers import AutoTokenizer, AutoModel

MODEL_NAME = "distilroberta-base"

print("Checking NLP environment...")

print("PyTorch version:", torch.__version__)
print("CUDA available:", torch.cuda.is_available())

print("\nLoading DistilRoBERTa tokenizer...")

tokenizer = AutoTokenizer.from_pretrained(MODEL_NAME)

print("Tokenizer loaded successfully!")

print("\nLoading DistilRoBERTa model...")

model = AutoModel.from_pretrained(MODEL_NAME)

print("Model loaded successfully!")

sentence = "Employee salary details and bank account information are confidential."

inputs = tokenizer(
    sentence,
    return_tensors="pt",
    truncation=True,
    max_length=256
)

with torch.no_grad():
    outputs = model(**inputs)

print("\nNLP model test successful!")
print("Input sentence:", sentence)
print("Output shape:", outputs.last_hidden_state.shape)
