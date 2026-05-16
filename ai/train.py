import pandas as pd
import torch
from torch.utils.data import Dataset, DataLoader
from transformers import DistilBertTokenizer
from sklearn.preprocessing import LabelEncoder
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score
import torch.nn as nn
import torch.optim as optim

from model import TransformerBiLSTM

# =========================
# LOAD DATA
# =========================

df = pd.read_csv("data/processed_data.csv")

# =========================
# ENCODE LABELS
# =========================

label_encoder = LabelEncoder()

df["Label"] = label_encoder.fit_transform(
    df["Label"]
)

num_classes = len(label_encoder.classes_)

# =========================
# TRAIN TEST SPLIT
# =========================

train_texts, val_texts, train_labels, val_labels = train_test_split(
    df["text"],
    df["Label"],
    test_size=0.2,
    random_state=42
)

# =========================
# TOKENIZER
# =========================

tokenizer = DistilBertTokenizer.from_pretrained(
    "distilbert-base-uncased"
)

# =========================
# CUSTOM DATASET
# =========================

class CyberDataset(Dataset):

    def __init__(self, texts, labels):

        self.texts = texts.tolist()
        self.labels = labels.tolist()

    def __len__(self):
        return len(self.texts)

    def __getitem__(self, idx):

        encoding = tokenizer(
            self.texts[idx],
            padding="max_length",
            truncation=True,
            max_length=32,
            return_tensors="pt"
        )

        return {
            "input_ids": encoding["input_ids"].squeeze(),
            "attention_mask": encoding["attention_mask"].squeeze(),
            "label": torch.tensor(
                self.labels[idx],
                dtype=torch.long
            )
        }

# =========================
# DATALOADERS
# =========================

train_dataset = CyberDataset(
    train_texts,
    train_labels
)

val_dataset = CyberDataset(
    val_texts,
    val_labels
)

train_loader = DataLoader(
    train_dataset,
    batch_size=16,
    shuffle=True
)

val_loader = DataLoader(
    val_dataset,
    batch_size=16
)

# =========================
# DEVICE
# =========================

device = torch.device(
    "cuda" if torch.cuda.is_available() else "cpu"
)

print("Using device:", device)

# =========================
# MODEL
# =========================

model = TransformerBiLSTM(
    num_classes=num_classes
)

model.to(device)

# =========================
# LOSS + OPTIMIZER
# =========================

criterion = nn.CrossEntropyLoss()

optimizer = optim.AdamW(
    model.parameters(),
    lr=2e-5
)

# =========================
# TRAINING LOOP
# =========================

epochs = 3

for epoch in range(epochs):

    model.train()

    total_loss = 0

    for batch in train_loader:

        input_ids = batch["input_ids"].to(device)

        attention_mask = batch["attention_mask"].to(device)

        labels = batch["label"].to(device)

        optimizer.zero_grad()

        outputs = model(
            input_ids,
            attention_mask
        )

        loss = criterion(outputs, labels)

        loss.backward()

        optimizer.step()

        total_loss += loss.item()

    avg_loss = total_loss / len(train_loader)

    print(f"\nEpoch {epoch+1}")
    print(f"Training Loss: {avg_loss:.4f}")

# =========================
# VALIDATION
# =========================

model.eval()

predictions = []
true_labels = []

with torch.no_grad():

    for batch in val_loader:

        input_ids = batch["input_ids"].to(device)

        attention_mask = batch["attention_mask"].to(device)

        labels = batch["label"].to(device)

        outputs = model(
            input_ids,
            attention_mask
        )

        preds = torch.argmax(
            outputs,
            dim=1
        )

        predictions.extend(
            preds.cpu().numpy()
        )

        true_labels.extend(
            labels.cpu().numpy()
        )

accuracy = accuracy_score(
    true_labels,
    predictions
)

print("\nValidation Accuracy:")
print(f"{accuracy * 100:.2f}%")

# =========================
# SAVE MODEL
# =========================

torch.save(
    model.state_dict(),
    "ai/threat_detector.pth"
)

print("\nModel Saved")