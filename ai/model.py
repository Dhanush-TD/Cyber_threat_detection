import torch
import torch.nn as nn

from transformers import DistilBertModel

class TransformerBiLSTM(nn.Module):

    def __init__(self, num_classes):

        super(
            TransformerBiLSTM,
            self
        ).__init__()

        # =========================
        # DISTILBERT
        # =========================

        self.bert = DistilBertModel.from_pretrained(
            "distilbert-base-uncased"
        )

        # =========================
        # BILSTM
        # =========================

        self.lstm = nn.LSTM(
            input_size=768,
            hidden_size=128,
            num_layers=1,
            batch_first=True,
            bidirectional=True
        )

        # =========================
        # DROPOUT
        # =========================

        self.dropout = nn.Dropout(0.3)

        # =========================
        # CLASSIFIER
        # =========================

        self.fc = nn.Linear(
            256,
            num_classes
        )

    def forward(
        self,
        input_ids,
        attention_mask
    ):

        # =========================
        # TRANSFORMER OUTPUT
        # =========================

        outputs = self.bert(
            input_ids=input_ids,
            attention_mask=attention_mask
        )

        sequence_output = outputs.last_hidden_state

        # =========================
        # BILSTM
        # =========================

        lstm_output, (
            hidden,
            cell
        ) = self.lstm(
            sequence_output
        )

        # =========================
        # CONCAT FORWARD + BACKWARD
        # =========================

        hidden = torch.cat(
            (
                hidden[-2],
                hidden[-1]
            ),
            dim=1
        )

        # =========================
        # DROPOUT
        # =========================

        hidden = self.dropout(
            hidden
        )

        # =========================
        # FINAL LOGITS
        # =========================

        logits = self.fc(
            hidden
        )

        return logits