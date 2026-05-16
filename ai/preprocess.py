import pandas as pd
import numpy as np

# =========================
# LOAD DATASET
# =========================

df = pd.read_csv(
    "data/Wednesday-workingHours.pcap_ISCX.csv",
    low_memory=False
)

print("Dataset Loaded")
print(df.shape)

# =========================
# CLEAN COLUMN NAMES
# =========================

df.columns = df.columns.str.strip()

# =========================
# REMOVE MISSING VALUES
# =========================

df = df.dropna()

# =========================
# IMPORTANT FEATURES
# =========================

features = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
    "SYN Flag Count",
    "ACK Flag Count"
]

# Keep only selected features + label
df = df[features + ["Label"]]

# =========================
# HANDLE INFINITE VALUES
# =========================

df.replace([np.inf, -np.inf], 0, inplace=True)

# =========================
# CONVERT NETWORK TRAFFIC
# INTO TEXT SEQUENCES
# =========================

def convert_row_to_text(row):

    # Port feature
    port = f"PORT_{int(row['Destination Port'])}"

    # Flow duration
    duration = (
        "LONG_FLOW"
        if row["Flow Duration"] > 100000
        else "SHORT_FLOW"
    )

    # Forward packet behavior
    packet_behavior = (
        "HIGH_PACKET"
        if row["Total Fwd Packets"] > 10
        else "LOW_PACKET"
    )

    # Byte traffic intensity
    traffic = (
        "HIGH_BYTES"
        if row["Flow Bytes/s"] > 1000
        else "LOW_BYTES"
    )

    # Packet speed
    packet_rate = (
        "FAST_FLOW"
        if row["Flow Packets/s"] > 100
        else "SLOW_FLOW"
    )

    # SYN flag analysis
    syn_flag = (
        "SYN_PRESENT"
        if row["SYN Flag Count"] > 0
        else "NO_SYN"
    )

    # ACK flag analysis
    ack_flag = (
        "ACK_PRESENT"
        if row["ACK Flag Count"] > 0
        else "NO_ACK"
    )

    # Final sequence
    text_sequence = (
        f"{port} "
        f"{duration} "
        f"{packet_behavior} "
        f"{traffic} "
        f"{packet_rate} "
        f"{syn_flag} "
        f"{ack_flag}"
    )

    return text_sequence

# =========================
# CREATE TEXT DATA
# =========================

df["text"] = df.apply(convert_row_to_text, axis=1)

# Keep only text and labels
final_df = df[["text", "Label"]]

# =========================
# DISPLAY SAMPLE OUTPUT
# =========================

print("\nSample Processed Data:\n")
print(final_df.head())

# =========================
# SAVE PROCESSED DATASET
# =========================

final_df.to_csv("data/processed_data.csv", index=False)

print("\nPreprocessing Complete")
print("Processed dataset saved as:")
print("data/processed_data.csv")