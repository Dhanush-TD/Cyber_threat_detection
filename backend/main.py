from flask import Flask, jsonify
import sys
import os

# =====================================
# PROJECT ROOT
# =====================================

sys.path.append(
    os.path.abspath("..")
)

# =====================================
# IMPORTS
# =====================================

from flask_socketio import SocketIO
from scapy.all import sniff
import sqlite3
import threading
import time
import torch

from transformers import DistilBertTokenizer

from ai.model import TransformerBiLSTM

# =====================================
# FLASK + SOCKETIO
# =====================================

app = Flask(__name__)

app.config['SECRET_KEY'] = 'secret!'

socketio = SocketIO(
    app,
    cors_allowed_origins="*",
    async_mode="threading"
)

# =====================================
# TOKENIZER
# =====================================

tokenizer = DistilBertTokenizer.from_pretrained(
    "distilbert-base-uncased"
)

# =====================================
# LABELS
# =====================================

classes = {

    0: "BENIGN",

    1: "DDoS",

    2: "PortScan",

    3: "WebAttack",

    4: "Infiltration"

}

# =====================================
# LOAD MODEL
# =====================================

NUM_CLASSES = 5

model = TransformerBiLSTM(
    num_classes=NUM_CLASSES
)

MODEL_PATH = os.path.abspath(
    "../ai/threat_detector.pth"
)

model.load_state_dict(
    torch.load(
        MODEL_PATH,
        map_location=torch.device("cpu")
    )
)

model.eval()

print("\n✅ AI Model Loaded Successfully\n")

# =====================================
# DATABASE
# =====================================

conn = sqlite3.connect(
    "threat_logs.db",
    check_same_thread=False
)

cursor = conn.cursor()

cursor.execute("""

CREATE TABLE IF NOT EXISTS threats (

    id INTEGER PRIMARY KEY AUTOINCREMENT,

    time TEXT,

    src TEXT,

    dst TEXT,

    threat TEXT,

    severity TEXT,

    confidence REAL,

    sequence TEXT

)

""")

conn.commit()

# =====================================
# ROUTES
# =====================================

@app.route("/")
def home():

    return "AI Cyber Threat Detector Running"


@app.route("/logs")
def get_logs():

    cursor.execute("""

    SELECT * FROM threats
    ORDER BY id DESC
    LIMIT 15

    """)

    rows = cursor.fetchall()

    logs = []

    for row in rows:

        logs.append({

            "id": row[0],
            "time": row[1],
            "src": row[2],
            "dst": row[3],
            "threat": row[4],
            "severity": row[5],
            "confidence": row[6],
            "sequence": row[7]

        })

    return jsonify(logs)

# =====================================
# SEVERITY
# =====================================

def get_severity(threat, confidence):

    if threat == "BENIGN":

        return "SAFE"

    if confidence > 90:

        return "HIGH"

    elif confidence > 75:

        return "MEDIUM"

    else:

        return "LOW"

# =====================================
# BUILD NLP SEQUENCE
# =====================================

def build_sequence(packet):

    try:

        port = "PORT_0"

        syn_flag = "NO_SYN"

        ack_flag = "NO_ACK"

        src_ip = "UNKNOWN"

        dst_ip = "UNKNOWN"

        # ================================
        # IP INFO
        # ================================

        if packet.haslayer("IP"):

            src_ip = packet["IP"].src

            dst_ip = packet["IP"].dst

        # ================================
        # TCP INFO
        # ================================

        if packet.haslayer("TCP"):

            tcp_layer = packet["TCP"]

            port = f"PORT_{tcp_layer.dport}"

            flags = tcp_layer.flags

            if flags & 0x02:

                syn_flag = "SYN_PRESENT"

            if flags & 0x10:

                ack_flag = "ACK_PRESENT"

        # ================================
        # SIZE
        # ================================

        packet_size = len(packet)

        traffic = (

            "HIGH_BYTES"

            if packet_size > 1000

            else "LOW_BYTES"

        )

        # ================================
        # FINAL TEXT
        # ================================

        text_sequence = (

            f"{port} "
            f"SHORT_FLOW "
            f"HIGH_PACKET "
            f"{traffic} "
            f"FAST_FLOW "
            f"{syn_flag} "
            f"{ack_flag}"

        )

        return (

            text_sequence,
            src_ip,
            dst_ip

        )

    except Exception as e:

        print("\n❌ Sequence Error:")
        print(e)

        return None, None, None

# =====================================
# PROCESS PACKETS
# =====================================

last_emit_time = 0

def process_packet(packet):

    global last_emit_time

    try:

        current_time = time.time()

        # =================================
        # LIMIT SPAM
        # =================================

        if current_time - last_emit_time < 1:

            return

        last_emit_time = current_time

        # =================================
        # BUILD SEQUENCE
        # =================================

        sequence, src_ip, dst_ip = build_sequence(packet)

        if sequence is None:

            return

        # =================================
        # SHOW ONLY IMPORTANT TRAFFIC
        # =================================

        suspicious = (

            "SYN_PRESENT" in sequence or
            "PORT_80" in sequence or
            "PORT_443" in sequence

        )

        if suspicious:

            print("\n📦 Captured Sequence:")
            print(sequence)

        # =================================
        # TOKENIZE
        # =================================

        encoding = tokenizer(

            sequence,

            padding='max_length',

            truncation=True,

            max_length=32,

            return_tensors='pt'

        )

        input_ids = encoding["input_ids"]

        attention_mask = encoding["attention_mask"]

        # =================================
        # AI PREDICTION
        # =================================

        with torch.no_grad():

            outputs = model(
                input_ids,
                attention_mask
            )

            predicted_class = torch.argmax(
                outputs,
                dim=1
            ).item()

            probabilities = torch.softmax(
                outputs,
                dim=1
            )

            confidence = probabilities[
                0
            ][predicted_class].item()

        # =================================
        # LABEL
        # =================================

        threat = classes.get(
            predicted_class,
            "UNKNOWN"
        )

        confidence_percent = round(
            confidence * 100,
            2
        )

        severity = get_severity(
            threat,
            confidence_percent
        )

        # =================================
        # RULE-BASED BOOSTING
        # =================================

        if "SYN_PRESENT" in sequence:

            threat = "PortScan"

            severity = "HIGH"

        if packet.haslayer("TCP"):

            dport = packet["TCP"].dport

            if dport in [22, 23, 445, 3389]:

                threat = "PortScan"

                severity = "HIGH"

        # =================================
        # FINAL DATA
        # =================================

        data = {

            "time": time.strftime("%H:%M:%S"),

            "src": src_ip,

            "dst": dst_ip,

            "threat": threat,

            "severity": severity,

            "confidence": confidence_percent,

            "sequence": sequence

        }

        print("\n🚨 AI DETECTION:")
        print(data)

        # =================================
        # DATABASE SAVE
        # =================================

        cursor.execute("""

        INSERT INTO threats (

            time,
            src,
            dst,
            threat,
            severity,
            confidence,
            sequence

        )

        VALUES (?, ?, ?, ?, ?, ?, ?)

        """, (

            data["time"],
            data["src"],
            data["dst"],
            data["threat"],
            data["severity"],
            data["confidence"],
            data["sequence"]

        ))

        conn.commit()

        # =================================
        # SEND TO FRONTEND
        # =================================

        socketio.emit(
            "traffic_update",
            data
        )

    except Exception as e:

        print("\n❌ Prediction Error:")
        print(e)

# =====================================
# START SNIFFING
# =====================================

def start_sniffing():

    print("\n🛡️ Live Packet Sniffing Started\n")

    sniff(

        filter="tcp",

        prn=process_packet,

        store=False

    )

# =====================================
# MAIN
# =====================================

if __name__ == "__main__":

    threading.Thread(
        target=start_sniffing,
        daemon=True
    ).start()

    socketio.run(

        app,

        host="0.0.0.0",

        port=8000,

        debug=True,

        allow_unsafe_werkzeug=True

    )