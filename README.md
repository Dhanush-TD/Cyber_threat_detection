# AI-Powered Real-Time Cyber Threat Detection System

An AI-based real-time cybersecurity monitoring system that captures live network packets, detects suspicious traffic using a Transformer + BiLSTM deep learning model, and visualizes threats through a live React dashboard.

---

# Features

- Real-time packet sniffing using Scapy
- Transformer + BiLSTM threat classification
- Live AI-based threat prediction
- React dashboard with real-time updates
- Threat activity line graph
- Threat distribution pie chart
- Threat history table
- Severity-based alerts
- AI confidence scoring
- SQLite threat logging
- Export threat logs
- PortScan and DDoS detection simulation

---

# Tech Stack

## Frontend
- React.js
- Recharts
- Socket.IO Client

## Backend
- Flask
- Flask-SocketIO
- Scapy
- SQLite

## AI / Deep Learning
- PyTorch
- DistilBERT
- BiLSTM
- Transformers (HuggingFace)

---

# Project Architecture

```text
Network Traffic
       ↓
Scapy Packet Sniffer
       ↓
Feature Extraction
       ↓
DistilBERT Transformer
       ↓
BiLSTM
       ↓
Threat Classification
       ↓
Flask-SocketIO Backend
       ↓
React Live Dashboard
```

---

# Threat Classes

- BENIGN
- DDoS
- PortScan
- WebAttack
- Infiltration

---

# Installation

## Clone Repository

```bash
git clone https://github.com/Dhanush-TD/Cyber_threat_detection.git
cd Cyber_threat_detection
```

---

# Backend Setup

## Create Virtual Environment

```bash
python -m venv venv
```

## Activate Environment

### Windows

```bash
venv\Scripts\activate
```

### Linux / Mac

```bash
source venv/bin/activate
```

## Install Requirements

```bash
pip install -r requirements.txt
```

---

# Frontend Setup

```bash
cd frontend
npm install
```

---

# Run Backend

```bash
cd backend
python main.py
```

---

# Run Frontend

```bash
cd frontend
npm start
```

---

# Safe Attack Testing

## Port Scan Simulation

```bash
nmap -sS YOUR_IP
```

## Aggressive Scan

```bash
nmap -A YOUR_IP
```

## Traffic Flood

```bash
ping YOUR_IP -t
```

---

# Dashboard Features

- Total packet monitoring
- Real-time threat visualization
- Live attack alerts
- Threat history tracking
- Severity classification
- AI confidence display
- Exportable threat logs

---

# AI Model

The system uses:

- DistilBERT for contextual feature extraction
- BiLSTM for sequential traffic pattern learning
- Fully connected classifier for final threat prediction

---

# Future Improvements

- Real DDoS pattern analysis
- Deep packet inspection
- Cloud deployment
- Advanced flow-based feature engineering
- Multi-class attack expansion
- Real-time SIEM integration

---

# Author

Dhanush TD

---

# License

This project is for educational and research purposes.
