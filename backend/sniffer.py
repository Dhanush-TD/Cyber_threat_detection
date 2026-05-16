from scapy.all import sniff
import requests

# =========================
# FASTAPI ENDPOINT
# =========================

API_URL = "http://127.0.0.1:8000/predict"

# =========================
# PACKET PROCESSING
# =========================

def process_packet(packet):

    try:

        # Default values
        port = "PORT_0"

        syn_flag = "NO_SYN"

        ack_flag = "NO_ACK"

        # Check TCP layer
        if packet.haslayer("TCP"):

            tcp_layer = packet["TCP"]

            # Destination port
            port = f"PORT_{tcp_layer.dport}"

            # TCP flags
            flags = tcp_layer.flags

            if flags & 0x02:
                syn_flag = "SYN_PRESENT"

            if flags & 0x10:
                ack_flag = "ACK_PRESENT"

        # Packet size
        packet_size = len(packet)

        traffic = (
            "HIGH_BYTES"
            if packet_size > 1000
            else "LOW_BYTES"
        )

        # Build sequence
        text_sequence = (
            f"{port} "
            f"SHORT_FLOW "
            f"HIGH_PACKET "
            f"{traffic} "
            f"FAST_FLOW "
            f"{syn_flag} "
            f"{ack_flag}"
        )

        print("\nCaptured Sequence:")
        print(text_sequence)

        # Send to AI API
        response = requests.post(
            API_URL,
            json={
                "text": text_sequence
            }
        )

        result = response.json()

        print("\nAI Prediction:")
        print(result)

    except Exception as e:

        print("Error:", e)

# =========================
# START SNIFFING
# =========================

print("Starting Real-Time Packet Sniffer...")

sniff(
    prn=process_packet,
    store=False
)