# Anomaly Traffic

Late one night, **INTEK INC**’s security operations center gets a single PCAP: traffic from a compromised workstation (`192.168.55.10`) tied to a phishing campaign and odd outbound connections. The capture is long—ordinary browsing, internal-looking chatter, and plenty of realistic noise. The real issue is not volume but **something stitched into the middle of it**: a secret split across the byte stream, waiting for whoever knows how to find and reassemble the pieces.

The case is filed internally as **Anomaly Traffic**. Three analysts—**Raihan**, **Raka**, and **Ravey**—each received a copy of the capture with a different emphasis. On each desk sits a small **encoded clue** (`clue.txt`) hinting at which kind of traffic matters in that variant.

You are given three folders—`raihan/`, `raka/`, and `ravey/`—each containing `anomaly_traffic.pcap` and `clue.txt`. Most packets are benign decoys; only a few carry the trail. Open a capture, follow the clue, spot what does not belong, and recover the flag. Submit flags in the form **`SII{...}`**.

## What helps you solve it

- **PCAP comfort**: Open and search packet payloads (e.g. Wireshark, `tshark`, or a small Scapy script). You do not need every packet—only the ones that stand out once you know what to look for.
- **`clue.txt`**: A tiny blob that is not meant to be read literally. Treat it like any unknown encoding—identify it, reverse it, and use the result to narrow *which kind of traffic* to trust in that folder’s capture.
- **Hidden payload**: A few packets carry **split, encoded fragments** of the secret. Notice how fragments are tagged or sequenced, put them back together in the right order, then undo whatever encoding was used so the flag reads as normal ASCII (`SII{...}`).
- **Ordering matters**: If parts are numbered or sequenced, respect that order before you decode the combined material.
