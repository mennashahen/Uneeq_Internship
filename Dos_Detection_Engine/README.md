# Volumetric DoS Detection Engine

## 1. Project Overview
This module contains an algorithmic micro-engine designed to monitor inbound connection rates and flag potential Denial of Service (DoS) attacks. It tracks traffic volume over a dynamic sliding window to detect anomalous spikes.

## 2. Technical Design
- **Language:** Python 3.x
- **Mechanism:** Sliding-window queue buffer (`collections.deque`)
- **Logic:** Evaluates traffic volume dynamically. If total active tracking signatures surpass the designated safety threshold within the timing window, an emergency SIEM alert is generated to trigger system blocks.

## 3. How to Run
Execute the script using any standard terminal terminal environment:
```bash
python dos_detector.py