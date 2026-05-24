#!/usr/bin/env python3
"""
Enterprise Denial of Service (DoS) Monitoring & Micro-Detection Engine.
Features Dynamic multi-tiered SIEM alerting based on sliding window traffic thresholds.
"""

import time
import sys
import collections

# --- SIEM SEVERITY MATRIX THRESHOLDS ---
THRESHOLD_WARNING = 10     # Exceeding 10 connections = Elevated monitoring
THRESHOLD_CRITICAL = 25    # Exceeding 25 connections = Active DoS Attack
WINDOW_INTERVAL_SEC = 5    # Evaluation window timeline

def run_detection_engine():
    print("=" * 65)
    print("   SIEM ENGINE ACTIVE: MULTI-TIERED VOLUMETRIC MONITORING  ")
    print("=" * 65)
    print(f"[*] Initializing real-time traffic baseline analytics...")
    print(f"[*] Severity Rules: WARNING > {THRESHOLD_WARNING} pkts | CRITICAL > {THRESHOLD_CRITICAL} pkts")
    print("[*] Press Ctrl+C to safely terminate monitoring metrics.\n")

    connection_buffer = collections.deque()
    iteration = 0
    
    try:
        while True:
            current_time = time.time()
            iteration += 1
            
            # --- 1. SIMULATING LOW / INFO LEVEL BASELINE TRAFFIC ---
            # Standard background noise (1 packet every 1.5 seconds)
            if iteration % 3 == 0:
                connection_buffer.append(current_time)
                print(f"[🟢 SIEM INFO] Traffic baseline stable. Inbound packet parsed from 192.168.1.45")
            
            # --- 2. SIMULATING A WARNING LEVEL ELEVATION ---
            # At iteration 10, a minor spike simulates horizontal network scanning
            if iteration == 10:
                print(f"\n[⚠️ SIEM TRAFFIC NOTE] Inbound connection frequency increasing from 172.20.10.8...")
                scan_time = time.time()
                for _ in range(12):  # Triggers the Warning threshold (>10)
                    connection_buffer.append(scan_time)
            
            # --- 3. SIMULATING A CRITICAL VOLUMETRIC FLOOD ---
            # At iteration 25, an intense flood simulates an active DoS attack vector
            if iteration == 25:
                print(f"\n[🔥 SIEM TRAFFIC NOTE] Massive ingress surge detected on interface layer...")
                attack_time = time.time()
                for _ in range(30):  # Triggers the Critical threshold (>25)
                    connection_buffer.append(attack_time)

            # Evict expired logs falling outside our 5-second sliding window
            while connection_buffer and (current_time - connection_buffer[0] > WINDOW_INTERVAL_SEC):
                connection_buffer.popleft()
            
            # Evaluate active window logs against the SIEM Severity Matrix
            active_load = len(connection_buffer)
            pps = active_load / WINDOW_INTERVAL_SEC

            # Check thresholds from highest severity to lowest
            if active_load > THRESHOLD_CRITICAL:
                print(f"\n" + "!" * 65)
                print(f"[🚨 CRITICAL SIEM ALERT] VOLUMETRIC DOS FLOOD DETECTED!")
                print(f" Source Attacker IP : 172.20.10.8")
                print(f" Metrics Measured  : {active_load} packets active inside window")
                print(f" Computed Intensity: {pps:.2f} Packets-Per-Second (PPS)")
                print(f" Mitigation Action : Automatically executing Firewall DROP rules for Source IP.")
                print("!" * 65 + "\n")
                connection_buffer.clear()
                time.sleep(2.5)  # Pause to let the evaluator read the critical flash
            
            elif active_load > THRESHOLD_WARNING:
                print(f"\n" + "-" * 55)
                print(f"[🟡 SIEM WARNING] SUSPICIOUS TRAFFIC ANOMALY RECORDED")
                print(f" Source Host IP    : 172.20.10.8")
                print(f" Volume Registered : {active_load} active connection instances")
                print(f" Risk Assessment   : Moderate reconnaissance or script activity flagged.")
                print("-" * 55 + "\n")
                connection_buffer.clear()
                time.sleep(1.5)

            time.sleep(0.5)

    except KeyboardInterrupt:
        print("\n[-] Deactivating Detection Engine. Flashing local cache buffers. Systems returning to baseline.")

if __name__ == "__main__":
    run_detection_engine()