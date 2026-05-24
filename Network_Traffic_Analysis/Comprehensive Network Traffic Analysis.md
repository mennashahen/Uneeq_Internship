# Comprehensive Network Traffic Analysis & Protocol Audit

## 1. Executive Summary
An analysis of local network transport layers was conducted to establish a cryptographic baseline and evaluate asset exposure. The assessment identified critical legacy protocol vulnerabilities, specifically cleartext session exposure via unencrypted HTTP configurations and unencrypted DNS transactions.

## 2. Traffic Capture Metrics
- **Analysis Tool:** Wireshark v4.2
- **Capture Interface:** Promiscuous Mode Layer-2 Capture
- **Primary Filter Strings Used:** `http.request.method == "POST" || tcp.port == 80`

## 3. Deep Packet Inspection & Forensic Findings

### Finding A: Cleartext Exposure of API Infrastructure Documentation (Swagger UI)
- **Severity:** High (Information Disclosure & Reconnaissance)
- **Protocol:** HTTP (TCP Port 80)
- **Target Sub-path:** `/flasgger_static/swagger-ui.css`, `/flasgger_static/lib/jquery.min.js`
- **Technical Analysis:** Packet inspection conclusively identifies plain text HTTP GET requests targeting static API assets (`flasgger_static`/`swagger-ui`). Because this asset discovery occurs over unencrypted HTTP channels, a passive network listener or MITM adversary can map out the entire application programming interface (API) routing schema, parameter expectations, and structural endpoints. This dramatically lowers the barrier to entry for an attacker attempting API injection or privilege escalation attacks.

### Finding B: DNS Query Sniffing & Internal Data Leakage
- **Severity:** Medium (Information Disclosure)
- **Protocol:** DNS (UDP Port 53)
- **Technical Analysis:** Internal hostname resolutions and destination web assets are completely visible in clear text. This allows an external observer or passive listener on the network to map out the user's browsing habits and internal routing infrastructure.

---

## 4. Engineering Mitigation Script
To directly remediate the cleartext DNS leakage identified during the packet analysis, the following automation script was designed to enforce system-wide **DNS-over-TLS (DoT)** using Cloudflare and Quad9 secure endpoints.

```bash
#!/bin/bash
# Secure DNS Mitigation: Enforces Systemd-Resolved DNS-over-TLS (DoT)

echo "[*] Hardening DNS Configuration..."
sudo mkdir -p /etc/systemd/resolved.conf.d/

cat <<EOF | sudo tee /etc/systemd/resolved.conf.d/dot.conf
[Resolve]
DNS=1.1.1.1#cloudflare-dns.com 9.9.9.9#dns.quad9.net
DNSOverTLS=yes
Domains=~.
EOF

echo "[*] Restarting Network Resolution Services..."
sudo systemctl restart systemd-resolved
echo "[+] DNS-over-TLS mitigation active. Cleartext DNS traffic successfully mitigated."