# Packet Replay Visualizer

Browser-based network packet and log replay visualizer built with React, Vite, and standard CSS. All JSON parsing and heuristic triage run locally in the browser.

## Features
- Directed SVG topology with curved flows, node counters, and replay trails
- Protocol distribution bar and clickable anomaly sparkline timeline
- Built-in scenarios (`Default Capture`, `SSH SYN/RST Scan`, `DNS Burst & Tunneling`) plus drag-and-drop Wireshark JSON upload
- Heuristics for `TCP RST`, traffic bursts (`>5` packets / `0.5s`), port scans, DNS tunneling, and oversized ICMP
- Decoded, Raw JSON, and Top Talkers inspector tabs plus Markdown triage report export

## Export from Wireshark
```bash
tshark -r capture.pcap -T json > capture.json