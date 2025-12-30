# 🔍 Enhanced Network Packet Sniffer

A powerful Python-based network packet analyzer with advanced security detection capabilities. This tool captures and analyzes network traffic in real-time, providing detailed insights into Ethernet frames, IPv4 packets, and transport layer protocols (TCP, UDP, ICMP) while actively monitoring for suspicious activity and potential security threats.

![Python Version](https://img.shields.io/badge/python-3.7+-blue.svg)
![License](https://img.shields.io/badge/license-MIT-green.svg)
![Platform](https://img.shields.io/badge/platform-Linux-lightgrey.svg)

## ✨ Features

### 📊 Core Functionality

- **Multi-Protocol Support**: Captures and parses Ethernet, IPv4, TCP, UDP, and ICMP packets
- **Real-time Analysis**: Live packet inspection with detailed header information
- **Protocol Filtering**: Focus on specific protocols (TCP, UDP, or ICMP)
- **Interface Selection**: Sniff on specific network interfaces
- **Clean Output**: Well-formatted, hierarchical packet display

### 🛡️ Security Detection & Monitoring

#### 1. Suspicious Port Detection

- Identifies 15+ commonly exploited ports associated with:
  - Backdoors (NetBus, Back Orifice, SubSeven)
  - Malware (Metasploit default listener: 4444)
  - IRC botnets (6666-6669)
  - Remote access tools (12345, 31337)
- Real-time alerts for both source and destination suspicious ports

#### 2. Service Identification

- Automatic service recognition for 20+ common ports
- Service-aware connection display: `192.168.1.10:54321 (Dynamic) → 8.8.8.8:53 (DNS)`
- Port categorization:
  - **Well-Known** (0-1023): System services
  - **Registered** (1024-49151): User services
  - **Dynamic/Private** (49152-65535): Ephemeral ports

#### 3. Attack Detection Heuristics

- **SYN Flood Detection**: Identifies potential DoS attacks via excessive SYN packets without ACK
- **ICMP Flood Detection**: Monitors for ICMP-based denial of service attacks
- **Port Scan Detection**: Recognizes reconnaissance activity when a single source probes multiple ports
- Configurable thresholds with 60-second rolling windows

#### 4. MITRE ATT&CK Framework Integration

Automatically maps detected behaviors to MITRE ATT&CK techniques:

- **T1499** - Endpoint Denial of Service (ICMP floods)
- **T1046** - Network Service Discovery (port scanning)
- **T1499.004** - Application Exploitation (SYN floods)
- **T1571** - Non-Standard Port (suspicious ports)

#### 5. Session Statistics

- Total packet count
- Packets per second calculation
- Runtime tracking
- Alert summary with top 5 threat types
- Automatic statistics display on exit

## 🚀 Installation

### Prerequisites

- **Python 3.7+**
- **Linux Operating System** (uses `AF_PACKET` sockets)
- **Root/Administrator Privileges** (required for raw socket access)

### Setup

1. Clone the repository:

```bash
git clone https://github.com/yourusername/packet-sniffer.git
cd packet-sniffer
```

2. Ensure Python 3 is installed:

```bash
python3 --version
```

3. No external dependencies required! Uses only Python standard library.

## 📖 Usage

### Basic Commands

```bash
# Sniff on default interface
sudo python3 sniffer.py

# Sniff on specific interface
sudo python3 sniffer.py -i eth0

# Sniff on wireless interface
sudo python3 sniffer.py -i wlan0

# Filter for TCP traffic only
sudo python3 sniffer.py -i eth0 -f 6

# Filter for UDP traffic only
sudo python3 sniffer.py -i eth0 -f 17

# Filter for ICMP traffic only
sudo python3 sniffer.py -i eth0 -f 1
```

### Command-Line Arguments

| Argument      | Short | Description                   | Example      |
| ------------- | ----- | ----------------------------- | ------------ |
| `--interface` | `-i`  | Network interface to sniff on | `-i eth0`    |
| `--filter`    | `-f`  | Protocol number to filter     | `-f 6` (TCP) |
| `--help`      | `-h`  | Show help message             | `-h`         |

### Protocol Filter Values

- `1` - ICMP (Internet Control Message Protocol)
- `6` - TCP (Transmission Control Protocol)
- `17` - UDP (User Datagram Protocol)

## 📸 Example Output

```
================================================================================
ENHANCED PACKET SNIFFER WITH SECURITY DETECTION
================================================================================
Interface: eth0
Filter: None
Started at: 2025-01-15 14:23:45
Press Ctrl+C to stop and view statistics
================================================================================

[Packet #1] 14:23:45.123
────────────────────────────────────────────────────────────────────────────────
Ethernet Frame:
  Destination: AA:BB:CC:DD:EE:FF, Source: 11:22:33:44:55:66, Protocol: 8
  IPv4 Packet:
    Version: 4, Header Length: 20, TTL: 64
    Protocol: 6, Source: 192.168.1.100, Target: 93.184.216.34
  TCP Segment:
    192.168.1.100:54321 (Dynamic/Private) → 93.184.216.34:443 (HTTPS)
    Sequence: 1234567890, Acknowledgement: 9876543210
    Flags: ACK, PSH

[Packet #15] 14:23:47.456
────────────────────────────────────────────────────────────────────────────────
  TCP Segment:
    10.0.0.50:49876 (Dynamic/Private) → 192.168.1.1:4444 (Metasploit Default)

🚨 SUSPICIOUS PORT DETECTED: 4444 (Metasploit Default) - Destination
   MITRE ATT&CK: T1571 - Non-Standard Port

[Packet #52] 14:23:52.789
────────────────────────────────────────────────────────────────────────────────

⚠️  ALERT: Possible Port Scan from 192.168.1.100 (12 different ports)
   MITRE ATT&CK: T1046 - Network Service Discovery

^C
================================================================================
Shutting down packet sniffer...

================================================================================
SESSION STATISTICS
================================================================================
Total Packets Captured: 1247
Runtime: 125.34 seconds
Packets per second: 9.95

Total Security Alerts: 8

Top 5 Alert Types:
  ⚠️  ALERT: 4
  🚨 SUSPICIOUS PORT DETECTED: 3
  ⚠️  ALERT: 1
```

## 🏗️ Architecture

### Core Components

```
PacketSniffer
├── Packet Capture (AF_PACKET socket)
├── Protocol Parsing
│   ├── Ethernet Frame Parser
│   ├── IPv4 Packet Parser
│   ├── TCP Segment Parser
│   ├── UDP Segment Parser
│   └── ICMP Packet Parser
├── Security Monitor
│   ├── Suspicious Port Detector
│   ├── SYN Flood Detector
│   ├── ICMP Flood Detector
│   ├── Port Scan Detector
│   └── MITRE ATT&CK Mapper
└── Statistics Engine
```

### Data Flow

```
Network Traffic → Raw Socket → Ethernet Parser → IPv4 Parser → Transport Parser
                                                      ↓
                                               Security Monitor
                                                      ↓
                                            Alert Generation + Display
```

## 🔧 Configuration

### Adjusting Detection Thresholds

Edit the `SecurityMonitor` class initialization in `sniffer.py`:

```python
# Thresholds
self.SYN_THRESHOLD = 50          # SYN packets per IP in time window
self.ICMP_THRESHOLD = 100        # ICMP packets per IP in time window
self.PORT_SCAN_THRESHOLD = 10    # Different ports from same IP
self.TIME_WINDOW = 60            # seconds
```

### Adding Custom Suspicious Ports

Modify the `SUSPICIOUS_PORTS` dictionary:

```python
SUSPICIOUS_PORTS = {
    1337: "Custom Backdoor",
    8888: "Custom Service",
    # Add your ports here
}
```

### Adding Custom Service Mappings

Modify the `COMMON_PORTS` dictionary:

```python
COMMON_PORTS = {
    80: "HTTP",
    443: "HTTPS",
    # Add your services here
}
```

## 🎯 Use Cases

### Network Security

- **Intrusion Detection**: Identify suspicious connections and attack patterns
- **Malware Analysis**: Detect C2 (Command & Control) communications
- **Network Forensics**: Investigate security incidents
- **Threat Hunting**: Proactively search for indicators of compromise

### Network Administration

- **Traffic Analysis**: Understand network usage patterns
- **Troubleshooting**: Debug connectivity issues
- **Performance Monitoring**: Identify bandwidth-heavy applications
- **Protocol Analysis**: Verify proper protocol implementation

### Education & Research

- **Learning Networking**: Understand how protocols work at a low level
- **Security Research**: Develop and test detection algorithms
- **CTF Competitions**: Analyze network challenges
- **Academic Projects**: Study network behavior and security

## ⚠️ Important Notes

### Legal & Ethical Considerations

**⚠️ WARNING**: This tool captures network traffic. Only use it on networks you own or have explicit permission to monitor.

- **Legal Compliance**: Unauthorized network monitoring may be illegal in your jurisdiction
- **Privacy**: Respect the privacy of other network users
- **Authorization**: Always obtain proper authorization before use
- **Responsible Disclosure**: Report security issues through proper channels

### Technical Limitations

- **Linux Only**: Uses Linux-specific `AF_PACKET` sockets
- **Root Required**: Raw socket access requires elevated privileges
- **No Encryption**: Cannot decrypt SSL/TLS encrypted traffic
- **Performance**: High traffic volumes may impact system performance
- **IPv4 Only**: Currently does not support IPv6

## 🛠️ Troubleshooting

### Common Issues

**Permission Denied**

```bash
Error: This program requires root/administrator privileges
```

**Solution**: Run with `sudo`

```bash
sudo python3 sniffer.py
```

**No Such Device**

```bash
Error receiving packet: [Errno 19] No such device
```

**Solution**: Check available interfaces

```bash
ip link show
# or
ifconfig
```

**High CPU Usage**

- Reduce traffic by using protocol filters (`-f`)
- Monitor specific interfaces only (`-i`)
- Increase detection thresholds in configuration

## 🔮 Future Enhancements

- [ ] IPv6 support
- [ ] PCAP file export for Wireshark analysis
- [ ] DNS query parsing and logging
- [ ] HTTP header extraction
- [ ] Session reconstruction (TCP stream reassembly)
- [ ] ARP spoofing detection
- [ ] GeoIP integration for source location
- [ ] Web-based dashboard
- [ ] Alert notifications (email, Slack, webhook)
- [ ] Machine learning-based anomaly detection
- [ ] Multi-threaded packet processing
- [ ] Custom rule engine
- [ ] Integration with SIEM systems

## 🤝 Contributing

Contributions are welcome! Please feel free to submit pull requests or open issues for bugs and feature requests.

### Development Guidelines

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

### Code Style

- Follow PEP 8 guidelines
- Add docstrings to all functions and classes
- Include type hints where appropriate
- Write descriptive commit messages

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## 👏 Acknowledgments

- Python `socket` and `struct` libraries for low-level networking
- MITRE ATT&CK Framework for threat classification
- The cybersecurity community for threat intelligence

## 📚 References

- [MITRE ATT&CK Framework](https://attack.mitre.org/)
- [RFC 791 - Internet Protocol](https://tools.ietf.org/html/rfc791)
- [RFC 793 - Transmission Control Protocol](https://tools.ietf.org/html/rfc793)
- [RFC 768 - User Datagram Protocol](https://tools.ietf.org/html/rfc768)
- [RFC 792 - Internet Control Message Protocol](https://tools.ietf.org/html/rfc792)

## 📞 Contact

- **Issues**: [GitHub Issues](https://github.com/yourusername/packet-sniffer/issues)
- **Discussions**: [GitHub Discussions](https://github.com/yourusername/packet-sniffer/discussions)

---

**⚡ Built with Python | 🔒 Security-Focused | 🚀 High Performance**

_Made with ❤️ for the cybersecurity community_
