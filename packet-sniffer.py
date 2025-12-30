import socket
import struct
import textwrap
import argparse
import signal
import sys
import time
from typing import Protocol, Tuple, Optional, Dict, Set
from dataclasses import dataclass
from enum import Enum
from collections import defaultdict, Counter
from datetime import datetime

class ProtocolType(Enum):
    ICMP = 1
    TCP = 6
    UDP = 17
    IPV4 = 8

# Common port mappings
COMMON_PORTS = {
    20: "FTP-DATA",
    21: "FTP",
    22: "SSH",
    23: "TELNET",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP-Proxy",
    8443: "HTTPS-Alt",
    27017: "MongoDB"
}

# Suspicious ports commonly used in attacks
SUSPICIOUS_PORTS = {
    1337: "LEET (Common Backdoor)",
    31337: "Back Orifice",
    4444: "Metasploit Default",
    5555: "Android Debug/Backdoor",
    6666: "IRC Backdoor",
    6667: "IRC",
    6668: "IRC",
    6669: "IRC",
    12345: "NetBus",
    27374: "SubSeven",
    54321: "Back Orifice 2000",
    1234: "Common Backdoor",
    9999: "Common Backdoor",
    8888: "Common Backdoor",
    7777: "Common Backdoor"
}

# MITRE ATT&CK Technique Mapping
MITRE_MAP = {
    "ICMP_FLOOD": "T1499 - Endpoint Denial of Service",
    "PORT_SCAN": "T1046 - Network Service Discovery",
    "SYN_FLOOD": "T1499.004 - Application or System Exploitation",
    "SUSPICIOUS_PORT": "T1571 - Non-Standard Port",
    "ARP_SPOOF": "T1557.002 - ARP Cache Poisoning"
}

@dataclass
class EthernetFrame:
    dest_mac: str
    source_mac: str
    protocol: int
    data: bytes

@dataclass
class IPv4Packet:
    version: int
    header_length: int
    ttl: int
    protocol: int
    source: str
    target: str
    data: bytes

@dataclass
class ICMPPacket:
    type: int
    code: int
    checksum: int
    data: bytes

@dataclass
class TCPSegment:
    src_port: int
    dest_port: int
    sequence: int
    acknowledgment: int
    flags: dict
    data: bytes

@dataclass
class UDPSegment:
    src_port: int
    dest_port: int
    length: int
    data: bytes

class SecurityMonitor:
    """Monitor and detect suspicious network activity."""
    
    def __init__(self):
        self.syn_counter = defaultdict(int)
        self.icmp_counter = defaultdict(int)
        self.port_scan_tracker = defaultdict(set)  # IP -> set of ports
        self.connection_tracker = defaultdict(int)
        self.last_reset = time.time()
        self.alerts = []
        
        # Thresholds
        self.SYN_THRESHOLD = 50  # SYN packets per IP in window
        self.ICMP_THRESHOLD = 100  # ICMP packets per IP in window
        self.PORT_SCAN_THRESHOLD = 10  # Different ports from same IP
        self.TIME_WINDOW = 60  # seconds
    
    def reset_counters(self):
        """Reset counters periodically."""
        current_time = time.time()
        if current_time - self.last_reset > self.TIME_WINDOW:
            self.syn_counter.clear()
            self.icmp_counter.clear()
            self.port_scan_tracker.clear()
            self.last_reset = current_time
    
    def check_syn_flood(self, src_ip: str, flags: dict) -> Optional[str]:
        """Detect potential SYN flood attacks."""
        if flags.get("SYN") and not flags.get("ACK"):
            self.syn_counter[src_ip] += 1
            if self.syn_counter[src_ip] > self.SYN_THRESHOLD:
                alert = f"⚠️  ALERT: Possible SYN Flood from {src_ip} ({self.syn_counter[src_ip]} SYN packets)"
                mitre = MITRE_MAP["SYN_FLOOD"]
                return f"{alert}\n   MITRE ATT&CK: {mitre}"
        return None
    
    def check_icmp_flood(self, src_ip: str) -> Optional[str]:
        """Detect potential ICMP flood attacks."""
        self.icmp_counter[src_ip] += 1
        if self.icmp_counter[src_ip] > self.ICMP_THRESHOLD:
            alert = f"⚠️  ALERT: Possible ICMP Flood from {src_ip} ({self.icmp_counter[src_ip]} packets)"
            mitre = MITRE_MAP["ICMP_FLOOD"]
            return f"{alert}\n   MITRE ATT&CK: {mitre}"
        return None
    
    def check_port_scan(self, src_ip: str, dest_port: int) -> Optional[str]:
        """Detect potential port scanning behavior."""
        self.port_scan_tracker[src_ip].add(dest_port)
        if len(self.port_scan_tracker[src_ip]) > self.PORT_SCAN_THRESHOLD:
            alert = f"⚠️  ALERT: Possible Port Scan from {src_ip} ({len(self.port_scan_tracker[src_ip])} different ports)"
            mitre = MITRE_MAP["PORT_SCAN"]
            return f"{alert}\n   MITRE ATT&CK: {mitre}"
        return None
    
    def check_suspicious_port(self, port: int, direction: str) -> Optional[str]:
        """Check if port is suspicious."""
        if port in SUSPICIOUS_PORTS:
            alert = f"🚨 SUSPICIOUS PORT DETECTED: {port} ({SUSPICIOUS_PORTS[port]}) - {direction}"
            mitre = MITRE_MAP["SUSPICIOUS_PORT"]
            return f"{alert}\n   MITRE ATT&CK: {mitre}"
        return None

class PacketSniffer:
    """A class to handle packet sniffing operations."""
    
    def __init__(self, interface: str = None, filter_protocol: Optional[ProtocolType] = None):
        """
        Initialize the packet sniffer.
        
        Args:
            interface: Network interface to sniff on
            filter_protocol: Protocol to filter packets by
        """
        self.interface = interface
        self.filter_protocol = filter_protocol
        self.running = True
        self.conn = None
        self.security_monitor = SecurityMonitor()
        self.packet_count = 0
        self.start_time = time.time()
        
        # Setup signal handlers
        signal.signal(signal.SIGINT, self.signal_handler)
        signal.signal(signal.SIGTERM, self.signal_handler)

    def signal_handler(self, signum, frame):
        """Handle shutdown signals gracefully."""
        print("\n" + "="*80)
        print("Shutting down packet sniffer...")
        self.print_statistics()
        if self.conn:
            self.conn.close()
        sys.exit(0)

    def print_statistics(self):
        """Print session statistics."""
        runtime = time.time() - self.start_time
        print("\n" + "="*80)
        print("SESSION STATISTICS")
        print("="*80)
        print(f"Total Packets Captured: {self.packet_count}")
        print(f"Runtime: {runtime:.2f} seconds")
        print(f"Packets per second: {self.packet_count/runtime:.2f}")
        
        if self.security_monitor.alerts:
            print(f"\nTotal Security Alerts: {len(self.security_monitor.alerts)}")
            print("\nTop 5 Alert Types:")
            alert_types = Counter([a.split(':')[0] for a in self.security_monitor.alerts])
            for alert_type, count in alert_types.most_common(5):
                print(f"  {alert_type}: {count}")

    def start(self):
        """Start the packet sniffer."""
        try:
            self.conn = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
            if self.interface:
                self.conn.bind((self.interface, 0))
            
            print("="*80)
            print("ENHANCED PACKET SNIFFER WITH SECURITY DETECTION")
            print("="*80)
            print(f"Interface: {self.interface or 'default'}")
            print(f"Filter: {self.filter_protocol.name if self.filter_protocol else 'None'}")
            print(f"Started at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
            print("Press Ctrl+C to stop and view statistics")
            print("="*80 + "\n")
            
            while self.running:
                try:
                    raw_data, addr = self.conn.recvfrom(65536)
                    self.packet_count += 1
                    self.security_monitor.reset_counters()
                    self.process_packet(raw_data)
                except socket.error as e:
                    print(f"Error receiving packet: {e}")
                    continue
                    
        except PermissionError:
            print("Error: This program requires root/administrator privileges")
            sys.exit(1)
        except Exception as e:
            print(f"Unexpected error: {e}")
            sys.exit(1)

    def get_service_name(self, port: int) -> str:
        """Get service name for a port."""
        if port in COMMON_PORTS:
            return COMMON_PORTS[port]
        elif port < 1024:
            return "Well-Known"
        elif port < 49152:
            return "Registered"
        else:
            return "Dynamic/Private"

    def process_packet(self, raw_data: bytes):
        """Process a single packet."""
        try:
            eth_frame = self.ethernet_frame(raw_data)
            print(f"\n[Packet #{self.packet_count}] {datetime.now().strftime('%H:%M:%S.%f')[:-3]}")
            print("─"*80)
            print(f"Ethernet Frame:")
            print(f"  Destination: {eth_frame.dest_mac}, Source: {eth_frame.source_mac}, Protocol: {eth_frame.protocol}")

            if eth_frame.protocol == ProtocolType.IPV4.value:
                ip_packet = self.ipv4_packet(eth_frame.data)
                print(f"  IPv4 Packet:")
                print(f"    Version: {ip_packet.version}, Header Length: {ip_packet.header_length}, TTL: {ip_packet.ttl}")
                print(f"    Protocol: {ip_packet.protocol}, Source: {ip_packet.source}, Target: {ip_packet.target}")

                if self.filter_protocol and ip_packet.protocol != self.filter_protocol.value:
                    return

                if ip_packet.protocol == ProtocolType.ICMP.value:
                    self.process_icmp(ip_packet.source, ip_packet.data)
                elif ip_packet.protocol == ProtocolType.TCP.value:
                    self.process_tcp(ip_packet.source, ip_packet.target, ip_packet.data)
                elif ip_packet.protocol == ProtocolType.UDP.value:
                    self.process_udp(ip_packet.source, ip_packet.target, ip_packet.data)
                else:
                    print("  Data:")
                    print(self.format_multiline_data("    ", ip_packet.data))
            else:
                print("Data:")
                print(self.format_multiline_data("  ", eth_frame.data))

        except Exception as e:
            print(f"Error processing packet: {e}")

    def ethernet_frame(self, data: bytes) -> EthernetFrame:
        """Unpack ethernet frame."""
        dest_mac, source_mac, proto = struct.unpack('! 6s 6s H', data[:14])
        return EthernetFrame(
            dest_mac=self.get_mac_addr(dest_mac),
            source_mac=self.get_mac_addr(source_mac),
            protocol=socket.htons(proto),
            data=data[14:]
        )

    def ipv4_packet(self, data: bytes) -> IPv4Packet:
        """Unpack IPv4 packet."""
        version_header_length = data[0]
        version = version_header_length >> 4
        header_length = (version_header_length & 15) * 4
        ttl, proto, src, target = struct.unpack('! 8x B B 2x 4s 4s', data[:20])
        return IPv4Packet(
            version=version,
            header_length=header_length,
            ttl=ttl,
            protocol=proto,
            source=self.ipv4(src),
            target=self.ipv4(target),
            data=data[header_length:]
        )

    def process_icmp(self, src_ip: str, data: bytes):
        """Process ICMP packet."""
        icmp_type, code, checksum = struct.unpack('! B B H', data[:4])
        print(f"  ICMP Packet:")
        print(f"    Type: {icmp_type}, Code: {code}, Checksum: {checksum}")
        
        # Security checks
        alert = self.security_monitor.check_icmp_flood(src_ip)
        if alert:
            print(f"\n{alert}\n")
            self.security_monitor.alerts.append(alert)
        
        print("    Data")
        print(self.format_multiline_data("      ", data[4:]))

    def process_tcp(self, src_ip: str, dest_ip: str, data: bytes):
        """Process TCP segment."""
        tcp = self.tcp_segment(data)
        
        # Get service names
        src_service = self.get_service_name(tcp.src_port)
        dest_service = self.get_service_name(tcp.dest_port)
        
        print(f"  TCP Segment:")
        print(f"    {src_ip}:{tcp.src_port} ({src_service}) → {dest_ip}:{tcp.dest_port} ({dest_service})")
        print(f"    Sequence: {tcp.sequence}, Acknowledgement: {tcp.acknowledgment}")
        print("    Flags:", end="")
        active_flags = [flag for flag, value in tcp.flags.items() if value]
        print(f" {', '.join(active_flags) if active_flags else 'None'}")
        
        # Security checks
        alerts = []
        
        # Check for SYN flood
        syn_alert = self.security_monitor.check_syn_flood(src_ip, tcp.flags)
        if syn_alert:
            alerts.append(syn_alert)
        
        # Check for port scanning
        scan_alert = self.security_monitor.check_port_scan(src_ip, tcp.dest_port)
        if scan_alert:
            alerts.append(scan_alert)
        
        # Check suspicious ports
        src_port_alert = self.security_monitor.check_suspicious_port(tcp.src_port, "Source")
        if src_port_alert:
            alerts.append(src_port_alert)
        
        dest_port_alert = self.security_monitor.check_suspicious_port(tcp.dest_port, "Destination")
        if dest_port_alert:
            alerts.append(dest_port_alert)
        
        # Print all alerts
        if alerts:
            print()
            for alert in alerts:
                print(f"{alert}")
                self.security_monitor.alerts.append(alert)
            print()
        
        if tcp.data:
            print("    Data:")
            print(self.format_multiline_data("      ", tcp.data))

    def process_udp(self, src_ip: str, dest_ip: str, data: bytes):
        """Process UDP segment."""
        udp = self.udp_segment(data)
        
        # Get service names
        src_service = self.get_service_name(udp.src_port)
        dest_service = self.get_service_name(udp.dest_port)
        
        print(f"  UDP Segment:")
        print(f"    {src_ip}:{udp.src_port} ({src_service}) → {dest_ip}:{udp.dest_port} ({dest_service})")
        print(f"    Length: {udp.length}")
        
        # Security checks
        alerts = []
        
        # Check suspicious ports
        src_port_alert = self.security_monitor.check_suspicious_port(udp.src_port, "Source")
        if src_port_alert:
            alerts.append(src_port_alert)
        
        dest_port_alert = self.security_monitor.check_suspicious_port(udp.dest_port, "Destination")
        if dest_port_alert:
            alerts.append(dest_port_alert)
        
        # Print all alerts
        if alerts:
            print()
            for alert in alerts:
                print(f"{alert}")
                self.security_monitor.alerts.append(alert)
            print()
        
        if udp.data:
            print("    Data:")
            print(self.format_multiline_data("      ", udp.data))

    @staticmethod
    def get_mac_addr(bytes_addr: bytes) -> str:
        """Return properly formatted MAC address."""
        bytes_str = map('{:02x}'.format, bytes_addr)
        return ':'.join(bytes_str).upper()

    @staticmethod
    def ipv4(addr: bytes) -> str:
        """Return properly formatted IPv4 address."""
        return '.'.join(map(str, addr))

    @staticmethod
    def tcp_segment(data: bytes) -> TCPSegment:
        """Unpack TCP segment."""
        (src_port, dest_port, sequence, acknowledgment, offset_reserved_flags) = struct.unpack('! H H L L H', data[:14])
        offset = (offset_reserved_flags >> 12) * 4
        flags = {
            'URG': (offset_reserved_flags & 32) >> 5,
            'ACK': (offset_reserved_flags & 16) >> 4,
            'PSH': (offset_reserved_flags & 8) >> 3,
            'RST': (offset_reserved_flags & 4) >> 2,
            'SYN': (offset_reserved_flags & 2) >> 1,
            'FIN': offset_reserved_flags & 1
        }
        return TCPSegment(
            src_port=src_port,
            dest_port=dest_port,
            sequence=sequence,
            acknowledgment=acknowledgment,
            flags=flags,
            data=data[offset:]
        )

    @staticmethod
    def udp_segment(data: bytes) -> UDPSegment:
        """Unpack UDP segment."""
        src_port, dest_port, size = struct.unpack('! H H 2x H', data[:8])
        return UDPSegment(
            src_port=src_port,
            dest_port=dest_port,
            length=size,
            data=data[8:]
        )

    @staticmethod
    def format_multiline_data(prefix: str, string: bytes, size: int = 80) -> str:
        """Format data for multi-line output."""
        size -= len(prefix)
        if isinstance(string, bytes):
            string = ''.join(r'\x{:02x}'.format(byte) for byte in string)
            if size % 2:
                size -= 1
        return '\n'.join([prefix + line for line in textwrap.wrap(string, size)])

def main():
    parser = argparse.ArgumentParser(
        description='Enhanced Packet Sniffer with Security Detection',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  sudo python3 sniffer.py -i eth0
  sudo python3 sniffer.py -i wlan0 -f 6
  sudo python3 sniffer.py --interface eth0 --filter 17

Security Features:
  - Suspicious port detection (backdoors, malware)
  - SYN flood detection
  - ICMP flood detection
  - Port scan detection
  - MITRE ATT&CK technique mapping
  - Service identification
        """
    )
    parser.add_argument('-i', '--interface', help='Network interface to sniff on')
    parser.add_argument('-f', '--filter', type=int, help='Protocol number to filter (1=ICMP, 6=TCP, 17=UDP)')
    args = parser.parse_args()

    filter_protocol = None
    if args.filter:
        try:
            filter_protocol = ProtocolType(args.filter)
        except ValueError:
            print(f"Invalid protocol number: {args.filter}")
            sys.exit(1)

    sniffer = PacketSniffer(args.interface, filter_protocol)
    sniffer.start()

if __name__ == '__main__':
    main()