from orchestrator.logger import log
from orchestrator.metrics import increment_packets

try:
    from scapy.all import IP, UDP, TCP, ICMP, DNS, DNSQR, send
    _SCAPY = True
except Exception:
    _SCAPY = False

def run_scapy(data: dict):
    target = data.get("target", "127.0.0.1")
    protocol = data.get("protocol", "UDP").upper()
    port = data.get("port", 12345)
    count = data.get("count", 1)

    log("INFO", "Scapy", f"Sending {count}x {protocol} → {target}:{port}")

    for i in range(count):
        try:
            if protocol == "UDP":
                pkt = IP(dst=target) / UDP(dport=port) / b"AI-Traffic-Gen"
                send(pkt, verbose=False)

            elif protocol == "TCP":
                pkt = IP(dst=target) / TCP(dport=port, flags="S")
                send(pkt, verbose=False)

            elif protocol == "ICMP":
                pkt = IP(dst=target) / ICMP()
                send(pkt, verbose=False)

            elif protocol == "DNS":
                pkt = IP(dst=target) / UDP(dport=53) / DNS(rd=1, qd=DNSQR(qname="test.example.com"))
                send(pkt, verbose=False)

            elif protocol == "SIP":
                sip_msg = b"INVITE sip:test@" + target.encode() + b" SIP/2.0\r\n"
                pkt = IP(dst=target) / UDP(dport=5060) / sip_msg
                send(pkt, verbose=False)

        except Exception as e:
            log("ERROR", "Scapy", f"Packet {i+1} failed: {e}")
            raise
        else:
            increment_packets()

    log("INFO", "Scapy", f"Done — sent {count} {protocol} packets to {target}")
