"""Unit tests for rule-based intrusion and DDoS detection."""

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw

from netsentinel.detection import AttackType, RuleDetector
from netsentinel.flow import FlowTracker
from netsentinel.parsers import parse_packet


def test_syn_flood_rule():
    detector = RuleDetector(syn_threshold=10, syn_window=5.0, cooldown_sec=60.0)
    tracker = FlowTracker()
    alerts = []
    for i in range(12):
        pkt = parse_packet(
            bytes(Ether() / IP(src="10.0.0.9", dst="10.0.0.20") / TCP(sport=10000 + i, dport=80, flags="S")),
            timestamp=100.0 + i * 0.01,
        )
        tracker.update(pkt)
        alerts.extend(detector.evaluate(pkt, tracker))

    assert any(a.attack_type == AttackType.SYN_FLOOD for a in alerts)
    syn_alert = next(a for a in alerts if a.attack_type == AttackType.SYN_FLOOD)
    assert syn_alert.source_ip == "10.0.0.9"
    assert syn_alert.target_ip == "10.0.0.20"
    assert "half-open" in syn_alert.explanation


def test_port_scan_rule():
    detector = RuleDetector(scan_threshold=10, scan_window=5.0, cooldown_sec=60.0)
    alerts = []
    for port in range(20, 35):
        pkt = parse_packet(
            bytes(Ether() / IP(src="10.0.0.9", dst="10.0.0.20") / TCP(sport=55555, dport=port, flags="S")),
            timestamp=200.0 + port * 0.01,
        )
        alerts.extend(detector.evaluate(pkt))

    assert any(a.attack_type == AttackType.PORT_SCAN for a in alerts)
    scan_alert = next(a for a in alerts if a.attack_type == AttackType.PORT_SCAN)
    assert scan_alert.evidence["distinct_ports"] >= 10


def test_icmp_and_udp_flood_rules():
    detector = RuleDetector(icmp_threshold=10, udp_threshold=10, cooldown_sec=60.0)
    icmp_alerts = []
    udp_alerts = []
    for i in range(12):
        p_icmp = parse_packet(
            bytes(Ether() / IP(src="10.0.0.9", dst="10.0.0.20") / ICMP(type=8, code=0)),
            timestamp=300.0 + i * 0.01,
        )
        icmp_alerts.extend(detector.evaluate(p_icmp))

        p_udp = parse_packet(
            bytes(Ether() / IP(src="10.0.0.9", dst="10.0.0.20") / UDP(sport=40000, dport=9999) / Raw(b"x" * 64)),
            timestamp=300.0 + i * 0.01,
        )
        udp_alerts.extend(detector.evaluate(p_udp))

    assert any(a.attack_type == AttackType.ICMP_FLOOD for a in icmp_alerts)
    assert any(a.attack_type == AttackType.UDP_FLOOD for a in udp_alerts)


def test_arp_spoofing_rule():
    detector = RuleDetector()
    legit = parse_packet(
        bytes(Ether(src="aa:bb:cc:dd:ee:01") / ARP(op=2, hwsrc="aa:bb:cc:dd:ee:01", psrc="10.0.0.1", pdst="10.0.0.20")),
        timestamp=400.0,
    )
    assert detector.evaluate(legit) == []

    spoof = parse_packet(
        bytes(Ether(src="de:ad:be:ef:00:99") / ARP(op=2, hwsrc="de:ad:be:ef:00:99", psrc="10.0.0.1", pdst="10.0.0.20")),
        timestamp=401.0,
    )
    alerts = detector.evaluate(spoof)
    assert len(alerts) == 1
    assert alerts[0].attack_type == AttackType.ARP_SPOOFING
    assert "aa:bb:cc:dd:ee:01" in alerts[0].explanation
    assert "de:ad:be:ef:00:99" in alerts[0].explanation


def test_dns_amplification_rule():
    detector = RuleDetector(dns_min_bytes=200, dns_ratio=3.0)
    alerts = []
    # Small query from victim
    q = parse_packet(
        bytes(
            Ether()
            / IP(src="10.0.0.20", dst="8.8.8.8")
            / UDP(sport=51000, dport=53)
            / DNS(id=0x1111, rd=1, qd=DNSQR(qname="amp.test", qtype="TXT"))
        ),
        timestamp=500.0,
    )
    detector.evaluate(q)

    # Large amplified responses toward victim
    big_txt = "A" * 400
    for i in range(4):
        r = parse_packet(
            bytes(
                Ether()
                / IP(src="8.8.8.8", dst="10.0.0.20")
                / UDP(sport=53, dport=51000)
                / DNS(
                    id=0x1111,
                    qr=1,
                    qd=DNSQR(qname="amp.test", qtype="TXT"),
                    an=DNSRR(rrname="amp.test", type="TXT", ttl=60, rdata=big_txt),
                )
            ),
            timestamp=500.1 + i * 0.05,
        )
        alerts.extend(detector.evaluate(r))

    assert any(a.attack_type == AttackType.DNS_AMPLIFICATION for a in alerts)
