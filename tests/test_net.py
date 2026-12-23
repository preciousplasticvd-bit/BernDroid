"""Destinations par app (root) et labo réseau (capture + relevé + mitmproxy). Aucun téléphone : fixtures
synthétiques de forme réelle, captures fabriquées ici octet par octet."""

import ipaddress
import json
import struct

import pytest
from conftest import FIX

from berndroid import cli, netdest, netlab, ops, pcap
from berndroid.audit import AuditLog
from berndroid.engines import net
from berndroid.registry import Registry
from berndroid.target import Target

SERIAL = "R52TEST0001"
TAB = {"manufacturer": "samsung", "model": "SM-T380", "codename": "gta2swifi"}
GOD_PW = "mot-de-passe-god-essai"
PHONE = "192.168.1.50"


@pytest.fixture
def owned(fake):
    reg = Registry()
    reg.enroll(SERIAL, TAB, "owned", "user")
    return reg


def _god(reg):
    from berndroid.session import Privileges
    p = Privileges()
    p.setup("god", GOD_PW)
    p.god_on(SERIAL, GOD_PW, reg, TAB)
    return p


# ---------- tables du noyau ----------

def test_adresses_du_noyau():
    assert net.decode_addr("0100007F") == "127.0.0.1"
    assert net.decode_addr("0000000000000000FFFF00003201A8C0") == "192.168.1.50"     # ::ffff:… → IPv4
    assert net.scope("142.250.74.110") == "internet" and net.scope("192.168.1.1") == "local"


def test_sockets_lus():
    rows = net.parse_sockets((FIX / "net" / "proc-net.txt").read_text())
    got = {(r["uid"], r["proto"], r["remote"], r["rport"], r["state"]) for r in rows}
    assert (10101, "tcp", "142.250.74.110", 443, "ESTABLISHED") in got
    assert (10233, "tcp", "93.184.216.34", 443, "ESTABLISHED") in got
    assert (10101, "tcp", "2a00:1450:4007:80c::200e", 5228, "ESTABLISHED") in got
    assert (10101, "udp", "142.250.74.110", 443, "UDP") in got                    # QUIC
    assert not any(r["state"] == "LISTEN" or r["rport"] == 0 for r in rows)


# ---------- relevé par root ----------

def test_operation_root_protegee():
    op = ops.REGISTRY["su.net_sockets"]
    assert op.su and op.needs_root and not op.modifies_state and not op.client_allowed


def test_releve_en_god(fake, owned):
    (fake / "su").write_text("ok")
    t = Target(SERIAL, registry=owned, privileges=_god(owned), audit=AuditLog())
    naps = []
    rep = netdest.run(t, duration=10, interval=5, sleep=naps.append, clock=lambda: len(naps) * 5.0)
    assert rep["schema"] == netdest.SCHEMA and rep["samples"] == 3 and naps == [5, 5]     # t = 0, 5, 10 s
    by = {a["uid"]: a for a in rep["apps"]}
    assert by[10101]["packages"] == ["com.android.backupconfirm"]                 # uid → app (pm list -U)
    assert by[10233]["packages"] == ["com.google.android.webview"]
    web = by[10233]["destinations"]
    assert [x["remote"] for x in web] == ["93.184.216.34"] and web[0]["seen"] == 3    # boucle locale ignorée
    assert by[10101]["destinations"][0]["scope"] == "internet"
    assert any(x["service"] == "notifications Google (FCM)" for x in by[10101]["destinations"])
    assert by[0]["destinations"][0]["scope"] == "local" and by[0]["packages"] == ["root"]
    assert netdest.latest(SERIAL) is not None
    assert "net_dest" in AuditLog().path.read_text()


def test_releve_refuse_sans_god(fake, owned):
    with pytest.raises(netdest.NetDestError, match="GOD requis"):
        netdest.sample(Target(SERIAL, registry=owned, audit=AuditLog()), duration=0)


def test_releve_root_refuse_par_le_telephone(fake, owned):
    (fake / "su").write_text("deny")
    t = Target(SERIAL, registry=owned, privileges=_god(owned), audit=AuditLog())
    with pytest.raises(netdest.NetDestError, match="root refusé"):
        netdest.sample(t, duration=10, interval=5, sleep=lambda s: None, clock=iter(range(0, 100, 5)).__next__)


def test_releve_refuse_sur_client(fake):
    from datetime import date, timedelta
    reg = Registry()
    reg.enroll(SERIAL, TAB, "client", "Client A", note="autorisation écrite n° 1",
               until=(date.today() + timedelta(days=5)).isoformat())
    from berndroid.levels import Level
    (fake / "su").write_text("ok")
    with pytest.raises(ops.OperationRefused, match="interdite sur un appareil client"):
        netdest.sample(Target(SERIAL, registry=reg, level=Level.GOD, audit=AuditLog()), duration=0)


def test_cli_net_dest_sans_god(fake, owned, capsys):
    assert cli.main(["net-dest", SERIAL, "--duration", "0"]) == 1
    assert "GOD requis" in capsys.readouterr().err


# ---------- captures fabriquées ----------

def _ip4(src, dst, proto, payload):
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0, 64, proto, 0,
                    ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed)
    return h + payload


def _eth(ip_pkt):
    return b"\x02" * 6 + b"\x04" * 6 + b"\x08\x00" + ip_pkt


def _udp(sp, dp, data):
    return struct.pack("!HHHH", sp, dp, 8 + len(data), 0) + data


def _tcp(sp, dp, data):
    return struct.pack("!HHIIBBHHH", sp, dp, 1, 1, 5 << 4, 0x18, 65535, 0, 0) + data


def _qname(name):
    return b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0"


def _dns_response():
    q = _qname("Tracker.Example.com") + struct.pack("!HH", 1, 1)
    cname = b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 60, len(_qname("edge.cdn.example"))) + _qname("edge.cdn.example")
    off = 12 + len(q) + len(cname) - len(_qname("edge.cdn.example"))
    a = struct.pack("!H", 0xC000 | off) + struct.pack("!HHIH", 1, 1, 60, 4) + ipaddress.IPv4Address("142.250.74.110").packed
    return struct.pack("!HHHHHH", 7, 0x8180, 1, 2, 0, 0) + q + cname + a


def _client_hello(host):
    sni = struct.pack("!HBH", len(host) + 3, 0, len(host)) + host.encode()
    ext = struct.pack("!HH", 0, len(sni)) + sni
    body = b"\x03\x03" + b"\x11" * 32 + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00" + struct.pack("!H", len(ext)) + ext
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def _packets():
    return [
        _eth(_ip4(PHONE, "192.168.1.1", 17, _udp(40000, 53, b"\x00\x07\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
                                             + _qname("tracker.example.com") + b"\x00\x01\x00\x01"))),
        _eth(_ip4("192.168.1.1", PHONE, 17, _udp(53, 40000, _dns_response()))),
        _eth(_ip4(PHONE, "93.184.216.34", 6, _tcp(42000, 443, _client_hello("api.suspect.example")))),
        _eth(_ip4("93.184.216.34", PHONE, 6, _tcp(443, 42000, b"\x17" * 5000))),
        _eth(_ip4(PHONE, "142.250.74.110", 6, _tcp(41234, 443, b"\x17" * 300))),
        _eth(_ip4(PHONE, "151.101.1.1", 6, _tcp(50000, 80, b"GET /ping?id=42 HTTP/1.1\r\nHost: Plain.Example.net\r\n\r\n"))),
        _eth(_ip4("10.9.9.9", "8.8.8.8", 17, _udp(1, 53, b"\x00" * 20))),       # autre appareil
    ]


def _write_pcap(path, pkts):
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, p in enumerate(pkts):
            fh.write(struct.pack("<IIII", 1797500000 + i, 0, len(p), len(p)) + p)


def _write_pcapng(path, pkts):
    def block(t, body):
        body += b"\0" * (-len(body) % 4)
        return struct.pack("<II", t, len(body) + 12) + body + struct.pack("<I", len(body) + 12)
    with open(path, "wb") as fh:
        fh.write(block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)))
        fh.write(block(1, struct.pack("<HHI", 1, 0, 65535) + struct.pack("<HHB3x", 9, 1, 6) + b"\0\0\0\0"))
        for i, p in enumerate(pkts):
            ts = (1797500000 + i) * 1_000_000
            fh.write(block(6, struct.pack("<IIIII", 0, ts >> 32, ts & 0xFFFFFFFF, len(p), len(p)) + p))


@pytest.mark.parametrize("writer", [_write_pcap, _write_pcapng])
def test_capture_lue(tmp_path, writer):
    f = tmp_path / "cap"
    writer(f, _packets())
    cap = pcap.analyze(str(f), phone_ips=[PHONE])
    assert cap["packets"] == 7 and cap["devices"] == [PHONE] and cap["first"].startswith("2026")
    assert cap["names"]["93.184.216.34"]["sni"] == ["api.suspect.example"]
    assert set(cap["names"]["142.250.74.110"]["dns"]) == {"tracker.example.com"}
    assert cap["names"]["151.101.1.1"]["http"] == ["plain.example.net"]
    flow = next(x for x in cap["flows"] if x["remote"] == "93.184.216.34")
    assert flow["received"] == 20 + 20 + 5000 and flow["sent"] > 0
    assert {"device": PHONE, "name": "tracker.example.com", "count": 1} in cap["queries"]
    assert not any(x["device"] == "10.9.9.9" for x in cap["flows"])                # autre appareil exclu


def test_capture_illisible(tmp_path):
    f = tmp_path / "x.pcap"
    f.write_bytes(b"pas une capture")
    with pytest.raises(netlab.NetLabError, match="capture illisible"):
        netlab.run(pcap_path=str(f), dest_paths=[])


# ---------- croisement ----------

def _dest(tmp_path):
    rep = {"schema": "berndroid.net-dest/1", "serial": SERIAL, "started": "A", "stopped": "B", "samples": 3,
           "apps": [{"uid": 10233, "packages": ["com.example.suspect"], "destinations": [
               {"proto": "tcp", "remote": "93.184.216.34", "rport": 443, "scope": "internet", "seen": 3}]},
                    {"uid": 10101, "packages": ["com.example.news"], "destinations": [
               {"proto": "tcp", "remote": "142.250.74.110", "rport": 443, "scope": "internet", "seen": 1}]}]}
    p = tmp_path / "dest.json"
    p.write_text(json.dumps(rep))
    return p


def _har(tmp_path):
    har = {"log": {"entries": [
        {"request": {"method": "POST", "url": "https://api.suspect.example/v1/upload?imei=123&token=secret",
                     "bodySize": 2048, "headers": [{"name": "Cookie", "value": "SECRET"}]},
         "response": {"status": 200, "content": {"size": 12, "text": "corps-secret"}},
         "serverIPAddress": "93.184.216.34", "startedDateTime": "2026-12-17T22:00:00Z"},
        {"request": {"method": "GET", "url": "https://tracker.example.com/p"}, "response": {"status": 204}}]}}
    p = tmp_path / "flows.har"
    p.write_text(json.dumps(har))
    return p


def test_labo_croise_tout(tmp_path, fake, capsys):
    cap = tmp_path / "cap.pcapng"
    _write_pcapng(cap, _packets())
    assert cli.main(["net-lab", "--pcap", str(cap), "--dest", str(_dest(tmp_path)), "--har", str(_har(tmp_path)),
                     "--phone-ip", PHONE, "--json"]) == 0
    rep = json.loads(capsys.readouterr().out)
    assert rep["schema"] == netlab.SCHEMA
    sus = next(a for a in rep["apps"] if a["packages"] == ["com.example.suspect"])
    assert sus["names"] == ["api.suspect.example"] and sus["received"] == 5040
    news = next(a for a in rep["apps"] if a["packages"] == ["com.example.news"])
    assert news["names"] == ["tracker.example.com"]
    un = {u["ip"]: u for u in rep["unattributed"]}
    assert un["151.101.1.1"]["names"] == ["plain.example.net"]                    # vu, sans app identifiée
    req = {r["host"]: r for r in rep["requests"]}
    assert req["api.suspect.example"]["apps"] == ["com.example.suspect"]
    assert req["api.suspect.example"]["path"] == "/v1/upload" and req["api.suspect.example"]["query"] is True
    assert req["tracker.example.com"]["apps"] == ["com.example.news"]             # par le nom DNS
    raw = json.dumps(rep)
    assert "secret" not in raw.lower() and "imei" not in raw                     # ni cookies, ni corps, ni paramètres
    assert "net_lab" in AuditLog().path.read_text()


def test_labo_sans_releve(tmp_path, fake, capsys):
    cap = tmp_path / "cap.pcap"
    _write_pcap(cap, _packets())
    assert cli.main(["net-lab", "--pcap", str(cap), "--phone-ip", PHONE]) == 0
    out = capsys.readouterr().out
    assert "api.suspect.example" in out and "Sans relevé net-dest" in out


def test_labo_sans_source(fake, capsys):
    assert cli.main(["net-lab"]) == 1
    assert "au moins une capture" in capsys.readouterr().err
