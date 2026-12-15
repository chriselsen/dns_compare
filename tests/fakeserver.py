"""A tiny fake authoritative DNS server for tests.

It answers from a zone given as BIND text, over UDP and TCP, on an ephemeral port.
Special names:
  timeout*   queries are silently dropped
  servfail*  answered with SERVFAIL
Names at or below a delegation (an NS record that is not at the apex) get a referral.
AXFR is answered over TCP in a single message, or REFUSED if refuse_axfr is set.
"""
import socket
import struct
import threading

import dns.flags
import dns.message
import dns.name
import dns.rdataclass
import dns.rcode
import dns.rdatatype
import dns.rrset
import dns.zone


class FakeServer:
    def __init__(self, zone_text, origin="example.com.", host="127.0.0.1", refuse_axfr=False):
        self.host = host
        self.origin = dns.name.from_text(origin)
        self.zone = dns.zone.from_text(zone_text, origin=origin, relativize=False)
        self.refuse_axfr = refuse_axfr
        self.queries = []           # (qname, qtype, transport) of every query seen
        self._stop = threading.Event()
        self._udp, self._tcp = self._bind(host)
        self.port = self._udp.getsockname()[1]
        self._tcp.listen(8)
        for sock in (self._udp, self._tcp):
            sock.settimeout(0.1)
        self._threads = [threading.Thread(target=self._serve_udp, daemon=True),
                         threading.Thread(target=self._serve_tcp, daemon=True)]

    @staticmethod
    def _bind(host):
        """Bind UDP and TCP to the same free port. The OS picks the UDP port, and the TCP
        port with that number can already be taken, so try again with another one."""
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        for _ in range(50):
            udp = socket.socket(family, socket.SOCK_DGRAM)
            tcp = socket.socket(family, socket.SOCK_STREAM)
            try:
                tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                udp.bind((host, 0))
                tcp.bind((host, udp.getsockname()[1]))
                return udp, tcp
            except OSError:
                udp.close()
                tcp.close()
        raise OSError("no free port for the fake DNS server")

    def start(self):
        for t in self._threads:
            t.start()
        return self

    def stop(self):
        self._stop.set()
        for t in self._threads:
            t.join(timeout=2)
        self._udp.close()
        self._tcp.close()

    # -- answering ---------------------------------------------------------
    def _answer(self, wire, transport):
        query = dns.message.from_wire(wire)
        question = query.question[0]
        qname, qtype = question.name, question.rdtype
        self.queries.append((qname.to_text(), dns.rdatatype.to_text(qtype), transport))
        label = qname.labels[0].decode()
        if label.startswith("timeout"):
            return None
        resp = dns.message.make_response(query)
        resp.flags |= dns.flags.AA
        if label.startswith("servfail"):
            resp.set_rcode(dns.rcode.SERVFAIL)
            return [resp]
        if qtype == dns.rdatatype.AXFR:
            return self._axfr(resp, transport)
        cut = self._zone_cut(qname)
        if cut is not None and not (qname == cut and qtype == dns.rdatatype.DS):
            return [self._referral(resp, cut)]
        node = self.zone.get_node(qname)
        if node is None:
            resp.set_rcode(dns.rcode.NXDOMAIN)
            return [resp]
        rdataset = node.get_rdataset(dns.rdataclass.IN, qtype)
        if rdataset is None and qtype != dns.rdatatype.CNAME:
            cname = node.get_rdataset(dns.rdataclass.IN, dns.rdatatype.CNAME)
            if cname is not None:
                resp.answer.append(dns.rrset.from_rdata_list(qname, cname.ttl, list(cname)))
                target = self.zone.get_node(cname[0].target)
                final = target.get_rdataset(dns.rdataclass.IN, qtype) if target else None
                if final is not None:
                    resp.answer.append(dns.rrset.from_rdata_list(cname[0].target, final.ttl, list(final)))
                return [resp]
        if rdataset is not None:
            resp.answer.append(dns.rrset.from_rdata_list(qname, rdataset.ttl, list(rdataset)))
        return [resp]

    def _zone_cut(self, qname):
        """The outermost delegation that qname is at or below, or None."""
        cuts = [name for name, rdataset in self.zone.iterate_rdatasets()
                if rdataset.rdtype == dns.rdatatype.NS and name != self.origin
                and qname.is_subdomain(name)]
        return min(cuts, key=len) if cuts else None

    def _referral(self, resp, cut):
        """Not authoritative: NS records in the authority section, glue in additional."""
        resp.flags &= ~dns.flags.AA
        ns = self.zone.get_rdataset(cut, dns.rdatatype.NS)
        resp.authority.append(dns.rrset.from_rdata_list(cut, ns.ttl, list(ns)))
        for rdata in ns:
            for rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA):
                glue = self.zone.get_rdataset(rdata.target, rdtype)
                if glue is not None:
                    resp.additional.append(dns.rrset.from_rdata_list(rdata.target, glue.ttl, list(glue)))
        return resp

    def _axfr(self, resp, transport):
        if transport != "tcp" or self.refuse_axfr:
            resp.set_rcode(dns.rcode.REFUSED)
            return [resp]
        soa = self.zone.get_rrset(self.origin, dns.rdatatype.SOA)
        resp.answer.append(soa)
        for name, rdataset in self.zone.iterate_rdatasets():
            if rdataset.rdtype == dns.rdatatype.SOA:
                continue
            resp.answer.append(dns.rrset.from_rdata_list(name, rdataset.ttl, list(rdataset)))
        resp.answer.append(soa)
        return [resp]

    # -- transports --------------------------------------------------------
    def _serve_udp(self):
        while not self._stop.is_set():
            try:
                wire, addr = self._udp.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                return
            for resp in self._answer(wire, "udp") or []:
                self._udp.sendto(resp.to_wire(), addr)

    def _serve_tcp(self):
        while not self._stop.is_set():
            try:
                conn, _ = self._tcp.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=self._handle_tcp, args=(conn,), daemon=True).start()

    def _handle_tcp(self, conn):
        conn.settimeout(2)
        try:
            while not self._stop.is_set():
                header = self._read(conn, 2)
                if header is None:
                    return
                wire = self._read(conn, struct.unpack("!H", header)[0])
                if wire is None:
                    return
                for resp in self._answer(wire, "tcp") or []:
                    data = resp.to_wire(max_size=65535)
                    conn.sendall(struct.pack("!H", len(data)) + data)
        except OSError:
            pass
        finally:
            conn.close()

    @staticmethod
    def _read(conn, size):
        data = b""
        while len(data) < size:
            chunk = conn.recv(size - len(data))
            if not chunk:
                return None
            data += chunk
        return data
