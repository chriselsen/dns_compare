import socket
from types import SimpleNamespace

import pytest

import dns.exception
import dns.name
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import dns.rrset
import dns.zone

import dns_compare
from conftest import zone_text


class FakeResolver:
    """Stands in for dns.resolver.Resolver. Answers come from a dict, errors from `errors`."""

    def __init__(self, answers=None, errors=None):
        self.answers = answers or {}
        self.errors = errors or {}
        self.calls = []

    def resolve(self, name, rdtype, rdclass, tcp=False):
        key = (name.to_text(), dns.rdatatype.to_text(rdtype))
        self.calls.append((key, tcp))
        if key in self.errors:
            raise self.errors[key]
        if key not in self.answers:
            raise dns.resolver.NXDOMAIN()
        return SimpleNamespace(rrset=self.answers[key])


def rrset(name, rdtype, ttl, *values):
    return dns.rrset.from_text_list(name, ttl, "IN", rdtype, values)


@pytest.mark.parametrize("error, reason", [
    (dns.resolver.NXDOMAIN(), "NXDOMAIN"),
    (dns.resolver.NoAnswer(), "NODATA"),
    (dns.exception.Timeout(), "TIMEOUT"),
    (dns.resolver.NoNameservers(), "SERVER-ERROR"),
    (dns.name.EmptyLabel(), "EmptyLabel"),
])
def test_lookup_maps_errors_to_reasons(error, reason):
    name = dns.name.from_text("www.example.com.")
    resolver = FakeResolver(errors={("www.example.com.", "A"): error})
    assert dns_compare.lookup(resolver, name, dns.rdatatype.A, dns.rdataclass.IN) == (None, reason)


def test_lookup_returns_rrset_and_passes_tcp():
    name = dns.name.from_text("www.example.com.")
    answer = rrset("www.example.com.", "A", 300, "10.0.0.2")
    resolver = FakeResolver(answers={("www.example.com.", "A"): answer})
    assert dns_compare.lookup(resolver, name, dns.rdatatype.A, dns.rdataclass.IN, tcp=True) == (answer, None)
    assert resolver.calls == [(("www.example.com.", "A"), True)]


def test_compare_records_counts(capsys):
    zone = dns.zone.from_text(zone_text("a IN A 10.0.0.1", "b IN A 10.0.0.2", "c IN A 10.0.0.3"),
                              origin="example.com.", relativize=False)
    resolver = FakeResolver(
        answers={("a.example.com.", "A"): rrset("a.example.com.", "A", 300, "10.0.0.1"),
                 ("b.example.com.", "A"): rrset("b.example.com.", "A", 300, "10.9.9.9")},
        errors={("c.example.com.", "A"): dns.exception.Timeout()})
    opts = dns_compare.build_parser().parse_args([])[0]
    matches, cname_matches, mismatches, failures = dns_compare.compare_records(zone, resolver, opts)
    assert (matches, cname_matches, mismatches, failures) == (1, 0, 2, {"TIMEOUT": 1})


def test_resolve_server_orders_ipv4_first_and_dedupes(monkeypatch):
    def fake_getaddrinfo(host, port, **kwargs):
        return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::1", 0, 0, 0)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.1", 0)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.1", 0))]
    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    assert dns_compare.resolve_server("ns.example.com") == ["192.0.2.1", "2001:db8::1"]


def test_resolve_server_accepts_ip_literals():
    assert dns_compare.resolve_server("127.0.0.1") == ["127.0.0.1"]
    if socket.has_ipv6:
        assert dns_compare.resolve_server("::1") == ["::1"]


def test_make_resolver_applies_options():
    opts = dns_compare.build_parser().parse_args(["-p", "5353", "-T", "2.5"])[0]
    resolver = dns_compare.make_resolver(["192.0.2.1"], opts)
    assert (resolver.nameservers, resolver.port, resolver.timeout, resolver.lifetime) == (["192.0.2.1"], 5353, 2.5, 2.5)
    default = dns_compare.make_resolver(["192.0.2.1"], dns_compare.build_parser().parse_args([])[0])
    assert default.port == 53
