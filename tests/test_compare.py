import re
import time

import pytest

from conftest import ipv6_available, zone_text

WWW = "www IN A 10.0.0.2"
APEX = "@ IN A 10.0.0.1"


def count(out, label):
    return int(re.search(r"^%s:\s+(\d+)" % re.escape(label), out, re.M).group(1))


def test_all_records_match(serve, compare):
    zone = zone_text(APEX, WWW)
    code, out, err = compare(zone, serve(zone))
    assert code == 0
    assert count(out, "Matches") == 2
    assert count(out, "Mis-matches") == 0
    assert err == ""


def test_verbose_prints_every_record(serve, compare):
    zone = zone_text(APEX, WWW)
    code, out, _ = compare(zone, serve(zone), "-v")
    assert code == 0
    assert out.count("(Match) query:") == 2


def test_value_mismatch(serve, compare):
    code, out, _ = compare(zone_text(WWW), serve(zone_text("www IN A 10.9.9.9")))
    assert code == 1
    assert "(MIS-MATCH) query: www.example.com." in out
    assert "Received:  300 IN A 10.9.9.9" in out
    assert count(out, "Mis-matches") == 1


def test_multi_value_rrset_difference(serve, compare):
    code, out, _ = compare(zone_text("www IN A 10.0.0.2", "www IN A 10.0.0.3"),
                           serve(zone_text("www IN A 10.0.0.2")))
    assert code == 1
    assert "Expected:" in out and "Received: " in out


@pytest.mark.parametrize("flag", ["-t", "--ignore-ttl", "--ttl"])
def test_ttl_mismatch_and_ignore_ttl(serve, compare, flag):
    server = serve(zone_text("www 900 IN A 10.0.0.2"))
    code, out, _ = compare(zone_text(WWW), server)
    assert code == 1
    assert "Received:  900 IN A 10.0.0.2" in out
    code, out, _ = compare(zone_text(WWW), server, flag)
    assert code == 0
    assert count(out, "Matches") == 1


def test_help_describes_ignore_ttl(capsys):
    import dns_compare
    with pytest.raises(SystemExit):
        dns_compare.main(["--help"])
    out = capsys.readouterr().out
    assert "--ignore-ttl" in out
    assert "--ttl" not in out.replace("--ignore-ttl", "")


def test_lookup_failures_are_reported_by_reason(serve, compare):
    server = serve(zone_text("nodata IN AAAA ::1"))
    file_text = zone_text("gone IN A 10.0.0.4", "nodata IN A 10.0.0.5",
                          "timeout1 IN A 10.0.0.6", "servfail1 IN A 10.0.0.7")
    code, out, _ = compare(file_text, server)
    assert code == 1
    assert count(out, "Mis-matches") == 4
    for reason in ("NXDOMAIN", "NODATA", "TIMEOUT", "SERVER-ERROR"):
        assert "Received:  %s" % reason in out
        assert "no answer (%s): 1" % reason in out
    assert "None" not in out


def test_timeout_option_limits_wait(serve, compare):
    started = time.time()
    code, out, _ = compare(zone_text("timeout1 IN A 10.0.0.6"), serve(zone_text()), "-T", "0.3")
    assert code == 1
    assert time.time() - started < 3


def test_soa_and_ns_skipped_unless_requested(serve, compare):
    file_text = zone_text(APEX)
    server_text = (zone_text(APEX)
                   .replace("1 3600 600", "2 3600 600")
                   .replace("@ IN NS ns1.example.com.", "@ IN NS ns9.example.com."))
    server = serve(server_text)
    code, out, _ = compare(file_text, server)
    assert code == 0
    code, out, _ = compare(file_text, server, "--ns")
    assert code == 1 and count(out, "Mis-matches") == 1
    code, out, _ = compare(file_text, server, "--soa")
    assert code == 1 and count(out, "Mis-matches") == 1


def test_dnssec_records_skipped_unless_requested(serve, compare):
    key = "@ IN DNSKEY 257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK//iy5DkjH1x4g=="
    file_text = zone_text(APEX, key)
    server = serve(zone_text(APEX))
    code, out, _ = compare(file_text, server)
    assert code == 0
    assert count(out, "Matches") == 1
    code, out, _ = compare(file_text, server, "--dnssec")
    assert code == 1
    assert "DNSKEY" in out


def test_cname_flattening_with_cname_option(serve, compare):
    file_text = zone_text(WWW, "flat IN CNAME www.example.com.", "bad IN CNAME www.example.com.")
    server = serve(zone_text(WWW, "flat IN A 10.0.0.2", "bad IN A 10.9.9.9"))
    code, out, _ = compare(file_text, server)
    assert count(out, "Mis-matches") == 2
    code, out, _ = compare(file_text, server, "-c")
    assert code == 1
    assert count(out, "CName-matches") == 1
    assert count(out, "Mis-matches") == 1       # "bad" only, and only once
    assert "(CName-Match) query: flat.example.com." in out


def test_cname_option_when_nothing_resolves(serve, compare):
    code, out, _ = compare(zone_text("alias IN CNAME elsewhere.example.net."), serve(zone_text()), "-c")
    assert code == 1
    assert count(out, "Mis-matches") == 1
    assert "NXDOMAIN" in out


def test_tcp_option(serve, compare):
    zone = zone_text(WWW)
    server = serve(zone)
    compare(zone, server)
    assert {q[2] for q in server.queries} == {"udp"}
    del server.queries[:]
    code, _, _ = compare(zone, server, "--tcp")
    assert code == 0
    assert server.queries and {q[2] for q in server.queries} == {"tcp"}


@pytest.mark.skipif(not ipv6_available(), reason="no IPv6 loopback")
def test_ipv6_server(serve, compare):
    zone = zone_text(WWW)
    code, out, _ = compare(zone, serve(zone, host="::1"))
    assert code == 0
    assert count(out, "Matches") == 1


def test_missing_arguments(capsys):
    import dns_compare
    assert dns_compare.main(["-z", "example.com"]) == 2
    assert "required arguments" in capsys.readouterr().err


def test_zone_file_errors(tmp_path, capsys):
    import dns_compare
    bad = tmp_path / "bad.zone"
    bad.write_text("this is not a zone\n")
    for path in (bad, tmp_path / "missing.zone"):
        assert dns_compare.main(["-z", "example.com", "-f", str(path), "-s", "127.0.0.1"]) == 4
        assert "could not load zone file" in capsys.readouterr().err


def test_unresolvable_server(tmp_path, capsys, monkeypatch):
    import socket
    import dns_compare

    def fail(*args, **kwargs):
        raise socket.gaierror("no such host")
    monkeypatch.setattr(socket, "getaddrinfo", fail)
    zonefile = tmp_path / "z"
    zonefile.write_text(zone_text(WWW))
    assert dns_compare.main(["-z", "example.com", "-f", str(zonefile), "-s", "nope.invalid"]) == 3
    assert "could not resolve" in capsys.readouterr().err
