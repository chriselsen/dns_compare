import re

import pytest

import dns_compare
from conftest import zone_text

WWW = "www IN A 10.0.0.2"
KEY = "@ IN DNSKEY 257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK//iy5DkjH1x4g=="


def count(out, label):
    return int(re.search(r"^%s:\s+(\d+)" % re.escape(label), out, re.M).group(1))


# --- --axfr ------------------------------------------------------------------

def test_axfr_reports_extra_names_and_types(serve, compare):
    server = serve(zone_text(WWW, "old IN A 10.0.0.9", 'www IN TXT "left over"'))
    code, out, _ = compare(zone_text(WWW), server, "--axfr")
    assert code == 1
    assert "(EXTRA) query: old.example.com." in out
    assert "(EXTRA) query: www.example.com." in out
    assert '"left over"' in out
    assert count(out, "Extra") == 2
    assert count(out, "Mis-matches") == 0


def test_axfr_nothing_extra(serve, compare):
    zone = zone_text(WWW)
    code, out, _ = compare(zone, serve(zone), "--axfr")
    assert code == 0
    assert count(out, "Extra") == 0
    assert "EXTRA" not in out


def test_axfr_extra_value_in_existing_rrset_is_a_mismatch_not_an_extra(serve, compare):
    server = serve(zone_text(WWW, "www IN A 10.0.0.3"))
    code, out, _ = compare(zone_text(WWW), server, "--axfr")
    assert code == 1
    assert count(out, "Mis-matches") == 1
    assert count(out, "Extra") == 0


def test_axfr_ignores_soa_ns_and_dnssec_unless_requested(serve, compare):
    server = serve(zone_text(WWW, "sub IN NS ns.other.net.", KEY))
    code, out, _ = compare(zone_text(WWW), server, "--axfr")
    assert code == 0 and count(out, "Extra") == 0
    code, out, _ = compare(zone_text(WWW), server, "--axfr", "--ns")
    assert code == 1 and count(out, "Extra") == 1 and "sub.example.com." in out
    code, out, _ = compare(zone_text(WWW), server, "--axfr", "--dnssec")
    assert code == 1 and count(out, "Extra") == 1 and "DNSKEY" in out


def test_axfr_refused(serve, compare):
    zone = zone_text(WWW)
    code, out, err = compare(zone, serve(zone, refuse_axfr=True), "--axfr")
    assert code == 5
    assert "zone transfer" in err and "failed" in err
    assert count(out, "Matches") == 1           # the normal comparison still ran
    assert "Extra:" not in out


# --- --extra -----------------------------------------------------------------

def test_extra_finds_additional_record_types(serve, compare):
    server = serve(zone_text(WWW, 'www IN TXT "left over"'))
    code, out, _ = compare(zone_text(WWW), server, "--extra")
    assert code == 1
    assert "(EXTRA) query: www.example.com." in out
    assert count(out, "Extra") == 1


def test_extra_is_clean_when_nothing_is_extra(serve, compare):
    zone = zone_text(WWW)
    code, out, _ = compare(zone, serve(zone), "--extra")
    assert code == 0
    assert count(out, "Extra") == 0


def test_extra_cannot_see_names_missing_from_the_zone_file(serve, compare):
    code, out, _ = compare(zone_text(WWW), serve(zone_text(WWW, "old IN A 10.0.0.9")), "--extra")
    assert code == 0
    assert count(out, "Extra") == 0


def test_extra_does_not_probe_names_that_have_a_cname(serve, compare):
    file_text = zone_text(WWW, "alias IN CNAME www.example.com.")
    server = serve(file_text)
    code, out, _ = compare(file_text, server, "--extra")
    assert code == 0
    assert not [q for q in server.queries if q[0] == "alias.example.com." and q[1] != "CNAME"]


def test_extra_finds_a_cname_where_the_file_has_an_address(serve, compare):
    server = serve(zone_text(WWW, "x IN CNAME www.example.com."))
    code, out, _ = compare(zone_text(WWW, "x IN A 10.0.0.2"), server, "--extra")
    assert code == 1
    assert "(EXTRA) query: x.example.com." in out and "CNAME" in out
    assert count(out, "Extra") == 1


def test_extra_does_not_report_the_target_of_a_cname_as_an_extra(serve, compare):
    # The server has a CNAME at x; asking it for A at x returns www's A record, which
    # belongs to www and must not be reported as an extra record at x.
    server = serve(zone_text(WWW, "x IN CNAME www.example.com."))
    code, out, _ = compare(zone_text(WWW, 'x IN TXT "t"'), server, "--extra")
    assert count(out, "Extra") == 1
    extra = out.split("Extra records on the server")[1].split("Results:")[0]
    assert "CNAME" in extra and "10.0.0.2" not in extra


def test_extra_does_not_requery_types_the_zone_file_has(serve, compare):
    server = serve(zone_text(WWW))
    compare(zone_text(WWW), server, "--extra")
    assert len([q for q in server.queries if q[:2] == ("www.example.com.", "A")]) == 1


def test_extra_probe_types_option(serve, compare):
    server = serve(zone_text(WWW, 'www IN TXT "t"', "www IN MX 10 mail.example.com."))
    code, out, _ = compare(zone_text(WWW), server, "--extra", "--probe-types", "txt")
    assert code == 1
    assert count(out, "Extra") == 1
    assert "TXT" in out and "MX" not in out


def test_extra_warns_when_probes_fail(serve, compare):
    code, out, err = compare(zone_text("timeout1 IN A 10.0.0.6"), serve(zone_text()), "--extra", "-T", "0.2")
    assert "incomplete" in err


# --- argument checking --------------------------------------------------------

@pytest.mark.parametrize("args, message", [
    (["--axfr", "--extra"], "cannot be used together"),
    (["--probe-types", "A"], "needs --extra"),
    (["--extra", "--probe-types", "NOTATYPE"], "unknown record type"),
    (["--extra", "--probe-types", "ANY"], "not a record type"),
    (["--extra", "--probe-types", ","], "no record types"),
])
def test_bad_reverse_check_arguments(tmp_path, capsys, args, message):
    zonefile = tmp_path / "z"
    zonefile.write_text(zone_text(WWW))
    assert dns_compare.main(["-z", "example.com", "-f", str(zonefile), "-s", "127.0.0.1"] + args) == 2
    assert message in capsys.readouterr().err


def test_parse_probe_types():
    import dns.rdatatype as t
    assert dns_compare.parse_probe_types("a, TXT,a") == [t.A, t.TXT]
    assert dns_compare.parse_probe_types(dns_compare.DEFAULT_PROBE_TYPES)[0] == t.A
