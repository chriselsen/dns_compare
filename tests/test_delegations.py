import re

from conftest import zone_text

WWW = "www IN A 10.0.0.2"
CUT = "sub IN NS ns.sub.example.com."
GLUE = "ns.sub IN A 10.0.0.60"
DS = "sub IN DS 12345 13 2 " + "ab" * 32
SIGNING_STATE = "@ IN TYPE65534 \\# 5 0dad450001"


def count(out, label):
    return int(re.search(r"^%s:\s+(\d+)" % re.escape(label), out, re.M).group(1))


def test_glue_below_a_delegation_is_skipped_not_a_mismatch(serve, compare):
    zone = zone_text(WWW, CUT, GLUE)
    code, out, _ = compare(zone, serve(zone))
    assert code == 0
    assert count(out, "Matches") == 1
    assert count(out, "Mis-matches") == 0
    assert count(out, "Skipped glue") == 1
    assert "NODATA" not in out


def test_verbose_names_the_skipped_glue(serve, compare):
    zone = zone_text(WWW, CUT, GLUE)
    code, out, _ = compare(zone, serve(zone), "-v")
    assert "(Skipped) query: ns.sub.example.com." in out


def test_delegation_ns_is_compared_through_the_referral(serve, compare):
    zone = zone_text(WWW, CUT, GLUE)
    code, out, _ = compare(zone, serve(zone), "--ns")
    assert code == 0
    assert count(out, "Matches") == 3           # www, apex NS, delegation NS
    assert count(out, "Skipped glue") == 1


def test_wrong_delegation_ns_is_a_mismatch(serve, compare):
    server = serve(zone_text(WWW, "sub IN NS ns.elsewhere.net."))
    code, out, _ = compare(zone_text(WWW, CUT, GLUE), server, "--ns")
    assert code == 1
    assert "(MIS-MATCH) query: sub.example.com." in out
    assert "ns.elsewhere.net." in out


def test_missing_delegation_is_reported(serve, compare):
    code, out, _ = compare(zone_text(WWW, CUT), serve(zone_text(WWW)), "--ns")
    assert code == 1
    assert "(MIS-MATCH) query: sub.example.com." in out


def test_a_second_delegation_below_the_first_is_skipped(serve, compare):
    zone = zone_text(WWW, CUT, "a.sub IN NS ns.other.net.", GLUE)
    code, out, _ = compare(zone, serve(zone), "--ns")
    assert code == 0
    assert count(out, "Skipped glue") == 2


def test_ds_at_a_delegation_is_still_compared(serve, compare):
    zone = zone_text(WWW, CUT, DS)
    code, out, _ = compare(zone, serve(zone))
    assert code == 0
    assert count(out, "Matches") == 2
    assert "Skipped glue" not in out
    code, out, _ = compare(zone_text(WWW, CUT, DS), serve(zone_text(WWW, CUT)))
    assert code == 1 and "(MIS-MATCH) query: sub.example.com." in out


def test_axfr_with_delegations_has_no_false_extras(serve, compare):
    zone = zone_text(WWW, CUT, GLUE)
    code, out, _ = compare(zone, serve(zone), "--axfr")
    assert code == 0
    assert count(out, "Extra") == 0


def test_extra_does_not_probe_names_at_or_below_a_delegation(serve, compare):
    zone = zone_text(WWW, CUT, GLUE)
    server = serve(zone)
    code, out, _ = compare(zone, server, "--extra")
    assert code == 0
    assert not [q for q in server.queries if q[0] in ("sub.example.com.", "ns.sub.example.com.")]


def test_signing_state_record_is_not_an_extra_unless_dnssec(serve, compare):
    server = serve(zone_text(WWW, SIGNING_STATE))
    code, out, _ = compare(zone_text(WWW), server, "--axfr")
    assert code == 0
    assert count(out, "Extra") == 0
    code, out, _ = compare(zone_text(WWW), server, "--axfr", "--dnssec")
    assert code == 1
    assert count(out, "Extra") == 1
