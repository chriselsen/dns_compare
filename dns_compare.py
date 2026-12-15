#!/usr/bin/env python3
#
# dns_compare - Compare the data in a BIND zone file to the data being returned
#               by an authoritative DNS server.
#
# Purpose:
#   Use this tool to verify the data being returned by an authoritative DNS server
#   matches the data in a zone file.
#
# Use case:
#   This is useful, for example, when you are migrating from one DNS server to another and
#   need to verify that all the records imported correctly.
#
#   In my case, I used this tool to help me during a migration of multiple domains from
#   Windows 2000 DNS and GoDaddy DNS (which can both export BIND zone files) into Amazon's
#   Route53 DNS service.  With this tool, I could confidently prove that all records
#   properly imported into Route53.
#
# Example usage:
#       $ dns_compare -z example.com --file example.com.zone --server 10.1.1.1
#       ....X...X..done
#       Results:
#       Matches:        9
#       Mis-matches:    2
#
#   NOTE: use -v to get a very verbose view of each dns record as it is checked
#
# Author:
#   joe miller, <joeym@joeym.net>, 12/16/2010
#   Thorbjörn Backlund, https://github.com/puggan, 2018, CNAME matching and multi-line output
#   Christian Elsen, https://github.com/chriselsen/, 06/20/2023, Adapted to Python3
#
from optparse import OptionParser, SUPPRESS_HELP
import socket
import sys

import dns.exception
import dns.name
import dns.query
import dns.rdataclass
import dns.rdataset
import dns.rdatatype
import dns.resolver
import dns.zone
from dns.exception import DNSException

# exit status
EXIT_OK = 0
EXIT_MISMATCH = 1   # at least one record did not match
EXIT_USAGE = 2      # missing or invalid arguments
EXIT_SERVER = 3     # the --server name could not be resolved
EXIT_ZONE = 4       # the zone file could not be loaded
EXIT_XFR = 5        # --axfr was given but the zone transfer failed

# Record types looked for by --extra unless --probe-types says otherwise
DEFAULT_PROBE_TYPES = "A,AAAA,CNAME,MX,TXT,SRV,CAA,PTR"

# Records that depend on the signing keys of a particular server. They never carry
# over in a migration, so they are skipped unless --dnssec is given. 65534 is the type
# BIND uses to keep its signing state in a zone; it shows up in zone transfers.
DNSSEC_TYPES = frozenset([
    dns.rdatatype.RRSIG, dns.rdatatype.NSEC, dns.rdatatype.NSEC3,
    dns.rdatatype.NSEC3PARAM, dns.rdatatype.DNSKEY, 65534,
])


def build_parser():
    parser = OptionParser()
    # required options
    parser.add_option("-z", "--zone", dest="zone", metavar="DOMAIN",
                        help="name of the domain we're checking (eg: domain.com)")
    parser.add_option("-f", "--file", dest="zonefile", metavar="FILE",
                        help="zone file to load records from")
    parser.add_option("-s", "--server", dest="nameserver", metavar="HOST",
                        help="DNS server to compare zone file against")
    # optional ... options
    parser.add_option("-v", "--verbose", dest="verbose", action="store_true", default=False,
                        help="print detailed results of each action")
    parser.add_option("-a","--soa", dest="compare_soa", action="store_true", default=False,
                        help="compare SOA records (default: false)")
    parser.add_option("-n","--ns", dest="compare_ns", action="store_true", default=False,
                        help="compare NS records (default: false)")
    parser.add_option("-t","--ignore-ttl", dest="compare_ttl", action="store_false", default=True,
                        help="do not compare TTL values")
    # old name of --ignore-ttl, kept so existing command lines keep working
    parser.add_option("--ttl", dest="compare_ttl", action="store_false", help=SUPPRESS_HELP)
    parser.add_option("-c","--cname", dest="lookup_cnames", action="store_true", default=False,
                        help="lookup cname-values that do not match (default: false)")
    parser.add_option("--dnssec", dest="dnssec", action="store_true", default=False,
                        help="also compare DNSSEC records: RRSIG, NSEC, NSEC3, NSEC3PARAM, "
                             "DNSKEY and BIND's signing-state record, type 65534 (default: skipped)")
    # reverse check: records on the server that are not in the zone file
    parser.add_option("--axfr", dest="axfr", action="store_true", default=False,
                        help="also report records on the server that are not in the zone file, "
                             "by transferring the zone (AXFR) from the server")
    parser.add_option("--extra", dest="extra", action="store_true", default=False,
                        help="like --axfr for servers that refuse zone transfers: ask for more "
                             "record types at each name in the zone file and report what the "
                             "server returns. Cannot find names that are not in the zone file")
    parser.add_option("--probe-types", dest="probe_types", metavar="TYPES",
                        help="comma-separated record types for --extra (default: %s)" % DEFAULT_PROBE_TYPES)
    # connection options
    parser.add_option("-p", "--port", dest="port", type="int", default=53, metavar="PORT",
                        help="port of the DNS server (default: 53)")
    parser.add_option("-T", "--timeout", dest="timeout", type="float", metavar="SECONDS",
                        help="give up on a query after this many seconds (default: 5)")
    parser.add_option("--tcp", dest="tcp", action="store_true", default=False,
                        help="send queries over TCP instead of UDP (default: false)")
    return parser


def resolve_server(host):
    """Return the IP addresses of host, IPv4 first, then IPv6. Raises OSError."""
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    addresses = []
    for family in (socket.AF_INET, socket.AF_INET6):
        for info in infos:
            address = info[4][0]
            if info[0] == family and address not in addresses:
                addresses.append(address)
    return addresses


def make_resolver(addresses, opts):
    r = dns.resolver.Resolver(configure=False)
    r.nameservers = addresses
    r.port = opts.port
    if opts.timeout is not None:
        r.timeout = opts.timeout
        r.lifetime = opts.timeout
    return r


def skipped(rdtype, opts):
    """True if records of this type are left out of the comparison."""
    if rdtype == dns.rdatatype.SOA:
        return not opts.compare_soa
    if rdtype == dns.rdatatype.NS:
        return not opts.compare_ns
    return rdtype in DNSSEC_TYPES and not opts.dnssec


def lookup(resolver, name, rdtype, rdclass, tcp=False, referral=False):
    """Query the server. Returns (rrset, None) on success or (None, reason) on failure.

    With referral=True, an answer that only refers the query to another server is
    accepted too, and the rrset is taken from its authority section. That is how a
    server answers for the NS records at a delegation.
    """
    try:
        answer = resolver.resolve(name, rdtype, rdclass, tcp=tcp, raise_on_no_answer=not referral)
        if answer.rrset is not None:
            return answer.rrset, None
        for rrset in answer.response.authority:
            if rrset.name == name and rrset.rdtype == rdtype:
                return rrset, None
        return None, 'NODATA'
    except dns.resolver.NXDOMAIN:
        return None, 'NXDOMAIN'
    except dns.resolver.NoAnswer:
        return None, 'NODATA'
    except dns.exception.Timeout:
        return None, 'TIMEOUT'
    except dns.resolver.NoNameservers:
        return None, 'SERVER-ERROR'
    except DNSException as e:
        return None, type(e).__name__


def show(label, name, expected, received, resolved=None):
    print("(%s) query: %s" % (label, name))
    if received is not None and not isinstance(received, str) and len(received) > 1:
        if expected is not None:
            print("Expected:")
            print(expected)
        print("Received: ")
        print(received)
    else:
        if resolved is not None:
            print("Expected: ", expected, ' (', resolved, ')')
        elif expected is not None:
            print("Expected: ", expected)
        print("Received: ", received)


def delegation_points(zone):
    """Names inside the zone where authority is handed to other nameservers."""
    return frozenset(name for (name, rdataset) in zone.iterate_rdatasets()
                     if rdataset.rdtype == dns.rdatatype.NS and name != zone.origin)


def delegation_role(name, rdtype, cuts):
    """How a record relates to the delegations in the zone.

    None: an ordinary record. 'referral': the NS records at a delegation, which the
    server answers with a referral. 'glue': anything else at or below a delegation,
    which the server is not authoritative for and so cannot be asked about.
    """
    enclosing = [cut for cut in cuts if name.is_subdomain(cut)]
    if not enclosing:
        return None
    if any(cut != name for cut in enclosing):
        return 'glue'
    if rdtype == dns.rdatatype.NS:
        return 'referral'
    if rdtype == dns.rdatatype.DS:
        return None     # the parent zone is authoritative for the DS at a delegation
    return 'glue'


def compare_records(zone, resolver, opts):
    """Check every record in the zone file against the server.

    Returns (matches, cname_matches, mismatches, failures, glue) where failures maps a
    lookup failure reason to a count (those are also counted as mismatches) and glue
    is the number of glue records that were skipped.
    """
    matches = 0
    cnamematches = 0
    mismatches = 0
    failures = {}
    glue = 0
    cuts = delegation_points(zone)
    for (name, rdataset) in zone.iterate_rdatasets():
        if skipped(rdataset.rdtype, opts):
            continue
        role = delegation_role(name, rdataset.rdtype, cuts)
        if role == 'glue':
            glue += 1
            if opts.verbose:
                print("----")
                print("(Skipped) query: %s" % name)
                print("Reason:   glue at or below a delegation; the server only refers queries for it")
            continue
        match = False
        cname_match = False
        result = None
        resolved = None     # with --cname: A records of the CNAME target
        rrset, status = lookup(resolver, name, rdataset.rdtype, rdataset.rdclass, opts.tcp,
                               referral=(role == 'referral'))
        if rrset is not None:
            result = rrset.to_rdataset()
            if result == rdataset and (not opts.compare_ttl or result.ttl == rdataset.ttl):
                match = True
        if (opts.lookup_cnames and not match and result is None
                and rdataset.rdtype == dns.rdatatype.CNAME and rdataset.rdclass == dns.rdataclass.IN):
            # The server may have flattened the CNAME into address records. Treat it as
            # a match if the name resolves to the same A records as the CNAME target.
            a_rrset, _ = lookup(resolver, name, dns.rdatatype.A, dns.rdataclass.IN, opts.tcp)
            t_rrset, _ = lookup(resolver, rdataset[0].target, dns.rdatatype.A, dns.rdataclass.IN, opts.tcp)
            if a_rrset is not None and t_rrset is not None:
                result = a_rrset.to_rdataset()
                resolved = t_rrset.to_rdataset()
                cname_match = (result == resolved)
                status = None
        received = result if result is not None else status
        if match:
            if opts.verbose:
                print("----")
                show('Match', name, rdataset, received)
            else:
                sys.stdout.write('.')
                sys.stdout.flush()
            matches += 1
        elif cname_match:
            if not opts.verbose:
                sys.stdout.write('C')
            print("----")
            show('CName-Match', name, rdataset, received, resolved)
            sys.stdout.flush()
            cnamematches += 1
        else:
            if not opts.verbose:
                sys.stdout.write('X')
                print()
            else:
                print("----")
            show('MIS-MATCH', name, rdataset, received, resolved)
            sys.stdout.flush()
            mismatches += 1
            if result is None:
                failures[status] = failures.get(status, 0) + 1
    return matches, cnamematches, mismatches, failures, glue


def parse_probe_types(text):
    """Turn "A,TXT" into a list of rdtypes. Raises ValueError for a bad type."""
    types = []
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            rdtype = dns.rdatatype.from_text(part.upper())
        except DNSException:
            raise ValueError("unknown record type '%s'" % part)
        if dns.rdatatype.is_metatype(rdtype):
            raise ValueError("'%s' is not a record type that can be stored in a zone" % part)
        if rdtype not in types:
            types.append(rdtype)
    if not types:
        raise ValueError("no record types given")
    return types


def fetch_zone(addresses, zone, port=53, timeout=10.0):
    """Transfer the zone (AXFR) from the first address that works.

    Returns a list of (name, rdataset). Raises OSError, EOFError or DNSException.
    """
    error = None
    for address in addresses:
        try:
            records = {}
            for message in dns.query.xfr(address, dns.name.from_text(zone), port=port,
                                         timeout=timeout, relativize=False):
                for rrset in message.answer:
                    key = (rrset.name, rrset.rdtype, rrset.covers)
                    if key not in records:
                        records[key] = (rrset.name, dns.rdataset.Rdataset(rrset.rdclass, rrset.rdtype, rrset.covers))
                    records[key][1].update(rrset)
            return list(records.values())
        except (OSError, EOFError, DNSException) as e:
            error = e
    raise error


def extras_from_axfr(zone, server_records, opts):
    """Records the server has, as (name, rdataset), whose name and type are not in the zone file.

    Extra values inside a record set that the zone file does have are not listed here:
    the forward comparison already reports those as a mismatch.
    """
    extras = [(name, rdataset) for (name, rdataset) in server_records
              if not skipped(rdataset.rdtype, opts)
              and zone.get_rdataset(name, rdataset.rdtype, rdataset.covers) is None]
    return sorted(extras, key=lambda item: (item[0], item[1].rdtype))


def extras_from_probe(zone, resolver, probe_types, opts):
    """Ask the server for more record types at every name in the zone file.

    Returns (extras, failed) where extras is a list of (name, rdataset) the server
    answered but the zone file does not have, and failed counts queries that got
    no usable answer (timeout, server error), so the result may be incomplete.
    """
    extras = []
    failed = 0
    cuts = delegation_points(zone)
    for name in sorted(zone.nodes):
        if zone.get_rdataset(name, dns.rdatatype.CNAME) is not None:
            continue    # a name with a CNAME has no other records; the server would follow it
        if any(name.is_subdomain(cut) for cut in cuts):
            continue    # at or below a delegation the server only gives referrals
        for rdtype in probe_types:
            if skipped(rdtype, opts) or zone.get_rdataset(name, rdtype) is not None:
                continue
            rrset, status = lookup(resolver, name, rdtype, dns.rdataclass.IN, opts.tcp)
            if rrset is None:
                if status not in ('NXDOMAIN', 'NODATA'):
                    failed += 1
            elif rrset.name == name and rrset.rdtype == rdtype:
                extras.append((name, rrset.to_rdataset()))
    return extras, failed


def main(argv=None):
    """Run the comparison. Returns the process exit status."""
    parser = build_parser()
    (opts, remaining_args) = parser.parse_args(argv)
    # check for required options, since optparse doesn't support required options
    if opts.zone is None or opts.zonefile is None or opts.nameserver is None:
        print("Error: required arguments: --zone, --file, --server (or --help)", file=sys.stderr)
        return EXIT_USAGE
    probe_types = None
    if opts.axfr and opts.extra:
        print("Error: --axfr and --extra cannot be used together", file=sys.stderr)
        return EXIT_USAGE
    if opts.probe_types is not None and not opts.extra:
        print("Error: --probe-types needs --extra", file=sys.stderr)
        return EXIT_USAGE
    if opts.extra:
        try:
            probe_types = parse_probe_types(opts.probe_types or DEFAULT_PROBE_TYPES)
        except ValueError as e:
            print("Error: --probe-types: %s" % e, file=sys.stderr)
            return EXIT_USAGE
    try:
        z = dns.zone.from_file(opts.zonefile, origin=opts.zone, relativize=False, check_origin=False)
    except (OSError, DNSException) as e:
        print("Error: could not load zone file %s: %s" % (opts.zonefile, e), file=sys.stderr)
        return EXIT_ZONE
    try:
        addresses = resolve_server(opts.nameserver)
    except OSError:
        print("Error: could not resolve 'host' %s" % opts.nameserver, file=sys.stderr)
        return EXIT_SERVER
    r = make_resolver(addresses, opts)

    matches, cnamematches, mismatches, failures, glue = compare_records(z, r, opts)

    print("done")

    extras = None       # None: reverse check not requested, or it failed
    xfr_failed = False
    probe_failed = 0
    if opts.axfr:
        try:
            timeout = opts.timeout if opts.timeout is not None else 10.0
            extras = extras_from_axfr(z, fetch_zone(addresses, opts.zone, opts.port, timeout), opts)
        except (OSError, EOFError, DNSException) as e:
            print("\nError: zone transfer from %s failed: %s" % (opts.nameserver, str(e) or type(e).__name__),
                  file=sys.stderr)
            xfr_failed = True
    elif opts.extra:
        extras, probe_failed = extras_from_probe(z, r, probe_types, opts)
    if extras is not None:
        print("\nExtra records on the server (not in the zone file):")
        for name, rdataset in extras:
            print("----")
            show('EXTRA', name, None, rdataset)
        if not extras:
            print("none")
        if probe_failed:
            print("Warning: %d queries got no usable answer (timeout or server error), "
                  "so the extra record check may be incomplete" % probe_failed, file=sys.stderr)

    print("\nResults:")
    print("Matches:       ", matches)
    if opts.lookup_cnames and cnamematches > 0:
        print("CName-matches: ", cnamematches)
    print("Mis-matches:   ", mismatches)
    for reason in sorted(failures):
        print("  no answer (%s): %d" % (reason, failures[reason]))
    if glue:
        print("Skipped glue:  ", glue)
    if extras is not None:
        print("Extra:         ", len(extras))
    if xfr_failed:
        return EXIT_XFR
    return EXIT_MISMATCH if (mismatches or extras) else EXIT_OK


if __name__ == '__main__':
    sys.exit(main())
