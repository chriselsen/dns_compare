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
#   Christian Elsen, https://github.com/chriselsen/, 06/20/2023, Adapted to Python3
#
from optparse import OptionParser
import socket
import sys

import dns.exception
import dns.rdataclass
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
    parser.add_option("-t","--ttl", dest="compare_ttl", action="store_false", default=True,
                        help="compare TTL values (default: true)")
    parser.add_option("-c","--cname", dest="lookup_cnames", action="store_true", default=False,
                        help="lookup cname-values that do not match (default: false)")
    return parser


def lookup(resolver, name, rdtype, rdclass):
    """Query the server. Returns (rrset, None) on success or (None, reason) on failure."""
    try:
        return resolver.resolve(name, rdtype, rdclass).rrset, None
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
        print("Expected:")
        print(expected)
        print("Received: ")
        print(received)
    elif resolved is not None:
        print("Expected: ", expected, ' (', resolved, ')')
        print("Received: ", received)
    else:
        print("Expected: ", expected)
        print("Received: ", received)


def compare_records(zone, resolver, opts):
    """Check every record in the zone file against the server.

    Returns (matches, cname_matches, mismatches, failures) where failures maps a
    lookup failure reason to a count (those are also counted as mismatches).
    """
    matches = 0
    cnamematches = 0
    mismatches = 0
    failures = {}
    for (name, rdataset) in zone.iterate_rdatasets():
        if rdataset.rdtype == dns.rdatatype.SOA and not opts.compare_soa:
            continue
        if rdataset.rdtype == dns.rdatatype.NS and not opts.compare_ns:
            continue
        match = False
        cname_match = False
        result = None
        resolved = None     # with --cname: A records of the CNAME target
        rrset, status = lookup(resolver, name, rdataset.rdtype, rdataset.rdclass)
        if rrset is not None:
            result = rrset.to_rdataset()
            if result == rdataset and (not opts.compare_ttl or result.ttl == rdataset.ttl):
                match = True
        if (opts.lookup_cnames and not match and result is None
                and rdataset.rdtype == dns.rdatatype.CNAME and rdataset.rdclass == dns.rdataclass.IN):
            # The server may have flattened the CNAME into address records. Treat it as
            # a match if the name resolves to the same A records as the CNAME target.
            a_rrset, _ = lookup(resolver, name, dns.rdatatype.A, dns.rdataclass.IN)
            t_rrset, _ = lookup(resolver, rdataset[0].target, dns.rdatatype.A, dns.rdataclass.IN)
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
    return matches, cnamematches, mismatches, failures


def main(argv=None):
    """Run the comparison. Returns the process exit status."""
    parser = build_parser()
    (opts, remaining_args) = parser.parse_args(argv)
    # check for required options, since optparse doesn't support required options
    if opts.zone is None or opts.zonefile is None or opts.nameserver is None:
        print("Error: required arguments: --zone, --file, --server (or --help)", file=sys.stderr)
        return EXIT_USAGE
    try:
        z = dns.zone.from_file(opts.zonefile, origin=opts.zone, relativize=False, check_origin=False)
    except (OSError, DNSException) as e:
        print("Error: could not load zone file %s: %s" % (opts.zonefile, e), file=sys.stderr)
        return EXIT_ZONE
    r = dns.resolver.Resolver(configure=False)
    try:
        r.nameservers = socket.gethostbyname_ex(opts.nameserver)[2]
    except socket.error:
        print("Error: could not resolve 'host' %s" % opts.nameserver, file=sys.stderr)
        return EXIT_SERVER

    matches, cnamematches, mismatches, failures = compare_records(z, r, opts)

    print("done")
    print("\nResults:")
    print("Matches:       ", matches)
    if opts.lookup_cnames and cnamematches > 0:
        print("CName-matches: ", cnamematches)
    print("Mis-matches:   ", mismatches)
    for reason in sorted(failures):
        print("  no answer (%s): %d" % (reason, failures[reason]))
    return EXIT_MISMATCH if mismatches else EXIT_OK


if __name__ == '__main__':
    sys.exit(main())
