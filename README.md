# dns_compare

Compare data from a BIND zone file to data returned by an authoritative DNS server.

**If you enjoy this work, please consider sponsoring:**

[![Buy Me A Coffee](https://raw.githubusercontent.com/chriselsen/chriselsen/main/buymeacoffee.png)](https://www.buymeacoffee.com/chriselsen)
[![Support via PayPal](https://raw.githubusercontent.com/chriselsen/chriselsen/main/paypal-donate.png)](https://www.paypal.me/christianelsen)
[![Sponsor on Github](https://raw.githubusercontent.com/chriselsen/chriselsen/main/github-sponsor.png)](https://github.com/sponsors/chriselsen)

## Purpose

Use this tool to verify the data being returned by an authoritative DNS server matches
the data in a zone file.

## Motivation

It is very helpful when migrating from one DNS provider or server to another to be able to
verify that all records imported correctly.

In my case, I used this tool to help me migrate multiple domains from
Google Domains (which can export BIND zone files) into Amazon Route 53 DNS service.
With this tool, I could confidently prove that all records properly imported into Route 53
before switching each domain to the new nameservers at the registrar.

## Installation

Requires Python 3.9 or later. [dnspython](https://www.dnspython.org/) is installed automatically.

    pip3 install git+https://github.com/chriselsen/dns_compare.git

## AWS CloudShell

This tool can be used with [AWS CloudShell](https://aws.amazon.com/cloudshell/). Just follow the above instructions under *Installation*.
You can quickly and easily upload your zone file in BIND format to AWS CloudShell via **Action -> Upload file**.

## Example Usage

Basic operation. The server must be authoritative for the zone: a caching resolver returns
decreasing TTLs, which would show up as mismatches (or use `--ignore-ttl`).

    $ dns_compare -z example.com --file example.com.zone --server ns.example.net
    ..X
    (MIS-MATCH) query: www.example.com.
    Expected:  300 IN A 10.1.1.10
    Received:  900 IN A 10.1.1.10
    .X
    (MIS-MATCH) query: mail.example.com.
    Expected:  300 IN A 10.1.1.20
    Received:  300 IN A 10.1.1.21
    .done

    Results:
    Matches:        4
    Mis-matches:    2

Each `.` is a record that matched and each `X` one that did not. Use `--verbose` to print every record as it is checked (excerpt):

    $ dns_compare -z example.com --file example.com.zone --server ns.example.net --verbose
    ----
    (Match) query: example.com.
    Expected:  300 IN A 10.1.1.10
    Received:  300 IN A 10.1.1.10
    ----
    (MIS-MATCH) query: www.example.com.
    Expected:  300 IN A 10.1.1.10
    Received:  900 IN A 10.1.1.10

When the server gives no answer, the reason is shown in place of the record and counted in the results:
`NXDOMAIN` (name does not exist), `NODATA` (name exists, but not with that record type), `TIMEOUT` or
`SERVER-ERROR` (SERVFAIL, REFUSED and similar).

## Options

| Option | Meaning |
|--------|---------|
| `-z`, `--zone DOMAIN` | name of the domain being checked (required) |
| `-f`, `--file FILE` | BIND zone file to load records from (required) |
| `-s`, `--server HOST` | DNS server to compare against: a name, or an IPv4 or IPv6 address (required) |
| `-v`, `--verbose` | print every record as it is checked |
| `-a`, `--soa` | also compare SOA records |
| `-n`, `--ns` | also compare NS records |
| `-t`, `--ignore-ttl` | do not compare TTL values |
| `-c`, `--cname` | for a CNAME the server does not return as a CNAME, accept the server's address records if they equal the CNAME target's |
| `--dnssec` | also compare RRSIG, NSEC, NSEC3, NSEC3PARAM and DNSKEY records, and BIND's signing-state record (type 65534) |
| `--axfr` | also report records on the server that are not in the zone file, using a zone transfer |
| `--extra` | also report extra records by asking for more record types at each name (for servers that refuse zone transfers) |
| `--probe-types TYPES` | comma-separated record types for `--extra` (default: `A,AAAA,CNAME,MX,TXT,SRV,CAA,PTR`) |
| `-p`, `--port PORT` | port of the DNS server (default: 53) |
| `-T`, `--timeout SECONDS` | give up on a query after this many seconds (default: 5) |
| `--tcp` | send queries over TCP instead of UDP |

By default, SOA and NS records are ignored because these records are likely
to change when migrating a zone between DNS services. Specify `--soa` or `--ns` to enable checking of them.
DNSSEC records are ignored by default for a similar reason: the keys belong to one server and do not carry over.
This includes the record (type 65534) that BIND uses to keep its signing state, which can appear in a zone transfer.

## Delegations

A zone can hand a subdomain to other nameservers (`sub IN NS ns.sub.example.com.`). A server does not answer
authoritatively for names at or below such a delegation. It replies with a referral, so the records there cannot be
checked by asking the server:

* Glue records (the addresses of the delegated nameservers, such as `ns.sub IN A ...`) are skipped and counted as
  `Skipped glue` in the results. Use `--verbose` to see which ones.
* With `--ns`, the NS records of the delegation itself are compared using the server's referral.
* A DS record at a delegation is compared like any other record.

Comparing TTLs can be disabled with `--ignore-ttl` (`-t`). This is useful when transferring DNS to a provider
that offers only specific TTL values. (`--ttl` is an older spelling of the same option and still works.)

If the server returns address records where the zone file has a CNAME (for example a flattened CNAME),
use `-c` to compare them against the addresses of the CNAME target.

## Finding extra records on the server

By default `dns_compare` checks that every record in the zone file is on the server. It does not notice records the
server has that the zone file does not. Two options look for those:

* `--axfr` transfers the whole zone from the server and lists every record set whose name and type is missing from the
  zone file. It finds everything, but only works with servers that are set up to allow zone transfers to your address (BIND, NSD
  and Windows DNS can all be configured that way). **Amazon Route 53 does not support zone transfers.** If the transfer fails, the normal results are still
  printed and the exit status is 5.
* `--extra` works with any server. For each name in the zone file it asks the server for the record types listed in
  `--probe-types` that the zone file does not have at that name. It **cannot find names that are not in the zone file**,
  and a probe that times out is reported as a warning because it may hide an extra record.

Both list what they find, count it in the results and make the exit status 1:

    $ dns_compare -z example.com --file example.com.zone --server ns.example.net --axfr
    ...
    Extra records on the server (not in the zone file):
    ----
    (EXTRA) query: stale.example.com.
    Received:  300 IN A 10.1.1.99
    ----
    (EXTRA) query: www.example.com.
    Received:  300 IN TXT "old site"

    Results:
    Matches:        4
    Mis-matches:    2
    Extra:          2

An extra value inside a record set the zone file does have, such as a second A record for `www`, is reported as a
`MIS-MATCH` by the normal comparison, not as extra.

## Exit status

| Code | Meaning |
|------|---------|
| 0 | all records matched |
| 1 | at least one record did not match, or an extra record was found |
| 2 | missing or invalid arguments |
| 3 | the `--server` name could not be resolved |
| 4 | the zone file could not be loaded |
| 5 | `--axfr` was given and the zone transfer failed |

## Development

    pip3 install -e ".[test]"
    python3 -m pyflakes dns_compare.py tests
    python3 -m pytest

The tests run against a small fake DNS server on the loopback interface, so they need no network access.

## Authors

- [Joe Miller](https://github.com/joemiller): original author (2010).
- [Thorbjörn Backlund](https://github.com/puggan): CNAME matching (`-c`) and multi-line output (2018).
- [Christian Elsen](https://github.com/chriselsen/): maintains this fork. Python 3 port (2023), error reporting and
  exit codes, the reverse check (`--axfr`, `--extra`), connection options, tests, CI and packaging.
