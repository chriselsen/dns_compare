import socket

import pytest

import dns_compare
from fakeserver import FakeServer

HEADER = ("$TTL 300\n"
          "@ IN SOA ns1.example.com. admin.example.com. 1 3600 600 86400 300\n"
          "@ IN NS ns1.example.com.\n")


def zone_text(*records):
    """BIND text for a zone with a SOA and NS plus the given record lines."""
    return HEADER + "".join(r + "\n" for r in records)


def ipv6_available():
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
            s.bind(("::1", 0))
        return True
    except OSError:
        return False


@pytest.fixture
def serve():
    """Start fake servers; they are stopped when the test ends."""
    servers = []

    def make(text, **kwargs):
        server = FakeServer(text, **kwargs).start()
        servers.append(server)
        return server

    yield make
    for server in servers:
        server.stop()


@pytest.fixture
def compare(tmp_path, capsys):
    """Run dns_compare.main() against a fake server: compare(file_text, server, *args)."""
    def run(file_text, server, *args):
        zonefile = tmp_path / "example.com.zone"
        zonefile.write_text(file_text)
        argv = ["-z", "example.com", "-f", str(zonefile), "-s", server.host,
                "-p", str(server.port), "-T", "1"] + list(args)
        code = dns_compare.main(argv)
        captured = capsys.readouterr()
        return code, captured.out, captured.err
    return run
