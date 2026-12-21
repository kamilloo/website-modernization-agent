"""Independent observation methods. The common policy is used only for scope validation."""

import re
import socket
import ssl
from contextlib import contextmanager
from datetime import datetime, timezone
from ipaddress import ip_address
from time import monotonic, sleep
from urllib.parse import urljoin, urlsplit

import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype

from website_modernization.network.policy import address_disposition, checked_hostname

VERSION = "reference-stdlib-dns-2"
DNS_CAP = 65537
HTTP_CAP = 768 * 1024
HEADER_CAP = 32 * 1024
DENIED_STATUS = {401, 403, 429, 451}
REDIRECTS = {301, 302, 303, 307, 308}


class Stop(RuntimeError):
    pass


class AliasOutsideScope(Stop):
    def __init__(self, names):
        super().__init__("address alias is outside scope")
        self.names = sorted(names)


@contextmanager
def operation(stage, *, timeout=None, origin=None, peer=None, proof_expiry=None):
    """Attach the exact I/O phase without changing the exception or its exit status."""
    try:
        yield
    except OSError as error:
        error.guided_operation = dict(
            stage=stage, timeout=timeout, origin=origin, peer=peer, proof_expiry=proof_expiry
        )
        raise


def target(url, hosts):
    if any(ord(char) < 33 or ord(char) > 126 or char == "\\" for char in url):
        raise Stop("invalid origin")
    parsed = urlsplit(url)
    if (
        parsed.scheme not in {"http", "https"}
        or parsed.netloc not in hosts
        or parsed.path not in ("", "/")
        or "?" in url
        or "#" in url
    ):
        raise Stop("outside root origin")
    return parsed.scheme, parsed.netloc


class Session:
    """One lane. Any failed operation makes this instance unusable."""

    def __init__(
        self,
        plan,
        *,
        trust_file,
        retain,
        cancelled,
        clock=monotonic,
        wall=lambda: datetime.now(timezone.utc),
        wait=sleep,
        open_socket=socket.socket,
        excluded_peers=(),
    ):
        self.plan = plan
        self.hosts = frozenset(checked_hostname(host) for host in plan["hosts"])
        self.resolver = plan["resolver"]["address"]
        if address_disposition(self.resolver) != "permitted" or plan["resolver"]["port"] != 53:
            raise Stop("invalid resolver")
        self.questions = frozenset(map(tuple, plan["questions"]))
        self.dns_only_aliases = frozenset(
            checked_hostname(name) + "." for name in plan.get("dns_only_aliases", [])
        )
        self.clock, self.wall, self.wait, self.open_socket = clock, wall, wait, open_socket
        self.excluded_peers = frozenset(excluded_peers)
        self.retain, self.cancelled = retain, cancelled
        self.start = datetime.fromisoformat(plan["starts_at"])
        self.end = datetime.fromisoformat(plan["expires_at"])
        self.deadline = clock() + min(plan["seconds"], 300, (self.end - wall()).total_seconds())
        self.transactions = self.connections = self.reserved = 0
        self.observed_origins = set()
        self.next_connection = clock()
        self.stopped = False
        self.context = ssl.create_default_context(cafile=trust_file)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.context.set_alpn_protocols(["http/1.1"])

    def remaining(self):
        try:
            now = self.wall()
            left = min(self.deadline - self.clock(), (self.end - now).total_seconds())
            if self.stopped or self.cancelled() or now < self.start or left <= 0:
                raise Stop("lane stopped or outside window")
            return min(left, 5)
        except Exception:
            self.stopped = True
            raise

    def reserve(self, size):
        self.remaining()
        if self.reserved + size > min(self.plan["application_response_bytes"], 8 * 1024**2):
            raise Stop("response budget")
        self.reserved += size

    def keep(self, kind, value, raw=b""):
        self.remaining()
        self.retain(kind, {"observed_at": self.wall().isoformat(), **value}, raw)
        self.remaining()

    def peer(self, channel, address, port):
        self.remaining()
        actual = channel.getpeername()
        if (
            not isinstance(actual, tuple)
            or len(actual) != (4 if ip_address(address).version == 6 else 2)
            or actual[:2] != (address, port)
            or (len(actual) == 4 and actual[3] != 0)
        ):
            raise Stop("peer mismatch or scope")
        self.remaining()

    def dns(self, name, kind):
        try:
            return self._dns(name, kind)
        except Exception:
            self.stopped = True
            raise

    def _dns(self, name, kind):
        if (name, kind) not in self.questions:
            raise Stop("DNS question scope")
        if self.transactions >= min(self.plan["transactions"], 40):
            raise Stop("DNS transaction budget")
        self.reserve(DNS_CAP)
        query = dns.message.make_query(name, kind, use_edns=False)
        request = query.to_wire()
        self.transactions += 1
        family = socket.AF_INET if ip_address(self.resolver).version == 4 else socket.AF_INET6
        with operation("dns"), self.open_socket(family, socket.SOCK_DGRAM) as channel:
            channel.settimeout(self.remaining())
            channel.connect((self.resolver, 53))
            self.peer(channel, self.resolver, 53)
            channel.settimeout(self.remaining())
            if channel.send(request) != len(request):
                raise Stop("incomplete DNS datagram")
            channel.settimeout(self.remaining())
            raw = channel.recv(65536)
            self.remaining()
        reply = dns.message.from_wire(raw)
        if not query.is_response(reply) or reply.question != query.question:
            raise Stop("DNS reply mismatch")
        self.keep(
            "dns",
            dict(
                question=[name, kind],
                resolver=self.resolver,
                rcode=dns.rcode.to_text(reply.rcode()),
                truncated=bool(reply.flags & dns.flags.TC),
                transport="UDP",
            ),
            raw,
        )
        if reply.flags & dns.flags.TC or reply.rcode() not in {
            dns.rcode.NOERROR,
            dns.rcode.NXDOMAIN,
        }:
            raise Stop("DNS server stop")
        unapproved = set()
        for rrset in reply.answer:
            if rrset.rdtype == dns.rdatatype.CNAME:
                for item in rrset:
                    alias = item.target.canonicalize().to_text()
                    approved_alias = (
                        kind in {"A", "AAAA", "CNAME"} and alias in self.dns_only_aliases
                    )
                    if not approved_alias and (alias, kind) not in self.questions:
                        unapproved.add(alias)
            if rrset.rdtype in {dns.rdatatype.A, dns.rdatatype.AAAA} and kind in {"A", "AAAA"}:
                if any(address_disposition(item.address) != "permitted" for item in rrset):
                    raise Stop("prohibited DNS answer")
        if unapproved:
            chain = reply.resolve_chaining()
            targets = {
                item.target.canonicalize().to_text() for rrset in chain.cnames for item in rrset
            }
            if (
                reply.rcode() == dns.rcode.NOERROR
                and unapproved <= targets
                and all(len(rrset) == 1 for rrset in chain.cnames)
                and len(reply.answer) == len(chain.cnames) + (chain.answer is not None)
            ):
                raise AliasOutsideScope(unapproved)
            raise Stop("address alias is outside scope")
        return reply

    def address(self, host):
        started = self.clock()
        addresses = []
        ttl = 60
        previous = None
        for kind in ("A", "AAAA"):
            response = self.dns(host + ".", kind)
            if response.rcode() != dns.rcode.NOERROR:
                raise Stop("address family lacks positive or NODATA proof")
            chain = response.resolve_chaining()
            aliases = tuple(
                (rrset.name.canonicalize(), rrset[0].target.canonicalize())
                for rrset in chain.cnames
                if len(rrset) == 1
            )
            expected = len(chain.cnames) + (chain.answer is not None)
            if (
                len(aliases) != len(chain.cnames)
                or len(response.answer) != expected
                or (previous is not None and aliases != previous)
            ):
                raise Stop("inconsistent address alias proof")
            previous = aliases
            if chain.answer is None:
                authority = [
                    rrset
                    for rrset in response.authority
                    if rrset.rdclass == response.question[0].rdclass
                    and chain.canonical_name.is_subdomain(rrset.name)
                ]
                soa = [rrset for rrset in authority if rrset.rdtype == dns.rdatatype.SOA]
                if not soa or any(len(rrset) != 1 for rrset in soa):
                    raise Stop("NODATA lacks an authoritative negative TTL")
                if any(
                    rrset.rdtype == dns.rdatatype.NS
                    and len(rrset.name.labels) > max(len(record.name.labels) for record in soa)
                    for rrset in authority
                ):
                    raise Stop("NODATA contains a closer referral")
            else:
                addresses.extend(item.address for item in chain.answer)
            ttl = min(ttl, chain.minimum_ttl)
        expiry = started + ttl
        self.proof_remaining(expiry)
        if not addresses:
            raise Stop("no public address proof")
        return min(addresses, key=lambda a: (ip_address(a).version, int(ip_address(a)))), expiry

    def proof_remaining(self, expiry):
        remaining = min(self.remaining(), expiry - self.clock())
        if remaining <= 0:
            raise Stop("address proof expired")
        return remaining

    def _exchange(self, scheme, host, hop):
        self.remaining()
        if self.connections >= min(self.plan["connections"], 8):
            raise Stop("connection budget")
        delay = self.next_connection - self.clock()
        if delay > 0:
            if delay >= self.remaining():
                raise Stop("connection pacing deadline")
            self.wait(delay)
            self.remaining()
            if self.clock() < self.next_connection:
                raise Stop("connection pacing")
        self.reserve(HTTP_CAP)
        address, expiry = self.address(host)
        if address in self.excluded_peers:
            raise Stop("shared destination after case exclusion")
        port = 443 if scheme == "https" else 80
        family = socket.AF_INET if ip_address(address).version == 4 else socket.AF_INET6
        facts = dict(origin=f"{scheme}://{host}", hop=hop, peer=address, port=port)
        with self.open_socket(family, socket.SOCK_STREAM) as tcp:
            timeout = self.proof_remaining(expiry)
            tcp.settimeout(timeout)
            self.connections += 1
            self.next_connection = self.clock() + 2
            with operation(
                "tcp_connect",
                timeout=timeout,
                origin=facts["origin"],
                peer=address,
                proof_expiry=expiry,
            ):
                tcp.connect((address, port))
            self.proof_remaining(expiry)
            self.peer(tcp, address, port)
            if scheme == "http":
                return self._http(tcp, host, facts, expiry)
            timeout = self.proof_remaining(expiry)
            tcp.settimeout(timeout)
            with operation(
                "tls_handshake",
                timeout=timeout,
                origin=facts["origin"],
                peer=address,
                proof_expiry=expiry,
            ):
                tls = self.context.wrap_socket(tcp, server_hostname=host)
            with tls:
                self.peer(tls, address, port)
                cert = tls.getpeercert()
                self.keep(
                    "tls",
                    dict(
                        facts,
                        hostname=host,
                        verified=True,
                        not_before=cert.get("notBefore"),
                        not_after=cert.get("notAfter"),
                        protocol=tls.version(),
                        alpn=tls.selected_alpn_protocol(),
                    ),
                    tls.getpeercert(True),
                )
                return self._http(tls, host, facts, expiry)

    def _http(self, channel, host, facts, expiry):
        timeout = self.proof_remaining(expiry)
        channel.settimeout(timeout)
        with operation(
            "http_send",
            timeout=timeout,
            origin=facts["origin"],
            peer=facts["peer"],
            proof_expiry=expiry,
        ):
            request = (
                f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n"
                "Accept-Encoding: identity\r\nUser-Agent: WMA-independent-reference/1\r\n\r\n"
            )
            channel.sendall(request.encode("ascii"))
        raw = bytearray()
        while b"\r\n\r\n" not in raw:
            if len(raw) >= HEADER_CAP:
                raise Stop("HTTP header budget")
            timeout = self.remaining()
            channel.settimeout(timeout)
            with operation(
                "http_headers",
                timeout=timeout,
                origin=facts["origin"],
                peer=facts["peer"],
                proof_expiry=expiry,
            ):
                part = channel.recv(min(4096, HEADER_CAP - len(raw)))
            if not part:
                raise Stop("incomplete HTTP headers")
            raw.extend(part)
        self.remaining()
        head, _, _ = raw.partition(b"\r\n\r\n")
        status_line, *headers = head.split(b"\r\n")
        status_match = re.fullmatch(rb"HTTP/1\.[01] ([2-5][0-9]{2})(?: [^\r\n]*)?", status_line)
        if status_match is None:
            raise Stop("unsupported HTTP status")
        status = int(status_match[1])
        locations = [
            line.partition(b":")[2].strip()
            for line in headers
            if line.partition(b":")[0].lower() == b"location"
        ]
        self.keep("http-headers", dict(facts, status=status))
        if status in DENIED_STATUS:
            raise Stop("HTTP access stop")
        if status in REDIRECTS:
            if len(locations) != 1 or not locations[0]:
                raise Stop("unusable redirect")
            return status, locations[0].decode("ascii")
        if 200 <= status < 300:
            while len(raw) < HTTP_CAP:
                timeout = self.remaining()
                channel.settimeout(timeout)
                with operation(
                    "http_body",
                    timeout=timeout,
                    origin=facts["origin"],
                    peer=facts["peer"],
                    proof_expiry=expiry,
                ):
                    part = channel.recv(min(16384, HTTP_CAP - len(raw)))
                if not part:
                    try:
                        html = static_html(bytes(raw))
                    except (Stop, ValueError):
                        self.keep("technology-unavailable", dict(facts, status=status))
                    else:
                        self.keep("html", dict(facts, status=status), html)
                    break
                raw.extend(part)
            else:
                raise Stop("HTTP wire budget")
        return status, None

    def root(self, url):
        try:
            for hop in range(1 + min(self.plan["redirect_hops"], 3)):
                scheme, host = target(url, self.hosts)
                status, location = self._exchange(scheme, host, hop)
                self.observed_origins.add((scheme, host))
                if location is None:
                    self.keep(
                        "http-terminal", dict(origin=f"{scheme}://{host}", hop=hop, status=status)
                    )
                    return
                if any(ord(char) < 33 or ord(char) > 126 or char == "\\" for char in location):
                    raise Stop("invalid redirect")
                # Validate the original path before URL normalization can collapse dot segments.
                parts = urlsplit(location)
                if parts.path not in ("", "/") or "?" in location or "#" in location:
                    raise Stop("redirect outside root")
                url = urljoin(url, location)
                next_scheme, next_host = target(url, self.hosts)
                self.keep(
                    "http-redirect",
                    dict(
                        origin=f"{scheme}://{host}",
                        hop=hop,
                        status=status,
                        destination=f"{next_scheme}://{next_host}",
                    ),
                )
            raise Stop("redirect hop budget")
        except Exception:
            self.stopped = True
            raise


def observe(session):
    """Run the prescribed sequence on one operator-authorized session."""
    plan = session.plan
    initial = plan["initial_hostname"]
    hosts = [initial, *(host for host in plan["hosts"] if host != initial)]
    if session.hosts != frozenset(hosts) or initial not in session.hosts:
        raise Stop("invalid origin order")
    for question in plan["questions"]:
        session.dns(*question)
    for host in hosts:
        for scheme in ("http", "https"):
            if (scheme, host) not in session.observed_origins:
                session.root(f"{scheme}://{host}/")


def static_html(wire):
    """Return bounded eligible HTML bytes for source-only manual review."""
    from http.client import HTTPResponse
    from io import BytesIO

    class Buffer:
        def makefile(self, mode):
            return BytesIO(wire)

    if len(wire) >= HTTP_CAP:
        raise Stop("HTML source exceeds bound")
    response = HTTPResponse(Buffer())
    with response:
        response.begin()
        if (
            response.status != 200
            or response.headers.get_content_type() != "text/html"
            or response.headers.get("Content-Encoding", "identity").lower() != "identity"
            or len(response.headers.get_all("Content-Length", [])) > 1
            or len(response.headers.get_all("Transfer-Encoding", [])) > 1
            or (response.headers.get("Transfer-Encoding") and not response.chunked)
            or (
                response.headers.get("Transfer-Encoding") and response.headers.get("Content-Length")
            )
        ):
            raise Stop("ineligible HTML response")
        # No script execution, browser rendering, asset fetching, detector or inference.
        return response.read()
