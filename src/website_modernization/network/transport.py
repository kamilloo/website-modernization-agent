"""One policy-authorized TCP connection and optional TLS session."""

import socket
import ssl
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from functools import cache
from hashlib import sha256
from importlib.metadata import version
from ipaddress import ip_address
from pathlib import Path

import certifi

from ..models.web import PeerObservation
from .budget import Budget
from .destination import Destination, DestinationAuthorizer, DestinationDenied, attest_peer
from .pilot import PilotStop, active, check_after_io, io_timeout
from .policy import numeric_ip


@cache
def trust_bundle() -> tuple[bytes, str, str]:
    bundle = Path(certifi.where()).read_bytes()
    return bundle, version("certifi"), sha256(bundle).hexdigest()


def tls_context(*, diagnostic: bool = False) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.set_alpn_protocols(["http/1.1"])
    if diagnostic:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    else:
        context.load_verify_locations(cadata=trust_bundle()[0].decode("ascii"))
        context.hostname_checks_common_name = False
    return context


def _peer(sock: socket.socket) -> tuple[str, int]:
    endpoint = sock.getpeername()
    try:
        if (
            not isinstance(endpoint, tuple)
            or len(endpoint) not in {2, 4}
            or (len(endpoint) == 4 and endpoint[3] != 0)
            or not isinstance(endpoint[0], str)
            or "%" in endpoint[0]
            or type(endpoint[1]) is not int
            or not 1 <= endpoint[1] <= 65535
        ):
            raise ValueError
        return str(ip_address(endpoint[0])), endpoint[1]
    except (ValueError, TypeError, IndexError):
        raise DestinationDenied("Invalid numeric peer.") from None


@dataclass
class _Connected:
    sock: socket.socket

    def peer(self) -> tuple[str, int]:
        return _peer(self.sock)

    def close(self) -> None:
        self.sock.close()


def _dial(address: str, port: int, budget: Budget) -> _Connected:
    ip = numeric_ip(address)
    endpoint: tuple[str, int] | tuple[str, int, int, int]
    if ip.version == 4:
        family, endpoint = socket.AF_INET, (address, port)
    else:
        family, endpoint = socket.AF_INET6, (address, port, 0, 0)
    sock = socket.socket(family, socket.SOCK_STREAM)
    owned = False
    try:
        sock.settimeout(io_timeout(budget))
        restrictions = active.get()
        if restrictions is not None:
            restrictions.connect(address, port, budget)
            sock.settimeout(io_timeout(budget))
        try:
            sock.connect(endpoint)
        finally:
            check_after_io()
        owned = True
        return _Connected(sock)
    finally:
        if not owned:
            sock.close()


@dataclass
class ConnectionTrace:
    peer: PeerObservation | None = None
    tcp_connected: bool | None = None
    handshake_completed: bool | None = None
    trust_store_version: str | None = None
    trust_store_sha256: str | None = None


class SecureTransport:
    def __init__(self, authorizer: DestinationAuthorizer) -> None:
        self._authorizer = authorizer

    @contextmanager
    def tcp(
        self, destination: Destination, budget: Budget, trace: ConnectionTrace
    ) -> Iterator[socket.socket]:
        from .destination import DestinationResolutionError

        restrictions = active.get()
        if restrictions is not None:
            restrictions.destination(destination.hostname, destination.scheme)
        try:
            proof = self._authorizer.authorize(destination, budget)
        except (DestinationDenied, DestinationResolutionError):
            if restrictions is not None:
                raise PilotStop("destination_authorization_failed") from None
            raise
        selected = min(
            proof.addresses,
            key=lambda address: (numeric_ip(address).version, int(numeric_ip(address))),
        )
        trace.peer = PeerObservation(
            resolution_id=proof.resolution_id,
            query_ids=proof.query_ids,
            queried_at=proof.queried_at,
            expires_at=proof.expires_at,
            selected_ip=selected,
        )

        def dial(address: str, port: int, timeout: float) -> _Connected:
            return _dial(address, port, budget.limit(timeout))

        connection = self._authorizer.dial(destination, proof, selected, dial, budget)
        try:
            trace.tcp_connected = True
            trace.peer = trace.peer.model_copy(
                update={"peer_ip": selected, "peer_port": destination.port}
            )
            yield connection.sock
        except PilotStop:
            with suppress(OSError):
                connection.close()
            raise
        except BaseException:
            connection.close()
            raise
        else:
            connection.close()

    @contextmanager
    def tls(
        self,
        destination: Destination,
        budget: Budget,
        trace: ConnectionTrace,
        context: ssl.SSLContext,
    ) -> Iterator[ssl.SSLSocket]:
        with self.tcp(destination, budget, trace) as sock:
            budget.require_remaining()
            stop: PilotStop | None = None
            try:
                with context.wrap_socket(
                    sock,
                    server_hostname=destination.hostname,
                    do_handshake_on_connect=False,
                    suppress_ragged_eofs=False,
                ) as encrypted:
                    encrypted.settimeout(io_timeout(budget))
                    trace.handshake_completed = False
                    try:
                        encrypted.do_handshake()
                    finally:
                        check_after_io()
                    budget.require_remaining()
                    assert trace.peer is not None
                    peer_ip, peer_port = trace.peer.peer_ip, trace.peer.peer_port
                    assert peer_ip is not None and peer_port is not None
                    try:
                        attest_peer(lambda: _peer(encrypted), peer_ip, peer_port, tls=True)
                    except PilotStop as error:
                        stop = error
                        raise
                    trace.handshake_completed = True
                    yield encrypted
            except OSError:
                # A failed TLS close must not replace the restricted session stop.
                if stop is not None:
                    raise stop from None
                raise
