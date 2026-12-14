"""HTTPX transport whose only parser is h11 and whose only dial is M04-authorized."""

import re
from collections.abc import Callable
from concurrent.futures import CancelledError
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import datetime
from socket import socket as Socket

import h11
import httpx

from ..models.http import HTML_TYPES, MAX_BODY, MEDIA_COMPONENT, REDIRECT_CODES, BodyOutcome
from .budget import Budget
from .destination import Destination
from .pilot import active, check_after_io, io_timeout
from .transport import ConnectionTrace, SecureTransport, tls_context, trust_bundle

HEADER_LIMIT = 64 * 1024
WIRE_LIMIT = MAX_BODY + HEADER_LIMIT
_TOKEN = r"[!#$%&'*+.^_`|~0-9A-Za-z-]+"
_QUOTED = r'"(?:[ !#-\[\]-~]|\\[ -~])*"'
_PARAMETER = rf" *; *({_TOKEN})=(?:{_TOKEN}|{_QUOTED})"
_MEDIA = re.compile(rf"({MEDIA_COMPONENT}/{MEDIA_COMPONENT})((?:{_PARAMETER})*)", re.I | re.ASCII)
_PARAMETERS = re.compile(_PARAMETER)


class ResponseLimit(ValueError):
    pass


class InvalidResponse(ValueError):
    pass


@dataclass(frozen=True)
class Body:
    outcome: BodyOutcome
    content: bytes | None = None
    size: int | None = None
    error: Exception | None = None


def media_type(headers: httpx.Headers) -> str | None:
    values = headers.get_list("content-type")
    if len(values) != 1 or len(values[0]) > 1024:
        return None
    value = values[0].strip(" \t")
    if any(not 32 <= ord(char) <= 126 for char in value):
        return None
    match = _MEDIA.fullmatch(value)
    if match is None:
        return None
    names = [item[1].lower() for item in _PARAMETERS.finditer(match[2])]
    return match[1].lower() if len(names) == len(set(names)) else None


class ResponseReader:
    def __init__(self, budget: Budget) -> None:
        self.protocol = h11.Connection(h11.CLIENT, max_incomplete_event_size=HEADER_LIMIT)
        self.budget = budget
        self.pending = bytearray()

    def get(
        self, sock: Socket, hostname: str, target: bytes, accept: bytes
    ) -> tuple[int, list[tuple[bytes, bytes]], list[str]]:
        wire = self.protocol.send(
            h11.Request(
                method=b"GET",
                target=target,
                headers=[
                    (b"Host", hostname.encode("ascii")),
                    (b"User-Agent", b"website-modernization-agent/0.1.0"),
                    (b"Accept", accept),
                    (b"Accept-Encoding", b"identity"),
                    (b"Connection", b"close"),
                ],
            )
        )
        self.protocol.send(h11.EndOfMessage())
        assert wire is not None
        sock.settimeout(io_timeout(self.budget))
        try:
            sock.sendall(wire)
        finally:
            check_after_io()
        return self.headers(sock)

    def headers(self, sock: Socket) -> tuple[int, list[tuple[bytes, bytes]], list[str]]:
        # Only send bounded, complete header blocks to h11. Retain the single read's
        # body spill separately so the body wire allowance includes prefetched bytes.
        header_bytes = 0
        fields = 0
        for interim in range(4):
            while (end := self.pending.find(b"\r\n\r\n")) == -1:
                if len(self.pending) + header_bytes >= HEADER_LIMIT:
                    raise ResponseLimit
                if b"\r\n" not in self.pending and len(self.pending) > 8193:
                    raise ResponseLimit
                data = self.read(sock, min(8192, HEADER_LIMIT - header_bytes - len(self.pending)))
                if not data:
                    raise InvalidResponse
                self.pending.extend(data)
            block = bytes(self.pending[: end + 4])
            del self.pending[: end + 4]
            header_bytes += len(block)
            lines = block[:-4].split(b"\r\n")
            fields += len(lines) - 1
            if len(lines[0]) > 8192 or fields > 100:
                raise ResponseLimit
            if any(
                b"\r" in line or b"\n" in line or line.startswith((b" ", b"\t")) for line in lines
            ):
                raise InvalidResponse
            fields_raw = [line.partition(b":") for line in lines[1:]]
            names = [name.lower() for name, _, _ in fields_raw]
            if b"transfer-encoding" in names and (
                b"content-length" in names or names.count(b"transfer-encoding") != 1
            ):
                raise InvalidResponse
            self.budget.require_remaining()
            self.protocol.receive_data(block)
            event = self.protocol.next_event()
            self.budget.require_remaining()
            if isinstance(event, (h11.Response, h11.InformationalResponse)):
                if event.http_version not in {b"1.0", b"1.1"}:
                    raise InvalidResponse
            if isinstance(event, h11.Response) and 200 <= event.status_code <= 599:
                locations = [
                    value.lstrip(b" ").decode("latin-1")
                    for name, _, value in fields_raw
                    if name.lower() == b"location"
                ]
                return event.status_code, list(event.headers.raw_items()), locations
            if not isinstance(event, h11.InformationalResponse) or event.status_code == 101:
                raise InvalidResponse
            if interim == 3:
                raise ResponseLimit
        raise AssertionError("Unreachable response state.")

    def read(self, sock: Socket, size: int) -> bytes:
        sock.settimeout(io_timeout(self.budget))
        try:
            data = sock.recv(size)
        finally:
            check_after_io()
        self.budget.require_remaining()
        return data

    def body(self, sock: Socket, *, strict_end: bool = False) -> Body:
        captured = bytearray()
        wire = len(self.pending)
        try:
            if self.pending:
                self.protocol.receive_data(bytes(self.pending))
                self.pending.clear()
            while True:
                self.budget.require_remaining()
                event = self.protocol.next_event()
                if isinstance(event, h11.Data):
                    remaining = MAX_BODY - len(captured)
                    captured.extend(event.data[:remaining])
                    if len(event.data) > remaining:
                        return Body("truncated", bytes(captured), error=ResponseLimit())
                # h11 exposes unread bytes separately from bytes consumed as framing.
                # Recalculate after each event so tiny chunks cannot use the whole wire
                # allowance for metadata.
                if wire - len(self.protocol.trailing_data[0]) - len(captured) > HEADER_LIMIT:
                    raise ResponseLimit
                if isinstance(event, h11.Data):
                    continue
                if isinstance(event, h11.EndOfMessage):
                    if strict_end and self.protocol.trailing_data[0]:
                        raise InvalidResponse
                    trailers = event.headers.raw_items()
                    if (
                        len(trailers) > 100
                        or sum(len(k) + len(v) + 4 for k, v in trailers) > HEADER_LIMIT
                    ):
                        raise ResponseLimit
                    self.budget.require_remaining()
                    return Body("complete", bytes(captured), len(captured))
                elif event is h11.NEED_DATA:
                    if wire == WIRE_LIMIT:
                        raise ResponseLimit
                    data = self.read(sock, min(8192, WIRE_LIMIT - wire))
                    wire += len(data)
                    self.protocol.receive_data(data)
                else:
                    raise InvalidResponse
        except ResponseLimit as exc:
            return Body("truncated", bytes(captured), error=exc)
        except CancelledError:
            raise
        except Exception as exc:
            return Body("error", error=exc)


class PinnedHTTPTransport(httpx.BaseTransport):
    def __init__(
        self,
        transport: SecureTransport,
        destination: Destination,
        budget: Budget,
        trace: ConnectionTrace,
        now: Callable[[], datetime],
    ) -> None:
        self._transport = transport
        self._destination = destination
        self._budget = budget
        self._trace = trace
        self._now = now

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        url = request.url
        destination = self._destination
        if (
            request.method != "GET"
            or url.scheme != destination.scheme
            or url.raw_host != destination.hostname.encode("ascii")
            or url.port not in {None, destination.port}
            or url.userinfo
            or url.query
            or not url.raw_path.startswith(b"/")
            or url.raw_path.startswith(b"//")
        ):
            raise ValueError("Request does not match the authorized HTTP origin.")
        restrictions = active.get()
        if restrictions is not None:
            restrictions.http(destination.scheme, destination.hostname, url.raw_path)
        connection: AbstractContextManager[Socket]
        if destination.scheme == "https":
            self._budget.require_remaining()
            context = tls_context()
            _, self._trace.trust_store_version, self._trace.trust_store_sha256 = trust_bundle()
            connection = self._transport.tls(destination, self._budget, self._trace, context)
        else:
            connection = self._transport.tcp(destination, self._budget, self._trace)
        with connection as sock:
            reader = ResponseReader(self._budget)
            status, raw_headers, locations = reader.get(
                sock,
                destination.hostname,
                url.raw_path,
                b"text/html, application/xhtml+xml, */*;q=0.1",
            )
            if restrictions is not None:
                restrictions.status(status)
            response = httpx.Response(
                status,
                headers=raw_headers,
                extensions={"wma_headers_at": self._now(), "wma_locations": locations},
            )
            kind = media_type(response.headers)
            encodings = response.headers.get_list("content-encoding")
            if status in REDIRECT_CODES or status in {204, 304}:
                body = Body("not_read")
            elif kind is None:
                body = Body("unknown_content_type")
            elif kind not in HTML_TYPES:
                body = Body("not_html")
            elif encodings and [v.strip().lower() for v in encodings] != ["identity"]:
                body = Body("unsupported")
            else:
                body = reader.body(sock)
            response.extensions["wma_body"] = body
            return response
