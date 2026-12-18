"""Conservative lexical continuations for oversized, unfinished HTML tokens."""

from collections.abc import Callable
from dataclasses import dataclass
from re import ASCII, IGNORECASE, compile, escape

CHUNK = 4096
BUFFER = 8192
VALUE = 4096
ATTRIBUTES = NAME = 128
SPACE = "\t\n\r\f "
START = compile(r"<([a-zA-Z][a-zA-Z0-9:_-]*)")
STYLE_START = compile(r"<style(?=[\t\n\r\f />]|$)", ASCII | IGNORECASE)
STYLE_PREFIX = compile(r"</style(?=[\t\n\r\f />])", ASCII | IGNORECASE)
STYLE_END = compile(r"</style[\t\n\r\f ]*>", ASCII | IGNORECASE)
# Restrict recovery to ordinary attribute names and unambiguous delimiters.
ATTR = compile(r"[a-zA-Z0-9_:.-]+")
UNQUOTED_END = compile(r"""[\t\n\r\f ><"'=`\x00]""")


class ParserLimit(ValueError):
    pass


class ParserBoundary(ValueError):
    pass


@dataclass(frozen=True)
class OversizedTag:
    name: str
    end: int
    count: int
    self_closing: bool


def style_close(text: str, start: int, check: Callable[[], float]) -> tuple[int, int]:
    """Find the first parser-recognizable close candidate, or stop at ambiguity."""
    offset = start
    while offset < len(text):
        check()
        end = min(offset + CHUNK, len(text))
        candidate = STYLE_PREFIX.search(text, offset, min(end + 8, len(text)))
        if candidate:
            position = candidate.start()
            closing = STYLE_END.match(text, position, min(position + BUFFER, len(text)))
            if closing:
                check()
                return position, closing.end()
            raise ParserBoundary
        offset = end
    raise ParserBoundary


def _skip_space(text: str, offset: int, check: Callable[[], float]) -> int:
    while offset < len(text) and text[offset] in SPACE:
        if offset % CHUNK == 0:
            check()
        offset += 1
    return offset


def _value_end(text: str, offset: int, check: Callable[[], float]) -> int:
    search = compile(f"[{escape(text[offset])}\\x00]") if text[offset] in "\"'" else UNQUOTED_END
    start = offset + (text[offset] in "\"'")
    while start < len(text):
        check()
        end = min(start + CHUNK, len(text))
        match = search.search(text, start, end)
        if match:
            return match.start()
        start = end
    raise ParserBoundary


def oversized_tag(text: str, start: int, check: Callable[[], float]) -> OversizedTag:
    """Read an opening tag with known boundaries without collecting its values."""
    check()
    match = START.match(text, start, min(start + NAME + 2, len(text)))
    if not match:
        raise ParserBoundary
    name = match[1].lower()
    if len(name) > NAME:
        raise ParserLimit("tag_or_attribute_limit")
    offset = match.end()
    count = attributes = 0
    while offset < len(text):
        check()
        key_start = _skip_space(text, offset, check)
        if text.startswith("/>", key_start):
            return OversizedTag(name, key_start + 2, count, True)
        if text.startswith(">", key_start):
            return OversizedTag(name, key_start + 1, count, False)
        if key_start == offset:
            raise ParserBoundary
        key = ATTR.match(text, key_start, min(key_start + NAME + 1, len(text)))
        if not key:
            raise ParserBoundary
        attributes += 1
        if key.end() - key_start > NAME or attributes > ATTRIBUTES:
            raise ParserLimit("tag_or_attribute_limit")
        offset = key.end()
        equals = _skip_space(text, offset, check)
        if not text.startswith("=", equals):
            continue
        value = _skip_space(text, equals + 1, check)
        if value == len(text):
            break
        quote = text[value] if text[value] in "\"'" else ""
        end = _value_end(text, value, check)
        if quote:
            if text[end] != quote:
                raise ParserBoundary
        elif text[end] not in SPACE + ">" or end == value:
            raise ParserBoundary
        count += end - value - bool(quote) > VALUE
        offset = end + bool(quote)
    raise ParserBoundary
