"""Safe PHP serialization parser/serializer.

Objects are never instantiated: they are represented as PhpObject values.
Lengths are byte-based (UTF-8), matching PHP's serialize().

Strings are decoded with ``surrogateescape`` so arbitrary bytes (Latin-1,
binary payloads) survive a parse/serialize round trip unchanged instead of
being silently corrupted by ``errors="replace"``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

MAX_DEPTH = 64
MAX_STRING = 10 * 1024 * 1024
MAX_ELEMENTS = 100_000


class SerializationError(ValueError):
    pass


@dataclass
class PhpObject:
    class_name: str
    properties: dict[Any, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class PhpReference:
    """PHP ``R:id;`` (value reference) or ``r:id;`` (object reference)."""

    kind: str
    target: int


@dataclass(frozen=True)
class PhpEnum:
    """PHP 8.1 enum case: ``E:len:"Enum:Case";``."""

    name: str


@dataclass(frozen=True)
class PhpCustom:
    """``C:len:"ClassName":payload_len:{payload}`` (Serializable interface).

    The payload is opaque: it is preserved verbatim and never transformed.
    """

    class_name: str
    payload: str


def looks_serialized(value: str) -> bool:
    stripped = value.strip()
    if len(stripped) < 2:
        return False
    if stripped == "N;":
        return True
    if stripped[1] != ":":
        return False
    return stripped[0] in "abidsOCE" and stripped[-1] in ";}"


def unserialize(data: str) -> Any:
    parser = _Parser(data.encode("utf-8", "surrogateescape"))
    value = parser.parse()
    if parser.pos != len(parser.data):
        raise SerializationError("datos extra al final de la cadena serializada")
    return value


def serialize(value: Any) -> str:
    if value is None:
        return "N;"
    if isinstance(value, bool):
        return f"b:{1 if value else 0};"
    if isinstance(value, int):
        return f"i:{value};"
    if isinstance(value, float):
        return f"d:{value!r};"
    if isinstance(value, str):
        raw = value.encode("utf-8", "surrogateescape")
        return f's:{len(raw)}:"{value}";'
    if isinstance(value, PhpReference):
        return f"{value.kind}:{value.target};"
    if isinstance(value, PhpEnum):
        raw_name = value.name.encode("utf-8", "surrogateescape")
        return f'E:{len(raw_name)}:"{value.name}";'
    if isinstance(value, PhpCustom):
        class_name = value.class_name
        payload = value.payload
        raw_payload = payload.encode("utf-8", "surrogateescape")
        return (
            f'C:{len(class_name.encode("utf-8", "surrogateescape"))}:"{class_name}":'
            f"{len(raw_payload)}:{{{payload}}}"
        )
    if isinstance(value, PhpObject):
        props = "".join(serialize(key) + serialize(item) for key, item in value.properties.items())
        return f'O:{len(value.class_name.encode("utf-8", "surrogateescape"))}:"{value.class_name}":{len(value.properties)}:{{{props}}}'
    if isinstance(value, dict):
        body = "".join(serialize(key) + serialize(item) for key, item in value.items())
        return f"a:{len(value)}:{{{body}}}"
    raise SerializationError(f"tipo no soportado: {type(value)!r}")


def map_strings(
    value: Any,
    transform: Callable[[str], str],
    path: tuple[Any, ...] = (),
) -> tuple[Any, list[tuple[tuple[Any, ...], str, str]]]:
    """Applies transform to every string leaf; returns (new_value, changes)."""
    changes: list[tuple[tuple[Any, ...], str, str]] = []
    if isinstance(value, str):
        new = transform(value)
        if new != value:
            changes.append((path, value, new))
        return new, changes
    if isinstance(value, dict):
        out: dict[Any, Any] = {}
        for key, item in value.items():
            new_item, item_changes = map_strings(item, transform, path + (key,))
            out[key] = new_item
            changes.extend(item_changes)
        return out, changes
    if isinstance(value, list):
        items: list[Any] = []
        for index, item in enumerate(value):
            new_item, item_changes = map_strings(item, transform, path + (index,))
            items.append(new_item)
            changes.extend(item_changes)
        return items, changes
    if isinstance(value, PhpObject):
        out_props: dict[Any, Any] = {}
        for key, item in value.properties.items():
            new_item, item_changes = map_strings(item, transform, path + (key,))
            out_props[key] = new_item
            changes.extend(item_changes)
        return PhpObject(value.class_name, out_props), changes
    return value, changes


class _Parser:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def parse(self, depth: int = 0) -> Any:
        if depth > MAX_DEPTH:
            raise SerializationError("profundidad máxima excedida")
        kind = self._read(1)
        if kind == b"N":
            self._expect(b";")
            return None
        if kind == b"b":
            self._expect(b":")
            raw = self._read_until(b";")
            if raw not in (b"0", b"1"):
                raise SerializationError("booleano inválido")
            return raw == b"1"
        if kind == b"i":
            self._expect(b":")
            return self._parse_int(b";")
        if kind == b"d":
            self._expect(b":")
            raw = self._read_until(b";")
            try:
                return float(raw)
            except ValueError as exc:
                raise SerializationError("flotante inválido") from exc
        if kind == b"s":
            return self._parse_string()
        if kind == b"a":
            self._expect(b":")
            count = self._parse_int(b":")
            if count < 0 or count > MAX_ELEMENTS:
                raise SerializationError("número de elementos inválido")
            self._expect(b"{")
            out: dict[Any, Any] = {}
            for _ in range(count):
                key = self.parse(depth + 1)
                out[key] = self.parse(depth + 1)
            self._expect(b"}")
            return out
        if kind == b"O":
            return self._parse_object(depth)
        if kind == b"C":
            return self._parse_custom()
        if kind == b"E":
            return self._parse_enum()
        if kind in (b"r", b"R"):
            self._expect(b":")
            target = self._parse_int(b";")
            return PhpReference(kind.decode("ascii"), target)
        raise SerializationError(f"tipo no soportado: {kind!r}")

    def _parse_int(self, terminator: bytes) -> int:
        raw = self._read_until(terminator)
        try:
            return int(raw)
        except ValueError as exc:
            raise SerializationError("entero inválido") from exc

    def _parse_string(self) -> str:
        self._expect(b":")
        length = self._parse_int(b":")
        if length < 0 or length > MAX_STRING:
            raise SerializationError("longitud de cadena inválida")
        self._expect(b'"')
        raw = self.data[self.pos : self.pos + length]
        if len(raw) != length:
            raise SerializationError("cadena truncada")
        self.pos += length
        self._expect(b'";')
        return raw.decode("utf-8", "surrogateescape")

    def _parse_object(self, depth: int) -> PhpObject:
        self._expect(b":")
        name_len = self._parse_int(b":")
        if name_len < 0 or name_len > MAX_STRING:
            raise SerializationError("longitud de clase inválida")
        self._expect(b'"')
        raw_name = self.data[self.pos : self.pos + name_len]
        if len(raw_name) != name_len:
            raise SerializationError("nombre de clase truncado")
        name = raw_name.decode("utf-8", "surrogateescape")
        self.pos += name_len
        self._expect(b'":')
        count = self._parse_int(b":")
        if count < 0 or count > MAX_ELEMENTS:
            raise SerializationError("número de propiedades inválido")
        self._expect(b"{")
        props: dict[Any, Any] = {}
        for _ in range(count):
            key = self.parse(depth + 1)
            props[key] = self.parse(depth + 1)
        self._expect(b"}")
        return PhpObject(name, props)

    def _parse_custom(self) -> PhpCustom:
        self._expect(b":")
        name_len = self._parse_int(b":")
        if name_len < 0 or name_len > MAX_STRING:
            raise SerializationError("longitud de clase inválida")
        self._expect(b'"')
        raw_name = self.data[self.pos : self.pos + name_len]
        if len(raw_name) != name_len:
            raise SerializationError("nombre de clase truncado")
        name = raw_name.decode("utf-8", "surrogateescape")
        self.pos += name_len
        self._expect(b'":')
        payload_len = self._parse_int(b":")
        if payload_len < 0 or payload_len > MAX_STRING:
            raise SerializationError("longitud de payload inválida")
        self._expect(b"{")
        raw = self.data[self.pos : self.pos + payload_len]
        if len(raw) != payload_len:
            raise SerializationError("payload truncado")
        self.pos += payload_len
        self._expect(b"}")
        return PhpCustom(name, raw.decode("utf-8", "surrogateescape"))

    def _parse_enum(self) -> PhpEnum:
        self._expect(b":")
        length = self._parse_int(b":")
        if length < 0 or length > MAX_STRING:
            raise SerializationError("longitud de enum inválida")
        self._expect(b'"')
        raw = self.data[self.pos : self.pos + length]
        if len(raw) != length:
            raise SerializationError("enum truncado")
        self.pos += length
        self._expect(b'";')
        return PhpEnum(raw.decode("utf-8", "surrogateescape"))

    def _read(self, count: int) -> bytes:
        chunk = self.data[self.pos : self.pos + count]
        if len(chunk) != count:
            raise SerializationError("fin de datos inesperado")
        self.pos += count
        return chunk

    def _read_until(self, token: bytes) -> bytes:
        index = self.data.find(token, self.pos)
        if index == -1:
            raise SerializationError(f"se esperaba {token!r}")
        chunk = self.data[self.pos : index]
        self.pos = index + len(token)
        return chunk

    def _expect(self, token: bytes) -> None:
        if self.data[self.pos : self.pos + len(token)] != token:
            raise SerializationError(f"se esperaba {token!r} en la posición {self.pos}")
        self.pos += len(token)
