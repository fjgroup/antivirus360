from __future__ import annotations

import pytest

from antivirus360.db import (
    PhpCustom,
    PhpEnum,
    PhpObject,
    PhpReference,
    SerializationError,
    looks_serialized,
    map_strings,
    serialize,
    unserialize,
)


def test_roundtrip_nested_structure() -> None:
    value = {"a": 1, "b": {0: "x", 1: "ñandú"}, "c": {"n": None, "t": True, "f": 1.5}}

    assert unserialize(serialize(value)) == value


def test_string_with_quotes_and_utf8() -> None:
    value = 'he said "hola"; ñ'

    encoded = serialize(value)

    assert encoded.startswith("s:")
    assert unserialize(encoded) == value


def test_object_is_represented_not_instantiated() -> None:
    raw = 'O:8:"stdClass":1:{s:3:"foo";s:3:"bar";}'

    value = unserialize(raw)

    assert isinstance(value, PhpObject)
    assert value.class_name == "stdClass"
    assert serialize(value) == raw


def test_looks_serialized() -> None:
    assert looks_serialized('a:1:{i:0;s:3:"abc";}')
    assert looks_serialized("N;")
    assert not looks_serialized("hello")


@pytest.mark.parametrize("raw", ['s:5:"abc";', "a:1:{i:0;", "x:1;", 'a:1:{i:0;s:1:"ñ";}'])
def test_invalid_payloads_raise(raw: str) -> None:
    with pytest.raises(SerializationError):
        unserialize(raw)


def test_map_strings_reports_paths() -> None:
    value = {"k": ["bad", "ok"]}

    new_value, changes = map_strings(value, lambda text: text.replace("bad", "good"))

    assert new_value == {"k": ["good", "ok"]}
    assert changes == [(("k", 0), "bad", "good")]


def test_custom_serializable_object_roundtrip() -> None:
    raw = 'C:11:"ArrayObject":20:{a:1:{i:0;s:3:"foo";}}'

    value = unserialize(raw)

    assert isinstance(value, PhpCustom)
    assert value.class_name == "ArrayObject"
    assert serialize(value) == raw


def test_custom_payload_is_never_transformed() -> None:
    raw = 'C:3:"Foo":9:{eval(x); }'
    value = unserialize(raw)

    mapped, changes = map_strings(value, lambda text: text.replace("eval", "safe"))

    assert changes == []
    assert serialize(mapped) == raw


def test_references_roundtrip() -> None:
    raw = 'a:3:{i:0;O:8:"stdClass":1:{s:1:"a";s:1:"b";}i:1;R:2;i:2;r:2;}'

    value = unserialize(raw)

    assert isinstance(value[1], PhpReference)
    assert value[1].kind == "R"
    assert value[2].kind == "r"
    assert serialize(value) == raw


def test_enum_roundtrip() -> None:
    raw = 'E:11:"Suit:Hearts";'

    value = unserialize(raw)

    assert isinstance(value, PhpEnum)
    assert value.name == "Suit:Hearts"
    assert serialize(value) == raw
    assert looks_serialized(raw)


def test_invalid_utf8_bytes_survive_roundtrip() -> None:
    raw_bytes = b"\xff\xfe\x80 caf\xe9"
    binary = raw_bytes.decode("utf-8", "surrogateescape")
    raw = f's:{len(raw_bytes)}:"{binary}";'

    assert serialize(unserialize(raw)) == raw
