from __future__ import annotations

import pytest

from antivirus360.db import (
    PhpObject,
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
