"""Work that is asked for again must not be done again, and must give the same answer."""

import pytest

from arch_indexer.core.columns import _utf8_column_index
from arch_indexer.core.flask_hooks import HookReader


@pytest.mark.parametrize(
    ("line", "column", "expected"),
    [
        # Empty string: negative, zero, and out-of-range offsets clamp to 0.
        ("", -1, 0),
        ("", 0, 0),
        ("", 1, 0),
        # ASCII fast-path: 1 byte per char, clamped to [0, len(line)].
        ("abc", -2, 0),
        ("abc", 0, 0),
        ("abc", 1, 1),
        ("abc", 3, 3),
        ("abc", 4, 3),
        # 2-byte UTF-8 'é' (bytes 1..3 in "aéb").
        ("a\u00e9b", -1, 0),
        ("a\u00e9b", 0, 0),
        ("a\u00e9b", 1, 1),
        ("a\u00e9b", 2, 2),
        ("a\u00e9b", 3, 2),
        ("a\u00e9b", 4, 3),
        ("a\u00e9b", 5, 3),
        # 4-byte UTF-8 '😀' (bytes 0..4 in "😀x").
        ("\U0001f600x", -1, 0),
        ("\U0001f600x", 0, 0),
        ("\U0001f600x", 1, 1),
        ("\U0001f600x", 2, 1),
        ("\U0001f600x", 3, 1),
        ("\U0001f600x", 4, 1),
        ("\U0001f600x", 5, 2),
        ("\U0001f600x", 10, 2),
        # 3-byte lone surrogate under surrogatepass (bytes 0..3 in "\udc80a").
        ("\udc80a", -1, 0),
        ("\udc80a", 0, 0),
        ("\udc80a", 1, 1),
        ("\udc80a", 2, 1),
        ("\udc80a", 3, 1),
        ("\udc80a", 4, 2),
        ("\udc80a", 6, 2),
    ],
)
def test_utf8_column_index_matches_worked_byte_offsets(
    line: str, column: int, expected: int
) -> None:
    """Worked UTF-8 byte-offset examples for _utf8_column_index(line, column)."""
    assert _utf8_column_index(line, column) == expected


class _Counting(HookReader):
    reads = 0

    def _reads_harmless(self, module, code, skip):  # type: ignore[no-untyped-def]
        self.reads += 1
        return code is not None and b"login_user" not in code.text


def _reader(texts: dict[str, bytes]) -> _Counting:
    return _Counting(object(), texts)


def test_same_code_is_read_once() -> None:
    reader = _reader({"m": b"def a():\n    pass\n"})
    code = reader.root("m").children[0]
    assert [reader.harmless("m", code) for _ in range(3)] == [True] * 3
    assert reader.reads == 1


def test_answers_are_kept_apart() -> None:
    """Other code, another module, other settings or a decorator's own text are other questions."""
    texts = {"m": b"a(x)\n", "n": b"a(x)\n", "o": b"b(login_user)\n"}
    reader = _reader(texts)
    nodes = {m: reader.root(m).children[0] for m in texts}
    assert reader.harmless("m", nodes["m"]) and reader.harmless("n", nodes["n"])
    assert not reader.harmless("o", nodes["o"])
    assert reader.reads == 3
    reader.whole = True
    assert reader.harmless("m", nodes["m"])
    assert reader.reads == 4
    reader.whole = False
    # The same place in a text that was parsed by itself is not that place in the file.
    assert not reader.harmless("m", nodes["o"])
    assert reader.harmless("m", nodes["m"])
    assert reader.reads == 5
