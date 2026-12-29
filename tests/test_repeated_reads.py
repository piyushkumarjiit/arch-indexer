"""Work that is asked for again must not be done again, and must give the same answer."""

import pytest

from arch_indexer.core.columns import _utf8_column_index
from arch_indexer.core.flask_hooks import HookReader


def _slow(line: str, column: int) -> int:
    seen = 0
    for index, char in enumerate(line):
        if seen >= column:
            return index
        seen += len(char.encode("utf-8", "surrogatepass"))
    return len(line)


@pytest.mark.parametrize(
    "line", ["", "abc = f(x)", "\u00e9 = f(x)", "x = '\U0001f600' + y", "\udc80a"]
)
def test_column_index_is_the_same_for_ascii_and_other_lines(line: str) -> None:
    for column in range(len(line.encode("utf-8", "surrogatepass")) + 3):
        assert _utf8_column_index(line, column) == (_slow(line, column) if column else 0)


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
