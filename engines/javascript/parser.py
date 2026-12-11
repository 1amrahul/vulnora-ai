"""A small JavaScript lexer.

Full AST parsing needs tree-sitter or esprima. Until that dependency is
available in the target environment, this scanner extracts string literals
with accurate line and column positions while skipping comments, so analysis
does not match text inside comments. It is not a parser and it does not run
the code.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass

QUOTES = ("'", '"', "`")


@dataclass(frozen=True)
class StringToken:
    value: str
    line: int
    column: int
    offset: int
    quote: str


def iter_strings(source: str) -> Iterator[StringToken]:
    i = 0
    line = 1
    column = 1
    length = len(source)

    while i < length:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < length else ""

        if ch == "/" and nxt == "/":
            while i < length and source[i] != "\n":
                i += 1
                column += 1
            continue

        if ch == "/" and nxt == "*":
            i += 2
            column += 2
            while i < length and not (source[i] == "*" and i + 1 < length and source[i + 1] == "/"):
                if source[i] == "\n":
                    line += 1
                    column = 1
                else:
                    column += 1
                i += 1
            i += 2
            column += 2
            continue

        if ch in QUOTES:
            quote = ch
            start_line, start_column, start_offset = line, column, i
            i += 1
            column += 1
            buffer: list[str] = []
            while i < length:
                current = source[i]
                if current == "\\" and i + 1 < length:
                    escaped = source[i + 1]
                    buffer.append(escaped)
                    if escaped == "\n":
                        line += 1
                        column = 1
                    else:
                        column += 2
                    i += 2
                    continue
                if current == quote:
                    i += 1
                    column += 1
                    break
                if current == "\n" and quote != "`":
                    break
                if current == "\n":
                    line += 1
                    column = 1
                else:
                    column += 1
                buffer.append(current)
                i += 1
            # Skip unterminated strings that hit end of file.
            if i <= length:
                yield StringToken(
                    value="".join(buffer),
                    line=start_line,
                    column=start_column,
                    offset=start_offset,
                    quote=quote,
                )
            continue

        if ch == "\n":
            line += 1
            column = 1
            i += 1
            continue

        i += 1
        column += 1


def line_at(source: str, offset: int) -> int:
    return source.count("\n", 0, max(offset, 0)) + 1


def snippet_for(source: str, offset: int, *, radius: int = 60) -> str:
    start = max(offset - radius, 0)
    end = min(offset + radius, len(source))
    return source[start:end].replace("\n", " ").strip()
