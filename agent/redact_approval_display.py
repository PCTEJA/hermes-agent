"""Approval-prompt display sanitizer: make hidden content in a command string visible.

Re-exported by ``agent.redact``; moved out of it unchanged.
"""

from __future__ import annotations

import contextvars
import re
import unicodedata
from typing import Callable

# Approval-prompt display integrity: the copy a human approves must show everything that will run.
# Code points that render as nothing or as a line break become visible escapes: every control,
# format, private-use, unassigned and surrogate code point (category C*, except tab/newline), line
# and paragraph separators (Zl/Zp), and blank-rendering marks/letters in other categories (variation
# selectors incl. U+E0100-E01EF, CGJ, Khmer/Mongolian selectors, Hangul fillers, Braille blank).
# Ordinary non-ASCII text is untouched. Padding that pushes the tail off screen or past a preview
# cut (space runs, whitespace-only lines) collapses to a marker; real indentation is kept.
_APPROVAL_NON_ASCII_RE = re.compile(r"[^\x20-\x7e\t\n]+")
_APPROVAL_BLANK_GLYPHS = frozenset(
    "\u034f\u115f\u1160\u17b4\u17b5\u180b\u180c\u180d\u180f\u2800\u3164\uffa0"
    + "".join(map(chr, range(0xFE00, 0xFE10))) + "".join(map(chr, range(0xE0100, 0xE01F0))))
_APPROVAL_SPACE = r"[ \t\u00a0\u1680\u2000-\u200a\u202f\u205f\u3000]"
# Mid-line runs (after visible text) of 21+, or line-leading runs past any sane indentation.
_APPROVAL_PAD_RE = re.compile(rf"(?<=\S){_APPROVAL_SPACE}{{21,}}|(?m:^){_APPROVAL_SPACE}{{65,}}")
# 3+ consecutive blank or whitespace-only lines; the match ends at a newline so the next line keeps its indent.
_APPROVAL_BLANK_RE = re.compile(rf"\n(?:{_APPROVAL_SPACE}*\n){{3,}}")
_APPROVAL_SAME_CHAR_RUN_RE = re.compile(r"(.)\1*", re.DOTALL)
# Prose mode (questions shown to a human, never executed) surfaces only what can hide or reorder
# text: controls, bidi embeddings/overrides/isolates, line/paragraph separators and padding. ZWJ,
# ZWNJ and variation selectors stay, because emoji and scripts such as Persian need them.
_PROSE_BIDI_CONTROLS = frozenset("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")


def _escape_approval_run(run: str, prose: bool = False) -> str:
    """Escape the invisible code points of a non-ASCII run; 4+ repeats of one show once with their count."""
    def one(m: re.Match) -> str:
        ch, n = m.group(1), len(m.group())
        cat = unicodedata.category(ch)
        if prose:
            hidden = cat == "Cc" or cat in ("Zl", "Zp") or ch in _PROSE_BIDI_CONTROLS
        else:
            hidden = ch in _APPROVAL_BLANK_GLYPHS or cat[0] == "C" or cat in ("Zl", "Zp")
        if not hidden:
            return m.group()
        esc = ch.encode("unicode_escape").decode("ascii")
        return f"⟨{esc} ×{n}⟩" if n >= 4 else esc * n
    return _APPROVAL_SAME_CHAR_RUN_RE.sub(one, run)


def sanitize_command_for_display(text: str | None, *, prose: bool = False) -> str:
    """Make hidden content in an approval-prompt string visible; clean text comes back unchanged.

    Display-only: the executed command, smart assessment and allowlist keys never see this copy.
    ``prose=True`` is the lighter pass for question text (see ``_PROSE_BIDI_CONTROLS``)."""
    if not text:
        return ""
    out = _APPROVAL_NON_ASCII_RE.sub(lambda m: _escape_approval_run(m.group(), prose), text)
    out = _APPROVAL_BLANK_RE.sub(lambda m: f"\n⟨+{m.group().count(chr(10)) - 1} blank lines⟩\n", out)
    return _APPROVAL_PAD_RE.sub(lambda m: f" ⟨+{len(m.group())} whitespace chars⟩ ", out)


# Approval surfaces show a shell command, where an unquoted ``;``/``|``/``&``/``)`` ends the value
# and starts the next command: masking must keep it, or ``PW=x; rm -rf build`` reads as one
# command (#162644). Other text keeps whole-token masking, so a ``.env`` value holding a literal
# ``;`` never shows its tail.
SHELL_COMMAND_DISPLAY = contextvars.ContextVar("redact_shell_command_display", default=False)


def split_shell_value(value: str) -> tuple[str, str]:
    """``(head, tail)`` of an unquoted value on an approval surface; ``tail`` starts at its first
    shell separator outside quotes and ``$(…)``/``${…}`` (a URL too: unquoted, the shell ends it
    there). Inside a quote or expansion that never closes nothing ends the value: an unclosed one
    is a syntax error, so a ``;`` in it is no boundary. Elsewhere ``(value, "")``."""
    if not SHELL_COMMAND_DISPLAY.get():
        return value, ""
    quote, stack, i = "", [], 0
    while i < len(value):
        c = value[i]
        if c == "\\" and quote != "'":
            i += 2
            continue
        if quote:
            quote = "" if c == quote else quote
        elif c in "'\"`":
            quote = c
        elif c == "$" and value[i + 1:i + 2] == "(":
            stack.append(")")
            i += 1
        elif c == "$" and value[i + 1:i + 2] == "{":
            stack.append("}")
            i += 1
        elif stack and stack[-1] == ")" and c == "(":
            # A bare ``(`` nests inside a paren frame (arithmetic, a subshell); a bare
            # ``{`` opens nothing in shell, so it never pushes a frame.
            stack.append(")")
        elif stack and c == stack[-1]:
            stack.pop()
        elif c in ";|&)" and not stack:
            return value[:i], value[i:]
        i += 1
    return value, ""


# A flag value may be one shell word built around a substitution, an expansion or a
# backtick span: the span itself contains spaces (``--password=$(cat /tmp/pw)``), so a
# plain ``\S+`` capture stops inside it and the fragment after the space leaks while the
# command hides. The span patterns are bounded (one nesting level, quotes inside) and a
# word run never crosses a glued ``;--flag`` boundary, which the flag regex's tail group
# captures instead. A value with no span in it falls through to the plainer alternatives.
_SPAN_INNER = r"(?:\\[\s\S]|[^()\\'\"]|'(?:\\[\s\S]|[^'\\])*'|\"(?:\\[\s\S]|[^\"\\])*\")"
_SPAN_VALUE = (rf"(?:\$\((?:{_SPAN_INNER}|\((?:{_SPAN_INNER})*\))*\)"
               r"|\$\{(?:\\[\s\S]|[^{}\\]|\{(?:\\[\s\S]|[^{}\\])*\})*\}"
               r"|`(?:\\[\s\S]|[^`\\])*`)")
_WORD_RUN = r"(?:(?![;|&]-{1,2}[A-Za-z]|\$\(|\$\{|`)[^\s'\"])*"
_WORD_RUN1 = r"(?:(?![;|&]-{1,2}[A-Za-z]|\$\(|\$\{|`)[^\s'\"])+"
SHELL_SPAN_WORD_PATTERN = (rf"(?:{_WORD_RUN}{_SPAN_VALUE}"
                           rf"(?:{_SPAN_VALUE}|\"(?:\\[\s\S]|[^\"\\]){{1,512}}+\"|'(?:'\\''|[^']){{1,512}}+'|{_WORD_RUN1})*)")


def tail_segment_fn(redact_assignments: Callable[[str], str], redact_cli_secrets: Callable[[str], str],
                    mask, mask_nonreusable: bool) -> Callable[[str], str]:
    """The shell-tail composite: assignment passes, then flag passes, the
    main-text order, so a secret flag glued after a separator (``;--token …``)
    masks as well as an assignment does."""
    return lambda s: redact_cli_secrets(redact_assignments(s, mask_nonreusable=mask_nonreusable), mask)


_SPAN_ASSIGN_RE = re.compile(r"(?P<key>[A-Za-z0-9_.\-]{1,60})[ \t]*=[ \t]*(?P<value>\S+)")


def mask_unclosed_span_assignments(text: str, mask: Callable[[str], str],
                                   should_redact: Callable[[str, str], bool]) -> str:
    """Mask an assignment value that a ``\\S+`` capture truncates inside an
    unclosed quote or ``$(…)``/``${…}`` span (``DB_PASSWORD=${UNSET:-abc;
    HiddenTail}``): the span's remainder is not part of any regex match, so no
    substitution callback can consume it — this scan walks the text itself and
    masks the whole extended value when ``should_redact`` names the key a
    credential. Approval surfaces only; elsewhere the text is returned as-is."""
    if not SHELL_COMMAND_DISPLAY.get():
        return text
    out, cursor = [], 0
    for m in _SPAN_ASSIGN_RE.finditer(text):
        if m.start("value") < cursor:
            continue
        if m.group("key").startswith("-"):
            continue  # a flag, not an assignment: the flag pass shows its substitutions
        extended = extend_unclosed_shell_value(m.group("value"), text[m.end():])
        if extended is None or not should_redact(m.group("key"), extended):
            continue
        out.append(text[cursor:m.start("value")])
        out.append(mask(extended))
        cursor = m.end() + len(extended) - len(m.group("value"))
    if not out:
        return text
    out.append(text[cursor:])
    return "".join(out)


def _shell_span_end(text: str, start: int) -> int:
    """End index (just past the matching closer) of the ``$(…)`` or ``${…}``
    starting at ``start``; ``len(text)`` when it never closes. Quotes and
    nested frames nest; a bare ``(`` inside a paren frame nests too, a bare
    ``{`` opens nothing."""
    stack = [")" if text[start + 1] == "(" else "}"]
    quote, i = "", start + 2
    while i < len(text) and stack:
        c = text[i]
        if c == "\\" and quote != "'":
            i += 2
            continue
        if quote:
            quote = "" if c == quote else quote
        elif c in "'\"`":
            quote = c
        elif c == "$" and text[i + 1:i + 2] == "(":
            stack.append(")")
            i += 1
        elif c == "$" and text[i + 1:i + 2] == "{":
            stack.append("}")
            i += 1
        elif stack[-1] == ")" and c == "(":
            stack.append(")")
        elif c == stack[-1]:
            stack.pop()
        i += 1
    return i


def extend_unclosed_shell_value(value: str, rest: str) -> str | None:
    """``value`` extended through the end of its shell span, or ``None`` when
    ``value`` is already whole. An assignment value stops at the first space,
    even inside a quote or a ``$(…)``/``${…}`` frame, so
    ``${UNSET:-abc; HiddenTail}`` reaches the masking pass as
    ``${UNSET:-abc;`` and its tail would stay visible; the span continues in
    ``rest`` (the text after the match) and masking has to cover all of it.
    A span that never closes runs to the end of its line."""
    def scan(text: str, quote: str, stack: list, stop: bool, guard: bool = False) -> tuple[str, list, int, bool]:
        i, crossed = 0, False
        while i < len(text):
            c = text[i]
            if c == "\\" and quote != "'":
                i += 2
                continue
            if quote:
                quote = "" if c == quote else quote
            elif c in "'\"`":
                quote = c
            elif c == "$" and text[i + 1:i + 2] in ("(", "{"):
                if guard and crossed:
                    return quote, stack, i, True  # the open span starts a later command, not this value
                stack.append(")" if text[i + 1] == "(" else "}")
                i += 1
            elif guard and not stack and c in ";|&":
                crossed = True  # a depth-0 separator ends the value proper
            elif stack and stack[-1] == ")" and c == "(":
                stack.append(")")
            elif stack and c == stack[-1]:
                stack.pop()
            i += 1
            if stop and not stack and not quote:
                break
        return quote, stack, i, False

    quote, stack, _, crossed = scan(value, "", [], False, guard=True)
    if crossed or not stack:
        return None  # only a span frame opened inside the value extends it: a bare open
        # quote does not, and extending across either would swallow the next command
    quote, stack, j, _ = scan(rest, quote, stack, True)
    if stack or quote:
        nl = rest.find("\n")
        return value + (rest if nl < 0 else rest[:nl])
    return value + rest[:j]


def _mask_literal_run(text: str, mask: Callable[[str], str]) -> str:
    return mask(text) if any(ch.isalnum() for ch in text) else text


def _mask_glued_text(run: str, mask: Callable[[str], str]) -> str:
    """Mask the literal runs of a fragment glued to a substitution: variable
    references in it stay as written, the literal credential text masks."""
    if not run or PURE_REFERENCE_RE.fullmatch(run):
        return run
    out, i = [], 0
    for m in re.finditer(r"\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\})", run):
        out.append(_mask_literal_run(run[i:m.start()], mask))
        out.append(m.group())
        i = m.end()
    out.append(_mask_literal_run(run[i:], mask))
    return "".join(out)


def _shell_word_spans(text: str) -> list[tuple[int, int, str]]:
    """``(start, end, word)`` for each shell word of ``text``: whitespace
    inside quotes and ``$(…)``/``${…}`` spans does not split a word."""
    words, i, start, quote = [], 0, None, ""
    while i < len(text):
        c = text[i]
        if start is None:
            if c in " \t":
                i += 1
                continue
            start = i
        if c == "\\" and quote != "'":
            i += 2
            continue
        if quote:
            quote = "" if c == quote else quote
        elif c in "'\"":
            quote = c
        elif c == "$" and text[i + 1:i + 2] in ("(", "{"):
            i = _shell_span_end(text, i)
            continue
        elif c in " \t":
            words.append((start, i, text[start:i]))
            start = None
        i += 1
    if start is not None:
        words.append((start, len(text), text[start:]))
    return words


def _redact_substitution_segment(segment: str, mask: Callable[[str], str],
                                 redact_segment: Callable[[str], str], depth: int) -> str:
    """Redact one command segment inside a substitution: assignments and flags
    mask through ``redact_segment``; a literal handed to ``echo``/``printf`` is
    the value the substitution produces, so it masks too; nested substitutions
    keep their structure through :func:`redact_substitution_value`."""
    segment = redact_segment(segment)
    words = _shell_word_spans(segment)
    idx = 0
    while idx < len(words) and re.match(r"[A-Za-z_][A-Za-z0-9_]*=", words[idx][2]):
        idx += 1
    if idx >= len(words):
        return segment
    if words[idx][2].strip("'\"") not in ("echo", "printf"):
        shown = redact_substitution_value(segment, mask, redact_segment, depth + 1)
        return shown if shown is not None else segment
    replacements, seen_arg = [], False
    for start, end, word in words[idx + 1:]:
        if not seen_arg and re.fullmatch(r"-[a-zA-Z]+|--", word):
            continue
        seen_arg = True
        if "$(" in word or "`" in word:
            shown = redact_substitution_value(word, mask, redact_segment, depth + 1)
            if shown is not None:
                replacements.append((start, end, shown))
        elif word[:1] in ("'", '"') and len(word) > 1:
            inner = word[1:-1] if word[-1] == word[0] else word[1:]
            if not PURE_REFERENCE_RE.fullmatch(inner):
                masked = _mask_literal_run(inner, mask)
                if masked != inner:
                    replacements.append((start, end, word[0] + masked + (word[0] if word[-1] == word[0] else "")))
        elif not PURE_REFERENCE_RE.fullmatch(word):
            masked = _mask_literal_run(word, mask)
            if masked != word:
                replacements.append((start, end, masked))
    for start, end, shown in reversed(replacements):
        segment = segment[:start] + shown + segment[end:]
    return segment


def _redact_substitution_inner(inner: str, mask: Callable[[str], str],
                               redact_segment: Callable[[str], str], depth: int) -> str:
    parts, rest = [], inner
    while rest:
        i = 0
        while i < len(rest) and rest[i] in ";|&)":
            i += 1
        parts.append(rest[:i])
        rest = rest[i:]
        if not rest:
            break
        segment, rest = split_shell_value(rest)
        parts.append(_redact_substitution_segment(segment, mask, redact_segment, depth))
    return "".join(parts)


def redact_substitution_value(value: str, mask: Callable[[str], str],
                              redact_segment: Callable[[str], str], depth: int = 0) -> str | None:
    """Show a flag value that carries a ``$(…)`` or backtick substitution with
    its executable structure visible: masking the whole value would hide the
    command that runs, the same failure as a swallowed separator. Only literal
    credential text masks — inside the substitution, glued around it, and in a
    value-carrying expansion beside it. ``None`` when the value holds no
    substitution that would run (one inside single quotes is literal text), so
    the caller masks it whole."""
    if depth > 3 or ("$(" not in value and "`" not in value):
        return None
    out, buf, i, quote, found = [], [], 0, "", False

    def flush() -> None:
        if buf:
            out.append(_mask_glued_text("".join(buf), mask))
            buf.clear()

    while i < len(value):
        c = value[i]
        if c == "\\" and quote != "'":
            buf.append(value[i:i + 2])
            i += 2
            continue
        if quote == "'":
            buf.append(c)
            if c == "'":
                quote = ""
            i += 1
            continue
        if c == "'" and not quote:
            flush()
            out.append(c)
            quote = "'"
            i += 1
            continue
        if c == '"':
            flush()
            out.append(c)
            quote = "" if quote == '"' else '"'
            i += 1
            continue
        if c == "$" and value[i + 1:i + 2] == "(":
            flush()
            found = True
            end = _shell_span_end(value, i)
            # A span that never closes is a shell syntax error: nothing in it
            # runs, so the whole remainder is value text for the caller to mask.
            if not (end > i + 2 and value[end - 1] == ")"):
                return None
            inner = value[i + 2:end - 1]
            out.append("$(" + _redact_substitution_inner(inner, mask, redact_segment, depth) + ")")
            i = end
            continue
        if c == "`":
            flush()
            found = True
            j = i + 1
            while j < len(value) and not (value[j] == "`" and value[j - 1] != "\\"):
                j += 1
            if j >= len(value):
                return None  # unclosed backtick: same rule as an unclosed ``$(``
            inner = value[i + 1:j]
            out.append("`" + _redact_substitution_inner(inner, mask, redact_segment, depth) + "`")
            i = j + 1
            continue
        if c == "$" and value[i + 1:i + 2] == "{":
            flush()
            end = _shell_span_end(value, i)
            span = value[i:end]
            out.append(span if PURE_REFERENCE_RE.fullmatch(span) else mask(span))
            i = end
            continue
        buf.append(c)
        i += 1
    flush()
    return "".join(out) if found else None


# A partial mask (``$(cat{...rd!x``) would cut an expansion or quote open and a later pass would
# read the next command as part of it, so on an approval surface such a value masks whole.
SHELL_SYNTAX_CHARS = frozenset("$`'\"(){}\\")


# A value that only NAMES a variable (``$DB_PASS``, ``${TOKEN}``, ``$HOME/.ssh/agent.sock``)
# is a reference, not a credential. Any other ``$`` value (``${UNSET:-abc}``) carries a
# literal that becomes the value, so the reference rule does not cover it.
PURE_REFERENCE_RE = re.compile(r"\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*(?:\[(?:[0-9]+|[A-Za-z_][A-Za-z0-9_]*|\$[A-Za-z_][A-Za-z0-9_]*)\])?\}|[0-9@*#?$!-])(?:/[A-Za-z0-9._~+,\-@]*)*")


def redact_shell_tail(tail: str, redact_segment: Callable[[str], str]) -> str:
    """Redact the command a shell separator introduces; ``tail`` starts with the separator.

    The tail can glue further commands the same way, so walk it segment by segment and
    run ``redact_segment`` (the assignment passes) on each segment once. Recursing into the full pass set
    for every segment instead re-ran each pass on every shorter remainder, and a chain
    of glued assignments blew up exponentially."""
    parts, rest = [], tail
    while rest:
        # Keep the whole separator run (``&&``, ``||``, a lone ``;``/``|``/``&``/``)``):
        # a remainder starting with a separator is one unsplittable segment to
        # split_shell_value, which would put the recursion back on the table.
        i = 0
        while i < len(rest) and rest[i] in ";|&)":
            i += 1
        parts.append(rest[:i])
        rest = rest[i:]
        if not rest:
            break
        segment, rest = split_shell_value(rest)
        parts.append(redact_segment(segment))
    return "".join(parts)
