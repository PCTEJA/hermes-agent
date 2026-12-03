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

# Output of an earlier masking pass (``***``, a head/tail ``...``, a redaction marker):
# its presence inside a value means the value was already cut once.
_MASK_FRAGMENT_RE = re.compile(r"\*{3}|\.\.\.|«redacted|\[REDACTED")


def split_shell_value(value: str) -> tuple[str, str]:
    """``(head, tail)`` of an unquoted value on an approval surface; ``tail`` starts at its first
    shell separator outside quotes and ``$(…)``/``${…}``. Elsewhere ``(value, "")``."""
    if not SHELL_COMMAND_DISPLAY.get():
        return value, ""
    quote, stack, i, first_inner_sep, sep_frame = "", [], 0, None, ""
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
            return (value[:i], value[i:]) if i else (value, "")
        elif c in ";|&" and first_inner_sep is None:
            first_inner_sep, sep_frame = i, stack[-1]
        i += 1
    if stack and first_inner_sep is not None and sep_frame == ")" and _MASK_FRAGMENT_RE.search(value):
        # The value is a fragment an earlier mask already cut (its head/tail mask ate
        # the closing paren of a substitution), not a value the shell would run, so
        # the first separator inside it still marks the command boundary. A genuinely
        # unclosed expansion in the source is a shell syntax error, nothing after its
        # separators runs, and it stays one value for masking: the fallback is
        # confined to substitution frames whose value carries a mask marker, so a
        # literal ``...`` in an unclosed ``${…}`` default cannot open it.
        return value[:first_inner_sep], value[first_inner_sep:]
    return value, ""


# A value that only NAMES a variable (``$DB_PASS``, ``${TOKEN}``, ``$HOME/.ssh/agent.sock``)
# is a reference, not a credential. Any other ``$`` value (``${UNSET:-abc}``) carries a
# literal that becomes the value, so the reference rule does not cover it.
PURE_REFERENCE_RE = re.compile(r"\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*(?:\[(?:[0-9]+|[A-Za-z_][A-Za-z0-9_]*|\$[A-Za-z_][A-Za-z0-9_]*)\])?\}|[0-9@*#?$!-])(?:/[A-Za-z0-9._~+,\-@]*)*")

# A line that is only a variable name (``$X``, ``${X}``, ``${X[0]}``): in
# here-document data anything more (``$X/Literal``, ``${X:-default}``) mixes
# literal credential text into the line.
_BARE_REFERENCE_RE = re.compile(r"\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*(?:\[(?:[0-9]+|[A-Za-z_][A-Za-z0-9_]*|\$[A-Za-z_][A-Za-z0-9_]*)\])?\}|[0-9@*#?$!-])")


def _arg_spans(text: str) -> list[tuple[int, int]]:
    """Whitespace-separated argument spans in a command segment; a nested
    ``$(…)``/``${…}`` or quoted run containing spaces stays one argument.
    Quoting restarts inside a substitution frame, so the quote state is
    kept per frame: a quote opened in one frame cannot swallow the text
    after the frame closes."""
    spans, quotes, depth, start, i = [], [""], 0, None, 0
    while i < len(text):
        c = text[i]
        if start is None:
            if c in " \t":
                i += 1
                continue
            start = i
        if c == "\\" and quotes[-1] != "'":
            i += 2
            continue
        if quotes[-1]:
            if c == quotes[-1]:
                quotes[-1] = ""
        elif c in "'\"`":
            quotes[-1] = c
        elif c == "$" and text[i + 1:i + 2] in ("(", "{"):
            depth += 1
            quotes.append("")
            i += 1
        elif c in "<>" and text[i + 1:i + 2] == "(":
            depth += 1  # a process substitution ``<(…)``/``>(…)`` is one argument
            quotes.append("")
            i += 1
        elif depth and c == "(":
            depth += 1
            quotes.append("")
        elif depth and c in ")}":
            depth -= 1
            quotes.pop()
        elif c in " \t" and not depth:
            spans.append((start, i))
            start = None
        i += 1
    if start is not None:
        spans.append((start, len(text)))
    return spans


def _flush_segment_word(cases, word: str, at_command: bool) -> str:
    """Note a scanned word in the case tracker and reset the accumulator."""
    if word:
        cases.note_word(word, at_command)
    return ""


def _command_segments(text: str) -> list[str]:
    """Split a command string at its top-level ``;``/``|``/``&`` separators, keeping
    the separators as their own pieces; quotes and ``$(…)``/``${…}`` frames nest,
    as do ``case`` pattern lists (their ``|`` and ``)`` are not separators)."""
    parts, quote, stack, start, i = [], "", [], 0, 0
    cases, word, at_command = _CasePatterns(), "", True
    comment, at_word_start = False, True
    while i < len(text):
        c = text[i]
        if comment:
            if c == "\n":
                comment = False
            else:
                i += 1
                continue
        if c == "\\" and quote != "'":
            i += 2
            continue
        if quote:
            quote = "" if c == quote else quote
        elif c in "'\"`":
            quote = c
            at_word_start = False
        elif c.isalnum() or c == "_":
            word += c
            at_word_start = False
            i += 1
            continue
        elif c == "#" and at_word_start and not stack:
            comment = True  # a comment runs to the newline: no separators in it
            i += 1
            continue
        elif c == "$" and text[i + 1:i + 2] == "(":
            word = _flush_segment_word(cases, word, at_command)
            stack.append(")")
            at_command = True
            i += 1
        elif c == "$" and text[i + 1:i + 2] == "{":
            word = _flush_segment_word(cases, word, at_command)
            stack.append("}")
            at_command = False
        elif stack and stack[-1] == ")" and c == "(":
            word = _flush_segment_word(cases, word, at_command)
            cases.open_paren()
            stack.append(")")
            at_command = True
        elif c == ")" or c == "}":
            # Flush first: a word the tracker needs (``esac``) may end here.
            word = _flush_segment_word(cases, word, at_command)
            if c == ")" and cases.close_paren():
                pass  # a case pattern's terminator: not a frame close
            elif stack and c == stack[-1]:
                stack.pop()
            at_command = False
        elif c in ";|&" and not stack and not (c == "|" and cases.expecting_pattern):
            word = _flush_segment_word(cases, word, at_command)
            j = i
            while j < len(text) and text[j] in ";|&":
                cases.note_separator(text[j])
                j += 1
            parts += [text[start:i], text[i:j]]
            start = i = j
            at_command = at_word_start = True
            continue
        elif c == "\n" and not stack:
            word = _flush_segment_word(cases, word, at_command)
            cases.note_separator(c)
            parts += [text[start:i], c]
            start = i = i + 1
            at_command = at_word_start = True
            continue
        else:
            word = _flush_segment_word(cases, word, at_command)
            if c in ";|&\n":
                cases.note_separator(c)
            if c not in " \t":
                at_command = at_word_start = False
        i += 1
    parts.append(text[start:])
    return parts


_WRAPPER_WORDS = frozenset({"command", "builtin", "time", "exec", "sudo", "nice", "nohup", "env",
                            "timeout", "xargs", "stdbuf", "setsid", "ionice", "watch"})
# Options of each wrapper that consume the following word as their argument.
_WRAPPER_FLAG_ARGS = {
    "exec": ("-a",),
    "sudo": ("-u", "-g", "-h", "-p", "--user", "--group", "--host", "--prompt", "--chroot",
             "--directory", "--shell", "--timeout", "--close-from"),
    "nice": ("-n", "--adjustment"),
    "timeout": ("-s", "--signal", "-k", "--kill-after"),
    "xargs": ("-I", "-L", "-l", "-n", "-P", "-s", "-E", "-a", "--arg-file", "-d", "--delimiter",
              "--max-args", "--max-chars", "--max-lines", "--max-procs", "--replace", "--eof"),
    "stdbuf": ("-i", "-o", "-e", "--input", "--output", "--error"),
    "setsid": ("--setuid", "--setgid"),
    "ionice": ("-c", "-n", "-p", "--class", "--data", "--pid"),
    "watch": ("-n", "--interval"),
}
_ASSIGNMENT_TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")


def _case_body_start(segment: str, in_pattern: bool = False) -> int | None:
    """Index just after the ``)`` terminating the first pattern of a ``case``
    segment (the body command starts there), or ``None`` when there is none.
    ``in_pattern`` starts the scan inside a pattern list, for a later branch
    segment (``b) echo …``) that no longer carries the ``case`` keyword."""
    cases, word, quote, depth, i = _CasePatterns(), "", "", 0, 0
    if in_pattern:
        cases.stack.append(True)
    at_command = True
    while i < len(segment):
        c = segment[i]
        if c == "\\" and quote != "'":
            i += 2
            continue
        if quote:
            quote = "" if c == quote else quote
        elif c in "'\"`":
            quote = c
        elif c.isalnum() or c == "_":
            word += c
            i += 1
            continue
        else:
            word = _flush_segment_word(cases, word, at_command)
            if c == "$" and segment[i + 1:i + 2] in ("(", "{"):
                depth += 1
                at_command = True
                i += 1
            elif c == "(":
                cases.open_paren()
                depth += 1
                at_command = True
            elif c == ")":
                grouped_end = cases.expecting_pattern and cases.parens == 1
                if cases.close_paren() or grouped_end:
                    return i + 1  # the pattern's own close: the body starts here
                depth -= 1
                at_command = False
            elif c in ";|&\n":
                cases.note_separator(c)
                at_command = True
            elif c not in " \t":
                at_command = False
        i += 1
    return None


def _echo_command_end(segment: str) -> tuple[int, bool] | None:
    """Wrapper over :func:`_echo_command_end_scan` that also sees through a
    later ``case`` branch's pattern (``b) echo …``): only when the segment
    itself starts with the pattern (its first word ends at the pattern's
    ``)``), not when a case merely appears later in the segment."""
    found = _echo_command_end_scan(segment)
    if found:
        return found
    stripped = segment.lstrip(" \t({")
    spans = _arg_spans(stripped)
    if not spans or not stripped[spans[0][0]:spans[0][1]].endswith(")"):
        return None
    body = _case_body_start(segment, in_pattern=True)
    if body is not None:
        found = _echo_command_end_scan(segment[body:])
        if found:
            return body + found[0], found[1]
    return None


def _echo_command_end_scan(segment: str) -> tuple[int, bool] | None:
    """``(end, is_printf)`` when the segment's command is ``echo``/``printf``,
    seeing through grouping, a control-flow keyword (``then``/``do``/``else``),
    negation, leading assignments, and wrappers (``command``, ``sudo -n``,
    ``env -i``, paths like ``/bin/echo``); else ``None``."""
    spans = _arg_spans(segment.lstrip(" \t({"))
    offset = len(segment) - len(segment.lstrip(" \t({"))
    # Compare de-quoted words: the shell strips quoting and line
    # continuations, so ``\echo``, ``e\cho``, ``e''cho`` and ``e\<newline>cho``
    # are all still the echo command.
    words = [(segment[offset + s:offset + e].replace("\\\n", "").replace("\\", "").replace("'", "").replace('"', ""), offset + e) for s, e in spans]
    if words and words[0][0] == "case":
        # The command is the case body after the pattern's ``)``.
        body = _case_body_start(segment)
        if body is None:
            return None
        found = _echo_command_end(segment[body:])
        return (body + found[0], found[1]) if found else None
    i = 0
    if words and words[0][0] in ("then", "do", "else", "if", "elif", "while", "until"):
        i = 1
    if i < len(words) and words[i][0] == "!":
        i += 1
    while i < len(words):
        word, end = words[i]
        name = word.rsplit("/", 1)[-1]
        if _REDIRECTION_RE.match(word):
            # A redirection before the command (``2>/dev/null echo …``) is not
            # the command: skip it, and its separate target word if it has one.
            i += 1
            if _BARE_REDIRECTION_RE.fullmatch(word) and i < len(words):
                i += 1
        elif _ASSIGNMENT_TOKEN_RE.match(word):
            i += 1
        elif name in ("echo", "printf"):
            return end, name == "printf"
        elif name in _WRAPPER_WORDS:
            i += 1
            if name == "env":
                flag_args = ("-u", "--unset", "-C", "--chdir", "-S", "--split-string",
                             "--default-signal", "--ignore-signal", "--block-signal")
                while i < len(words) and (words[i][0].startswith("-") or _ASSIGNMENT_TOKEN_RE.match(words[i][0])):
                    flag = words[i][0]
                    i += 1
                    if flag in flag_args and i < len(words) and not words[i][0].startswith("-"):
                        i += 1  # the option's own argument (``env --unset FOO``)
            else:
                # The other wrappers take flags of their own (``command -p``,
                # ``sudo -u root``, ``timeout -s KILL 5``) before the command.
                flag_args = _WRAPPER_FLAG_ARGS.get(name, ())
                while i < len(words) and words[i][0].startswith("-"):
                    flag = words[i][0]
                    i += 1
                    if flag in flag_args and i < len(words) and not words[i][0].startswith("-"):
                        i += 1  # the flag's own argument
                if name == "timeout" and i < len(words):
                    i += 1  # the duration positional argument
        else:
            return None
    return None


_REDIRECTION_RE = re.compile(r"\d*[<>]|&>>?")
_BARE_REDIRECTION_RE = re.compile(r"\d*[<>]+|&>>?")
class _CasePatterns:
    """Tracks ``case … in`` pattern lists while scanning a command string: the
    ``)`` that terminates a pattern is not a frame close, and a ``|`` inside a
    pattern list is not a command separator. Feed it every word (with whether
    the word starts a command), separator and parenthesis, in order."""

    def __init__(self) -> None:
        self.stack: list[bool | None] = []  # per open case: None until `in`, then pattern/body
        self.parens = 0  # grouping parens opened inside the current pattern
        self.semicolons = 0  # the current run of `;` (a body ends at `;;`)

    def note_word(self, word: str, at_command_position: bool) -> None:
        self.semicolons = 0
        if word == "case" and at_command_position:
            self.stack.append(None)
        elif word == "in" and self.stack and self.stack[-1] is None:
            self.stack[-1] = True
        elif word == "esac" and self.stack:
            self.stack.pop()

    def note_separator(self, c: str) -> None:
        if c == ";":
            self.semicolons += 1
            if self.semicolons >= 2 and self.stack and self.stack[-1] is False:
                self.stack[-1] = True  # `;;` ends a case body: a pattern follows
        else:
            self.semicolons = 0

    def open_paren(self) -> None:
        if self.stack and self.stack[-1] is True:
            self.parens += 1

    def close_paren(self) -> bool:
        """True when a ``)`` terminates a case pattern rather than closing a frame."""
        if not self.stack or self.stack[-1] is not True:
            return False
        if self.parens:
            self.parens -= 1
            if not self.parens:
                self.stack[-1] = False  # a grouped pattern `(a|b)` ends at its close
            return False
        self.stack[-1] = False
        return True

    @property
    def expecting_pattern(self) -> bool:
        return bool(self.stack) and self.stack[-1] is True


def _delimiter_name(word: str) -> str:
    """The delimiter a here-document word names after shell quote removal:
    ``\\EOF``, ``E\\OF``, ``'EOF'`` and ``EOF`` are all the delimiter ``EOF``."""
    if word[:1] in "'\"":
        word = word.rstrip("'\"")
    return re.sub(r"\\(.)", r"\1", word).replace("'", "").replace('"', "")


def _heredoc_opener_at(text: str, i: int) -> tuple[str, bool] | None:
    """``(delimiter, dash)`` when a here-document opens at ``i`` (a ``<<`` that
    is not a here-string ``<<<``), else ``None``."""
    if text[i + 1:i + 2] != "<" or text[i + 2:i + 3] == "<":
        return None
    dash = text[i + 2:i + 3] == "-"
    m = _HEREDOC_WORD_RE.match(text, i + 2 + (1 if dash else 0))
    return (_delimiter_name(m.group(1)), dash) if m else None


def _hd_body_line(text: str, line_start: int, i: int, pending: list) -> tuple[bool, int]:
    """Consume one here-document body line ending at ``i`` (its newline): the
    new ``(in_body, line_start)``; only the delimiter line ends the body, and
    only a ``<<-`` body lets that line lead with tabs."""
    line = text[line_start:i]
    if (line.lstrip("\t") if pending[0][1] else line) == pending[0][0]:
        pending.pop(0)
        return bool(pending), i + 1
    return True, i + 1


def _span_close_paren(frames: list, parens: list, cases: _CasePatterns) -> None:
    """Handle a ``)`` in a substitution span: a case pattern's terminator and a
    grouped paren close in place; anything else closes the current frame."""
    if frames[-1] != ")":
        return
    if parens[-1]:
        parens[-1] -= 1
        cases.close_paren()
    elif not cases.close_paren():
        frames.pop()
        parens.pop()


def _substitution_span(text: str, start: int) -> tuple[int, bool]:
    """``(end, closed)`` for the ``$(…)`` starting at ``start``: the index after
    its matching close paren, or the end of the text when it never closes.
    ``${…}`` frames nest by their brace, so a ``)`` inside an expansion (a
    pattern, a default) does not close the substitution."""
    frames, parens = [")"], [0]  # per frame: its closer, and its bare-paren depth
    quote, i = "", start + 2
    cases, word, at_command = _CasePatterns(), "", True
    hd_pending, hd_body, hd_line_start = [], False, 0
    comment, at_word_start = False, True
    while i < len(text) and frames:
        c = text[i]
        if comment:
            if c == "\n":
                comment = False
            else:
                i += 1
                continue
        if hd_body:
            # Here-document body lines are literal text: their parentheses and
            # quotes do not nest. Only the delimiter line ends the body.
            if c == "\n":
                hd_body, hd_line_start = _hd_body_line(text, hd_line_start, i, hd_pending)
            i += 1
            continue
        if c == "\\" and quote != "'":
            i += 2
            continue
        if quote:
            quote = "" if c == quote else quote
        elif c in "'\"`":
            quote = c
            at_word_start = False
        elif c.isalnum() or c == "_":
            word += c
            at_word_start = False
            i += 1
            continue
        elif c == "#" and at_word_start:
            comment = True  # a comment runs to the newline: nothing in it nests
            i += 1
            continue
        else:
            word = _flush_segment_word(cases, word, at_command)
            at_word_start = c in " \t;|&(\n"
            nxt = text[i + 1:i + 2]
            if c == "$" and nxt == "(":
                frames.append(")")
                parens.append(0)
                at_command = True
                i += 1
            elif c == "$" and nxt == "{":
                frames.append("}")
                at_command = False
                i += 1
            elif c == "(" and frames[-1] == ")":
                cases.open_paren()
                parens[-1] += 1
                at_command = True
            elif c == ")":
                _span_close_paren(frames, parens, cases)
                at_command = False
            elif c == "}" and frames[-1] == "}":
                frames.pop()
                at_command = False
            elif c == "<" and not quote and (opener := _heredoc_opener_at(text, i)):
                hd_pending.append(opener)
                at_command = False
            elif c in ";|&\n":
                cases.note_separator(c)
                at_command = True
                if c == "\n" and hd_pending:
                    hd_body, hd_line_start = True, i + 1
            elif c not in " \t":
                at_command = False
        i += 1
    return i, not frames


def _attached_redirection(core: str) -> int:
    """Index of a redirection operator glued inside an argument (``word>/tmp/f``),
    or -1; operators inside quotes and ``$(…)``/``${…}`` frames do not count."""
    quote, depth, i = "", 0, 0
    while i < len(core):
        c = core[i]
        if c == "\\" and quote != "'":
            i += 2
            continue
        if quote:
            quote = "" if c == quote else quote
        elif c in "'\"`":
            quote = c
        elif c == "$" and core[i + 1:i + 2] in ("(", "{"):
            depth += 1
            i += 1
        elif depth and c == "(":
            depth += 1
        elif depth and c in ")}":
            depth -= 1
        elif c in "<>" and not depth:
            return i
        i += 1
    return -1


def _word_end(segment: str, start: int) -> int:
    """End index of the shell word starting at ``start``: quoted fragments,
    ``$(…)``/``${…}`` spans and plain runs concatenate into one word, which ends
    at the first unquoted blank or command separator. Quoting restarts inside
    a substitution frame, so the quote state is kept per frame."""
    quotes, depth, i = [""], 0, start
    while i < len(segment):
        c = segment[i]
        if c == "\\" and quotes[-1] != "'":
            i += 2
            continue
        if quotes[-1]:
            if c == quotes[-1]:
                quotes[-1] = ""
        elif c in "'\"`":
            quotes[-1] = c
        elif c == "$" and segment[i + 1:i + 2] in ("(", "{"):
            depth += 1
            quotes.append("")
            i += 1
        elif c in "<>" and segment[i + 1:i + 2] == "(":
            depth += 1  # a process substitution is part of the word
            quotes.append("")
            i += 1
        elif depth and c == "(":
            depth += 1
            quotes.append("")
        elif depth and c in ")}":
            depth -= 1
            quotes.pop()
        elif c in " \t;|&\n" and not depth:
            break
        i += 1
    return i


def _mask_word_literals(word: str, mask: Callable[[str], str],
                        redact_inner: Callable[[str], str]) -> str:
    """Mask the literal runs of a here-string word around its substitution
    spans. The spans themselves stay exactly as the segment's span scan
    already redacted them: reprocessing them here would redo every nested
    level once per enclosing here-string, compounding exponentially."""
    out, run, i, single, double = [], 0, 0, False, False
    while i < len(word):
        c = word[i]
        if c == "\\" and not single:
            i += 2
            continue
        if c == "'" and not double:
            single = not single
            i += 1
            continue
        if c == '"' and not single:
            double = not double
            i += 1
            continue
        if single:
            i += 1
            continue
        pair = word[i + 1:i + 2]
        end = -1
        if (c == "$" or c in "<>") and pair == "(":
            end, _closed = _substitution_span(word, i)
        elif c == "`":
            j = i + 1
            while j < len(word) and not (word[j] == "`" and word[j - 1] != "\\"):
                j += 1
            end = j + 1 if j < len(word) else j
        elif c == "$" and pair == "{":
            end = _expansion_span(word, i)
        if end < 0:
            i += 1
            continue
        out.append(_mask_glued_literal(word[run:i], mask, redact_inner))
        out.append(word[i:end])
        run = i = end
    out.append(_mask_glued_literal(word[run:], mask, redact_inner))
    return "".join(out)


def _mask_herestring(segment: str, mask: Callable[[str], str],
                     redact_inner: Callable[[str], str]) -> str:
    """Mask the word a ``<<<`` here-string feeds a command in a substitution: it is
    input data the command turns into the value, so a literal masks like one."""
    out, i = [], 0
    while True:
        j = segment.find("<<<", i)
        if j < 0:
            out.append(segment[i:])
            return "".join(out)
        k = j + 3
        while k < len(segment) and segment[k] in " \t":
            k += 1
        if k >= len(segment):
            out.append(segment[i:])
            return "".join(out)
        end = _word_end(segment, k)
        token = segment[k:end]
        core = token.strip("'\"")
        out.append(segment[i:k])
        if not core or core[0] == "$" and PURE_REFERENCE_RE.fullmatch(core):
            out.append(token)
        elif "$(" in token or "`" in token or "${" in token:
            out.append(_mask_word_literals(token, mask, redact_inner))
        else:
            out.append(token.replace(core, mask(core), 1))
        i = end
_PRINTF_SPEC_RE = re.compile(r"%[#0\- +']*\d*(?:\.\d+)?[diouxXfeEgGcs%]")


def _mask_echo_args(segment: str, mask: Callable[[str], str],
                    redact_inner: Callable[[str], str]) -> str:
    """Mask the literal arguments of one ``echo``/``printf`` command segment: the
    literal is the value the substitution produces. Echo's own flags, pure
    references, nested substitutions and a printf format string stay as written."""
    found = _echo_command_end(segment)
    if not found:
        return segment
    end, is_printf = found
    rest = segment[end:]
    out, last, skip_target = [], 0, False
    for n, (s, e) in enumerate(_arg_spans(rest)):
        token = rest[s:e]
        core = token.strip("'\"")
        out.append(rest[last:s])
        last = e
        if skip_target:
            skip_target = False
            # A redirection target: a path the card must show, with any
            # substitution in it redacted like one anywhere else.
            out.append(_redact_spans_in_segment(token, mask, redact_inner))
            continue
        if core.startswith(("<(", ">(")):
            # A process substitution is a command, not a redirection.
            out.append(_mask_proc_arg(token, mask, redact_inner))
            continue
        if not token.startswith(("'", '"')) and _REDIRECTION_RE.match(core):
            # A redirection and its target are side effects the card must show;
            # they are not echo output, but arguments after them still are.
            skip_target = _BARE_REDIRECTION_RE.fullmatch(core) is not None
            out.append(_redact_spans_in_segment(token, mask, redact_inner))
            continue
        attached = _attached_redirection(token)
        head = token[:attached] if attached > 0 else ""
        head_core = head.strip("'\"")
        if attached > 0 and head_core and not head_core.isdigit():
            # ``word>/tmp/f`` (the word may itself be quoted): the word is echo
            # output, the redirection is not. A ``>`` inside the quotes is part
            # of the word, which the scan in _attached_redirection already knows.
            if head_core.startswith("$") and PURE_REFERENCE_RE.fullmatch(head_core):
                out.append(head + _redact_spans_in_segment(token[attached:], mask, redact_inner))
            elif "$(" in head_core:
                shown = redact_substitution_value(head, mask, redact_inner, fragment=True)
                out.append((shown if shown is not None else head.replace(head_core, mask(head_core), 1)) + _redact_spans_in_segment(token[attached:], mask, redact_inner))
            elif "`" in head_core:
                out.append(head.replace(head_core, _mask_backtick_arg(head_core, mask, redact_inner), 1) + _redact_spans_in_segment(token[attached:], mask, redact_inner))
            else:
                out.append(_mask_glued_literal(head, mask, redact_inner) + _redact_spans_in_segment(token[attached:], mask, redact_inner))
            continue
        if not core or (is_printf and n == 0 and _PRINTF_SPEC_RE.search(core)
                        and re.fullmatch(r"[-_./: =]*", _PRINTF_SPEC_RE.sub("", core))):
            out.append(token)  # a pure printf format string: its specs are structure
        elif not is_printf and re.fullmatch(r"-[neE]+", core):
            out.append(token)
        elif "$(" in token:
            # Pass the token with its quotes on: the substitution search is
            # quote-aware, so a quoted ``$(…)`` stays literal and masks whole.
            shown = redact_substitution_value(token, mask, redact_inner, fragment=True)
            out.append(shown if shown is not None else token.replace(core, mask(core), 1))
        elif "<(" in token or ">(" in token:
            out.append(_mask_proc_arg(token, mask, redact_inner))
        elif token.startswith("'"):
            out.append(token.replace(core, mask(core), 1))  # single-quoted: literal text
        elif "`" in core:
            out.append(token.replace(core, _mask_backtick_arg(core, mask, redact_inner), 1))
        elif core[0] == "$" and _BARE_REFERENCE_RE.fullmatch(core):
            out.append(token)  # the argument only names a variable: its source, not output text
        else:
            out.append(token.replace(core, mask(core), 1))
    out.append(rest[last:])
    return segment[:end] + "".join(out)


def _mask_backtick_arg(core: str, mask: Callable[[str], str],
                       redact_inner: Callable[[str], str]) -> str:
    """Mask the literal parts of an echo argument around its `` `…` `` substitutions
    and redact inside them like ``$(…)``: they are commands that run, so they stay
    visible, but a literal they produce masks."""
    parts = core.split("`")
    return "`".join(_redact_substitution_inner(part, mask, redact_inner) if n % 2
                    else mask(part) if _is_literal_fragment(part) else part
                    for n, part in enumerate(parts))


_HEREDOC_WORD_RE = re.compile(r"\s*['\"]?([^\s;|&<>]+)")
_PROCESS_SUB_RE = re.compile(r"[<>]\(")


def _heredoc_delimiters(part: str) -> list[tuple[str, bool, bool]]:
    """The ``(delimiter, quoted, dash)`` triples of the here-documents a command
    segment opens (``<<EOF``, ``<<- 'EOF'``, several on one command): a ``<<``
    inside quotes is literal text, and ``<<<`` is a here-string, not a
    here-document. A quoted delimiter makes the body literal text (no
    expansion); ``dash`` (``<<-``) lets the terminator line lead with tabs."""
    found, quote, i = [], "", 0
    at_word_start = True
    while i < len(part) - 1:
        c = part[i]
        if c == "\\" and quote != "'":
            at_word_start = False
            i += 2
            continue
        if quote:
            quote = "" if c == quote else quote
        elif c in "'\"`":
            quote = c
            at_word_start = False
        elif c == "#" and at_word_start:
            break  # a comment: no here-document opens inside it
        elif c == "<" and part[i + 1] == "<" and part[i + 2:i + 3] != "<":
            dash = part[i + 2:i + 3] == "-"
            m = _HEREDOC_WORD_RE.match(part, i + 2 + (1 if dash else 0))
            if m:
                word = m.group(1)
                # Any quoting in the delimiter word (quotes or backslashes)
                # makes the body literal text: no expansion happens in it.
                quoted = any(ch in word for ch in "'\"\\")
                found.append((_delimiter_name(word), quoted, dash))
                at_word_start = False
                i = m.end()
                continue
            i += 1
        elif c in " \t":
            at_word_start = True
        else:
            at_word_start = c in ";|&("
        i += 1
    return found


def _redact_process_substitutions(text: str, mask: Callable[[str], str],
                                  redact_inner: Callable[[str], str]) -> str:
    """Redact inside ``<(…)``/``>(…)`` process substitutions: the command in one
    runs and its output feeds the outer command, so it is redacted like a nested
    ``$(…)`` and stays visible."""
    if _SUBSTITUTION_DEPTH.get() >= _MAX_SUBSTITUTION_DEPTH:
        # Too deep to redact inside reliably: mask each substitution's contents
        # whole rather than leave literal text in them visible.
        out, i = [], 0
        while True:
            m = _PROCESS_SUB_RE.search(text, i)
            if not m:
                out.append(text[i:])
                return "".join(out)
            open_idx = m.start() + 1
            end, closed = _substitution_span(text, open_idx - 1)
            inside = text[open_idx + 1:end - 1 if closed else end]
            out += [text[i:open_idx + 1], mask(inside) if inside else inside, ")" if closed else ""]
            i = end
    token = _SUBSTITUTION_DEPTH.set(_SUBSTITUTION_DEPTH.get() + 1)
    try:
        out, i = [], 0
        while True:
            m = _PROCESS_SUB_RE.search(text, i)
            if not m:
                out.append(text[i:])
                return "".join(out)
            open_idx = m.start() + 1
            end, closed = _substitution_span(text, open_idx - 1)
            inside = text[open_idx + 1:end - 1 if closed else end]
            out += [text[i:open_idx + 1],
                    _redact_substitution_inner(inside, mask, redact_inner),
                    ")" if closed else ""]
            i = end
    finally:
        _SUBSTITUTION_DEPTH.reset(token)


_LOCAL_ASSIGN_RE = re.compile(r"""(?<![A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_]*)=("[^"]*"|'[^']*'|[^\s;|&'"$]+)""")
_ASSIGN_WORD_RE = re.compile(r"(?<![A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_]*)=")
_REFERENCE_RE = re.compile(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)[^}]*\}|([A-Za-z_][A-Za-z0-9_]*))")


_FOR_LIST_RE = re.compile(r"\b(?:for|select)\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\s+([^;\n]*)")


def _mask_local_assignments(text: str, mask: Callable[[str], str],
                            redact_inner: Callable[[str], str]) -> str:
    """Mask a plain ``NAME=literal`` inside a substitution when the same text
    later expands ``$NAME``: the literal is the value the substitution
    produces, flowing through a local variable the secret-named assignment
    passes do not know about. A ``for NAME in literal …`` list is the same
    flow through the loop variable."""
    refs = {a or b for a, b in _REFERENCE_RE.findall(text)}
    if not refs:
        return text

    def sub(m: re.Match) -> str:
        name, value = m.groups()
        core = value.strip("'\"") if value[:1] in "'\"" else value
        if any(s in core for s in ("$(", "${", "`", "<(", ">(")):
            return m.group()  # a substitution value: the span machinery handles it
        if name in refs and _is_literal_fragment(core):
            return f"{name}={value.replace(core, mask(core), 1)}"
        return m.group()

    # A referenced assignment whose value word runs a substitution glued to
    # literal text (``X=$(id)Secret``): the span machinery preserves the
    # substitution, and the glued literal is the variable's value, so the
    # word goes through substitution-value redaction as a whole.
    out, copied, scan = [], 0, 0
    while True:
        m = _ASSIGN_WORD_RE.search(text, scan)
        if not m:
            break
        start = m.end()
        end = _word_end(text, start)
        word = text[start:end]
        if m.group(1) in refs and ("$(" in word or "`" in word):
            shown = redact_substitution_value(word, mask, redact_inner, fragment=True)
            out += [text[copied:start], shown if shown is not None else word]
            copied = scan = end
        else:
            scan = m.end()
    if copied:
        out.append(text[copied:])
        text = "".join(out)

    def sub_list(m: re.Match) -> str:
        name, words = m.groups()
        if name not in refs:
            return m.group()
        # Mask the list's literal words one by one (span-aware, so a word that
        # mixes a substitution with literal text masks only the literal runs;
        # the span machinery handles the substitution itself).
        out, last = [], 0
        for s, e in _arg_spans(words):
            w = words[s:e]
            out.append(words[last:s])
            last = e
            if any(s2 in w for s2 in ("$(", "${", "`", "<(", ">(")):
                out.append(_mask_word_literals(w, mask, redact_inner))
            elif _is_literal_fragment(w) and "$" not in w and "*" not in w and "?" not in w:
                out.append(mask(w))
            else:
                out.append(w)
        out.append(words[last:])
        return m.group()[:m.start(2) - m.start()] + "".join(out)

    return _FOR_LIST_RE.sub(sub_list, _LOCAL_ASSIGN_RE.sub(sub, text))


def _mask_proc_run(run: str, mask: Callable[[str], str],
                   redact_inner: Callable[[str], str]) -> str:
    """Mask a literal run beside a process substitution in an echo argument:
    a substitution glued in the same run still runs, so it keeps its
    structure; only the plain literal text masks."""
    if "$(" in run or "`" in run or "${" in run:
        shown = redact_substitution_value(run, mask, redact_inner, fragment=True)
        if shown is not None:
            return shown
    return _mask_glued_literal(run, mask, redact_inner)


def _mask_proc_arg(token: str, mask: Callable[[str], str],
                   redact_inner: Callable[[str], str]) -> str:
    """Redact an echo argument built around process substitutions: the
    substitutions stay visible with their insides redacted, and literal text
    glued to them is echo output, so it masks."""
    at_cap = _SUBSTITUTION_DEPTH.get() >= _MAX_SUBSTITUTION_DEPTH
    token_ctx = None if at_cap else _SUBSTITUTION_DEPTH.set(_SUBSTITUTION_DEPTH.get() + 1)
    try:
        out, i = [], 0
        while True:
            m = _PROCESS_SUB_RE.search(token, i)
            if not m:
                out.append(_mask_proc_run(token[i:], mask, redact_inner))
                return "".join(out)
            out.append(_mask_proc_run(token[i:m.start()], mask, redact_inner))
            end, closed = _substitution_span(token, m.start())
            inside = token[m.start() + 2:end - 1 if closed else end]
            out += [token[m.start():m.start() + 2],
                    mask(inside) if at_cap else _redact_substitution_inner(inside, mask, redact_inner),
                    ")" if closed else ""]
            i = end
    finally:
        if token_ctx is not None:
            _SUBSTITUTION_DEPTH.reset(token_ctx)


_ASSIGN_SUBST_RE = re.compile(r"(?<![A-Za-z0-9_.-])[A-Za-z_][A-Za-z0-9_.]*=(\"?)\$\(")


def _placeholder_stem(text: str) -> str:
    """A placeholder stem that does not occur in ``text``: shielded regions
    are marked ``<stem><n>__``, and a stem absent from the text cannot
    collide with a placeholder-looking string the text already contains."""
    stem = "__redact_span_"
    while stem in text:
        stem += "_"
    return stem


def _shield_substitution_assignments(text: str, start_index: int = 0, stem: str = "__redact_span_") -> tuple[str, list[tuple[str, int, int]]]:
    """Lift ``NAME=$(…)`` assignments out of ``text`` as placeholders: the
    assignment passes capture a value only up to its first space, so one whose
    value is a substitution would be cut in half (``NAME=*** -rf build)``)
    before the span machinery can preserve the command. The caller restores
    the placeholders after those passes run. Only a standalone assignment
    whose whole value is the substitution is lifted (a flag's ``--name=``
    value and a value glued to more literal text are not assignments).
    Returns the shielded text and ``(region, value_start, value_end)`` entries
    (offsets into each region) in placeholder order."""
    saved: list[tuple[str, int, int]] = []
    out, copied, scan = [], 0, 0
    while True:
        m = _ASSIGN_SUBST_RE.search(text, scan)
        if not m:
            break
        span_end, _closed = _substitution_span(text, m.end() - 2)
        end = span_end
        if m.group(1) and end < len(text) and text[end] == '"':
            end += 1
        if end < len(text) and text[end] not in " \t;|&\n)":
            scan = m.end()  # the value continues past the substitution: not a whole value
            continue
        placeholder = f"{stem}{start_index + len(saved)}__"
        if placeholder in text:
            break
        region = text[m.start():end]
        saved.append((region, m.end() - 2 - m.start(), span_end - m.start()))
        out += [text[copied:m.start()], placeholder]
        copied = scan = end
    if not saved:
        return text, saved
    out.append(text[copied:])
    return "".join(out), saved


def _shield_flag_values(text: str, flag_patterns, stem: str = "__redact_span_") -> tuple[str, list[tuple[str, int, int]]]:
    """Lift secret-flag values whose substitution the flag patterns' own
    capture truncates (at whitespace or a nested quote) out of ``text`` as
    placeholders: the flag callback would only ever receive the captured
    fragment, and the credential text after it would stay visible. Only
    truncated values are lifted; a value the capture holds whole is left for
    the callback. Entries are ``(region, value_start, value_end)`` like the
    assignment shield's, in placeholder order."""
    matches = []
    for pattern in flag_patterns:
        matches += list(pattern.finditer(text))
    matches.sort(key=lambda m: m.start())
    saved: list[tuple[str, int, int]] = []
    out, copied = [], 0
    for m in matches:
        if m.start() < copied:
            continue  # inside a region already lifted
        vs, ve = m.span("value")
        value = text[vs:ve]
        if ("$(" not in value and "<(" not in value and ">(" not in value) or value[:1] == "'":
            continue
        # The capture truncates the value if any span in it (a substitution
        # or a process substitution) ends past the captured end, or if the
        # shell word itself continues past it with glued literal text.
        end = -1
        j, _s, _d = _find_substitution(text, vs, False, value[:1] == '"')
        if j >= 0:
            end, _closed = _substitution_span(text, j)
        for pm in _PROCESS_SUB_RE.finditer(text, vs, ve):
            pend, _pclosed = _substitution_span(text, pm.start())
            end = max(end, pend)
        if end <= ve:
            end = _word_end(text, vs)
            if end <= ve:
                continue  # the capture already holds the whole value
        # The value's shell word may glue more literal text after the
        # substitution: the shield covers the whole word, not just the span.
        end = max(end, _word_end(text, vs))
        if value[:1] == '"' and end < len(text) and text[end] == '"':
            end += 1
        placeholder = f"{stem}{len(saved)}__"
        if placeholder in text:
            break
        saved.append((text[m.start():end], vs - m.start(), end - m.start()))
        out += [text[copied:m.start()], placeholder]
        copied = end
    if not saved:
        return text, saved
    out.append(text[copied:])
    return "".join(out), saved


_CRED_TOKEN_RE = re.compile(r"[A-Za-z0-9\-._:/#+~]{12,}")
_PIPELINE_HINTS = ("://", "uthorization", "earer", "-----BEGIN", "eyJ",
                   "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
                   "sk-", "AKIA", "ASIA", "xox", "glpat-", "hf_",
                   "npm_", "pypi-", "AIza", "dapi")


def _needs_full_pipeline(value: str) -> bool:
    """Whether a shielded value might hold a credential shape only the full
    pipeline catches (headers, URL userinfo, provider tokens, key blocks):
    a known marker, or a long token of mixed character classes with no shell
    syntax in it (a provider token's shape, whatever its prefix)."""
    if any(hint in value for hint in _PIPELINE_HINTS):
        return True
    for token in _CRED_TOKEN_RE.findall(value):
        classes = (any(c.islower() for c in token), any(c.isupper() for c in token),
                   any(c.isdigit() for c in token), any(not c.isalnum() for c in token))
        if sum(classes) >= 3:
            return True
    return False


def redact_display_text(text: str, force: bool, redact_all, mask: Callable[[str], str],
                        redact_inner: Callable[[str], str], flag_patterns=()) -> str:
    """Run the full redaction (``redact_all``) over an approval command with
    its substitution-valued assignments and truncated flag values shielded
    (see :func:`_shield_substitution_assignments` and
    :func:`_shield_flag_values`): each shielded region is restored afterwards
    in its structure-preserved form, so the command in its value stays
    visible and the literals inside it stay masked. The recursion over
    shielded values shares the substitution depth budget; past it the text
    goes through the plain full redaction."""
    if _SUBSTITUTION_DEPTH.get() >= _MAX_SUBSTITUTION_DEPTH:
        return redact_all(text, force=force)
    token = _SUBSTITUTION_DEPTH.set(_SUBSTITUTION_DEPTH.get() + 1)
    try:
        stem = _placeholder_stem(text)
        shielded, flag_saved = _shield_flag_values(text, flag_patterns, stem)
        shielded, assign_saved = _shield_substitution_assignments(shielded, start_index=len(flag_saved), stem=stem)
        saved = flag_saved + assign_saved
        processed = []
        for region, vstart, vend in saved:
            # The shielded value still owes the other credential shapes their
            # pass (headers, URL userinfo, key blocks) when it contains one:
            # only then does it get this same treatment recursively (which
            # also shields any regions nested in it from those passes). A
            # value with no such shape goes straight to structure
            # preservation, so deeply nested values stay linear to process.
            raw_value = region[vstart:vend]
            value = redact_display_text(raw_value, force, redact_all, mask, redact_inner, flag_patterns) \
                if _needs_full_pipeline(raw_value) else raw_value
            shown = redact_substitution_value(value, mask, redact_inner)
            processed.append(region[:vstart] + (shown if shown is not None else mask(value)) + region[vend:])
        redacted = redact_all(shielded, force=force)
        for n, original in enumerate(processed):
            redacted = redacted.replace(f"{stem}{n}__", original, 1)
        return redacted
    finally:
        _SUBSTITUTION_DEPTH.reset(token)


_ENV_SPLIT_RE = re.compile(r"\benv\b[^;|&]*?(--split-string(?:=|\s+)|-S\s+)(\"[^\"]*\"|'[^']*')")


def _redact_env_split_string(segment: str, mask: Callable[[str], str],
                             redact_inner: Callable[[str], str]) -> str:
    """Redact inside an ``env -S`` argument: it is a whole command line in one
    quoted string, so its own echo literals and substitutions redact like a
    nested command's."""
    def sub(m: re.Match) -> str:
        token = m.group(2)
        return m.group()[:m.start(2) - m.start()] + token[0] \
            + _redact_substitution_inner(token[1:-1], mask, redact_inner) + token[0]
    return _ENV_SPLIT_RE.sub(sub, segment)


def _redact_substitution_inner(inner: str, mask: Callable[[str], str],
                               redact_inner: Callable[[str], str]) -> str:
    """Redact the inside of a ``$(…)``: nested assignments and flags mask as usual
    (via ``redact_inner``), and a literal handed to ``echo``/``printf`` in any of
    its command segments is the value the substitution produces, so it masks too.
    The commands themselves stay visible."""
    if _SUBSTITUTION_DEPTH.get() > _MAX_SUBSTITUTION_DEPTH:
        return mask(inner)
    # Each command segment is redacted through exactly one path: an echo/printf
    # segment through its argument masking (which itself recurses into the
    # substitutions among its arguments), any other segment through the span
    # traversals. Running both over the whole text reprocessed every nested
    # substitution once per enclosing level, which compounds exponentially.
    stem = _placeholder_stem(inner)
    shielded, saved = _shield_substitution_assignments(inner, stem=stem)
    inner = redact_inner(shielded)
    for n, (region, _vs, _ve) in enumerate(saved):
        inner = inner.replace(f"{stem}{n}__", region, 1)
    parts = _command_segments(_mask_local_assignments(inner, mask, redact_inner))
    out, pending, in_body = [], [], False
    idx = 0
    while idx < len(parts):
        part = parts[idx]
        idx += 1
        if part == "\n":
            out.append(part)
            if pending:
                in_body = True  # bodies follow the command line, in opener order
            continue
        if in_body:
            # A body line is judged whole: the delimiter must match the complete
            # line, so a line like ``EOF;foo`` is body data, not the terminator.
            line = [part]
            while idx < len(parts) and parts[idx] != "\n":
                line.append(parts[idx])
                idx += 1
            text_line = "".join(line)
            stripped = text_line.strip(" \t")
            # The terminator must be the whole line: only a ``<<-`` body lets it
            # lead with tabs; an indented ``EOF`` under a plain ``<<`` is data.
            terminator = text_line.lstrip("\t") if pending[0][2] else text_line
            if terminator == pending[0][0]:
                pending.pop(0)
                in_body = False
                out.append(text_line)
                continue
            # A body line is input data the command turns into the value, so a
            # literal line masks like a here-string word. An unquoted delimiter
            # still lets substitutions in the body run, so those keep their
            # structure visible instead; a quoted delimiter makes it all literal.
            quoted = pending[0][1]
            shown = None if quoted else (
                redact_substitution_value(stripped, mask, redact_inner, fragment=True, heredoc=True)
                if "$(" in stripped else None)
            if shown is not None:
                out.append(text_line.replace(stripped, shown, 1))
            elif "`" in stripped and not quoted:
                out.append(text_line.replace(stripped, _mask_backtick_arg(stripped, mask, redact_inner), 1))
            elif stripped and (quoted or not _BARE_REFERENCE_RE.fullmatch(stripped)):
                # Any non-empty line is data here, punctuation-only and
                # single-character lines included: they can be the password.
                out.append(text_line.replace(stripped, mask(stripped), 1))
            else:
                out.append(text_line)
            continue
        if part.strip(" \t;|&\n"):
            pending.extend(_heredoc_delimiters(part))
            if _echo_command_end(part):
                part = _mask_echo_args(part, mask, redact_inner)
            else:
                part = _redact_spans_in_segment(
                    _redact_env_split_string(part, mask, redact_inner), mask, redact_inner)
            part = _mask_herestring(part, mask, redact_inner)
        out.append(part)
    return "".join(out)


def _redact_spans_in_segment(text: str, mask: Callable[[str], str],
                             redact_inner: Callable[[str], str]) -> str:
    """Redact inside every substitution span of one command segment in a single
    scan (``$(…)``, ``<(…)``/``>(…)``, `` `…` ``, ``${…}``): each span's inside
    is redacted once, by the same recursion, so mixed nesting compounds
    linearly rather than once per traversal kind. Spans inside single quotes
    are literal text and stay untouched."""
    if _SUBSTITUTION_DEPTH.get() >= _MAX_SUBSTITUTION_DEPTH:
        # Too deep to redact inside reliably: mask each span's contents whole
        # rather than leave literal text in them visible.
        return _scan_spans(text, mask, redact_inner, mask_contents=True)
    token = _SUBSTITUTION_DEPTH.set(_SUBSTITUTION_DEPTH.get() + 1)
    try:
        return _scan_spans(text, mask, redact_inner, mask_contents=False)
    finally:
        _SUBSTITUTION_DEPTH.reset(token)


def _scan_spans(text: str, mask: Callable[[str], str],
                redact_inner: Callable[[str], str], *, mask_contents: bool) -> str:
    """The single scan behind :func:`_redact_spans_in_segment`; with
    ``mask_contents`` (the depth cap) each span's contents mask whole instead
    of being redacted recursively."""
    out, i, single, double = [], 0, False, False
    while i < len(text):
        c = text[i]
        if c == "\\" and not single:
            out.append(text[i:i + 2])
            i += 2
            continue
        if c == "'" and not double:
            single = not single
            out.append(c)
            i += 1
            continue
        if c == '"' and not single:
            double = not double
            out.append(c)
            i += 1
            continue
        if single:
            out.append(c)
            i += 1
            continue
        pair = text[i + 1:i + 2]
        if c == "$" and pair == "(":
            end, closed = _substitution_span(text, i)
            inside = text[i + 2:end - 1 if closed else end]
            shown = mask(inside) if mask_contents else _redact_substitution_inner(inside, mask, redact_inner)
            out += ["$(", shown, ")" if closed else ""]
            i = end
        elif c in "<>" and pair == "(":
            end, closed = _substitution_span(text, i)
            inside = text[i + 2:end - 1 if closed else end]
            shown = mask(inside) if mask_contents else _redact_substitution_inner(inside, mask, redact_inner)
            out += [c + "(", shown, ")" if closed else ""]
            i = end
        elif c == "`":
            j = i + 1
            while j < len(text) and not (text[j] == "`" and text[j - 1] != "\\"):
                j += 1
            inside = text[i + 1:j]
            shown = mask(inside) if mask_contents else _redact_substitution_inner(inside, mask, redact_inner)
            out += ["`", shown, "`" if j < len(text) else ""]
            i = j + 1 if j < len(text) else j
        elif c == "$" and pair == "{":
            end = _expansion_span(text, i)
            closed = end > i + 2 and text[end - 1] == "}"
            body = text[i + 2:end - 1 if closed else end]
            shown = mask(body) if mask_contents else _process_expansion_body(body, mask, redact_inner)
            out += ["${", shown, "}" if closed else ""]
            i = end
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _mask_glued_span(span: str, mask: Callable[[str], str],
                     redact_inner: Callable[[str], str], enclosing: str = "") -> str:
    """Mask the text glued to a ``$(…)`` in a value: the literal part masks, but
    an unquoted command separator in it starts a new command, which stays
    visible with its own secrets masked. Inside quotes a separator is literal
    value text and masks with the rest. ``enclosing`` is the quote character
    the span sits in (``""`` for none, ``"!"`` for a fragment, where every
    separator is literal): a span that closes its quote midway is literal up
    to the close and a fresh span after it."""
    if enclosing == "!":
        return _mask_glued_literal(span, mask, redact_inner)
    if enclosing:
        idx, i = -1, 0
        while i < len(span):
            if span[i] == "\\" and enclosing != "'":
                i += 2
                continue
            if span[i] == enclosing:
                idx = i
                break
            i += 1
        if idx < 0:
            return _mask_glued_literal(span, mask, redact_inner)
        return _mask_glued_literal(span[:idx + 1], mask, redact_inner) \
            + _mask_glued_span(span[idx + 1:], mask, redact_inner, "")
    attached = _attached_redirection(span)
    redir = _REDIRECTION_RE.match(span)
    if attached == 0 and (span.startswith(("<(", ">(")) or (redir and ">" in redir.group())):
        # The span is a redirection or a process substitution glued to the
        # value: structure the card must show, not credential text.
        return _redact_spans_in_segment(span, mask, redact_inner)
    if attached > 0:
        return _mask_glued_literal(span[:attached], mask, redact_inner) \
            + _redact_spans_in_segment(span[attached:], mask, redact_inner)
    head, tail = split_shell_value(span)
    if tail:
        return _mask_glued_literal(head, mask, redact_inner) + redact_shell_tail(tail, redact_inner)
    if span[:1] in (";", "|", "&"):
        return redact_shell_tail(span, redact_inner)
    return _mask_glued_literal(span, mask, redact_inner)


def _is_literal_fragment(core: str) -> bool:
    """Whether a value fragment is credential text to mask: anything with
    alphanumerics, or a punctuation-only run long enough not to be value glue
    between substitutions (``--``, ``..``) and not an earlier mask's own
    output (``***``, a head/tail ``...``)."""
    if any(ch.isalnum() for ch in core):
        return True
    if "***" in core or "..." in core:
        return False
    return len(core) >= 3 or (len(core) == 2 and not (core[0] == core[1] and core[0] in "-.:/_"))


def _mask_glued_literal(span: str, mask: Callable[[str], str],
                        redact_inner: Callable[[str], str]) -> str:
    """Mask a literal glued to a ``$(…)`` in a flag value. A span that only names a
    variable (``$HOME/…``, a pure reference) says where the value comes from, so
    it stays as written; anything else glued to the substitution (a path-shaped
    suffix, a single-quoted span, an expansion carrying a literal like
    ``${UNSET:-…}``) is part of the value, so it masks. A backtick substitution
    glued alongside runs like a ``$(…)``: it stays visible, its literals mask."""
    core = span.strip("'\"")
    if not core:
        return span
    if not any(ch.isalnum() for ch in core):
        return span.replace(core, mask(core), 1) if _is_literal_fragment(core) else span
    if core[0] == "$" and PURE_REFERENCE_RE.fullmatch(core):
        return span
    if "`" in core and not span.startswith("'"):
        return span.replace(core, _mask_backtick_arg(core, mask, redact_inner), 1)
    return span.replace(core, mask(core), 1)


def _find_substitution(value: str, start: int, single: bool, double: bool,
                       track_single: bool = True) -> tuple[int, bool, bool]:
    """Next ``$(`` at or after ``start`` that would actually run, with the quote
    state at that point: one inside single quotes is literal text, not a
    substitution (inside double quotes it still runs). The state is threaded
    through the caller, since a search restarts inside whatever quoting the
    value is already in. ``track_single=False`` is for here-document lines,
    where single quotes are literal characters and substitutions still run."""
    i = start
    while i < len(value) - 1:
        c = value[i]
        if c == "\\" and not single:
            i += 2
            continue
        if c == "'" and not double and track_single:
            single = not single
        elif c == '"' and not single:
            double = not double
        elif c == "$" and value[i + 1] == "(" and not single:
            return i, single, double
        i += 1
    return -1, single, double


_ARITH_LITERAL_RE = re.compile(r"\b\d+#[0-9a-zA-Z]+\b|\b\d{4,}\b")

_SUBSTITUTION_DEPTH = contextvars.ContextVar("redact_substitution_depth", default=0)
# Deep enough for any plausible command nesting (each level costs a few
# counter increments and a few stack frames), shallow enough that the
# mask-whole fallbacks engage well before the interpreter's recursion limit.
_MAX_SUBSTITUTION_DEPTH = 96


def redact_substitution_value(value: str, mask: Callable[[str], str],
                              redact_inner: Callable[[str], str], *, fragment: bool = False,
                              heredoc: bool = False) -> str | None:
    """Keep a ``$(…)`` flag value's executable structure visible on the card: masking
    the whole value would hide the command that runs, the same failure as a
    swallowed separator. Only literal credential text (inside, or glued outside)
    masks. ``None`` when the value holds no substitution that would run (a
    single-quoted ``$(…)`` is a literal), or substitutions nest past the depth
    cap, so the caller masks it whole."""
    if _SUBSTITUTION_DEPTH.get() >= _MAX_SUBSTITUTION_DEPTH:
        return None
    token = _SUBSTITUTION_DEPTH.set(_SUBSTITUTION_DEPTH.get() + 1)
    try:
        stripped = value.strip("'\"")
        if (heredoc or not value.lstrip().startswith("'")) and stripped.startswith("${") \
                and _expansion_span(stripped, 0) >= len(stripped):
            # The value is one expansion: process its body, not the substitution
            # inside it, so the expansion's own shape stays on the card. A
            # single-quoted value is literal text instead: no shortcut, the
            # quote-aware search below finds nothing and the caller masks it.
            return _redact_expansion_value(value, mask, redact_inner)
        out, i, single, double = [], 0, False, False
        while True:
            # A fragment (one shell word: an echo argument, a here-string word,
            # an expansion default) treats its separators as literal text too.
            enclosing = "'" if single else '"' if double else "!" if fragment else ""
            j, single, double = _find_substitution(value, i, single, double, track_single=not heredoc)
            if j < 0:
                if not out:
                    return _redact_expansion_value(value, mask, redact_inner, heredoc=heredoc)
                out.append(_mask_glued_span(value[i:], mask, redact_inner, enclosing))
                return "".join(out)
            out.append(_mask_glued_span(value[i:j], mask, redact_inner, enclosing))
            saved = (single, double)
            k, closed = _substitution_span(value, j)
            inner = value[j + 2:k - 1 if closed else k]
            shown_inner = _redact_substitution_inner(inner, mask, redact_inner)
            if inner.startswith("("):
                # An arithmetic expansion: its bare words are variable
                # references, but a number literal in it is value text.
                shown_inner = _ARITH_LITERAL_RE.sub(lambda m: mask(m.group()), shown_inner)
            out.append("$(" + shown_inner + (")" if closed else ""))
            i, (single, double) = k, saved
            if not closed:
                return "".join(out)
    finally:
        _SUBSTITUTION_DEPTH.reset(token)


def _first_at_depth_zero(body: str, chars: str) -> int:
    """Index of the first character of ``chars`` at frame depth zero in an
    expansion body (outside quotes and nested ``$(…)``/``${…}`` frames), or
    -1: an operator-looking character inside a nested command is data."""
    quote, stack, i = "", [], 0
    while i < len(body):
        c = body[i]
        if c == "\\" and quote != "'":
            i += 2
            continue
        if quote:
            quote = "" if c == quote else quote
        elif c in "'\"`":
            quote = c
        elif c == "$" and body[i + 1:i + 2] in ("(", "{"):
            stack.append(")" if body[i + 1] == "(" else "}")
            i += 1
        elif stack and c == stack[-1]:
            stack.pop()
        elif not stack and c in chars:
            return i
        i += 1
    return -1


def _default_op_index(body: str) -> int:
    """Start index of a default/alternate operator (``:-``, ``:=``, ``:+``,
    ``-``, ``=``, ``+``) at frame depth zero in an expansion body, or -1.
    A ``:`` not followed by an operator character starts a substring offset,
    after which ``-``/``+`` are arithmetic, not operators."""
    quote, stack, i, substring = "", [], 0, False
    while i < len(body):
        c = body[i]
        if c == "\\" and quote != "'":
            i += 2
            continue
        if quote:
            quote = "" if c == quote else quote
        elif c in "'\"`":
            quote = c
        elif c == "$" and body[i + 1:i + 2] in ("(", "{"):
            stack.append(")" if body[i + 1] == "(" else "}")
            i += 1
        elif stack and c == stack[-1]:
            stack.pop()
        elif not stack:
            if c == ":" and body[i + 1:i + 2] in ("-", "=", "+"):
                return i
            if c == ":":
                substring = True
            elif c in "-=+" and not substring:
                return i
        i += 1
    return -1


def _expansion_span(value: str, start: int) -> int:
    """End index of the ``${…}`` starting at ``start`` (after its matching ``}``,
    or the end of the text when it never closes); nested frames and quotes nest."""
    stack, quote, i = ["}"], "", start + 2
    while i < len(value) and stack:
        c = value[i]
        if c == "\\" and quote != "'":
            i += 2
            continue
        if quote:
            quote = "" if c == quote else quote
        elif c in "'\"`":
            quote = c
        elif c == "$" and value[i + 1:i + 2] in ("(", "{"):
            stack.append(")" if value[i + 1] == "(" else "}")
            i += 1
        elif c == stack[-1]:
            stack.pop()
        i += 1
    return i


def _process_expansion_body(body: str, mask: Callable[[str], str],
                            redact_inner: Callable[[str], str]) -> str:
    """Redact an expansion body (``X:-…``): a substitution in the default still
    runs, so it stays visible with its literals masked; a plain literal default
    is the value itself, so it masks."""
    op = _default_op_index(body)
    slash = _first_at_depth_zero(body, "/")
    if slash >= 0 and (op < 0 or slash < op):
        # ``${X/pat/replacement}``: the replacement is literal value text.
        rest = body[slash + 1:].removeprefix("/")
        cut = _first_at_depth_zero(rest, "/")
        if cut >= 0:
            pattern, replacement = rest[:cut], rest[cut + 1:]
            if "$(" in pattern or "`" in pattern:
                # A substitution in the pattern runs too: keep it visible.
                shown = redact_substitution_value(pattern, mask, redact_inner, fragment=True)
                if shown is not None:
                    pattern = shown
            return body[:slash + 1] + ("/" if body[slash + 1:slash + 2] == "/" else "") \
                + pattern + "/" + _mask_expansion_tail(replacement, mask, redact_inner)
        return body
    if op >= 0:
        op_end = op + (2 if body[op] == ":" else 1)
        return body[:op_end] + _mask_expansion_tail(body[op_end:], mask, redact_inner)
    return _redact_substitution_inner(body, mask, redact_inner)


def _mask_expansion_tail(tail: str, mask: Callable[[str], str],
                         redact_inner: Callable[[str], str]) -> str:
    """Mask an expansion's default/replacement text: a substitution in it still
    runs and stays visible, a backtick command likewise, and literal text masks
    (including literal runs mixed with variable references, which stay)."""
    if "$(" in tail:
        shown = redact_substitution_value(tail, mask, redact_inner, fragment=True)
        return shown if shown is not None else (mask(tail) if any(ch.isalnum() for ch in tail) else tail)
    if "`" in tail:
        return _mask_backtick_arg(tail, mask, redact_inner)
    if tail:
        return _mask_mixed_literal(tail, mask, redact_inner)
    return tail


def _mask_mixed_literal(text: str, mask: Callable[[str], str],
                        redact_inner: Callable[[str], str]) -> str:
    """Mask the literal runs of a value fragment that mixes them with variable
    references: the references (``$Y``, ``$HOME/.config``) stay as written, the
    literal credential text between them masks."""
    out, i = [], 0
    while i < len(text):
        j = text.find("$", i)
        if j < 0:
            out.append(_mask_glued_literal(text[i:], mask, redact_inner))
            break
        out.append(_mask_glued_literal(text[i:j], mask, redact_inner))
        m = PURE_REFERENCE_RE.match(text, j)
        if m:
            out.append(m.group())
            i = m.end()
        else:
            out.append("$")
            i = j + 1
    return "".join(out)


def _redact_expansion_value(value: str, mask: Callable[[str], str],
                            redact_inner: Callable[[str], str], *, heredoc: bool = False) -> str | None:
    """Process the ``${…}`` spans of a value that holds no top-level ``$(…)``:
    an expansion whose default or pattern runs a substitution must keep that
    command visible, like a plain substitution. ``None`` when no span runs
    one, so the caller masks the value whole."""
    if "${" not in value:
        return None
    out, last, i, changed, single = [], 0, 0, False, False
    while True:
        j = value.find("${", i)
        if j < 0:
            break
        # An expansion inside single quotes is literal text, not a value (but
        # not in a here-document, where the quotes themselves are literal).
        k = i
        while k < j and not heredoc:
            if value[k] == "'":
                single = not single
            k += 1
        if single:
            i = j + 2
            continue
        end = _expansion_span(value, j)
        closed = end > j + 2 and value[end - 1] == "}"
        body = value[j + 2:end - 1 if closed else end]
        if "$(" in body or "`" in body:
            changed = True
            out += [value[last:j], "${", _process_expansion_body(body, mask, redact_inner), "}" if closed else ""]
            last = i = end
        else:
            i = j + 2
    if not changed:
        return None
    out.append(value[last:])
    return "".join(out)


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
