"""Shell separators after a masked value (#162644): on an approval surface, masking a
secret must not swallow the ``;``, ``|``, ``&&`` or ``)`` attached to it, or the card
shows two commands as one. Nothing after a separator that is NOT a command boundary
may leak, on the card or anywhere else."""

import pytest

from agent.redact import redact_approval_display, redact_sensitive_text

S = "S3cretPassw0rd!x"  # 16 chars: below the 18-char mask floor, so it masks to ``***``


@pytest.fixture(autouse=True)
def _ensure_redaction_enabled(monkeypatch):
    monkeypatch.delenv("HERMES_REDACT_SECRETS", raising=False)
    monkeypatch.setattr("agent.redact._REDACT_ENABLED", True)


@pytest.mark.parametrize("text,expected", [
    (f"export DB_PASSWORD={S}; rm -rf build", "export DB_PASSWORD=***; rm -rf build"),
    (f"export DB_PASSWORD={S}&& rm -rf build", "export DB_PASSWORD=***&& rm -rf build"),
    (f"export DB_PASSWORD={S}|base64 -d", "export DB_PASSWORD=***|base64 -d"),
    (f"(export DB_PASSWORD={S}); rm -rf build", "(export DB_PASSWORD=***); rm -rf build"),
    (f'export DB_PASSWORD="{S}"; rm -rf build', "export DB_PASSWORD=***; rm -rf build"),
    (f"export api_token={S};ls", "export api_token=***;ls"),
    (f"mysql --password={S}; rm -rf build", "mysql --password=***; rm -rf build"),
    (f"vault login --token {S}; rm -rf build", "vault login --token ***; rm -rf build"),
    (f"docker login -u admin -p {S}|base64 -d", "docker login -u admin -p ***|base64 -d"),
    (f"export DB_PASSWORD={S} ; rm -rf build", "export DB_PASSWORD=*** ; rm -rf build"),  # control
    # A bare ``{`` is an ordinary argument, not a frame: the ``)`` still closes the
    # substitution, so the command after the ``;`` stays a separate command.
    ("export DB_PASSWORD=$(cat{)}S3cretPassw0rd!x; rm -rf build", "export DB_PASSWORD=***; rm -rf build"),
    # A second assignment glued after the first is a second command, masked as one.
    ("export DB_PASSWORD=First9Secret;DB_PASSWORD=Second9Secret", "export DB_PASSWORD=***;DB_PASSWORD=***"),
    # Same when the first value is already a marker: its pass leaves it alone, the tail still masks.
    ("export DB_PASSWORD=***;DB_PASSWORD=Second9Secret", "export DB_PASSWORD=***;DB_PASSWORD=***"),
    # A second flag glued after a masked flag masks too, in either flag form.
    ("mysql --password=First9Secret;--pass=Second9Secret", "mysql --password=***;--pass=***"),
    ("mysql --password=First9Secret; --token Second9Secret", "mysql --password=***; --token ***"),
    # A URL-shaped value is still a shell value: an unquoted separator after it is a boundary.
    ("export DATABASE_PASSWORD=https://db.internal;DB_PASSWORD=Second9Secret",
     "export DATABASE_PASSWORD=***;DB_PASSWORD=***"),
    ("export DATABASE_PASSWORD=https://db.internal;evilcmd --wipe",
     "export DATABASE_PASSWORD=***;evilcmd --wipe"),
    # A command substitution stays visible: the card must show the command that runs.
    ("mysql --password=$(cat /run/secrets/db_pw)", "mysql --password=$(cat /run/secrets/db_pw)"),
    # Inside one, only the literal masks: the next command in it stays a command.
    ('mysql --password="$(echo LiteralSecret9; rm -rf build)"', 'mysql --password="$(echo ***; rm -rf build)"'),
    ('mysql --password="$(echo LiteralSecret9\nrm -rf build)"', 'mysql --password="$(echo ***\nrm -rf build)"'),
    # A redirection inside one is a side effect, not output: it and its target stay.
    ('mysql --password="$(echo LiteralSecret9 > /tmp/f)"', 'mysql --password="$(echo *** > /tmp/f)"'),
    ('mysql --password="$(echo LiteralSecret9>/tmp/f)"', 'mysql --password="$(echo ***>/tmp/f)"'),
    ('mysql --password="${X:-$(cat pw)}"', 'mysql --password="${X:-$(cat pw)}"'),
    ('mysql --password="$(cat <<EOF\n)\nEOF\n; rm -rf build)"',
     'mysql --password="$(cat <<EOF\n***\nEOF\n; rm -rf build)"'),
    ('mysql --password="$(for p in $(rm -rf build); do echo $p; done)"',
     'mysql --password="$(for p in $(rm -rf build); do echo $p; done)"'),
    ("rm -rf build; X=$(id)tail; Y=$(whoami)", "rm -rf build; X=$(id)tail; Y=$(whoami)"),
    ("X=$(DB_PASSWORD=$(rm -rf build))", "X=$(DB_PASSWORD=$(rm -rf build))"),
    ('mysql --password="${X:1:$(rm -rf build)}"', 'mysql --password="${X:1:$(rm -rf build)}"'),
    ('mysql --password="$(echo <(cat pw)$(rm -rf build))"', 'mysql --password="$(echo <(cat pw)$(rm -rf build))"'),
    ("mysql --password=$(echo LiteralSecret9)>/tmp/f", "mysql --password=$(echo ***)>/tmp/f"),
    ('mysql --password="$(cat x # <<EOF\nrm -rf build)"', 'mysql --password="$(cat x # <<EOF\nrm -rf build)"'),
    ('mysql --password="$(cat pw)"<(rm -rf build)', 'mysql --password="$(cat pw)"<(rm -rf build)'),
    ('mysql --password="$(echo >(rm -rf build))"', 'mysql --password="$(echo >(rm -rf build))"'),
    ('mysql --password="$(cat pw # see ) note\n; rm -rf build)"',
     'mysql --password="$(cat pw # see ) note\n; rm -rf build)"'),
    # A backtick substitution inside one is a command too: it stays visible.
    ('mysql --password="$(echo `id`)"', 'mysql --password="$(echo `id`)"'),
    # A single-quoted substitution is literal text, not a command: it masks whole.
    ("mysql --password='$(cat pw)'", "mysql --password=***"),
    # Values that only name a variable or a file stay as written.
    ("mysql --password=$DB_PASS", "mysql --password=$DB_PASS"),
    ("mysql --password=${DB_PASS}", "mysql --password=${DB_PASS}"),
    ("mysql --password=${ARR[0]}", "mysql --password=${ARR[0]}"),
    ("cmd --password $HOME/.ssh/agent.sock", "cmd --password $HOME/.ssh/agent.sock"),
])
def test_approval_card_keeps_the_separator_after_a_masked_value(text, expected):
    assert redact_approval_display(text, force=True) == expected


@pytest.mark.parametrize("text", [
    f"export DB_PASSWORD={S}\\;HiddenTail",
    f'export DB_PASSWORD={S}";HiddenTail"',
    f'export DB_PASSWORD=abc"{S};HiddenTail',
    f"export DB_PASSWORD=abc'{S};HiddenTail",
    f"export DB_PASSWORD=$((1+2)){S}",
    f"export DB_PASSWORD=$(echo$(printf)){S}",
    f"export DB_PASSWORD=$(printf){S}",
    f"mysql --password={S}\\;HiddenTail",
    f'mysql --password=abc"{S};HiddenTail',
])
def test_a_separator_that_is_not_a_command_boundary_never_leaks_the_value(text):
    # Outside an approval surface even an unquoted ``;`` may be part of the secret (a config line).
    config = [redact_sensitive_text(f"{k}={S};HiddenTail", force=True) for k in ("DB_PASSWORD", "spring.datasource.password")]
    for out in (redact_approval_display(text, force=True), redact_sensitive_text(text, force=True), *config):
        assert S not in out and "HiddenTail" not in out, out


@pytest.mark.parametrize("text,secrets", [
    # The ``;`` sits inside ``${...}``: it is part of the default value, not a command boundary.
    ("export DB_PASSWORD=${UNSET:-abc;HiddenTail}", ["abc", "HiddenTail"]),
    # A ``)`` inside ``${...}`` does not close the expansion, so the ``;`` after it is
    # still part of the default value, not a command boundary.
    ("export DB_PASSWORD=${UNSET:-x);HiddenTail}", ["HiddenTail"]),
    ("mysql --password=${UNSET:-x);HiddenTail}", ["HiddenTail"]),
    # An expansion that never closes is a shell syntax error: nothing after its
    # separator runs, so the tail is part of the value and masks with it.
    ("export DB_PASSWORD=${UNSET:-abc;HiddenTail", ["abc", "HiddenTail"]),
    ("mysql --password=${UNSET:-abc;HiddenTail", ["abc", "HiddenTail"]),
    # ``${UNSET:-…}`` is not a variable reference: the literal is the value when unset.
    ("mysql --password=${UNSET:-LiteralSecret}", ["LiteralSecret"]),
    # A reference-shaped shell around an expansion is not a reference either: the
    # nested literal is a value, in a path suffix or a subscript.
    ("mysql --password=$HOME/${UNSET:-LiteralSecret}", ["LiteralSecret"]),
    ("mysql --password=${ARR[${UNSET:-LiteralSecret}]}", ["LiteralSecret"]),
    # A literal produced inside a command substitution is the flag's value.
    ('mysql --password="$(echo LiteralSecret9)"', ["LiteralSecret9"]),
    ('mysql --password="$(printf abc/def9)"', ["abc/def9"]),
    ('mysql --password="$(cat pw; echo LiteralSecret9)"', ["LiteralSecret9"]),
    ("mysql --password=$(cat --token=InnerSecret9)", ["InnerSecret9"]),
    # An expansion carrying a literal glued to a substitution is literal text too.
    ("mysql --password=${UNSET:-LiteralSecret}$(cat pw)", ["LiteralSecret"]),
    # The same literal rules inside a substitution: wrapped echo, an expansion
    # default as an argument, a glued suffix, and nesting past the depth cap.
    ('mysql --password="$(command echo LiteralSecret9)"', ["LiteralSecret9"]),
    ('mysql --password="$( (echo LiteralSecret9) )"', ["LiteralSecret9"]),
    ('mysql --password="$(if x; then echo LiteralSecret9; fi)"', ["LiteralSecret9"]),
    ('mysql --password="$(echo > /tmp/f LiteralSecret9)"', ["LiteralSecret9"]),
    ("mysql --password=\"$(echo '$(cat pw)')\"", ["$(cat pw)"]),
    ("mysql --password=$FOO-LiteralSecret9$(id)", ["LiteralSecret9"]),
    ('mysql --password="$(echo `echo LiteralSecret9`)"', ["LiteralSecret9"]),
    ('mysql --password="$(sudo echo LiteralSecret9)"', ["LiteralSecret9"]),
    ('mysql --password="$(cat <<< LiteralSecret9)"', ["LiteralSecret9"]),
    ("mysql --password=$(id)!@#$(id)", ["!@#"]),
    ('mysql --password="$(cat <<< $(echo LiteralSecret9))"', ["LiteralSecret9"]),
    ('mysql --password="$(FOO=bar echo LiteralSecret9)"', ["LiteralSecret9"]),
    ("export DB_PASSWORD=${UNSET:-a...b;HiddenTail", ["HiddenTail"]),
    ('mysql --password="$(sudo -n echo LiteralSecret9)"', ["LiteralSecret9"]),
    ('mysql --password="$(cat <(echo LiteralSecret9))"', ["LiteralSecret9"]),
    ('mysql --password="$(cat <<EOF\nLiteralSecret9\nEOF\n)"', ["LiteralSecret9"]),
    ('mysql --password="$(echo ${X:-LiteralSecret9})"', ["LiteralSecret9"]),
    ('mysql --password="${X:+LiteralSecret9}"', ["LiteralSecret9"]),
    ('mysql --password="$(\\echo LiteralSecret9)"', ["LiteralSecret9"]),
    ('mysql --password="$(cat <<EOF\n$(echo LiteralSecret9)\nEOF\n)"', ["LiteralSecret9"]),
    ('mysql --password="$(cat $(echo LiteralSecret9))"', ["LiteralSecret9"]),
    ('mysql --password="$(cat ${X/old/LiteralSecret9})"', ["LiteralSecret9"]),
    ('mysql --password="$(cat <<< `echo LiteralSecret9`)"', ["LiteralSecret9"]),
    ('mysql --password="$(cat <<)"', []),
    ('mysql --password="$(cat <<EOF\nLiteralSecret9)"', ["LiteralSecret9"]),
    ('mysql --password="$(cat <<A; cat <<B\nfirst\nA\nLiteralSecret9\nB\n)"', ["LiteralSecret9"]),
    ('mysql --password="$(cat pw);LiteralSecret9"', ["LiteralSecret9"]),
    ('mysql --password="$(case $X in a) echo LiteralSecret9;; esac)"', ["LiteralSecret9"]),
    ('mysql --password="$(case $X in (a|b) echo LiteralSecret9;; esac)"', ["LiteralSecret9"]),
    ('mysql --password="$(sudo --user root echo LiteralSecret9)"', ["LiteralSecret9"]),
    ('mysql --password="$(cat ${X:-$Y-LiteralSecret9})"', ["LiteralSecret9"]),
    ('mysql --password="$(cat ${X:-`echo LiteralSecret9`})"', ["LiteralSecret9"]),
    ('mysql --password="${X:-$(cat pw);LiteralSecret9}"', ["LiteralSecret9"]),
    ('mysql --password="$(cat <<123\nLiteralSecret9\n123\n)"', ["LiteralSecret9"]),
    ('mysql --password="$(case $X in a) cat pw;; b) echo LiteralSecret9;; esac)"', ["LiteralSecret9"]),
    ("mysql --password=\"$(if printf '%s' LiteralSecret9; then id; fi)\"", ["LiteralSecret9"]),
    ('mysql --password="$(true)!!"', ["!!"]),
    ('mysql --password="$(cat <<A <<B\nfirst\nA\nLiteralSecret9\nB\n)"', ["LiteralSecret9"]),
    ("mysql --password=\"$(cat <<'EOF'\n$(cat LiteralSecret9)\nEOF\n)\"", ["LiteralSecret9"]),
    ('mysql --password="$(cat `echo LiteralSecret9`)"', ["LiteralSecret9"]),
    ('mysql --password="$(cat <<EOF\nEOF;LiteralSecret9\nEOF\n)"', ["LiteralSecret9"]),
    ("mysql --password=\"$(e''cho LiteralSecret9)\"", ["LiteralSecret9"]),
    ('mysql --password="$(cat <<EOF\n  EOF\nLiteralSecret9\nEOF\n)"', ["LiteralSecret9"]),
    ('mysql --password="$(2>/dev/null echo LiteralSecret9)"', ["LiteralSecret9"]),
    ('mysql --password="$(cat <<EOF\n!@#%^&*\nEOF\n)"', ["!@#%^&*"]),
    ('mysql --password="$(cat ${X:-a)b}; rm -rf build)"', []),
    ('mysql --password="$(env -u FOO echo LiteralSecret9)"', ["LiteralSecret9"]),
    ('mysql --password="$(cat pw)`echo LiteralSecret9`"', ["LiteralSecret9"]),
    ("mysql --password='${X:-$(cat pw)}'", ["cat pw"]),
    ('mysql --password="$(echo $(echo $(echo LiteralSecret9)))"', ["LiteralSecret9"]),
    ('mysql --password="$(echo <(echo LiteralSecret9))"', ["LiteralSecret9"]),
    ('mysql --password="$(cat ${X:-!@#})"', ["!@#"]),
    ("mysql --password=\"$(echo 'LiteralSecret9'>/tmp/f)\"", ["LiteralSecret9"]),
    ('mysql --password="$(command -p echo LiteralSecret9)"', ["LiteralSecret9"]),
    ('mysql --password="$(echo `echo LiteralSecret9`>/tmp/f)"', ["LiteralSecret9"]),
    ('mysql --password="$(p=LiteralSecret9; echo $p)"', ["LiteralSecret9"]),
    ('mysql --password="$(echo LiteralSecret9<(cat pw))"', ["LiteralSecret9"]),
    ('mysql --password="$(cat <<EOF\n\'$(echo LiteralSecret9)\'\nEOF\n)"', ["LiteralSecret9"]),
    ("mysql --password=\"$(p='LiteralSecret9'; echo $p)\"", ["LiteralSecret9"]),
    ('mysql --password="$(cat <<EOF\n$X/LiteralSecret9\nEOF\n)"', ["LiteralSecret9"]),
    ('mysql --password="$(cat <<\\EOF\nLiteralSecret9\nEOF\n; rm -rf build)"', ["LiteralSecret9"]),
    ('mysql --password="$(cat <<< $(case $X in a) echo Secret99;; esac); rm -rf build)"', ["Secret99"]),
    ('mysql --password="$(for p in LiteralSecret9; do echo $p; done)"', ["LiteralSecret9"]),
    ('mysql --password="$(echo x > $(echo LiteralSecret9))"', ["LiteralSecret9"]),
    ('mysql --password="$(p=`echo LiteralSecret9`; echo $p)"', ["LiteralSecret9"]),
    ('mysql --password="$(echo x >$(echo LiteralSecret9))"', ["LiteralSecret9"]),
    ('mysql --password="$(cat <<< $(cat <<< LiteralSecret9))"', ["LiteralSecret9"]),
    ('mysql --password="$(p=!@#; echo $p)"', ["!@#"]),
    ('mysql --password="$(echo $X/Secret99)"', ["Secret99"]),
    ('X=$(curl -H "Authorization: Bearer SecretValue99" https://example.com)', ["SecretValue99"]),
    ('mysql --password="$(timeout 5 echo LiteralSecret9)"', ["LiteralSecret9"]),
    ("mysql --password=\"$(printf '%s!@#' x)\"", ["!@#"]),
    ("X=$(DB_PASSWORD=$(echo LiteralSecret9))", ["LiteralSecret9"]),
    ("mysql --password=$(echo Secret99)", ["Secret99"]),
    ('mysql --password="$(echo "x" Secret99)"', ["Secret99"]),
    ("mysql --password=$(cat pw)Secret99", ["Secret99"]),
    ("mysql --password=$((482916))", ["482916"]),
    ("mysql --password=$(cat pw)<(echo LiteralSecret9)", ["LiteralSecret9"]),
    ('mysql --password="$(for p in $(cat pw)Secret99; do echo $p; done)"', ["Secret99"]),
    ('mysql --password="$(cat pw)"Secret99', ["Secret99"]),
    ("X=$(cat ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789Ef01)", ["ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789Ef01"]),
    ("X=$(cat 123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi)", ["123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi"]),
    ('mysql --password="$(e\\\ncho Secret99)"', ["Secret99"]),
    ("mysql --password=$(echo Secret99) __redact_span_0__", ["Secret99"]),
    ('mysql --password="$(env -S "echo Secret99")"', ["Secret99"]),
    ('mysql --password="$(X=$(id)Secret99; echo $X)"', ["Secret99"]),
    ('mysql --password="$(cat <<EOF\n!\nEOF\n)"', ["!"]),
    ('mysql --password="${X/$(echo LiteralSecret9)/y}"', ["LiteralSecret9"]),
    ('mysql --password="$(echo !@#>/tmp/f)"', ["!@#"]),
    ('mysql --password="$(echo ${UNSET:-LiteralSecret9})"', ["LiteralSecret9"]),
    ('mysql --password="$(cat pw)/LiteralSuffix9"', ["LiteralSuffix9"]),
    ("mysql --password=" + "$(cat --password=" * 12 + "DeepSecret9" + ")" * 12, ["DeepSecret9"]),
    # Glued chains mask every segment, and stay linear.
    ("export " + ";".join(f"DB_PASSWORD=SecretValue{i}" for i in range(12)), ["SecretValue"]),
    ("export " + "&&".join(f"DB_PASSWORD=SecretValue{i}" for i in range(12)), ["SecretValue"]),
    # Flag forms the assignment passes cannot match still mask in a flag tail.
    ("mysql --password=First9Secret;--passphrase=Second9Secret", ["First9Secret", "Second9Secret"]),
    ("mysql --password=First9Secret;--bearer=Second9Secret", ["First9Secret", "Second9Secret"]),
])
def test_approval_card_never_shows_a_secret_inside_or_after_an_unusual_value(text, secrets):
    out = redact_approval_display(text, force=True)
    for secret in secrets:
        assert secret not in out, out


@pytest.mark.parametrize("text", [
    "DB_PASSWORD=abc;HiddenTail",
    "mysql --password=abc;HiddenTail",
])
def test_prose_questions_keep_whole_value_masking(text):
    # Clarify questions are prose, not shell: a ``;`` in a quoted config value is part of it.
    out = redact_approval_display(text, force=True, prose=True)
    assert "HiddenTail" not in out and "abc" not in out, out


def test_general_redaction_keeps_whole_value_masking_for_substitutions():
    # Substitution preservation is an approval-display behaviour: on the
    # general surface the command inside a flag value masks with the value.
    out = redact_sensitive_text("mysql --password=$(cat pw)", force=True)
    assert "cat pw" not in out, out
    out = redact_approval_display("mysql --password=$(cat pw)", force=True)
    assert "$(cat pw)" in out, out


def test_prose_redaction_matches_the_general_surface():
    # Prose is not a shell surface either: no substitution preservation,
    # including through a shielded assignment.
    text = "X=$(DB_PASSWORD=$(cat pw))"
    assert redact_approval_display(text, force=True, prose=True) == redact_sensitive_text(text, force=True)
