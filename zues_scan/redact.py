"""Masking what a scanned machine gave away before ZuesScan keeps it (G24).

A check that confirms a flaw keeps the exchange as evidence: nuclei's request and response.
That proves the finding, and it also carries the target's data — session cookies, tokens,
password hashes, the file a path traversal read. The database is sensitive anyway (it maps
an organisation's weaknesses), but keeping secrets that are not needed to prove anything
only adds to what a leak of it would expose. So, before raw output is stored and hashed
into the audit trail:

- in HTTP headers, the values of credentials and sessions are masked (`Authorization`,
  `Cookie` / `Set-Cookie` — names kept, values masked —, and any header whose name says
  token, secret, key, session, password or auth);
- a response body is cut to `MAX_BODY` characters (the part that matched comes first in
  practice: the status, the headers, the beginning of the content), with a note of how
  much was left out;
- in all text, values that look like secrets are masked: `password=...`-style pairs, bearer
  tokens and JWTs, AWS keys, PEM private keys, crypt(3) password hashes (`/etc/shadow`),
  and the password in `scheme://user:password@host`;
- in what a nuclei template's extractor pulled out of a match, each secret found anywhere
  in that match is masked as well: an extractor can cut it out of the context the
  patterns above recognise (`user:password` out of a URL).

What remains still shows what was sent and what came back. Masking is a best effort on
patterns — a secret in an unusual shape can get through — and the evidence is no
substitute for protecting the database (G24). Standard library only.
"""

from __future__ import annotations

import json
import re
from typing import Any

MASK = "[redacted]"
MAX_BODY = 2048

_SENSITIVE_HEADER = re.compile(
    r"^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token|"
    r"x-csrf-token|x-xsrf-token|.*(token|secret|passw|session|api-?key|auth).*)$",
    re.IGNORECASE,
)
# Each pattern, its replacement, and the group that holds the secret itself (0: all).
_PATTERNS: list[tuple[re.Pattern[str], str, int]] = [
    # PEM private keys, whole.
    (
        re.compile(
            r"-----BEGIN ([A-Z0-9 ]*)PRIVATE KEY-----.*?-----END \1PRIVATE KEY-----", re.DOTALL
        ),
        f"-----BEGIN PRIVATE KEY----- {MASK} -----END PRIVATE KEY-----",
        0,
    ),
    # JSON Web Tokens (three base64url parts, the first a JSON header).
    (re.compile(r"\beyJ[\w-]{5,}\.[\w-]{5,}\.[\w-]{5,}"), MASK, 0),
    # AWS access key ids.
    (re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), MASK, 0),
    # crypt(3) hashes, as in /etc/shadow: $id$salt$hash.
    (re.compile(r"\$(1|2[abxy]?|5|6|y|gy|7)\$[^\s:$]*\$[./A-Za-z0-9]{8,}"), MASK, 0),
    # Passwords in URLs.
    (
        re.compile(r"(\b[a-z][a-z0-9+.-]*://[^\s/:@]+:)([^\s/@]+)@", re.IGNORECASE),
        rf"\1{MASK}@",
        2,
    ),
    # Bearer / Basic credentials anywhere.
    (
        re.compile(r"\b(Bearer|Basic)\s+([A-Za-z0-9._~+/=-]{8,})", re.IGNORECASE),
        rf"\1 {MASK}",
        2,
    ),
    # key = value pairs whose key names a secret (config files, query strings, JSON).
    (
        re.compile(
            r"""(["']?\b[\w.-]*(?:passw(?:or)?d|pwd|secret|token|api[_-]?key|access[_-]?key|"""
            r"""private[_-]?key|client[_-]?secret)[\w.-]*["']?\s*[:=]\s*["']?)"""
            r"""([^\s"'&,;}<]{3,})""",
            re.IGNORECASE,
        ),
        rf"\1{MASK}",
        2,
    ),
]


def text(value: str) -> str:
    """`value` with what looks like a secret masked."""
    for pattern, replacement, _ in _PATTERNS:
        value = pattern.sub(replacement, value)
    return value


def secrets(value: str) -> set[str]:
    """The secrets `text` would mask in `value`, as they are written there."""
    return {m.group(g) for pattern, _, g in _PATTERNS for m in pattern.finditer(value)}


def http(message: str, *, body_limit: int | None = None) -> str:
    """An HTTP request or response: credentials in its headers masked, its body cut to
    `body_limit` characters (None: kept whole), secrets in what remains masked."""
    head, separator, body = _split(message)
    lines = head.split("\n")
    kept = [lines[0]] if lines else []
    for line in lines[1:]:
        end = "\r" if line.endswith("\r") else ""  # the message's own line endings stay
        name, colon, value = line.removesuffix("\r").partition(":")
        if colon and _SENSITIVE_HEADER.match(name.strip()):
            kept.append(f"{name}:{_mask_header(name.strip(), value)}{end}")
        else:
            kept.append(line)
    if body_limit is not None and len(body) > body_limit:
        left = len(body) - body_limit
        body = body[:body_limit] + f"\n[... {left} more characters not kept: G24]"
    return text("\n".join(kept) + separator + body)


def _split(message: str) -> tuple[str, str, str]:
    for separator in ("\r\n\r\n", "\n\n"):
        head, found, body = message.partition(separator)
        if found:
            return head, found, body
    return message, "", ""


def _mask_header(name: str, value: str) -> str:
    """Cookie names stay (they say which session it was); every value goes."""
    if name.lower() in ("cookie", "set-cookie"):
        first, *attributes = value.split(";") if name.lower() == "set-cookie" else (value,)
        pairs = first.split(";") if name.lower() == "cookie" else [first]
        masked = "; ".join(
            f"{p.split('=', 1)[0].strip()}={MASK}" if "=" in p else MASK for p in pairs if p.strip()
        )
        tail = "".join(f";{a}" for a in attributes)  # Path, HttpOnly...: not secret
        return f" {masked}{tail}"
    scheme = value.strip().split(" ", 1)
    if name.lower() in ("authorization", "proxy-authorization") and len(scheme) == 2:
        return f" {scheme[0]} {MASK}"
    return f" {MASK}"


def nuclei_jsonl(output: str) -> str:
    """nuclei's JSON lines with each match's exchange masked and its response cut."""
    lines = []
    for line in output.splitlines():
        try:
            hit = json.loads(line)
        except json.JSONDecodeError:
            lines.append(text(line))  # not a match: still no secrets
            continue
        if isinstance(hit, dict):
            masked = _extracted(_hit(hit), _secrets_in(hit))
            # Nothing to mask: the line stays byte for byte what nuclei wrote.
            lines.append(line if masked == hit else json.dumps(masked, ensure_ascii=False))
        else:
            lines.append(text(line))
    return "\n".join(lines) + ("\n" if output.endswith("\n") else "")


def _secrets_in(value: Any) -> set[str]:
    if isinstance(value, str):
        return secrets(value)
    if isinstance(value, dict):
        value = list(value.values())
    if isinstance(value, list):
        return set().union(*(_secrets_in(v) for v in value))
    return set()


def _extracted(hit: dict[str, Any], found: set[str]) -> dict[str, Any]:
    """A template's extractor pulls a piece out of the response, and the piece may be a
    secret that is masked there, in its context, but bare here: "deploy:s3cret" out of
    "https://deploy:s3cret@git.example.com" in a leaked .git/config. So a secret found
    anywhere in the match is masked in what was extracted too."""
    values = hit.get("extracted-results")
    if not found or not isinstance(values, list):
        return hit
    longest_first = sorted(found, key=len, reverse=True)

    def scrub(item: Any) -> Any:
        if not isinstance(item, str):
            return item
        for secret in longest_first:
            item = item.replace(secret, MASK)
        return item

    return {**hit, "extracted-results": [scrub(v) for v in values]}


def _hit(hit: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in hit.items():
        if key == "request" and isinstance(value, str):
            out[key] = http(value)
        elif key == "response" and isinstance(value, str):
            out[key] = http(value, body_limit=MAX_BODY)
        elif key == "interaction" and isinstance(value, dict):
            out[key] = _interaction(value)
        else:
            out[key] = _value(value)
    return out


def _interaction(value: dict[str, Any]) -> dict[str, Any]:
    """An out-of-band callback the target made (interactsh): an HTTP one is an HTTP
    exchange like any other (a blind SSRF can carry the target's own credentials)."""
    web = str(value.get("protocol", "")).lower() in ("http", "https")
    out: dict[str, Any] = {}
    for key, item in value.items():
        if web and key == "raw-request" and isinstance(item, str):
            out[key] = http(item)
        elif web and key == "raw-response" and isinstance(item, str):
            out[key] = http(item, body_limit=MAX_BODY)
        else:
            out[key] = _value(item)
    return out


def _value(value: Any) -> Any:
    if isinstance(value, str):
        return text(value)
    if isinstance(value, list):
        return [_value(v) for v in value]
    if isinstance(value, dict):
        return {k: _value(v) for k, v in value.items()}
    return value
