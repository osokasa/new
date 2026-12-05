import ipaddress
import re

MAX_HOSTNAME_LENGTH = 253
_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
# Characters that only appear in URLs, ports, credentials, queries or IPv6 literals.
_FORBIDDEN = set("/\\:@?#[]%")


class InvalidDomain(ValueError):
    pass


def _to_ascii(host: str) -> str:
    if host.isascii():
        return host
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise InvalidDomain("invalid internationalized name") from exc


def _check_punycode(label: str) -> None:
    if label.startswith("xn--"):
        try:
            label.encode("ascii").decode("idna")
        except UnicodeError as exc:
            raise InvalidDomain("malformed punycode label") from exc


def validate_domain(raw: str) -> str:
    """Strict check for user input: returns the canonical lowercase ASCII FQDN."""
    if not raw or any(ch.isspace() for ch in raw):
        raise InvalidDomain("empty or contains whitespace")
    if _FORBIDDEN.intersection(raw):
        raise InvalidDomain("must be a bare hostname")
    host = raw.lower()
    if host.endswith("."):
        host = host[:-1]
    host = _to_ascii(host)
    if not host or len(host) > MAX_HOSTNAME_LENGTH:
        raise InvalidDomain("invalid length")
    try:
        ipaddress.ip_address(host)
        raise InvalidDomain("IP addresses are not accepted")
    except ValueError:
        pass
    labels = host.split(".")
    if len(labels) < 2:
        raise InvalidDomain("single-label names are not accepted")
    if labels[-1] == "localhost":
        raise InvalidDomain("localhost is not accepted")
    if labels[-1].isdigit():
        raise InvalidDomain("numeric top-level label")
    for label in labels:
        if not _LABEL.match(label):
            raise InvalidDomain("invalid label")
        _check_punycode(label)
    return host


def normalize_hostname(raw: str) -> str | None:
    """Lenient form for collected data: also strips a leading wildcard. None if unusable."""
    host = raw.strip()
    if host.startswith("*."):
        host = host[2:]
    try:
        return validate_domain(host)
    except InvalidDomain:
        return None


def is_in_scope(host: str, root: str) -> bool:
    # Dot boundary: "evilomicron.test" must not match root "omicron.test".
    return host == root or host.endswith("." + root)


def matching_root(host: str, allowed_roots: list[str]) -> str | None:
    """The approved root that covers this host, or None when the host is out of scope."""
    for root in allowed_roots:
        canonical = root.lower().rstrip(".")
        if is_in_scope(host, canonical):
            return canonical
    return None
