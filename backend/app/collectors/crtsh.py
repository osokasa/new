"""Certificate Transparency via crt.sh: public log data, nothing is sent to the target."""

from datetime import UTC, datetime

import httpx

from app.schemas.scan import CertificateObservation

SOURCE = "crtsh"
URL = "https://crt.sh/"
MAX_CERTIFICATES = 1000


def _issued_at(value: str | None) -> datetime | None:
    # crt.sh returns naive timestamps in UTC.
    if not value:
        return None
    try:
        return datetime.fromisoformat(value).replace(tzinfo=UTC)
    except ValueError:
        return None


def parse_certificates(rows: list[dict], limit: int = MAX_CERTIFICATES) -> list[CertificateObservation]:
    """One observation per unique certificate; every SAN line becomes a candidate hostname."""
    seen: set[str] = set()
    observations: list[CertificateObservation] = []
    newest_first = sorted(rows, key=lambda r: r.get("not_before") or "", reverse=True)
    for row in newest_first:
        key = str(row.get("serial_number") or row.get("id"))
        names = [n.strip() for n in str(row.get("name_value", "")).splitlines() if n.strip()]
        if key in seen or not names or row.get("id") is None:
            continue
        seen.add(key)
        observations.append(CertificateObservation(
            evidence_id=f"ct-{row['id']}", san_dns=names[:1000], source=SOURCE,
            observed_at=_issued_at(row.get("not_before")),
        ))
        if len(observations) >= limit:
            break
    return observations


def fetch_certificates(client: httpx.Client, domain: str) -> list[CertificateObservation]:
    response = client.get(URL, params={"q": f"%.{domain}", "output": "json", "exclude": "expired"}, timeout=30)
    response.raise_for_status()
    rows = response.json()
    if not isinstance(rows, list):
        raise ValueError("unexpected crt.sh response")
    return parse_certificates(rows)
