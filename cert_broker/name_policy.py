"""Authorization policy for DNS names requested by authenticated logins."""
import regex
from collections.abc import Mapping, Sequence


NAME_POLICY_MATCH_TIMEOUT_S = 0.05


def names_within_domain(names: Sequence[str], domain: str) -> list[str]:
    """Return names that are neither the broker domain nor a descendant of it."""
    return [name for name in names if name != domain and not name.endswith(f".{domain}")]


def unauthorized_names(
    site_id: str,
    domain: str,
    names: Sequence[str],
    controlled_logins: Mapping[str, tuple[str, ...]],
) -> list[str]:
    """Return CSR names denied by login policy after enforcing the base domain."""
    outside_domain = set(names_within_domain(names, domain))

    patterns = controlled_logins.get(site_id)
    if patterns is None:
        site_base = f"{site_id}.{domain}"
        return [
            name
            for name in names
            if name in outside_domain or (name != site_base and not name.endswith(f".{site_base}"))
        ]

    compiled = [regex.compile(pattern) for pattern in patterns]
    return [
        name
        for name in names
        if name in outside_domain or not any(
            _fullmatch(pattern, name) for pattern in compiled
        )
    ]


def _fullmatch(pattern, name: str) -> bool:
    try:
        return pattern.fullmatch(name, timeout=NAME_POLICY_MATCH_TIMEOUT_S) is not None
    except regex.TimeoutError:
        return False
