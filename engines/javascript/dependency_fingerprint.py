"""Client-library fingerprinting from JavaScript banners and version strings."""

from __future__ import annotations

import re

FINGERPRINTS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("jQuery", re.compile(r"jQuery\s*(?:JavaScript Library\s*)?v?(\d+\.\d+\.\d+)", re.I)),
    ("React", re.compile(r"React(?:\s*Dom)?\s*v?(\d+\.\d+\.\d+)", re.I)),
    ("Angular", re.compile(r"@angular/core@(\d+\.\d+\.\d+)", re.I)),
    ("Vue", re.compile(r"Vue\.js\s*v?(\d+\.\d+\.\d+)", re.I)),
    ("Bootstrap", re.compile(r"Bootstrap\s*v(\d+\.\d+\.\d+)", re.I)),
    ("Lodash", re.compile(r"lodash[^0-9]{0,20}(\d+\.\d+\.\d+)", re.I)),
    ("Moment", re.compile(r"moment\.js[^0-9]{0,20}(\d+\.\d+\.\d+)", re.I)),
    ("Sentry", re.compile(r"Sentry[^0-9]{0,20}(\d+\.\d+\.\d+)", re.I)),
    ("Axios", re.compile(r"axios[^0-9]{0,20}(\d+\.\d+\.\d+)", re.I)),
)


def fingerprint(source: str) -> list[dict[str, str]]:
    results: list[dict[str, str]] = []
    seen: set[str] = set()
    for library, pattern in FINGERPRINTS:
        match = pattern.search(source or "")
        if not match:
            continue
        if library in seen:
            continue
        seen.add(library)
        results.append(
            {
                "library": library,
                "version": match.group(1),
                "status": "candidate",
                "note": "Version derived from a string in the file. Confirm before reporting.",
            }
        )
    return results
