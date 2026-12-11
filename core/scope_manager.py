"""Scope enforcement.

The scope manager answers one question: may this exact request be made in this
assessment? Deny rules always win. A URL must match an allow rule *and* pass
the destination address policy. Passive crawling is limited to safe methods.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterable, Protocol

from core.url_policy import (
    InvalidURL,
    Resolver,
    check_destination,
    host_matches,
    host_of,
    normalize_url,
    path_of,
    port_of,
    url_starts_with,
)

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

RULE_HOST = "host"
RULE_URL_PREFIX = "url_prefix"
RULE_PATH_REGEX = "path_regex"
VALID_RULE_TYPES = frozenset({RULE_HOST, RULE_URL_PREFIX, RULE_PATH_REGEX})


class RuleLike(Protocol):
    rule_type: str
    pattern: str
    allow: bool


@dataclass(frozen=True)
class ScopeRuleSpec:
    rule_type: str
    pattern: str
    allow: bool = True
    note: str = ""

    def __post_init__(self) -> None:
        if self.rule_type not in VALID_RULE_TYPES:
            raise ValueError(f"invalid rule type: {self.rule_type}")
        if not self.pattern.strip():
            raise ValueError("scope rule pattern must not be empty")
        if self.rule_type == RULE_PATH_REGEX:
            re.compile(self.pattern)


@dataclass(frozen=True)
class ScopeDecision:
    allowed: bool
    reason: str
    url: str = ""
    matched_rules: tuple[str, ...] = field(default_factory=tuple)
    addresses: tuple[str, ...] = field(default_factory=tuple)

    def __bool__(self) -> bool:  # convenience for `if decision:`
        return self.allowed


class ScopeManager:
    """Evaluate URLs against allow and deny rules."""

    def __init__(
        self,
        rules: Iterable[ScopeRuleSpec | RuleLike],
        *,
        allow_private_networks: bool = False,
        resolver: Resolver | None = None,
        allowed_methods: Iterable[str] = SAFE_METHODS,
        check_dns: bool = True,
    ) -> None:
        self._rules: list[ScopeRuleSpec] = []
        for rule in rules:
            if isinstance(rule, ScopeRuleSpec):
                self._rules.append(rule)
            else:
                self._rules.append(
                    ScopeRuleSpec(rule_type=rule.rule_type, pattern=rule.pattern, allow=rule.allow)
                )
        if not any(r.allow for r in self._rules):
            raise ValueError("scope must contain at least one allow rule")
        self.allow_private_networks = allow_private_networks
        self.resolver = resolver
        self.allowed_methods = {m.upper() for m in allowed_methods}
        self.check_dns = check_dns

    # -- construction helpers -------------------------------------------------
    @classmethod
    def from_project(cls, project, **kwargs) -> "ScopeManager":
        rules = [
            ScopeRuleSpec(rule_type=r.rule_type, pattern=r.pattern, allow=r.allow, note=r.note)
            for r in project.scope_rules
        ]
        kwargs.setdefault("allow_private_networks", bool(project.allow_private_networks))
        return cls(rules, **kwargs)

    @property
    def rules(self) -> tuple[ScopeRuleSpec, ...]:
        return tuple(self._rules)

    def to_dicts(self) -> list[dict[str, object]]:
        return [
            {"rule_type": r.rule_type, "pattern": r.pattern, "allow": r.allow, "note": r.note}
            for r in self._rules
        ]

    # -- evaluation ----------------------------------------------------------
    def _matches(self, rule: ScopeRuleSpec, url: str) -> bool:
        if rule.rule_type == RULE_HOST:
            host = host_of(url)
            pattern = rule.pattern
            if pattern.count(":") == 1:
                host_pattern, _, required_port = pattern.partition(":")
                if required_port.isdigit():
                    return host_matches(host, host_pattern) and port_of(url) == int(required_port)
            return host_matches(host, pattern)
        if rule.rule_type == RULE_URL_PREFIX:
            prefix_host = host_of(rule.pattern)
            if prefix_host and not host_matches(host_of(url), prefix_host):
                return False
            return url_starts_with(url, rule.pattern)
        if rule.rule_type == RULE_PATH_REGEX:
            return re.search(rule.pattern, path_of(url)) is not None
        return False

    def evaluate(self, url: str, method: str = "GET") -> ScopeDecision:
        try:
            normalized = normalize_url(url)
        except InvalidURL as exc:
            return ScopeDecision(False, f"invalid url: {exc}", url=url)

        method = (method or "GET").upper()
        if method not in self.allowed_methods:
            return ScopeDecision(
                False,
                f"method {method} is not permitted by passive scope policy",
                url=normalized,
            )

        denies = [r for r in self._rules if not r.allow and self._matches(r, normalized)]
        if denies:
            return ScopeDecision(
                False,
                f"excluded by rule {denies[0].rule_type}:{denies[0].pattern}",
                url=normalized,
                matched_rules=tuple(f"deny:{r.pattern}" for r in denies),
            )

        allows = tuple(r for r in self._rules if r.allow and self._matches(r, normalized))
        if not allows:
            return ScopeDecision(
                False,
                "url does not match any allow rule in the engagement scope",
                url=normalized,
            )

        if self.check_dns:
            destination = check_destination(
                normalized,
                allow_private=self.allow_private_networks,
                resolver=self.resolver,
            )
            if not destination.allowed:
                return ScopeDecision(
                    False,
                    f"destination rejected: {destination.reason}",
                    url=normalized,
                    matched_rules=tuple(f"allow:{r.pattern}" for r in allows),
                    addresses=destination.addresses,
                )
            return ScopeDecision(
                True,
                f"matches {allows[0].rule_type}:{allows[0].pattern}",
                url=normalized,
                matched_rules=tuple(f"allow:{r.pattern}" for r in allows),
                addresses=destination.addresses,
            )

    def is_in_scope(self, url: str, method: str = "GET") -> bool:
        return self.evaluate(url, method).allowed

    def require(self, url: str, method: str = "GET") -> str:
        """Return the normalised URL or raise ``ScopeViolation``."""
        decision = self.evaluate(url, method)
        if not decision.allowed:
            raise ScopeViolation(decision)
        return decision.url


class ScopeViolation(PermissionError):
    def __init__(self, decision: ScopeDecision) -> None:
        super().__init__(f"out of scope: {decision.reason} ({decision.url})")
        self.decision = decision
