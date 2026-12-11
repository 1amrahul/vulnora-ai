"""Scope rules and decisions."""

from __future__ import annotations

import pytest

from core.scope_manager import (
    ScopeManager,
    ScopeRuleSpec,
    ScopeViolation,
)


def build_scope(**kwargs) -> ScopeManager:
    return ScopeManager(
        [
            ScopeRuleSpec("host", "example.com"),
            ScopeRuleSpec("url_prefix", "https://example.com/app"),
            ScopeRuleSpec("host", "admin.example.com", allow=False),
        ],
        resolver=lambda _h: ["93.184.216.34"],
        **kwargs,
    )


def test_allows_url_on_allowlisted_host() -> None:
    decision = build_scope().evaluate("https://example.com/login")
    assert decision.allowed
    assert "host:example.com" in decision.reason


def test_deny_rule_wins_over_allow_rule() -> None:
    decision = build_scope().evaluate("https://admin.example.com/dashboard")
    assert not decision.allowed
    assert "excluded" in decision.reason


def test_rejects_host_outside_scope() -> None:
    decision = build_scope().evaluate("https://evil.example.net/")
    assert not decision.allowed
    assert "allow rule" in decision.reason


def test_rejects_unsafe_method_for_passive_scope() -> None:
    decision = build_scope().evaluate("https://example.com/login", "POST")
    assert not decision.allowed
    assert "POST" in decision.reason


def test_rejects_private_destination_even_when_host_matches() -> None:
    scope = ScopeManager(
        [ScopeRuleSpec("host", "internal.example.com")],
        resolver=lambda _h: ["10.0.0.9"],
    )
    decision = scope.evaluate("https://internal.example.com/")
    assert not decision.allowed
    assert "destination rejected" in decision.reason


def test_private_networks_can_be_enabled_for_lab() -> None:
    scope = ScopeManager(
        [ScopeRuleSpec("host", "127.0.0.1")],
        allow_private_networks=True,
        resolver=lambda _h: ["127.0.0.1"],
    )
    assert scope.evaluate("http://127.0.0.1:8000/").allowed


def test_port_specific_host_rule() -> None:
    scope = ScopeManager(
        [ScopeRuleSpec("host", "example.com:8443")],
        resolver=lambda _h: ["93.184.216.34"],
    )
    assert scope.evaluate("https://example.com:8443/").allowed
    assert not scope.evaluate("https://example.com/").allowed


def test_require_raises_scope_violation() -> None:
    with pytest.raises(ScopeViolation):
        build_scope().require("https://evil.example.net/")


def test_scope_requires_an_allow_rule() -> None:
    with pytest.raises(ValueError):
        ScopeManager([ScopeRuleSpec("host", "example.com", allow=False)])


def test_invalid_rule_type_is_rejected() -> None:
    with pytest.raises(ValueError):
        ScopeRuleSpec("regex", ".*")
