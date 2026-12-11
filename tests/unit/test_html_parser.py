"""HTML discovery parsing."""

from __future__ import annotations

from crawler.html_parser import parse_html

HTML = """
<!doctype html>
<html>
  <head>
    <title> Demo Portal </title>
    <script src="/static/app.js"></script>
    <script>var token = "/api/v1/thing";</script>
    <link rel="stylesheet" href="/static/site.css">
  </head>
  <body>
    <a href="/dashboard">Dashboard</a>
    <a href="https://other.example.net/x">Other</a>
    <a href="mailto:test@example.com">Mail</a>
    <a href="javascript:void(0)">JS</a>
    <form action="/login" method="post">
      <input name="username" required>
      <input type="password" name="password">
      <input type="hidden" name="csrf_token" value="abc">
      <button name="submit" type="submit">Go</button>
    </form>
  </body>
</html>
"""


def test_parse_html_extracts_discovery_data() -> None:
    parsed = parse_html(HTML, "https://example.com/")

    assert parsed.title == "Demo Portal"
    assert "https://example.com/dashboard" in parsed.links
    assert "https://other.example.net/x" in parsed.links
    assert not any("mailto:" in link for link in parsed.links)
    assert "https://example.com/static/app.js" in parsed.scripts
    assert "https://example.com/static/site.css" in parsed.stylesheets
    assert len(parsed.inline_scripts) == 1
    assert "/api/v1/thing" in parsed.inline_scripts[0]


def test_parse_html_extracts_form_metadata() -> None:
    parsed = parse_html(HTML, "https://example.com/")
    assert len(parsed.forms) == 1
    form = parsed.forms[0]
    assert form.action == "https://example.com/login"
    assert form.method == "POST"
    assert form.has_csrf_token is True
    assert set(form.parameter_names()) == {"username", "password", "csrf_token", "submit"}
    assert form.inputs[0].required is True


def test_form_action_is_included_in_links() -> None:
    parsed = parse_html(HTML, "https://example.com/")
    assert "https://example.com/login" in parsed.all_links()


def test_parse_html_handles_empty_document() -> None:
    parsed = parse_html("", "https://example.com/")
    assert parsed.title == ""
    assert parsed.links == []
