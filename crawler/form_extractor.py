"""Form and input extraction. Discovery only: forms are never submitted."""

from __future__ import annotations

from dataclasses import dataclass

from bs4 import BeautifulSoup

from crawler.link_extractor import resolve_url


@dataclass(frozen=True)
class InputField:
    name: str
    input_type: str
    required: bool = False


@dataclass(frozen=True)
class FormInfo:
    action: str
    method: str
    inputs: tuple[InputField, ...] = ()
    has_csrf_token: bool = False

    def parameter_names(self) -> list[str]:
        return [i.name for i in self.inputs if i.name]


def extract_forms(soup: BeautifulSoup, page_url: str) -> list[FormInfo]:
    forms: list[FormInfo] = []
    for form in soup.find_all("form"):
        action = resolve_url(page_url, form.get("action") or page_url) or page_url
        method = (form.get("method") or "GET").upper()
        inputs: list[InputField] = []
        has_csrf = False
        for element in form.find_all(["input", "textarea", "select", "button"]):
            name = element.get("name") or ""
            input_type = (element.get("type") or element.name or "text").lower()
            if name:
                inputs.append(
                    InputField(
                        name=name,
                        input_type=input_type,
                        required=element.has_attr("required"),
                    )
                )
            lowered = f"{name} {input_type}".lower()
            if any(marker in lowered for marker in ("csrf", "xsrf", "_token", "authenticity")):
                has_csrf = True
        forms.append(
            FormInfo(action=action, method=method, inputs=tuple(inputs), has_csrf_token=has_csrf)
        )
    return forms
