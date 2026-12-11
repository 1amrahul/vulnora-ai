"""Deliberately insecure web target for demos and tests.

Never deploy this. It exists so Vulnora-AI can be demonstrated against a local,
controlled target instead of a public website.
"""

from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse

app = FastAPI(title="Vulnora-AI lab web target", docs_url="/lab-docs")

USERS = {
    1: {"id": 1, "name": "Alice", "role": "user", "email": "alice@lab.test"},
    2: {"id": 2, "name": "Bob", "role": "user", "email": "bob@lab.test"},
    3: {"id": 3, "name": "Carol", "role": "admin", "email": "carol@lab.test"},
}

INVOICES = {
    42: {"id": 42, "owner_id": 1, "total": 1200, "card": "4111111111111111"},
    43: {"id": 43, "owner_id": 2, "total": 980, "card": "5500005555555559"},
}

PAGE = """<!doctype html>
<html>
<head><title>Lab shop</title><script src="/static/app.js"></script></head>
<body>
  <h1>Lab shop</h1>
  <p>Search: <span id="out"></span></p>
  <a href="/product?id=1">Product 1</a>
  <a href="/product?id=2">Product 2</a>
  <a href="/api/v1/invoices/42">Invoice 42</a>
  <form action="/login" method="post">
    <input name="username"><input name="password" type="password">
    <button type="submit">Sign in</button>
  </form>
  <script>
    const params = new URLSearchParams(location.search);
    document.getElementById("out").innerHTML = params.get("q") || "";
  </script>
</body>
</html>"""

APP_JS = """const apiKey = "lab_fake_key_0123456789";  // intentional lab secret
fetch("/api/v1/invoices/42");
axios.post("/api/v1/invoices/42/refund");
const adminRoute = "/admin/reports";
//# sourceMappingURL=app.js.map
"""


@app.get("/", response_class=HTMLResponse)
def home() -> str:
    return PAGE


@app.get("/product", response_class=HTMLResponse)
def product(id: int = 1) -> str:
    return f'<html><head><title>Product {id}</title></head><body><p>Product {id}</p></body></html>'


@app.get("/static/app.js")
def app_script():
    from fastapi.responses import PlainTextResponse

    return PlainTextResponse(APP_JS, media_type="application/javascript")


@app.get("/static/app.js.map")
def source_map() -> JSONResponse:
    return JSONResponse(
        {
            "version": 3,
            "sources": ["../src/app.ts"],
            "sourcesContent": ["// original source exposed on purpose\n"],
        }
    )


@app.get("/api/v1/invoices/{invoice_id}")
def invoice(invoice_id: int):
    """No authorization check: any caller can read any invoice (BOLA/IDOR)."""
    invoice_row = INVOICES.get(invoice_id)
    if invoice_row is None:
        return JSONResponse({"error": "not found"}, status_code=404)
    return invoice_row


@app.post("/api/v1/invoices/{invoice_id}/refund")
def refund(invoice_id: int, request: Request):
    """No authorization check and no CSRF protection (lab only)."""
    return {"refunded": invoice_id, "by": request.client.host if request.client else "unknown"}


@app.post("/login")
def login(username: str = "", password: str = ""):
    if username and password:
        return JSONResponse({"token": "lab-token-not-real", "role": "user"})
    return JSONResponse({"error": "invalid credentials"}, status_code=401)


@app.get("/api/v1/users/{user_id}")
def user(user_id: int):
    return USERS.get(user_id, {"error": "not found"})


@app.get("/error")
def error_page():
    return HTMLResponse(
        "<h1>Server error</h1><pre>Traceback (most recent call last):\n"
        '  File "/srv/app/views.py", line 12, in handler\n'
        "    raise ValueError('boom')</pre>",
        status_code=500,
    )


@app.middleware("http")
async def add_lab_headers(request: Request, call_next):
    """Deliberately weak headers, plus CORS that trusts any origin."""
    response = await call_next(request)
    response.headers["Access-Control-Allow-Origin"] = request.headers.get("origin", "*")
    response.headers["Access-Control-Allow-Credentials"] = "true"
    response.headers["X-Powered-By"] = "FastAPI lab"
    response.headers["Set-Cookie"] = "lab_session=abc123; Path=/"
    return response
