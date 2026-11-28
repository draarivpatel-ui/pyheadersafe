# pyheadersafe

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/draarivpatel-ui/pyheadersafe/badge)](https://scorecard.dev/viewer/?uri=github.com/draarivpatel-ui/pyheadersafe)

Zero-dependency HTTP security header, CSP, CORS and cookie hardening for Python web applications.

`pyheadersafe` is a pure-stdlib library for Python 3.9 and newer. It validates every header name and value before emission, builds strict security header sets, generates cryptographic CSP nonces, evaluates CORS origins with exact matching, serializes hardened cookies, and provides WSGI and ASGI 3.0 middleware adapters.

## Install

```bash
pip install pyheadersafe
```

No runtime dependencies. The wheel includes a `py.typed` marker for type checkers.

## Verified test count

The offline `unittest` suite passes **237 tests** on Python 3.9:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
```

## Quick start

### Security headers

```python
from pyheadersafe import build_security_headers

headers = build_security_headers("strict")
headers = build_security_headers(
    "api",
    overrides={"Strict-Transport-Security": "max-age=63072000; includeSubDomains"},
    disable={"Cross-Origin-Embedder-Policy"},
)
```

Presets: `strict` (default), `api`, `relaxed`.

### CSP with nonce

```python
from pyheadersafe import CSPBuilder, generate_nonce

nonce = generate_nonce()
policy = (
    CSPBuilder()
    .set("default-src", "'self'")
    .set("object-src", "'none'")
    .use_nonce(nonce)
    .strict_dynamic()
    .report_to("csp-reports")
    .build_header()
)
```

Unsafe keywords (`'unsafe-inline'`, `'unsafe-eval'`, `'unsafe-hashes'`) are rejected unless explicitly allowed for a directive with `allow_unsafe()`.

### CORS

```python
from pyheadersafe import CORSPolicy, evaluate_cors

policy = CORSPolicy(
    allow_origins=["https://example.com"],
    allow_methods=["GET", "POST"],
    allow_credentials=True,
)
result = evaluate_cors(policy, "https://example.com", "OPTIONS", ["Content-Type"])
if result.allowed:
    for name, value in result.headers.items():
        print(name, value)
```

Origins are matched exactly after scheme, lowercase host and default-port normalization. The `null` origin is rejected. Wildcard origins combined with credentials raise `ValueError` at configuration time. Every result carries `Vary: Origin`.

### Cookies

```python
from pyheadersafe import serialize_cookie

cookie = serialize_cookie("session", "abc123", max_age=3600)
host_cookie = serialize_cookie("__Host-session", "abc123")
secure_cookie = serialize_cookie("__Secure-session", "abc123", domain="example.com")
```

Defaults are `Secure; HttpOnly; SameSite=Lax; Path=/`. `__Host-` cookies require `Secure`, `Path=/` and no `Domain`. `__Secure-` cookies require `Secure`. `SameSite=None` requires `Secure`.

### WSGI (Flask, Django via WSGI, bare WSGI)

```python
from flask import Flask
from pyheadersafe import PyHeaderSafeWSGI

app = Flask(__name__)
app.wsgi_app = PyHeaderSafeWSGI(app.wsgi_app)
```

```python
from pyheadersafe import PyHeaderSafeWSGI

application = PyHeaderSafeWSGI(my_wsgi_app, preset="strict")
```

### ASGI (FastAPI, Starlette, Quart)

```python
from fastapi import FastAPI
from pyheadersafe import PyHeaderSafeASGI

app = FastAPI()
app.add_middleware(PyHeaderSafeASGI)
```

```python
from pyheadersafe import PyHeaderSafeASGI

application = PyHeaderSafeASGI(my_asgi_app, preset="api")
```

### Header validation

```python
from pyheadersafe import validate_header_name, validate_header_value

validate_header_name("X-Request-Id")
validate_header_value("abc123")
```

CR, LF, NUL, invalid RFC 9110 token characters in names, unsafe control characters in values, and overlong fields are rejected.

## Security model

- Names must be RFC 9110 tokens. Values must be printable ISO-8859-1 plus horizontal tab.
- CORS never accepts `null`, never matches by prefix or substring, and never combines wildcard with credentials.
- CSP source tokens cannot contain semicolons, commas, CRLF, NUL or whitespace.
- Middleware validates app-supplied headers, preserves existing values, and merges `Vary` without duplicates.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and [docs/good-first-issues.md](docs/good-first-issues.md).

## License

MIT. See [LICENSE](LICENSE).
