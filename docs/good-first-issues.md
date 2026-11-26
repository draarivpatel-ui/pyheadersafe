# Good first issues

Fifteen modular starter tasks for new contributors. Each is scoped to one file or one focused behavior.

1. **Expand token tests in `tests/test_validation.py`** to cover every printable ASCII character in header names.
2. **Add a `validate_header_pairs` helper** in `validation.py` that validates an iterable of pairs and returns a list.
3. **Document each strict preset header** in the README with a one line explanation of its protection.
4. **Add `CSPBuilder.source_allowlist`**, a method that restricts source tokens to a configurable allowlist of schemes.
5. **Test nonce uniqueness across 10,000 calls** in `tests/test_csp.py`.
6. **Add `CORSPolicy.allow_subdomains`**, an opt in that matches exact subdomains only, never suffixes.
7. **Test IPv6 origin normalization** in `tests/test_cors.py` and add support if needed.
8. **Add `serialize_cookie` tests for Max-Age overflow** and non integer inputs.
9. **Write a `cookies.parse_set_cookie` helper** that returns a typed dataclass instead of a dictionary.
10. **Add WSGI middleware tests for HEAD and OPTIONS responses** in `tests/test_middleware.py`.
11. **Add ASGI lifespan scope passthrough tests** to confirm non HTTP scopes are never modified.
12. **Add a `docs/threat-model.md`** describing attacker capabilities for each module.
13. **Add a benchmark script** under `scripts/` using only stdlib `timeit` for header validation throughput.
14. **Add `CSPBuilder.from_header`**, a parser that reads an existing policy into a builder for incremental edits.
15. **Expand `SECURITY.md`** with a disclosure timeline and a list of accepted report formats.

All tasks must keep the zero dependency rule and the Python 3.9 syntax floor. Add tests with every change.
