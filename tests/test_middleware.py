import asyncio
import unittest

from pyheadersafe import PyHeaderSafeASGI, PyHeaderSafeWSGI
from pyheadersafe.validation import HeaderValidationError


def run(coro):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


def collect(sent):
    async def send(message):
        sent.append(message)

    return send


def wsgi_app(headers=None, body=(b"ok",)):
    def app(environ, start_response):
        start_response("200 OK", headers or [])
        return body

    return app


def wsgi_capture(wrapped, headers=None):
    result = {}
    wrapped(
        {},
        lambda status, response_headers, exc=None: result.update(
            status=status, headers=list(response_headers)
        ),
    )
    return result


class WSGITests(unittest.TestCase):
    def test_adds_security_headers(self):
        result = wsgi_capture(PyHeaderSafeWSGI(wsgi_app()))
        names = {name.lower() for name, _ in result["headers"]}
        self.assertIn("content-security-policy", names)
        self.assertIn("x-content-type-options", names)
        self.assertEqual(result["status"], "200 OK")

    def test_preserves_app_headers(self):
        result = wsgi_capture(PyHeaderSafeWSGI(wsgi_app([("Content-Type", "application/json")])))
        self.assertIn(("Content-Type", "application/json"), result["headers"])

    def test_no_duplicate_security_headers(self):
        result = wsgi_capture(PyHeaderSafeWSGI(wsgi_app([("X-Frame-Options", "SAMEORIGIN")])))
        values = [v for n, v in result["headers"] if n.lower() == "x-frame-options"]
        self.assertEqual(values, ["SAMEORIGIN"])

    def test_force_overrides_existing(self):
        result = wsgi_capture(PyHeaderSafeWSGI(wsgi_app([("X-Frame-Options", "SAMEORIGIN")]), force=True))
        values = [v for n, v in result["headers"] if n.lower() == "x-frame-options"]
        self.assertEqual(values, ["DENY"])

    def test_vary_merged(self):
        result = wsgi_capture(PyHeaderSafeWSGI(wsgi_app([("Vary", "Accept-Encoding")])))
        vary = [v for n, v in result["headers"] if n.lower() == "vary"]
        self.assertEqual(len(vary), 1)
        self.assertIn("Accept-Encoding", vary[0])
        self.assertIn("Origin", vary[0])

    def test_vary_deduplicated(self):
        result = wsgi_capture(
            PyHeaderSafeWSGI(wsgi_app([("Vary", "Origin"), ("Vary", "Accept-Encoding, Origin")]))
        )
        vary = [v for n, v in result["headers"] if n.lower() == "vary"]
        self.assertEqual(len(vary), 1)
        self.assertEqual(vary[0].count("Origin"), 1)

    def test_vary_deduplicated_case_insensitively(self):
        result = wsgi_capture(
            PyHeaderSafeWSGI(wsgi_app([("VARY", "origin"), ("Vary", "accept-encoding, ORIGIN")]))
        )
        vary = [v for n, v in result["headers"] if n.lower() == "vary"]
        self.assertEqual(len(vary), 1)
        self.assertEqual(vary[0].lower().count("origin"), 1)

    def test_multiple_set_cookie_headers_are_preserved(self):
        result = wsgi_capture(
            PyHeaderSafeWSGI(wsgi_app([("Set-Cookie", "a=1; Secure"), ("Set-Cookie", "b=2; Secure")]))
        )
        values = [v for n, v in result["headers"] if n.lower() == "set-cookie"]
        self.assertEqual(values, ["a=1; Secure", "b=2; Secure"])

    def test_security_header_case_insensitive_duplicate_suppression(self):
        result = wsgi_capture(
            PyHeaderSafeWSGI(wsgi_app([("x-frame-options", "SAMEORIGIN")]))
        )
        values = [v for n, v in result["headers"] if n.lower() == "x-frame-options"]
        self.assertEqual(values, ["SAMEORIGIN"])

    def test_rejects_crlf_from_app(self):
        wrapped = PyHeaderSafeWSGI(wsgi_app([("X-Evil", "bad\r\nX: 1")]))
        with self.assertRaises(HeaderValidationError):
            wsgi_capture(wrapped)

    def test_rejects_bad_name_from_app(self):
        wrapped = PyHeaderSafeWSGI(wsgi_app([("Bad Name", "value")]))
        with self.assertRaises(HeaderValidationError):
            wsgi_capture(wrapped)

    def test_rejects_nul_from_app(self):
        wrapped = PyHeaderSafeWSGI(wsgi_app([("X-Evil", "bad\x00value")]))
        with self.assertRaises(HeaderValidationError):
            wsgi_capture(wrapped)

    def test_body_unchanged(self):
        wrapped = PyHeaderSafeWSGI(wsgi_app(body=(b"a", b"b")))
        self.assertEqual(list(wrapped({}, lambda *a, **k: None)), [b"a", b"b"])

    def test_preset_api(self):
        result = wsgi_capture(PyHeaderSafeWSGI(wsgi_app(), preset="api"))
        values = [v for n, v in result["headers"] if n.lower() == "content-security-policy"]
        self.assertIn("'none'", values[0])

    def test_non_callable_app(self):
        with self.assertRaises(TypeError):
            PyHeaderSafeWSGI("not callable")

    def test_disable_header(self):
        result = wsgi_capture(PyHeaderSafeWSGI(wsgi_app(), disable={"X-Frame-Options"}))
        names = {name.lower() for name, _ in result["headers"]}
        self.assertNotIn("x-frame-options", names)

    def test_overrides(self):
        result = wsgi_capture(
            PyHeaderSafeWSGI(wsgi_app(), overrides={"Referrer-Policy": "same-origin"})
        )
        values = [v for n, v in result["headers"] if n.lower() == "referrer-policy"]
        self.assertEqual(values, ["same-origin"])


def asgi_app(headers=None):
    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": headers or []})
        await send({"type": "http.response.body", "body": b"ok"})

    return app


def asgi_capture(wrapped, scope=None):
    sent = []
    run(wrapped(scope or {"type": "http", "method": "GET"}, None, collect(sent)))
    return sent


class ASGITests(unittest.TestCase):
    def test_adds_security_headers(self):
        sent = asgi_capture(PyHeaderSafeASGI(asgi_app()))
        names = {n.decode().lower() for n, _ in sent[0]["headers"]}
        self.assertIn("content-security-policy", names)
        self.assertIn("strict-transport-security", names)

    def test_body_message_untouched(self):
        sent = asgi_capture(PyHeaderSafeASGI(asgi_app()))
        self.assertEqual(sent[1], {"type": "http.response.body", "body": b"ok"})

    def test_preserves_existing_headers(self):
        sent = asgi_capture(PyHeaderSafeASGI(asgi_app([(b"content-type", b"application/json")])))
        self.assertIn((b"content-type", b"application/json"), sent[0]["headers"])

    def test_no_duplicate_security_headers(self):
        sent = asgi_capture(PyHeaderSafeASGI(asgi_app([(b"x-frame-options", b"SAMEORIGIN")])))
        values = [v for n, v in sent[0]["headers"] if n.lower() == b"x-frame-options"]
        self.assertEqual(values, [b"SAMEORIGIN"])

    def test_vary_merged(self):
        sent = asgi_capture(PyHeaderSafeASGI(asgi_app([(b"vary", b"Accept-Encoding")])))
        vary = [v for n, v in sent[0]["headers"] if n.lower() == b"vary"]
        self.assertEqual(len(vary), 1)
        self.assertIn(b"Origin", vary[0])
        self.assertIn(b"Accept-Encoding", vary[0])

    def test_vary_deduplicated(self):
        sent = asgi_capture(
            PyHeaderSafeASGI(asgi_app([(b"vary", b"Origin"), (b"vary", b"Accept-Encoding, Origin")]))
        )
        vary = [v for n, v in sent[0]["headers"] if n.lower() == b"vary"]
        self.assertEqual(len(vary), 1)
        self.assertEqual(vary[0].lower().count(b"origin"), 1)

    def test_multiple_set_cookie_headers_are_preserved(self):
        sent = asgi_capture(
            PyHeaderSafeASGI(
                asgi_app([(b"set-cookie", b"a=1; Secure"), (b"set-cookie", b"b=2; Secure")])
            )
        )
        values = [v for n, v in sent[0]["headers"] if n.lower() == b"set-cookie"]
        self.assertEqual(values, [b"a=1; Secure", b"b=2; Secure"])

    def test_security_header_case_insensitive_duplicate_suppression(self):
        sent = asgi_capture(
            PyHeaderSafeASGI(asgi_app([(b"X-Frame-Options", b"SAMEORIGIN")]))
        )
        values = [v for n, v in sent[0]["headers"] if n.lower() == b"x-frame-options"]
        self.assertEqual(values, [b"SAMEORIGIN"])

    def test_rejects_crlf_from_app(self):
        wrapped = PyHeaderSafeASGI(asgi_app([(b"x-evil", b"bad\r\nX: 1")]))
        with self.assertRaises(HeaderValidationError):
            asgi_capture(wrapped)

    def test_rejects_non_bytes_headers(self):
        wrapped = PyHeaderSafeASGI(asgi_app([("x-evil", "value")]))
        with self.assertRaises(TypeError):
            asgi_capture(wrapped)

    def test_non_http_scope_passthrough(self):
        sent = asgi_capture(PyHeaderSafeASGI(asgi_app()), scope={"type": "websocket"})
        self.assertEqual(sent[0]["headers"], [])

    def test_non_callable_app(self):
        with self.assertRaises(TypeError):
            PyHeaderSafeASGI(None)

    def test_relaxed_preset(self):
        sent = asgi_capture(PyHeaderSafeASGI(asgi_app(), preset="relaxed"))
        values = [v.decode() for n, v in sent[0]["headers"] if n.lower() == b"x-frame-options"]
        self.assertEqual(values, ["SAMEORIGIN"])

    def test_disable_header(self):
        sent = asgi_capture(PyHeaderSafeASGI(asgi_app(), disable={"X-Frame-Options"}))
        names = {n.decode().lower() for n, _ in sent[0]["headers"]}
        self.assertNotIn("x-frame-options", names)


if __name__ == "__main__":
    unittest.main()
