import unittest

from pyheadersafe import CookieError, parse_cookie_header, serialize_cookie


class CookieDefaultsTests(unittest.TestCase):
    def test_defaults(self):
        cookie = serialize_cookie("session", "abc123")
        self.assertTrue(cookie.startswith("session=abc123;"))
        self.assertIn("Secure", cookie)
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Lax", cookie)
        self.assertIn("Path=/", cookie)

    def test_order(self):
        cookie = serialize_cookie("session", "abc")
        self.assertLess(cookie.index("Path=/"), cookie.index("SameSite=Lax"))
        self.assertLess(cookie.index("SameSite=Lax"), cookie.index("Secure"))
        self.assertLess(cookie.index("Secure"), cookie.index("HttpOnly"))

    def test_strict(self):
        self.assertIn("SameSite=Strict", serialize_cookie("a", "b", samesite="Strict"))

    def test_none_with_secure(self):
        self.assertIn("SameSite=None", serialize_cookie("a", "b", samesite="None"))

    def test_max_age(self):
        self.assertIn("Max-Age=3600", serialize_cookie("a", "b", max_age=3600))

    def test_expires(self):
        cookie = serialize_cookie("a", "b", expires="Wed, 21 Oct 2026 07:28:00 GMT")
        self.assertIn("Expires=Wed, 21 Oct 2026 07:28:00 GMT", cookie)

    def test_secure_false(self):
        cookie = serialize_cookie("a", "b", secure=False)
        self.assertNotIn("Secure", cookie)
        self.assertIn("HttpOnly", cookie)

    def test_httponly_false(self):
        cookie = serialize_cookie("a", "b", httponly=False)
        self.assertNotIn("HttpOnly", cookie)
        self.assertIn("Secure", cookie)

    def test_domain(self):
        cookie = serialize_cookie("a", "b", domain="Example.COM")
        self.assertIn("Domain=example.com", cookie)

    def test_leading_dot_domain(self):
        self.assertIn("Domain=example.com", serialize_cookie("a", "b", domain=".example.com"))

    def test_custom_path(self):
        self.assertIn("Path=/app", serialize_cookie("a", "b", path="/app"))


class CookieValidationTests(unittest.TestCase):
    def test_empty_name(self):
        with self.assertRaises(CookieError):
            serialize_cookie("", "value")

    def test_non_string_name(self):
        with self.assertRaises(CookieError):
            serialize_cookie(123, "value")

    def test_invalid_name_chars(self):
        for name in ("a b", "a;b", "a=b", "a\rb", "a\nb", "a\x00b", "a(b)"):
            with self.subTest(name=name), self.assertRaises(CookieError):
                serialize_cookie(name, "value")

    def test_unicode_name(self):
        with self.assertRaises(CookieError):
            serialize_cookie("caf\u00e9", "value")

    def test_invalid_value(self):
        for value in ("a b", "a;b", "a,b", 'a"b', "a\\b", "a\r\nb", "a\x00b"):
            with self.subTest(value=value), self.assertRaises(CookieError):
                serialize_cookie("a", value)

    def test_non_string_value(self):
        with self.assertRaises(CookieError):
            serialize_cookie("a", 5)

    def test_empty_value_allowed(self):
        self.assertTrue(serialize_cookie("a", "").startswith("a=;"))

    def test_invalid_domain(self):
        for domain in ("", "localhost", "a", "-a.com", "a-.com", "a..com", "a.com."):
            with self.subTest(domain=domain), self.assertRaises(CookieError):
                serialize_cookie("a", "b", domain=domain)

    def test_domain_crlf(self):
        with self.assertRaises(CookieError):
            serialize_cookie("a", "b", domain="example.com\r\nX: 1")

    def test_invalid_path(self):
        for path in ("", "app", "/a;b", "/a\r\nb", "/a\x00b"):
            with self.subTest(path=path), self.assertRaises(CookieError):
                serialize_cookie("a", "b", path=path)

    def test_bad_samesite(self):
        with self.assertRaises(CookieError):
            serialize_cookie("a", "b", samesite="Sometimes")

    def test_none_without_secure(self):
        with self.assertRaises(CookieError) as ctx:
            serialize_cookie("a", "b", samesite="None", secure=False)
        self.assertIn("Secure", str(ctx.exception))

    def test_bad_max_age(self):
        for age in (-1, "3600", True):
            with self.subTest(age=age), self.assertRaises(CookieError):
                serialize_cookie("a", "b", max_age=age)

    def test_bad_expires(self):
        with self.assertRaises(CookieError):
            serialize_cookie("a", "b", expires="x\r\nY: 1")


class PrefixTests(unittest.TestCase):
    def test_host_prefix_valid(self):
        cookie = serialize_cookie("__Host-session", "abc")
        self.assertIn("Secure", cookie)
        self.assertIn("Path=/", cookie)
        self.assertNotIn("Domain=", cookie)

    def test_host_prefix_requires_secure(self):
        with self.assertRaises(CookieError) as ctx:
            serialize_cookie("__Host-session", "abc", secure=False)
        self.assertIn("Secure", str(ctx.exception))

    def test_host_prefix_requires_root_path(self):
        with self.assertRaises(CookieError) as ctx:
            serialize_cookie("__Host-session", "abc", path="/app")
        self.assertIn("Path=/", str(ctx.exception))

    def test_host_prefix_rejects_domain(self):
        with self.assertRaises(CookieError) as ctx:
            serialize_cookie("__Host-session", "abc", domain="example.com")
        self.assertIn("Domain", str(ctx.exception))

    def test_host_prefix_case_insensitive_requires_secure(self):
        for name in ("__host-session", "__HOST-session", "__Host-session"):
            with self.subTest(name=name), self.assertRaises(CookieError) as ctx:
                serialize_cookie(name, "abc", secure=False)
            self.assertIn("Secure", str(ctx.exception))

    def test_host_prefix_case_insensitive_requires_root_path_and_no_domain(self):
        with self.assertRaises(CookieError):
            serialize_cookie("__host-session", "abc", path="/app")
        with self.assertRaises(CookieError):
            serialize_cookie("__HOST-session", "abc", domain="example.com")

    def test_secure_prefix_valid(self):
        cookie = serialize_cookie("__Secure-session", "abc")
        self.assertIn("Secure", cookie)

    def test_secure_prefix_requires_secure(self):
        with self.assertRaises(CookieError) as ctx:
            serialize_cookie("__Secure-session", "abc", secure=False)
        self.assertIn("Secure", str(ctx.exception))

    def test_secure_prefix_case_insensitive_requires_secure(self):
        for name in ("__secure-session", "__SECURE-session", "__Secure-session"):
            with self.subTest(name=name), self.assertRaises(CookieError) as ctx:
                serialize_cookie(name, "abc", secure=False)
            self.assertIn("Secure", str(ctx.exception))

    def test_secure_prefix_allows_domain_and_path(self):
        cookie = serialize_cookie("__Secure-session", "abc", domain="example.com", path="/app")
        self.assertIn("Domain=example.com", cookie)
        self.assertIn("Path=/app", cookie)

    def test_similar_prefix_not_enforced(self):
        cookie = serialize_cookie("__Hosting-session", "abc", secure=False, path="/app")
        self.assertNotIn("Secure", cookie)


class ParseTests(unittest.TestCase):
    def test_parse_basic(self):
        parsed = parse_cookie_header("session=abc; Path=/; Secure; HttpOnly; SameSite=Lax")
        self.assertEqual(parsed["name"], "session")
        self.assertEqual(parsed["value"], "abc")
        self.assertEqual(parsed["path"], "/")
        self.assertTrue(parsed["secure"])
        self.assertTrue(parsed["httponly"])
        self.assertEqual(parsed["samesite"], "Lax")

    def test_parse_roundtrip(self):
        cookie = serialize_cookie("a", "b", max_age=60)
        parsed = parse_cookie_header(cookie)
        self.assertEqual(parsed["value"], "b")
        self.assertEqual(parsed["max-age"], "60")

    def test_parse_bad_input(self):
        with self.assertRaises(CookieError):
            parse_cookie_header(5)


if __name__ == "__main__":
    unittest.main()
