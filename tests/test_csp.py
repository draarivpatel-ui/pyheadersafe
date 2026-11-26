import base64
import re
import unittest

from pyheadersafe import CSPBuilder, CSPValidationError, generate_nonce
from pyheadersafe.csp import NONCE_BYTES


class NonceTests(unittest.TestCase):
    def test_nonce_default_length(self):
        nonce = generate_nonce()
        self.assertEqual(len(base64.b64decode(nonce)), NONCE_BYTES)

    def test_nonce_is_base64(self):
        nonce = generate_nonce()
        self.assertTrue(re.match(r"^[A-Za-z0-9+/]+=*$", nonce))

    def test_nonce_unique(self):
        self.assertNotEqual(generate_nonce(), generate_nonce())

    def test_nonce_custom_size(self):
        self.assertEqual(len(base64.b64decode(generate_nonce(32))), 32)

    def test_nonce_too_small(self):
        with self.assertRaises(ValueError):
            generate_nonce(4)

    def test_nonce_non_integer(self):
        with self.assertRaises(ValueError):
            generate_nonce("16")

    def test_nonce_negative(self):
        with self.assertRaises(ValueError):
            generate_nonce(-1)


class CSPBuilderTests(unittest.TestCase):
    def test_empty_build(self):
        self.assertEqual(CSPBuilder().build(), "")

    def test_single_directive(self):
        self.assertEqual(CSPBuilder().set("default-src", "'self'").build(), "default-src 'self'")

    def test_multiple_sources(self):
        policy = CSPBuilder().set("script-src", "'self'", "https://cdn.example.com").build()
        self.assertEqual(policy, "script-src 'self' https://cdn.example.com")

    def test_add_appends(self):
        policy = CSPBuilder().add("img-src", "'self'").add("img-src", "data:").build()
        self.assertEqual(policy, "img-src 'self' data:")

    def test_set_replaces(self):
        builder = CSPBuilder().add("img-src", "a.example").set("img-src", "b.example")
        self.assertEqual(builder.build(), "img-src b.example")

    def test_remove(self):
        builder = CSPBuilder().set("default-src", "'self'").set("img-src", "data:")
        self.assertEqual(builder.remove("img-src").build(), "default-src 'self'")

    def test_remove_missing_is_noop(self):
        self.assertEqual(CSPBuilder().remove("img-src").build(), "")

    def test_directives_sorted(self):
        policy = CSPBuilder().set("img-src", "data:").set("default-src", "'self'").build()
        self.assertEqual(policy, "default-src 'self'; img-src data:")

    def test_no_value_directive(self):
        self.assertEqual(CSPBuilder().set("upgrade-insecure-requests").build(), "upgrade-insecure-requests")

    def test_strict_factory(self):
        policy = CSPBuilder.strict().build()
        self.assertIn("default-src 'self'", policy)
        self.assertIn("object-src 'none'", policy)
        self.assertIn("frame-ancestors 'none'", policy)

    def test_copy_is_independent(self):
        original = CSPBuilder().set("img-src", "a.example")
        clone = original.copy().set("img-src", "b.example")
        self.assertIn("a.example", original.build())
        self.assertIn("b.example", clone.build())

    def test_build_header_valid(self):
        self.assertNotIn("\n", CSPBuilder().set("default-src", "'self'").build_header())


class CSPInjectionTests(unittest.TestCase):
    def test_semicolon_in_source(self):
        with self.assertRaises(CSPValidationError):
            CSPBuilder().add("script-src", "a; report-uri https://evil")

    def test_crlf_in_source(self):
        for token in ("a\r\nX: 1", "a\nX: 1", "a\rX: 1"):
            with self.subTest(token=token), self.assertRaises(CSPValidationError):
                CSPBuilder().add("script-src", token)

    def test_nul_in_source(self):
        with self.assertRaises(CSPValidationError):
            CSPBuilder().add("script-src", "a\x00b")

    def test_whitespace_in_source(self):
        for token in ("a b", "a\tb", "a\nb"):
            with self.subTest(token=token), self.assertRaises(CSPValidationError):
                CSPBuilder().add("script-src", token)

    def test_comma_in_source(self):
        with self.assertRaises(CSPValidationError):
            CSPBuilder().add("script-src", "a,b")

    def test_empty_source(self):
        with self.assertRaises(CSPValidationError):
            CSPBuilder().add("script-src", "")

    def test_non_string_source(self):
        with self.assertRaises(CSPValidationError):
            CSPBuilder().add("script-src", 7)

    def test_bad_directive_name(self):
        for name in ("SCRIPT SRC", "script;src", "", "1script", "script-src\r\nX"):
            with self.subTest(name=name), self.assertRaises(CSPValidationError):
                CSPBuilder().set(name, "'self'")

    def test_directive_uppercase_normalized(self):
        self.assertEqual(CSPBuilder().set("Default-Src", "'self'").build(), "default-src 'self'")

    def test_unsafe_inline_blocked(self):
        with self.assertRaises(CSPValidationError):
            CSPBuilder().add("script-src", "'unsafe-inline'")

    def test_unsafe_eval_blocked(self):
        with self.assertRaises(CSPValidationError):
            CSPBuilder().add("script-src", "'unsafe-eval'")

    def test_unsafe_hashes_blocked(self):
        with self.assertRaises(CSPValidationError):
            CSPBuilder().add("script-src", "'unsafe-hashes'")

    def test_unsafe_inline_opt_in(self):
        policy = CSPBuilder().allow_unsafe("script-src", "'unsafe-inline'").add(
            "script-src", "'unsafe-inline'"
        ).build()
        self.assertIn("'unsafe-inline'", policy)

    def test_unsafe_eval_opt_in(self):
        policy = CSPBuilder().allow_unsafe("script-src", "'unsafe-eval'").add(
            "script-src", "'unsafe-eval'"
        ).build()
        self.assertIn("'unsafe-eval'", policy)

    def test_unsafe_opt_in_is_scoped(self):
        builder = CSPBuilder().allow_unsafe("script-src", "'unsafe-inline'")
        with self.assertRaises(CSPValidationError):
            builder.add("style-src", "'unsafe-inline'")

    def test_unknown_unsafe_keyword(self):
        with self.assertRaises(CSPValidationError):
            CSPBuilder().allow_unsafe("script-src", "'safe-inline'")

    def test_unsafe_keywords_are_case_insensitive(self):
        for keyword in (
            "'UNSAFE-INLINE'",
            "'Unsafe-Inline'",
            "'UNSAFE-EVAL'",
            "'UnSaFe-EvAl'",
            "'UNSAFE-HASHES'",
        ):
            with self.subTest(keyword=keyword), self.assertRaises(CSPValidationError):
                CSPBuilder().add("script-src", keyword)

    def test_unsafe_opt_in_is_case_insensitive(self):
        builder = CSPBuilder().allow_unsafe("script-src", "'UNSAFE-INLINE'")
        policy = builder.add("script-src", "'unsafe-inline'").build()
        self.assertIn("'unsafe-inline'", policy)
        builder.add("script-src", "'Unsafe-Inline'")

    def test_unsafe_opt_in_does_not_leak_to_other_directives(self):
        builder = CSPBuilder().allow_unsafe("script-src", "'UNSAFE-EVAL'")
        with self.assertRaises(CSPValidationError):
            builder.add("style-src", "'unsafe-eval'")


class CSPFeatureTests(unittest.TestCase):
    def test_strict_dynamic(self):
        policy = CSPBuilder().strict_dynamic().add("script-src", "'nonce-abc'").build()
        self.assertIn("'strict-dynamic'", policy)

    def test_strict_dynamic_custom_directive(self):
        policy = CSPBuilder().strict_dynamic("script-src-elem").build()
        self.assertIn("script-src-elem 'strict-dynamic'", policy)

    def test_use_nonce(self):
        policy = CSPBuilder().use_nonce("abc123").build()
        self.assertIn("'nonce-abc123'", policy)
        self.assertIn("script-src", policy)
        self.assertIn("style-src", policy)

    def test_use_nonce_custom_directive(self):
        policy = CSPBuilder().use_nonce("abc", "script-src").build()
        self.assertEqual(policy, "script-src 'nonce-abc'")

    def test_use_nonce_invalid_target(self):
        with self.assertRaises(CSPValidationError):
            CSPBuilder().use_nonce("abc", "frame-ancestors")

    def test_use_nonce_empty(self):
        with self.assertRaises(CSPValidationError):
            CSPBuilder().use_nonce("")

    def test_use_nonce_accepts_base64_and_base64url_text(self):
        for nonce in ("abc123", "a+b/c=", "a-_b="):
            with self.subTest(nonce=nonce):
                policy = CSPBuilder().use_nonce(nonce, "script-src").build()
                self.assertEqual(policy, "script-src 'nonce-%s'" % nonce)

    def test_use_nonce_rejects_characters_outside_the_grammar(self):
        for nonce in ("a'b", 'a"b', "a b", "a;b", "a\\b", "a,b", "\u010a"):
            with self.subTest(nonce=nonce), self.assertRaises(CSPValidationError):
                CSPBuilder().use_nonce(nonce)

    def test_report_to(self):
        self.assertEqual(
            CSPBuilder().report_to("csp-endpoint").build(), "report-to csp-endpoint"
        )

    def test_report_uri(self):
        self.assertEqual(
            CSPBuilder().report_uri("https://example.com/report").build(),
            "report-uri https://example.com/report",
        )

    def test_report_uri_injection(self):
        with self.assertRaises(CSPValidationError):
            CSPBuilder().report_uri("https://a\r\nX: 1")


if __name__ == "__main__":
    unittest.main()
