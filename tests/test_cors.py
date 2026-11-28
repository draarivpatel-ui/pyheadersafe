import unittest

from pyheadersafe import (
    CORSPolicy,
    CORSConfigError,
    CORSResult,
    evaluate_cors,
    normalize_origin,
)


class NormalizeOriginTests(unittest.TestCase):
    def test_https_origin(self):
        self.assertEqual(normalize_origin("https://Example.COM"), "https://example.com")

    def test_default_https_port_dropped(self):
        self.assertEqual(normalize_origin("https://example.com:443"), "https://example.com")

    def test_default_http_port_dropped(self):
        self.assertEqual(normalize_origin("http://example.com:80"), "http://example.com")

    def test_non_default_port_kept(self):
        self.assertEqual(normalize_origin("https://example.com:8443"), "https://example.com:8443")

    def test_scheme_matters(self):
        self.assertNotEqual(normalize_origin("http://example.com"), normalize_origin("https://example.com"))

    def test_trailing_dot_preserved_as_distinct_origin(self):
        self.assertEqual(normalize_origin("https://example.com."), "https://example.com.")

    def test_trailing_slash_accepted(self):
        self.assertEqual(normalize_origin("https://example.com/"), "https://example.com")

    def test_null_rejected(self):
        for origin in ("null", "NULL", " Null "):
            with self.subTest(origin=origin), self.assertRaises(ValueError):
                normalize_origin(origin)

    def test_wildcard_rejected(self):
        with self.assertRaises(ValueError):
            normalize_origin("*")

    def test_path_rejected(self):
        with self.assertRaises(ValueError):
            normalize_origin("https://example.com/path")

    def test_query_rejected(self):
        with self.assertRaises(ValueError):
            normalize_origin("https://example.com?x=1")

    def test_fragment_rejected(self):
        with self.assertRaises(ValueError):
            normalize_origin("https://example.com#x")

    def test_userinfo_rejected(self):
        with self.assertRaises(ValueError):
            normalize_origin("https://user@example.com")

    def test_crlf_rejected(self):
        with self.assertRaises(ValueError):
            normalize_origin("https://example.com\r\nX: 1")

    def test_space_rejected(self):
        with self.assertRaises(ValueError):
            normalize_origin("https://example.com ")

    def test_no_scheme_rejected(self):
        with self.assertRaises(ValueError):
            normalize_origin("example.com")

    def test_bad_port_rejected(self):
        for origin in ("https://example.com:99999", "https://example.com:0", "https://example.com:abc"):
            with self.subTest(origin=origin), self.assertRaises(ValueError):
                normalize_origin(origin)

    def test_non_string_rejected(self):
        with self.assertRaises(ValueError):
            normalize_origin(None)

    def test_ipv6_origin_normalized(self):
        self.assertEqual(normalize_origin("http://[::1]:8080"), "http://[::1]:8080")
        self.assertEqual(normalize_origin("HTTP://[2001:DB8::1]:80"), "http://[2001:db8::1]")
        self.assertEqual(normalize_origin("https://[::1]:443"), "https://[::1]")

    def test_ipv4_mapped_ipv6_is_canonicalized(self):
        self.assertEqual(
            normalize_origin("http://[::ffff:127.0.0.1]"),
            "http://[::ffff:7f00:1]",
        )

    def test_unbracketed_ipv6_rejected(self):
        with self.assertRaises(ValueError):
            normalize_origin("https://::1")

    def test_ipv6_zone_identifier_rejected(self):
        with self.assertRaises(ValueError):
            normalize_origin("http://[fe80::1%25eth0]")

    def test_ipv6_lookalike_rejected(self):
        with self.assertRaises(ValueError):
            normalize_origin("http://[::1].evil.com")


class PolicyConfigTests(unittest.TestCase):
    def test_exact_origin(self):
        policy = CORSPolicy(allow_origins=["https://example.com"])
        self.assertEqual(policy.origins, frozenset({"https://example.com"}))

    def test_normalizes_config_origins(self):
        policy = CORSPolicy(allow_origins=["https://EXAMPLE.com:443"])
        self.assertEqual(policy.origins, frozenset({"https://example.com"}))

    def test_credentials_wildcard_rejected(self):
        with self.assertRaises(ValueError) as ctx:
            CORSPolicy(allow_origins=["*"], allow_credentials=True)
        self.assertIn("credentials", str(ctx.exception))

    def test_credentials_wildcard_message_clear(self):
        with self.assertRaisesRegex(ValueError, "wildcard"):
            CORSPolicy(allow_origins=["*"], allow_credentials=True)

    def test_wildcard_without_credentials_ok(self):
        policy = CORSPolicy(allow_origins=["*"])
        self.assertTrue(policy.evaluate("https://evil.example").allowed)

    def test_string_allow_origins_rejected(self):
        with self.assertRaises(CORSConfigError):
            CORSPolicy(allow_origins="https://example.com")

    def test_null_origin_in_config_rejected(self):
        with self.assertRaises(CORSConfigError):
            CORSPolicy(allow_origins=["null"])

    def test_bad_method_rejected(self):
        with self.assertRaises(CORSConfigError):
            CORSPolicy(allow_methods=["GET\r\nX: 1"])

    def test_bad_header_rejected(self):
        for header in ("X\r\nX: 1", "Content Type", "X-Evil: 1", "X;Y"):
            with self.subTest(header=header), self.assertRaises(CORSConfigError):
                CORSPolicy(allow_headers=[header])

    def test_bad_method_rejected_with_spaces_or_colons(self):
        for method in ("GET POST", "GET:POST", "GET;POST"):
            with self.subTest(method=method), self.assertRaises(CORSConfigError):
                CORSPolicy(allow_methods=[method])

    def test_bad_max_age_rejected(self):
        with self.assertRaises(CORSConfigError):
            CORSPolicy(max_age=-1)

    def test_defaults(self):
        policy = CORSPolicy()
        self.assertEqual(policy.allow_methods, ("GET", "HEAD", "POST"))
        self.assertFalse(policy.allow_credentials)


class EvaluationTests(unittest.TestCase):
    def setUp(self):
        self.policy = CORSPolicy(allow_origins=["https://example.com"])

    def test_allowed_origin(self):
        result = self.policy.evaluate("https://example.com")
        self.assertTrue(result.allowed)
        self.assertEqual(result.headers["Access-Control-Allow-Origin"], "https://example.com")

    def test_disallowed_origin(self):
        result = self.policy.evaluate("https://evil.example")
        self.assertFalse(result.allowed)
        self.assertNotIn("Access-Control-Allow-Origin", result.headers)

    def test_vary_always_present_on_allow(self):
        self.assertIn("Vary", self.policy.evaluate("https://example.com").headers)

    def test_vary_always_present_on_deny(self):
        self.assertIn("Vary", self.policy.evaluate("https://evil.example").headers)

    def test_vary_always_present_on_missing_origin(self):
        self.assertIn("Vary", self.policy.evaluate(None).headers)

    def test_missing_origin_denied(self):
        self.assertFalse(self.policy.evaluate(None).allowed)

    def test_null_origin_denied(self):
        self.assertFalse(self.policy.evaluate("null").allowed)

    def test_prefix_trick_denied(self):
        self.assertFalse(self.policy.evaluate("https://evil-example.com").allowed)

    def test_suffix_trick_denied(self):
        self.assertFalse(self.policy.evaluate("https://example.com.evil.com").allowed)

    def test_subdomain_denied(self):
        self.assertFalse(self.policy.evaluate("https://sub.example.com").allowed)

    def test_scheme_trick_denied(self):
        self.assertFalse(self.policy.evaluate("http://example.com").allowed)

    def test_port_trick_denied(self):
        self.assertFalse(self.policy.evaluate("https://example.com:8443").allowed)

    def test_default_port_match(self):
        self.assertTrue(self.policy.evaluate("https://example.com:443").allowed)

    def test_trailing_dot_origin_denied(self):
        result = self.policy.evaluate("https://example.com.")
        self.assertFalse(result.allowed)
        self.assertNotIn("Access-Control-Allow-Origin", result.headers)

    def test_case_insensitive_origin(self):
        self.assertTrue(self.policy.evaluate("HTTPS://EXAMPLE.COM").allowed)

    def test_credentials_header(self):
        policy = CORSPolicy(allow_origins=["https://example.com"], allow_credentials=True)
        result = policy.evaluate("https://example.com")
        self.assertEqual(result.headers["Access-Control-Allow-Credentials"], "true")

    def test_no_credentials_header_when_disabled(self):
        self.assertNotIn("Access-Control-Allow-Credentials", self.policy.evaluate("https://example.com").headers)

    def test_preflight_detected(self):
        result = self.policy.evaluate("https://example.com", "OPTIONS")
        self.assertTrue(result.preflight)
        self.assertIn("Access-Control-Allow-Methods", result.headers)
        self.assertIn("Access-Control-Allow-Headers", result.headers)
        self.assertIn("Access-Control-Max-Age", result.headers)

    def test_preflight_requested_headers_are_filtered_by_the_allowlist(self):
        policy = CORSPolicy(
            allow_origins=["https://example.com"],
            allow_headers=("Content-Type", "X-Custom"),
        )
        result = policy.evaluate("https://example.com", "OPTIONS", ["X-Custom", "X-Evil"])
        self.assertEqual(result.headers["Access-Control-Allow-Headers"], "X-Custom")

    def test_preflight_does_not_reflect_unconfigured_headers(self):
        result = self.policy.evaluate("https://example.com", "OPTIONS", ["X-Custom"])
        self.assertTrue(result.allowed)
        self.assertNotIn("Access-Control-Allow-Headers", result.headers)

    def test_preflight_reflects_configured_header_case_insensitively(self):
        result = self.policy.evaluate(
            "https://example.com", "OPTIONS", ["content-type", "AUTHORIZATION"]
        )
        self.assertEqual(
            result.headers["Access-Control-Allow-Headers"], "Content-Type, Authorization"
        )

    def test_preflight_accepts_a_comma_separated_string(self):
        result = self.policy.evaluate(
            "https://example.com", "OPTIONS", "Content-Type, Authorization"
        )
        self.assertEqual(
            result.headers["Access-Control-Allow-Headers"], "Content-Type, Authorization"
        )

    def test_preflight_drops_crlf_and_tab_names_without_raising(self):
        for header in ("X\r\nInjected: 1", "X\tY", "X Y"):
            with self.subTest(header=header):
                result = self.policy.evaluate("https://example.com", "OPTIONS", [header])
                self.assertTrue(result.allowed)
                self.assertNotIn("Access-Control-Allow-Headers", result.headers)

    def test_preflight_empty_requested_headers_omits_allow_headers(self):
        result = self.policy.evaluate("https://example.com", "OPTIONS", [])
        self.assertTrue(result.allowed)
        self.assertNotIn("Access-Control-Allow-Headers", result.headers)

    def test_preflight_without_requested_headers_uses_the_allowlist(self):
        result = self.policy.evaluate("https://example.com", "OPTIONS")
        self.assertEqual(
            result.headers["Access-Control-Allow-Headers"], "Content-Type, Authorization"
        )

    def test_ipv6_policy_matches_canonical_origin(self):
        policy = CORSPolicy(allow_origins=["http://[::1]:8080"])
        self.assertTrue(policy.evaluate("HTTP://[0:0:0:0:0:0:0:1]:8080").allowed)
        self.assertFalse(policy.evaluate("http://[::1]:8081").allowed)

    def test_preflight_denied_has_no_allow_headers(self):
        result = self.policy.evaluate("https://evil.example", "OPTIONS")
        self.assertFalse(result.allowed)
        self.assertNotIn("Access-Control-Allow-Headers", result.headers)

    def test_expose_headers_only_on_simple(self):
        policy = CORSPolicy(allow_origins=["https://example.com"], expose_headers=["X-Count"])
        self.assertIn("Access-Control-Expose-Headers", policy.evaluate("https://example.com").headers)
        self.assertNotIn(
            "Access-Control-Expose-Headers",
            policy.evaluate("https://example.com", "OPTIONS").headers,
        )

    def test_vary_includes_request_headers_on_exact_match(self):
        result = self.policy.evaluate("https://example.com")
        self.assertIn("Access-Control-Request-Headers", result.headers["Vary"])

    def test_evaluate_cors_helper(self):
        result = evaluate_cors(self.policy, "https://example.com")
        self.assertTrue(result.allowed)

    def test_evaluate_cors_wrong_type(self):
        with self.assertRaises(TypeError):
            evaluate_cors("not a policy", "https://example.com")

    def test_result_repr(self):
        self.assertIn("CORSResult", repr(self.policy.evaluate("https://example.com")))

    def test_crlf_in_origin_denied(self):
        self.assertFalse(self.policy.evaluate("https://example.com\r\nX: 1").allowed)

    def test_wildcard_result_origin_echoed(self):
        result = CORSPolicy(allow_origins=["*"]).evaluate("https://anything.example")
        self.assertEqual(result.headers["Access-Control-Allow-Origin"], "https://anything.example")


if __name__ == "__main__":
    unittest.main()
