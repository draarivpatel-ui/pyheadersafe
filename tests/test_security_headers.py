import unittest

from pyheadersafe import (
    PRESETS,
    SecurityHeaderConfigError,
    build_security_headers,
)
from pyheadersafe.security_headers import KNOWN_HEADERS


class PresetTests(unittest.TestCase):
    def test_all_presets_present(self):
        self.assertEqual(set(PRESETS), {"strict", "api", "relaxed"})

    def test_required_headers_in_strict(self):
        headers = build_security_headers("strict")
        for name in (
            "Content-Security-Policy",
            "Strict-Transport-Security",
            "X-Content-Type-Options",
            "Referrer-Policy",
            "Permissions-Policy",
            "Cross-Origin-Opener-Policy",
            "Cross-Origin-Resource-Policy",
            "Cross-Origin-Embedder-Policy",
            "X-Frame-Options",
            "X-DNS-Prefetch-Control",
            "Origin-Agent-Cluster",
        ):
            with self.subTest(name=name):
                self.assertIn(name, headers)

    def test_default_is_strict(self):
        self.assertEqual(build_security_headers(), build_security_headers("strict"))

    def test_nosniff_value(self):
        self.assertEqual(build_security_headers()["X-Content-Type-Options"], "nosniff")

    def test_hsts_strict(self):
        self.assertIn("max-age=31536000", build_security_headers("strict")["Strict-Transport-Security"])

    def test_hsts_relaxed(self):
        self.assertIn("max-age=86400", build_security_headers("relaxed")["Strict-Transport-Security"])

    def test_api_csp_denies_all(self):
        self.assertIn("'none'", build_security_headers("api")["Content-Security-Policy"])

    def test_frame_deny(self):
        self.assertEqual(build_security_headers("strict")["X-Frame-Options"], "DENY")

    def test_referrer_no_referrer(self):
        self.assertEqual(build_security_headers("strict")["Referrer-Policy"], "no-referrer")

    def test_dns_prefetch_off(self):
        self.assertEqual(build_security_headers()["X-DNS-Prefetch-Control"], "off")

    def test_origin_agent_cluster(self):
        self.assertEqual(build_security_headers()["Origin-Agent-Cluster"], "?1")

    def test_presets_are_independent(self):
        build_security_headers("strict")["X-Frame-Options"] = "MUTATED"
        self.assertEqual(build_security_headers("strict")["X-Frame-Options"], "DENY")

    def test_all_preset_values_valid(self):
        for preset in PRESETS:
            for name, value in build_security_headers(preset).items():
                with self.subTest(preset=preset, name=name):
                    self.assertNotIn("\r", value)
                    self.assertNotIn("\n", value)

    def test_known_headers_covers_presets(self):
        for preset in PRESETS.values():
            self.assertTrue(set(preset).issubset(KNOWN_HEADERS))


class OverrideTests(unittest.TestCase):
    def test_override_value(self):
        headers = build_security_headers(overrides={"Content-Security-Policy": "default-src 'none'"})
        self.assertEqual(headers["Content-Security-Policy"], "default-src 'none'")

    def test_disable_header(self):
        headers = build_security_headers(disable={"X-Frame-Options"})
        self.assertNotIn("X-Frame-Options", headers)

    def test_disable_multiple(self):
        headers = build_security_headers(disable=["X-Frame-Options", "Referrer-Policy"])
        self.assertNotIn("X-Frame-Options", headers)
        self.assertNotIn("Referrer-Policy", headers)

    def test_override_unknown_key(self):
        with self.assertRaises(SecurityHeaderConfigError):
            build_security_headers(overrides={"X-Typo": "value"})

    def test_disable_unknown_key(self):
        with self.assertRaises(SecurityHeaderConfigError):
            build_security_headers(disable=["X-Typo"])

    def test_unknown_preset(self):
        with self.assertRaises(SecurityHeaderConfigError):
            build_security_headers("ultra")

    def test_override_crlf_rejected(self):
        with self.assertRaises(SecurityHeaderConfigError):
            build_security_headers(overrides={"Referrer-Policy": "no-referrer\r\nX-Evil: 1"})

    def test_override_nul_rejected(self):
        with self.assertRaises(ValueError):
            build_security_headers(overrides={"Referrer-Policy": "no-referrer\x00"})

    def test_disable_string_rejected(self):
        with self.assertRaises(SecurityHeaderConfigError):
            build_security_headers(disable="X-Frame-Options")

    def test_override_non_mapping_rejected(self):
        with self.assertRaises(SecurityHeaderConfigError):
            build_security_headers(overrides=[("Referrer-Policy", "x")])

    def test_disable_then_override(self):
        headers = build_security_headers(
            disable={"X-Frame-Options"}, overrides={"Referrer-Policy": "same-origin"}
        )
        self.assertNotIn("X-Frame-Options", headers)
        self.assertEqual(headers["Referrer-Policy"], "same-origin")


if __name__ == "__main__":
    unittest.main()
