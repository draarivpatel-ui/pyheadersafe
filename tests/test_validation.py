import unittest

from pyheadersafe import (
    HeaderValidationError,
    is_valid_header_name,
    is_valid_header_value,
    validate_header,
    validate_header_name,
    validate_header_value,
)
from pyheadersafe.validation import MAX_HEADER_NAME_LENGTH, MAX_HEADER_VALUE_LENGTH


class HeaderNameTests(unittest.TestCase):
    def test_simple_name(self):
        self.assertEqual(validate_header_name("X-Test"), "X-Test")

    def test_token_symbols(self):
        self.assertTrue(is_valid_header_name("!#$%&'*+.^_`|~0-9A-Za-z-"))

    def test_empty_name(self):
        self.assertFalse(is_valid_header_name(""))
        with self.assertRaises(HeaderValidationError):
            validate_header_name("")

    def test_non_string_name(self):
        self.assertFalse(is_valid_header_name(123))
        with self.assertRaises(HeaderValidationError):
            validate_header_name(None)

    def test_crlf_name(self):
        for name in ("X\rInjected", "X\nInjected", "X\r\nInjected"):
            with self.subTest(name=name), self.assertRaises(HeaderValidationError):
                validate_header_name(name)

    def test_nul_name(self):
        with self.assertRaises(HeaderValidationError):
            validate_header_name("X\x00Evil")

    def test_space_in_name(self):
        for name in ("X Test", "X\tTest", "X(Test)", "X@Test"):
            with self.subTest(name=name):
                self.assertFalse(is_valid_header_name(name))

    def test_colon_in_name(self):
        self.assertFalse(is_valid_header_name("X:Test"))

    def test_unicode_name(self):
        self.assertFalse(is_valid_header_name("X-\u00e9"))

    def test_too_long_name(self):
        self.assertFalse(is_valid_header_name("A" * (MAX_HEADER_NAME_LENGTH + 1)))
        with self.assertRaises(HeaderValidationError):
            validate_header_name("A" * (MAX_HEADER_NAME_LENGTH + 1))

    def test_max_length_name_allowed(self):
        self.assertTrue(is_valid_header_name("A" * MAX_HEADER_NAME_LENGTH))


class HeaderValueTests(unittest.TestCase):
    def test_simple_value(self):
        self.assertEqual(validate_header_value("nosniff"), "nosniff")

    def test_crlf_injection(self):
        for value in ("ok\r\nX-Evil: 1", "ok\nX-Evil: 1", "ok\rX-Evil: 1"):
            with self.subTest(value=value), self.assertRaises(HeaderValidationError):
                validate_header_value(value)

    def test_nul_injection(self):
        with self.assertRaises(HeaderValidationError):
            validate_header_value("ok\x00evil")

    def test_control_characters(self):
        for code in list(range(0x00, 0x09)) + [0x0B, 0x0C] + list(range(0x0E, 0x20)) + [0x7F]:
            with self.subTest(code=code), self.assertRaises(HeaderValidationError):
                validate_header_value("ok" + chr(code))

    def test_c1_controls(self):
        for code in (0x80, 0x85, 0x9F):
            with self.subTest(code=code), self.assertRaises(HeaderValidationError):
                validate_header_value("ok" + chr(code))

    def test_horizontal_tab_allowed(self):
        self.assertEqual(validate_header_value("a\tb"), "a\tb")

    def test_printable_latin1_allowed(self):
        self.assertEqual(validate_header_value("caf\u00e9"), "caf\u00e9")

    def test_non_latin1_rejected(self):
        with self.assertRaises(HeaderValidationError):
            validate_header_value("caf\u6f22")

    def test_non_string_value(self):
        self.assertFalse(is_valid_header_value(42))
        with self.assertRaises(HeaderValidationError):
            validate_header_value(["a"])

    def test_too_long_value(self):
        with self.assertRaises(HeaderValidationError):
            validate_header_value("a" * (MAX_HEADER_VALUE_LENGTH + 1))

    def test_pair_validation(self):
        self.assertEqual(validate_header("X-Test", "value"), ("X-Test", "value"))

    def test_pair_rejects_bad_name(self):
        with self.assertRaises(HeaderValidationError):
            validate_header("Bad Name", "value")

    def test_pair_rejects_bad_value(self):
        with self.assertRaises(HeaderValidationError):
            validate_header("X-Test", "bad\r\nvalue")


if __name__ == "__main__":
    unittest.main()
