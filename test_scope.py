import os
import unittest
from unittest.mock import patch

from scope import ALLOWLIST_ENV, assert_authorized_target


class AuthorizationScopeTests(unittest.TestCase):
    def test_domain_scope_includes_subdomains_but_not_lookalikes(self):
        with patch.dict(os.environ, {ALLOWLIST_ENV: "example.com"}):
            self.assertEqual(assert_authorized_target("https://api.example.com/path"), "api.example.com")
            with self.assertRaises(PermissionError):
                assert_authorized_target("notexample.com")

    def test_ip_scope_requires_exact_match(self):
        with patch.dict(os.environ, {ALLOWLIST_ENV: "192.0.2.10"}):
            self.assertEqual(assert_authorized_target("192.0.2.10"), "192.0.2.10")
            with self.assertRaises(PermissionError):
                assert_authorized_target("192.0.2.11")

    def test_accepts_exact_ipv6_targets(self):
        with patch.dict(os.environ, {ALLOWLIST_ENV: "2001:db8::1"}):
            self.assertEqual(assert_authorized_target("2001:db8::1"), "2001:db8::1")

    def test_scanning_is_disabled_without_scope(self):
        with patch.dict(os.environ, {ALLOWLIST_ENV: ""}):
            with self.assertRaisesRegex(PermissionError, ALLOWLIST_ENV):
                assert_authorized_target("example.com")

    def test_rejects_non_http_schemes_and_url_credentials(self):
        with patch.dict(os.environ, {ALLOWLIST_ENV: "example.com"}):
            with self.assertRaises(ValueError):
                assert_authorized_target("ftp://example.com")
            with self.assertRaises(ValueError):
                assert_authorized_target("https://user@example.com")


if __name__ == "__main__":
    unittest.main()
