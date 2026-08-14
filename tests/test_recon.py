"""Unit tests for ReconForge's pure helper functions.

These deliberately target the *non-networked* logic — header parsing, URL
building, crt.sh name extraction, config merging, and the rate limiter's math —
so the whole suite runs offline in well under a second and needs no third-party
packages. The networked code paths import httpx/dnspython lazily, which is what
keeps these imports light.

Run with:  python -m pytest    (or)    python -m unittest
"""

from __future__ import annotations

import asyncio
import time
import unittest

from recon.config import Config
from recon.endpoints import DEFAULT_WORDLIST, RateLimiter, build_url
from recon.fingerprint import extract_title, parse_headers
from recon.subdomains import parse_crtsh_names


class TestParseHeaders(unittest.TestCase):
    """parse_headers should be case-insensitive and surface tech signatures."""

    def test_server_and_powered_by(self):
        result = parse_headers({"Server": "nginx/1.25.1", "X-Powered-By": "PHP/8.2.0"})
        self.assertEqual(result["server"], "nginx/1.25.1")
        self.assertEqual(result["powered_by"], "PHP/8.2.0")
        self.assertIn("nginx/1.25.1", result["technologies"])
        self.assertIn("PHP/8.2.0", result["technologies"])

    def test_header_names_are_case_insensitive(self):
        # HTTP header names are case-insensitive; parsing must not care.
        lower = parse_headers({"server": "Apache"})
        upper = parse_headers({"SERVER": "Apache"})
        self.assertEqual(lower["server"], "Apache")
        self.assertEqual(upper["server"], "Apache")

    def test_cookie_signatures_detect_platform(self):
        result = parse_headers({"Set-Cookie": "PHPSESSID=abc123; path=/"})
        self.assertIn("PHP", result["technologies"])

    def test_wordpress_cookie(self):
        result = parse_headers({"set-cookie": "wordpress_logged_in_x=y; path=/"})
        self.assertIn("WordPress", result["technologies"])

    def test_framework_header(self):
        result = parse_headers({"X-Drupal-Cache": "HIT"})
        self.assertIn("Drupal", result["technologies"])

    def test_empty_headers(self):
        result = parse_headers({})
        self.assertIsNone(result["server"])
        self.assertIsNone(result["powered_by"])
        self.assertEqual(result["technologies"], [])

    def test_blank_header_value_ignored(self):
        # A present-but-empty Server header should not create a blank technology.
        result = parse_headers({"Server": "   "})
        self.assertEqual(result["technologies"], [])

    def test_technologies_are_sorted_and_unique(self):
        result = parse_headers(
            {"Server": "nginx", "X-Powered-By": "nginx", "X-Jenkins": "2.0"}
        )
        self.assertEqual(result["technologies"], sorted(set(result["technologies"])))


class TestExtractTitle(unittest.TestCase):
    def test_basic_title(self):
        self.assertEqual(extract_title("<html><title>Hello</title></html>"), "Hello")

    def test_multiline_title_is_collapsed(self):
        self.assertEqual(extract_title("<title>Hello\n   World</title>"), "Hello World")

    def test_no_title_returns_none(self):
        self.assertIsNone(extract_title("<html><body>no title</body></html>"))

    def test_case_insensitive_tag(self):
        self.assertEqual(extract_title("<TITLE>Caps</TITLE>"), "Caps")


class TestBuildUrl(unittest.TestCase):
    def test_bare_host_defaults_to_http(self):
        self.assertEqual(build_url("example.com", "robots.txt"), "http://example.com/robots.txt")

    def test_https_base(self):
        self.assertEqual(build_url("https://example.com", "admin"), "https://example.com/admin")

    def test_no_double_slash(self):
        self.assertEqual(build_url("https://example.com/", "/api"), "https://example.com/api")

    def test_preserves_base_path(self):
        self.assertEqual(
            build_url("https://example.com/app/", "/api/v1"),
            "https://example.com/app/api/v1",
        )

    def test_leading_and_trailing_slashes_normalized(self):
        self.assertEqual(build_url("http://h", "///x///"), "http://h/x///")

    def test_wordlist_paths_all_build(self):
        # Every path in the shipped wordlist must build a valid absolute URL.
        for path in DEFAULT_WORDLIST:
            url = build_url("https://example.com", path)
            self.assertTrue(url.startswith("https://example.com/"))


class TestParseCrtshNames(unittest.TestCase):
    def test_extracts_subdomains_in_scope(self):
        records = [
            {"name_value": "www.example.com"},
            {"name_value": "api.example.com\nstaging.example.com"},
        ]
        names = parse_crtsh_names(records, "example.com")
        self.assertIn("www.example.com", names)
        self.assertIn("api.example.com", names)
        self.assertIn("staging.example.com", names)

    def test_strips_wildcards(self):
        names = parse_crtsh_names([{"name_value": "*.example.com"}], "example.com")
        self.assertIn("example.com", names)
        self.assertNotIn("*.example.com", names)

    def test_excludes_out_of_scope_names(self):
        records = [{"name_value": "evil.com\nexample.com.attacker.net"}]
        names = parse_crtsh_names(records, "example.com")
        self.assertNotIn("evil.com", names)
        self.assertNotIn("example.com.attacker.net", names)

    def test_includes_apex(self):
        names = parse_crtsh_names([{"name_value": "example.com"}], "example.com")
        self.assertIn("example.com", names)

    def test_case_and_trailing_dot_normalized(self):
        names = parse_crtsh_names([{"name_value": "WWW.Example.COM."}], "example.com")
        self.assertIn("www.example.com", names)

    def test_malformed_records_are_skipped(self):
        # A non-dict record or missing field must not raise.
        names = parse_crtsh_names(["not-a-dict", {}, {"name_value": "a.example.com"}], "example.com")
        self.assertEqual(names, {"a.example.com"})


class TestConfig(unittest.TestCase):
    def test_defaults(self):
        cfg = Config()
        self.assertEqual(cfg.rate_limit, 5.0)
        self.assertFalse(cfg.verify_tls)

    def test_from_dict_overrides_and_ignores_unknown(self):
        cfg = Config.from_dict({"rate_limit": 2.0, "totally_unknown_key": 99})
        self.assertEqual(cfg.rate_limit, 2.0)
        self.assertFalse(hasattr(cfg, "totally_unknown_key"))

    def test_from_dict_empty(self):
        self.assertEqual(Config.from_dict(None).rate_limit, Config().rate_limit)

    def test_summary_roundtrips_keys(self):
        cfg = Config()
        summary = cfg.summary()
        self.assertIn("rate_limit", summary)
        self.assertIn("user_agent", summary)


class TestRateLimiter(unittest.TestCase):
    def test_rate_limiter_throttles(self):
        # 20 req/s means ~5 requests should take at least ~0.2s once the small
        # burst is exhausted. We assert a conservative lower bound to avoid flakes.
        async def run():
            limiter = RateLimiter(rate=20, burst=1)
            start = time.monotonic()
            for _ in range(5):
                await limiter.acquire()
            return time.monotonic() - start

        elapsed = asyncio.run(run())
        self.assertGreaterEqual(elapsed, 0.15)

    def test_zero_rate_is_floored(self):
        # A non-positive rate must not cause a division-by-zero.
        limiter = RateLimiter(rate=0)
        self.assertGreater(limiter.rate, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
