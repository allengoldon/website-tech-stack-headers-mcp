"""Unit tests for DNS-pinned SSRF protection and bounded public HTTP/HTTPS fetcher."""

from __future__ import annotations

import gzip
import io
import sys
import unittest
from pathlib import Path
from typing import Dict, List, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.fetcher import (
    SSRFBlockedError,
    SafePublicFetcher,
    ValidatedTarget,
    _read_bounded_body,
    is_public_ip,
    validate_public_url,
)


def _public_dns(hostname: str, port: int) -> List[str]:
    return ["93.184.216.34"]


class TestFetcherSSRF(unittest.TestCase):
    def test_blocks_non_public_ips_and_internal_hosts(self) -> None:
        blocked_urls = [
            "http://127.0.0.1/",
            "https://localhost/admin",
            "http://169.254.169.254/latest/meta-data/",
            "https://metadata.google.internal/computeMetadata/v1/",
            "http://10.0.0.1/",
            "http://172.16.5.4/",
            "http://192.168.1.1/",
            "http://100.64.0.1/",
            "http://[::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[fd00:ec2::254]/",
            "https://2130706433/",
            "https://0x7f000001/",
            "https://0177.0.0.1/",
            "https://user:pass@example.com/",
            "file:///etc/passwd",
            "ftp://example.com/",
            "https://intranet/",
            "https://example.com:22/",
        ]
        for url in blocked_urls:
            with self.subTest(url=url):
                with self.assertRaises(SSRFBlockedError):
                    validate_public_url(url, dns_resolver=_public_dns)

    def test_blocks_dns_resolving_to_private_ip(self) -> None:
        def _evil_dns(host: str, port: int) -> List[str]:
            return ["169.254.169.254"]

        with self.assertRaises(SSRFBlockedError):
            validate_public_url("https://rebind.example.com/", dns_resolver=_evil_dns)

    def test_allows_public_http_and_https(self) -> None:
        t1 = validate_public_url("https://example.com/path?a=1", dns_resolver=_public_dns)
        self.assertEqual(t1.scheme, "https")
        self.assertEqual(t1.port, 443)
        self.assertEqual(t1.resolved_ips, ("93.184.216.34",))

        t2 = validate_public_url("http://example.com/", dns_resolver=_public_dns)
        self.assertEqual(t2.scheme, "http")
        self.assertEqual(t2.port, 80)

    def test_blocks_redirect_to_internal_ip(self) -> None:
        def _redirect_transport(
            target: ValidatedTarget, max_bytes: int, timeout: float, ua: str
        ) -> Tuple[int, Dict[str, str], List[str], bytes, bool]:
            return (
                302,
                {"location": "http://169.254.169.254/latest/meta-data/"},
                [],
                b"",
                False,
            )

        fetcher = SafePublicFetcher(dns_resolver=_public_dns, transport=_redirect_transport)
        with self.assertRaises(SSRFBlockedError):
            fetcher.fetch("https://example.com/")

    def test_is_public_ip_checks(self) -> None:
        self.assertTrue(is_public_ip("93.184.216.34"))
        self.assertTrue(is_public_ip("2606:4700:4700::1111"))
        self.assertFalse(is_public_ip("127.0.0.1"))
        self.assertFalse(is_public_ip("169.254.169.254"))
        self.assertFalse(is_public_ip("100.64.1.1"))

    def test_bounded_gzip_decompression(self) -> None:
        payload = b"A" * 5000
        gz = gzip.compress(payload)

        class _FakeResp:
            def __init__(self, data: bytes) -> None:
                self._buf = io.BytesIO(data)

            def read(self, n: int = -1) -> bytes:
                return self._buf.read(n)

        data, truncated = _read_bounded_body(_FakeResp(gz), max_bytes=1024, content_encoding="gzip")
        self.assertEqual(len(data), 1024)
        self.assertTrue(truncated)


if __name__ == "__main__":
    unittest.main()
