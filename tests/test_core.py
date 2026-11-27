"""Tests for x402 HTTP Payment Negotiator."""
import base64
import json
import unittest
from x402_http_payment_negotiator.core import (
    NonceReplayGuard,
    X402Error,
    X402Negotiator,
    X402SpendPolicy,
    parse_402_response,
)


class TestX402Negotiator(unittest.TestCase):
    def _invoice(self, amount="25000", network="base"):
        return {
            "x402Version": 1,
            "accepts": [{
                "scheme": "exact",
                "network": network,
                "maxAmountRequired": amount,
                "resource": "https://api.example.com/v1/search",
                "payTo": "0xPayee",
                "asset": "USDC",
                "maxTimeoutSeconds": 60,
            }],
        }

    def test_parse_body_and_header_fallback(self):
        inv = self._invoice()
        offers = parse_402_response(402, body_json=inv)
        self.assertEqual(offers[0].max_amount_required, 25000)
        b64 = base64.b64encode(json.dumps(inv).encode("utf-8")).decode("ascii")
        offers_hdr = parse_402_response(402, headers={"X-PAYMENT-REQUIRED": b64})
        self.assertEqual(offers_hdr[0].network, "base")
        with self.assertRaises(X402Error):
            parse_402_response(200, body_json=inv)

    def test_negotiate_and_verify_header(self):
        neg = X402Negotiator("0xAgent", b"secret-k", X402SpendPolicy(max_per_call=50000, daily_cap=100000))
        offer = neg.select_offer(parse_402_response(402, body_json=self._invoice("20000")), now=1000.0)
        hdr = neg.build_x_payment_header(offer, nonce="0xabc1", now=1000.0)
        verified = neg.verify_x_payment_header(hdr, "https://api.example.com/v1/search", now=1010.0)
        self.assertEqual(verified["payload"]["authorization"]["value"], "20000")

    def test_daily_cap_and_per_call_cap_enforcement(self):
        neg = X402Negotiator("0xAgent", b"secret-k", X402SpendPolicy(max_per_call=30000, daily_cap=50000))
        offer = parse_402_response(402, body_json=self._invoice("28000"))[0]
        neg.build_x_payment_header(offer, nonce="n1", now=1000.0)
        with self.assertRaises(X402Error):
            neg.select_offer([offer], now=1005.0)
        # Next day window clears daily spend
        selected_next_day = neg.select_offer([offer], now=1000.0 + 86401.0)
        self.assertEqual(selected_next_day.max_amount_required, 28000)

    def test_nonce_replay_guard_and_tamper_detection(self):
        guard = NonceReplayGuard(ttl_seconds=30.0)
        guard.consume("n-1", now=100.0)
        with self.assertRaises(X402Error):
            guard.consume("n-1", now=110.0)
        guard.consume("n-1", now=135.0)

        neg = X402Negotiator("0xAgent", b"secret-k", X402SpendPolicy())
        offer = parse_402_response(402, body_json=self._invoice("1000"))[0]
        hdr = neg.build_x_payment_header(offer, nonce="n-2", now=100.0)
        with self.assertRaises(X402Error):
            neg.verify_x_payment_header(hdr, "https://api.example.com/other", now=105.0)
