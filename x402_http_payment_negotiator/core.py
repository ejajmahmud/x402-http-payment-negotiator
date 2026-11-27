"""Core HTTP 402 invoice parser, spend capper, nonce guard, and X-PAYMENT builder."""
import base64
import hashlib
import hmac
import json
import secrets
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Deque, Dict, List, Optional, Tuple


class X402Error(ValueError):
    """Raised when x402 invoice parsing, policy enforcement, or verification fails."""


@dataclass
class X402PaymentOffer:
    scheme: str
    network: str
    max_amount_required: int
    resource: str
    pay_to: str
    asset: str
    max_timeout_seconds: int = 60


@dataclass
class X402SpendPolicy:
    allowed_networks: List[str] = field(default_factory=lambda: ["base"])
    allowed_assets: List[str] = field(default_factory=lambda: ["USDC"])
    max_per_call: int = 100000
    daily_cap: int = 1000000
    recipient_allowlist: Optional[List[str]] = None


def parse_402_response(
    status_code: int,
    headers: Optional[Dict[str, str]] = None,
    body_json: Optional[Dict] = None,
) -> List[X402PaymentOffer]:
    """Parses x402 payment offers from a 402 JSON body or X-PAYMENT-REQUIRED header."""
    if status_code != 402:
        raise X402Error(f"Expected HTTP 402 status code, got {status_code}")

    payload = body_json
    if payload is None and headers:
        lowered = {k.lower(): v for k, v in headers.items()}
        raw_hdr = lowered.get("x-payment-required")
        if raw_hdr:
            try:
                payload = json.loads(base64.b64decode(raw_hdr.encode("ascii")).decode("utf-8"))
            except Exception as exc:
                raise X402Error("Invalid base64 JSON in X-PAYMENT-REQUIRED header") from exc

    if not isinstance(payload, dict) or not isinstance(payload.get("accepts"), list) or not payload["accepts"]:
        raise X402Error("402 response missing non-empty 'accepts' offers list")

    offers: List[X402PaymentOffer] = []
    for item in payload["accepts"]:
        try:
            amt = int(item["maxAmountRequired"])
            if amt <= 0:
                raise ValueError("Amount must be positive")
            offers.append(
                X402PaymentOffer(
                    scheme=str(item["scheme"]),
                    network=str(item["network"]).lower(),
                    max_amount_required=amt,
                    resource=str(item["resource"]),
                    pay_to=str(item["payTo"]),
                    asset=str(item["asset"]).upper(),
                    max_timeout_seconds=int(item.get("maxTimeoutSeconds", 60)),
                )
            )
        except (KeyError, ValueError, TypeError) as exc:
            raise X402Error(f"Malformed x402 offer entry: {exc}") from exc
    return offers


class NonceReplayGuard:
    """Prevents reuse of x402 payment nonces within a bounded TTL window."""

    def __init__(self, ttl_seconds: float = 600.0):
        self.ttl_seconds = ttl_seconds
        self._seen: Dict[str, float] = {}

    def prune(self, now: Optional[float] = None) -> None:
        current = time.time() if now is None else now
        expired = [n for n, exp in self._seen.items() if current > exp]
        for n in expired:
            del self._seen[n]

    def consume(self, nonce: str, now: Optional[float] = None) -> None:
        current = time.time() if now is None else now
        self.prune(current)
        if nonce in self._seen:
            raise X402Error(f"Replay detected for nonce {nonce}")
        self._seen[nonce] = current + self.ttl_seconds


def decode_x_payment_header(header_value: str) -> Dict:
    """Decodes a base64-encoded X-PAYMENT header back into a structured dict."""
    try:
        raw = base64.b64decode(header_value.encode("ascii")).decode("utf-8")
        data = json.loads(raw)
        if not isinstance(data, dict) or "payload" not in data:
            raise ValueError("missing payload")
        return data
    except Exception as exc:
        raise X402Error("Invalid X-PAYMENT header encoding") from exc


class X402Negotiator:
    """Selects valid 402 offers, enforces spend limits, and constructs signed X-PAYMENT headers."""

    def __init__(self, payer_address: str, signing_key: bytes, policy: X402SpendPolicy):
        self.payer_address = payer_address
        self._signing_key = signing_key
        self.policy = policy
        self._spend_window: Deque[Tuple[float, int]] = deque()
        self._nonce_guard = NonceReplayGuard()

    def daily_spent(self, now: Optional[float] = None) -> int:
        current = time.time() if now is None else now
        while self._spend_window and current - self._spend_window[0][0] >= 86400.0:
            self._spend_window.popleft()
        return sum(amt for _, amt in self._spend_window)

    def select_offer(self, offers: List[X402PaymentOffer], now: Optional[float] = None) -> X402PaymentOffer:
        allowed_nets = {n.lower() for n in self.policy.allowed_networks}
        allowed_assets = {a.upper() for a in self.policy.allowed_assets}
        spent_24h = self.daily_spent(now)
        eligible: List[X402PaymentOffer] = []

        for offer in offers:
            if offer.network not in allowed_nets or offer.asset not in allowed_assets:
                continue
            if self.policy.recipient_allowlist is not None and offer.pay_to not in self.policy.recipient_allowlist:
                continue
            if offer.max_amount_required > self.policy.max_per_call:
                continue
            if spent_24h + offer.max_amount_required > self.policy.daily_cap:
                continue
            eligible.append(offer)

        if not eligible:
            raise X402Error("No x402 payment offer satisfies spend policy and allowlists")
        return min(eligible, key=lambda o: o.max_amount_required)

    def build_x_payment_header(
        self,
        offer: X402PaymentOffer,
        nonce: Optional[str] = None,
        now: Optional[float] = None,
    ) -> str:
        current = time.time() if now is None else now
        spent_24h = self.daily_spent(current)
        if offer.max_amount_required > self.policy.max_per_call:
            raise X402Error("Offer exceeds max_per_call policy")
        if spent_24h + offer.max_amount_required > self.policy.daily_cap:
            raise X402Error("Offer exceeds 24h daily_cap policy")

        chosen_nonce = nonce or ("0x" + secrets.token_hex(16))
        self._nonce_guard.consume(chosen_nonce, current)

        auth = {
            "from": self.payer_address,
            "to": offer.pay_to,
            "value": str(offer.max_amount_required),
            "asset": offer.asset,
            "validAfter": int(current) - 5,
            "validBefore": int(current) + offer.max_timeout_seconds,
            "nonce": chosen_nonce,
            "resource": offer.resource,
        }
        canonical = json.dumps(auth, sort_keys=True, separators=(",", ":")).encode("utf-8")
        signature = hmac.new(self._signing_key, canonical, hashlib.sha256).hexdigest()

        envelope = {
            "x402Version": 1,
            "scheme": offer.scheme,
            "network": offer.network,
            "payload": {"authorization": auth, "signature": signature},
        }
        self._spend_window.append((current, offer.max_amount_required))
        return base64.b64encode(json.dumps(envelope, separators=(",", ":")).encode("utf-8")).decode("ascii")

    def verify_x_payment_header(self, header_value: str, expected_resource: str, now: Optional[float] = None) -> Dict:
        current = time.time() if now is None else now
        envelope = decode_x_payment_header(header_value)
        payload = envelope["payload"]
        auth = payload["authorization"]
        sig = payload["signature"]
        if auth.get("resource") != expected_resource:
            raise X402Error("X-PAYMENT resource mismatch")
        if int(current) < int(auth["validAfter"]) or int(current) > int(auth["validBefore"]):
            raise X402Error("X-PAYMENT authorization outside validity window")
        canonical = json.dumps(auth, sort_keys=True, separators=(",", ":")).encode("utf-8")
        expected_sig = hmac.new(self._signing_key, canonical, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected_sig, sig):
            raise X402Error("X-PAYMENT signature verification failed")
        return envelope
