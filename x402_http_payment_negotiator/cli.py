"""CLI for x402 HTTP Payment Negotiator."""
import argparse
import json
from .core import X402Negotiator, X402SpendPolicy, decode_x_payment_header, parse_402_response


def main():
    parser = argparse.ArgumentParser(description="x402 HTTP Payment Negotiator CLI")
    parser.add_argument("--amount", type=int, default=15000, help="Invoice amount in atomic units")
    args = parser.parse_args()

    invoice = {
        "x402Version": 1,
        "accepts": [{
            "scheme": "exact",
            "network": "base",
            "maxAmountRequired": str(args.amount),
            "resource": "https://api.example.com/data",
            "payTo": "0xMerchant",
            "asset": "USDC",
        }],
    }
    negotiator = X402Negotiator("0xAgent", b"demo-key", X402SpendPolicy())
    offer = negotiator.select_offer(parse_402_response(402, body_json=invoice))
    hdr = negotiator.build_x_payment_header(offer)
    print(json.dumps({"x_payment_b64": hdr, "decoded": decode_x_payment_header(hdr)}, indent=2))


if __name__ == "__main__":
    main()
