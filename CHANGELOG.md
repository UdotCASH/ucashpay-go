# Changelog

All notable changes to **ucashpay-go** are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-07-24

First release. A zero-dependency Go client for U.CASH Pay. Non-custodial: your
keys, your funds.

- `New(cloudToken, baseURL)` returns a client bound to a store's publishable
  Cloud Token; the base URL is normalized (trailing slashes trimmed, an
  `/admin|ajax|api.php` entry-point suffix stripped).
- `(*Client).CreateCheckout` creates a hosted crypto + card checkout, idempotent
  per `externalReference`.
- `(*Client).VerifyWebhook` verifies an `X-Webhook-Signature` (`t=..,v1=..`)
  settlement webhook: HMAC-SHA256 over `t.rawBody`, a 300-second replay window,
  and a constant-time comparison.

[0.1.0]: https://github.com/UdotCASH/ucashpay-go/releases/tag/v0.1.0
