---
name: SD-JWT JOSE dependency compatibility
description: Dependency choice for signing compact SD-JWTs without dropping Python 3.10 support.
---

Use `joserfc` for JOSE/JWS signing and verification, and keep its allowed version range compatible with the SDK's Python minimum.

**Why:** The SDK supports Python 3.10, but `joserfc` 1.8 requires Python 3.11; the 1.7 line supports Python 3.10. A broad lower bound allows newer supported releases without breaking the package's declared interpreter range.

**How to apply:** Before tightening the dependency floor, check the package's `Requires-Python` metadata against `gauth-core`'s `requires-python`. Keep SD-JWT disclosure handling explicit and test signatures, issuer trust, expiry, and disclosure digests.
