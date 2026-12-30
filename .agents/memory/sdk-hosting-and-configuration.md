---
name: SDK hosting and configuration
description: The deployment boundary and company setup model for the GAuth Python SDK.
---

Treat GAuth Core as a Python SDK that each adopting company installs inside its own application. It is not a centrally hosted GAuth service with a company setup screen. The company wires identity, mandate storage, issuer/status-list services, and audit storage into its application before serving requests.

The SDK integrator is the developer or team installing the SDK and connecting it to the company's application. The company's responsible owners decide or approve policies, identities, keys, and services; the integrator enters those approved choices into application configuration.

**Why:** The product owner repeatedly clarified that companies install the SDK and configure their own integrations; setup behavior should not be described as a hosted GAuth UI.

**How to apply:** Distinguish company decisions from setup work: responsible owners approve policy and service choices, and the SDK integrator wires approved values into the host application. Prefer explicit configuration and fail-closed SDK contracts. Do not add an onboarding UI unless the product owner requests a separate hosted product.
