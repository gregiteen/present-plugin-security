# Security policy

## Scope and threat model

Present Security is an assessment and evidence tool, not a general-purpose isolation boundary. Its intended operator is authorized to inspect the selected local source, device or website. Untrusted source, configuration, plugin metadata, agent instructions, tool responses and peer reports must not supply authority.

| Boundary | Control | Limit |
| --- | --- | --- |
| Source text and agent configuration | Bounded, read-only, redacted heuristic scanning; no include resolution, no environment lookup, explicit incomplete coverage | No Git history, binary decompilation, dynamic data-flow analysis or guarantee of finding all secrets |
| Credential custody | Auth owns credentials; Security requests only its declared purpose-specific key; browser excludes sensitive operations | Caller authorization, key rotation, token audience and revocation require Auth and consuming host verification |
| Host and peer assessment | Explicit operator scope; independent node identity and freshness; report unavailable observations | A device setting or mesh registration does not establish complete device protection |
| Website application | Optional HTTP middleware for headers, session-bound CSRF, bot/rate controls, and route-bound proof | Requires host integration, trusted session/proxy resolution and deployment verification |
| Tool and agent supply chain | Report source and declaration findings for review | The scanner is not a runtime policy evaluator, package provenance verifier or permission grant |

Do not use the absence of scanner findings as proof that an agent, plugin, deployment or dependency is secure.

## Reporting a vulnerability

Use the repository's private vulnerability reporting feature if enabled. Otherwise ask the maintainer for a private reporting channel before sending details. Do not post exploit details, credentials, live user records or secret-bearing logs in a public issue. Include the tested version or commit, affected interface, observed impact, a synthetic reproduction and a proposed remediation if available.

Test only systems and files you own or have explicit authorization to assess. Do not attempt to validate suspected real credentials. If you discover an actual exposed credential, revoke or rotate it through its owner and separately review the relevant history and access logs. A redacted scanner finding alone does not establish compromise.

## Verification

Run the owner tests on an authorized local development environment. Use synthetic fixtures to check positive findings, false positives, redaction, link handling, empty/unsupported source, file-identity races and authentication boundaries. Test consumers separately before claiming production enforcement. Report the exact tested revision, test scope, failures and skips with release evidence.

Reference guidance: [OWASP ASVS 5.0](https://asvs.owasp.org/), [OWASP agentic identity and privilege abuse](https://genai.owasp.org/agentic-applications-2026/asi03-identity-and-privilege-abuse/), [OWASP agentic supply-chain vulnerabilities](https://genai.owasp.org/agentic-applications-2026/asi04-agentic-supply-chain-vulnerabilities/), [MCP authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) and [MCP security best practices](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices). These references inform the threat model; they are not a claim of compliance.
