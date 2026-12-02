# Security write-ups

Long-form notes from self-owned lab environments and intentionally vulnerable training apps.
Every finding was proven with a live request, and every write-up states its scope.

## Published

- [Invoicer practice lab — hunt report](practice-lab-hunt-report.md) — 6 findings,
  CVSS 3.1 vectors, repro steps and remediation (session forgery 9.8, SQLi 9.8, SSRF 8.6, IDOR 6.5, XSS 6.1)

## In the works

Being written up now, in this order:

1. Prompt leak — the assistant that talks too much
2. Indirect injection through a poisoned document
3. IDOR — someone else's chat history
4. SQL injection in the model search
5. Path traversal through an agent tool
6. The secret that was never secret
7. The agent's fetch tool (SSRF)
8. The debug header left in production
9. A token nobody verified
10. Redeem the coupon twice (race condition)
11. A profile that edits too much (mass assignment)
12. Encoding beats the filter
13. Settings that edit the prototype (prototype pollution)
14. The diagnostics tool is a shell (command injection)
15. The agent's key opens the door (confused deputy)
16. The knowledge base knows too much (RAG / tenancy)
17. The import allowlist is a string check
18. The job runner trusts what it stored (second-order SQLi)
19. A link that is signed for everything (presigned scope)

Each one is written as: goal → bug class → root cause → exploit → fix → lesson.
