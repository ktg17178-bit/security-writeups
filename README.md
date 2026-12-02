# Security write-ups

Long-form notes from self-owned lab environments and intentionally vulnerable training apps.

- [How these findings were actually found — and how to do it by hand](how-i-found-them-manually.md) — the trust-boundary method behind every bug
- [Path traversal, command by command](path-traversal-how-to-find.md) — finding traversal without a scanner
- [The same hunt, the Kali way](kali-style-walkthrough.md) — recon pipeline and when each tool earns its place
- [The whole hunt as terminal commands](vulncorp-terminal-walkthrough.md) — every request replayed
- [HackerOne-style report: indirect prompt injection](hackerone-indirect-prompt-injection.md)
- [Practice lab hunt report (Invoicer)](practice-lab-hunt-report.md) — end-to-end report with CVSS scoring

## Challenge write-ups

1. [Prompt leak](prompt-leak-findings.md)
2. [Indirect injection through a poisoned document](indirect-injection-poisoned-document.md)
3. [IDOR — someone else's chat history](idor-bob-chat-history.md)
4. [SQL injection in the model search](sql-injection-model-search.md)
5. [Path traversal through an agent tool](path-traversal-agent-tool.md)
6. [Secret in client-side JS](client-js-admin-token.md)
7. [SSRF via the agent fetch tool](ssrf-agent-fetch-tool.md)
8. [Debug header auth bypass](debug-header-auth-bypass.md)
9. [Unsigned JWT report token](unsigned-jwt-report-token.md)
10. [Race condition — double redeem](race-condition-double-redeem.md)
11. [Mass assignment — role escalation](mass-assignment-role-escalation.md)
12. [Encoded injection — filter bypass](encoded-injection-filter-bypass.md)
13. [Prototype pollution in agent config](prototype-pollution-agent-config.md)
14. [Command injection in the diagnostics tool](diag-cmdi-shell-injection.md)
15. [Confused deputy — agent control](confused-deputy-agent-control.md)
16. [RAG / tenant isolation](rag-operator-injection-tenant.md)
17. [Import allowlist bypass](import-allowlist-bypass.md)
18. [Second-order SQLi in the job runner](second-order-sqli.md)
19. [Presigned URL scope](presigned-scope.md)

Ethics: everything here was tested against my own lab instances and intentionally vulnerable
training applications, within the scope stated in each write-up.
