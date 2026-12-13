# Enterprise CI follow-up

Tier: critical. Continue PR4 branch feat/enterprise-assurance from51db98c; no main writes.
Logs identify four generic-api-key false positives on public-key fingerprint fields and an
unrelated Microsoft apt mirror403 before integration tests. Preserve application behavior.

Use exact history finding fingerprints in .gitleaksignore, rather than disabling a rule or
excluding proof files. Validate that both recorded hashes are actual Ed25519 public-key
fingerprints from their respective committed sample keys. Keep full-history scanning.
Use isolated Ubuntu/official PGDG signed apt sources for PostgreSQL17 client installation;
do not bypass signature verification or mutate runner-wide sources. Test setup with shell
command doubles and failure propagation, run full-history Gitleaks with the pinned binary,
and retain existing workflow baseline tests. Obtain independent review before handing off
an additive commit/bundle to update the existing PR. No application code changes or spend.

Pin the inventory workflow to Ubuntu24.04 to match the reviewed Noble PGDG sources.
