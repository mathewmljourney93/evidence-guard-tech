# Key-file exclusions

Tier: standard. Branch: existing PR4 feat/enterprise-assurance, base638043a.
Add *.key to repository exclusions alongside existing private PEM exclusions; default runtime
paths and Docker already exclude keys. No credential rotation, application behavior changes,
or remote actions. Verify git check-ignore for a custom backup key path, existing public proof
key remains tracked, and full-history scanner remains enabled. Independent key-handling review
completed; findings stay in owner conversation. No claim of certification.
