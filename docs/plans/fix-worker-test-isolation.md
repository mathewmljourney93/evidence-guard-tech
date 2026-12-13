# Worker runtime test isolation

Tier: standard; continue PR4 fromf9dd468, includes pending key-file hardening.
Windows CI638043a fails normal-stop no-thread assertion after abnormal-stop tests release
blocked handlers without joining them. Runtime intentionally abandons uncooperative handlers.
Preserve runtime behavior and existing no-thread assertion. Add autouse teardown that snapshots
pre-existing threads and joins only new named worker handler/heartbeat threads, bounded by
existing WAIT, after each test's finally blocks release their handlers. Assert cleanup completes.
Run runtime/heartbeat/CLI suites and repeat runtime suite. Independent review; no app changes,
paid calls, deployment or remote publication. Bundle cumulative follow-up for existingPR4.
