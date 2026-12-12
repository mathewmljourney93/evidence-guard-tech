# ADR-0031: Durable inventory workbench and source authority

Accepted for the governed-inventory branch. Extends ADR-0030's additive contract into an
opt-in PostgreSQL application, durable worker and browser workbench.

The default vendor-risk application, report digest, document quotation checks, core Alembic
head and worker registry retain their existing semantics. Inventory starts through its own
application factory and registry. Its ordered SQL migrations live in the inventory schema;
readiness checks that schema separately.

The application review envelope binds a frozen recommendation, the structured advisory and
provider/model reference, and the analytical quality digest. Fabric imports use a typed
analytical bundle containing the actual forecast quality and prediction references. Locally
computed quality is never substituted for an imported model's evaluation.

The source coordinator is the release authority. A publisher registers a generation before
promoting its analytical output, immediately preventing release under an older approval.
Registration, publication, approval and export share the case-row lock. Pending, superseded,
failed or expired authority blocks release. Unregistered remote edits cannot participate in
this guarantee; immutable run files and the producer's registration contract are required.

Each evidence request identifies the revision and envelope hash. Current server-owned grants
and classification control retrieval; imported labels cannot downgrade protected supplier
records. The model receives a numeric projection after authorisation and produces advisory
claims that are independently checked. Quantity remains deterministic.

Synthetic sessions are an explicit local mode. Entra uses PKCE and validated issuer/audience,
tenant/object identifiers, with duties resolved from current application grants. Session modes
cannot be combined. Runtime database identities receive data privileges separately from the
migration owner. Azure adapters are optional and default to disabled.

Trade-offs: an isolated inventory registry requires a second worker command, but preserves the
vendor demonstration. Explicit producer coordination is more work than a periodic freshness
check, but establishes a meaningful source-change/export ordering. The dependency-free GUI
keeps employer review free and reproducible without introducing another frontend platform.

| Alternative | Decision |
|---|---|
| Add inventory to the default vendor worker registry | Use opt-in composition to preserve existing worker behavior |
| Reuse the vendor report digest for numeric decisions | Use a separate envelope with analytical quality and advisory binding |
| Poll source freshness only at approval time | Register source generations and serialise them with export |
| Send restricted supplier records to the explanation model | Send authorised numeric projections and verify closed claims |
| Add a separate frontend stack | Serve packaged static assets through the inventory application |
