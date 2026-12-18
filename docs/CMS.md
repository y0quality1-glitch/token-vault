# Provider CMS

The provider CMS (`cms/`) is where the platform team defines the applications that Token Vault can broker, as [provider definitions](PROVIDER_DEFINITIONS.md). Nothing about an application is code: its API host, how credentials are attached, which resources grants are scoped to, and which operations exist are all data. Published definitions are **signed**, and consumers verify them before use.

| Service | URL | |
| --- | --- | --- |
| CMS UI (React) | http://localhost:5174 | Same component library as the console |
| CMS API (Express + TypeORM, see [fileStructure.md](fileStructure.md)) | http://localhost:4200 (API docs at `/api-docs/`) | Own database `token_vault_cms` and role `token_vault_cms` |

## Roles

| Account (password `TokenVault-Demo-2026`) | Role | Can |
| --- | --- | --- |
| `editor@cms.test` | Editor | Create applications, edit drafts, submit and withdraw |
| `publisher@cms.test` | Publisher | Approve and publish, or request changes |
| `admin@cms.test` | Administrator | Everything above, plus **publish directly**, one-click availability and archive applications |

**Separation of duties:** anyone who created, edited or submitted a version cannot *approve* it, whatever their role.

**Direct publishing (administrators):** an administrator can still take a draft (or a version in review) to published in one step with **Publish now**, without a second person. Validation, host confirmation and signing are the same as for an approval. The version's review note says "Published directly by an administrator", and the audit event carries `direct: true`. Set `CMS_ADMIN_DIRECT_PUBLISH=false` on the CMS API to turn this off and require two people for every publication, which is what you want in production.

## Workflow

```
New application ─► v1 DRAFT ──submit──► IN_REVIEW ──approve──► PUBLISHED ──(next publication)──► SUPERSEDED
                      ▲                    │
                      └──── withdraw / request changes (with note)
```

- **Editing any application:** every application, including the seeded ones (GitHub, Google Workspace, Slack, OpenAI), is edited the same way. A published version is signed and frozen, because consumers never accept a different definition under a version number they already have. **Edit** on a published version (or **Edit (new version)** on the application) therefore starts the next version as a draft copied from it; edit that draft and publish it. If a version is already open, Edit takes you there.
- **Draft:** edited with a **form** (the default) or as **JSON**. Both views change the same document, and the form keeps properties it does not show.
  - The form covers the general details, API (base URL, allowed hosts, static headers), the resource, auth methods (bearer, header, basic, OAuth 2.0), the credential test, and operations (add, duplicate, reorder, remove; request, query, body, inputs, response allow-list, mock response).
  - Request fields list the placeholders they may use.
  - The shared validator runs in the browser on every change. Each form section shows its own problems, and the side panel summarizes the unsaved document.
  - A draft can be saved while it is invalid, but it cannot be submitted until it is valid. The CMS owns `key` and `version`.
- **Submit:** the definition is normalized (defaults filled in), so the reviewer sees exactly what will be signed.
- **Review:** the *Changes* tab compares the version with the current publication (auth methods and operations, by id). The *Request preview* tab shows the exact request the webhook would build for any operation, including URL, headers and body. The credential header appears by name only.
- **Host confirmation:** if `api.baseUrl` or `api.allowedHosts` changed, or this is the first publication, the approver must explicitly confirm the hosts customer credentials will be sent to. The API refuses the approval otherwise (`HOST_CHANGE_UNACKNOWLEDGED`).
- **Approve:** signs the version and supersedes the previous publication in one transaction.
- Only one version per application can be open (draft or in review) at a time. Database constraints allow one open and one published version per application.
- **Archive** (administrator): the application leaves the catalog. Its versions are kept.

## Signing

On approval, the CMS computes:

```
digest    = sha256( canonicalJson(definition) )            // keys sorted recursively
signature = Ed25519( "token-vault/provider-definition/v1:" + digest )
```

The private key is `CMS_SIGNING_PRIVATE_KEY` and never leaves the CMS API. The key id is the first 16 hex characters of the sha256 of the public key (SPKI DER). A consumer accepts a definition only if all of these hold (`verifySignedDefinition` in `@token-vault/shared/signing`):

1. the digest recomputed from the definition matches `digest`;
2. at least one entry of `signatures` (or the primary `key_id` / `signature`) is by a pinned key and verifies;
3. the definition passes `validateProviderDefinition`.

## Key rotation

Published versions are immutable, so a rotation never re-signs them in place. Instead, a version carries **one signature per key** (`cms_version_signatures`, append-only):

- When the CMS starts with a key it has not used before, it records that key's public part (`cms_signing_keys`) and signs every published and superseded version with it. The old private key is not needed.
- The catalog serves every signature of a version, the active key's first (it is also the primary `key_id` / `signature`). `/catalog/v1/public-key` lists all keys that have signed, with the active one marked.
- Consumers may pin several keys: `CMS_PUBLIC_KEY` accepts concatenated PEM keys. A definition is accepted if any signature by a pinned key verifies.

Order of operations (locally, `npm run cms:rotate-key` does steps 1 and 2 in the `.env` files):

1. Add the new public key to every consumer's `CMS_PUBLIC_KEY`, next to the old one, and restart them. They now accept either key.
2. Give the CMS the new private key (`CMS_SIGNING_PRIVATE_KEY`) and restart it. It signs every published version with the new key, and new publications are signed with the new key only.
3. Once every consumer has synced (`POST /api/v1/provider/getall` → `catalog.lastSuccessAt`, or the webhook health check), remove the old key from the consumers (`npm run cms:rotate-key -- --retire` locally) and restart them.

Doing step 2 before step 1 is safe for existing definitions (they still carry the old key's signature), but anything published in between would be refused by consumers that do not pin the new key yet.

Each step is audited (`signing.key_activated`, `signing.versions_signed`). A compromised key cannot be revoked by the CMS alone: remove it from every consumer's pins.

## Tamper resistance in the database

- A published or superseded version is **frozen** by a trigger: its definition, digest, signature and version number cannot change. The only allowed transition is PUBLISHED → SUPERSEDED, and such versions cannot be deleted.
- The CMS audit log (`cms_audit_events`) is append-only: UPDATE and DELETE are rejected.
- Even someone with database access who edits a definition cannot produce a valid signature without the private key, so consumers would reject the change.

## API

The CMS API follows the service template in [fileStructure.md](fileStructure.md): controllers and services built on a `BaseController` / `BaseServices` pair, TypeORM entities, class-validator DTOs, and one response envelope. Browse it at `http://localhost:4200/api-docs/` (OpenAPI at `/api-docs.json`).

**Response envelope** (every admin route):

```json
{ "status": "10000", "msg": "Application Fetched Successfully", "error": null, "details": [ … ], "totalRecords": 4 }
```

A failure has `status: "10001"`, the message in `error`, a stable `code` (`VALIDATION_ERROR`, `KEY_TAKEN`, `SEPARATION_OF_DUTIES`, `HOST_CHANGE_UNACKNOWLEDGED`, …) and extra data in `details` (`{ fields: { key: "…" } }` for field errors, `{ issues: [...] }` for definition problems). The HTTP status comes from the error catalogue in `cms/api/src/core/ErrorCodes.ts`. A known path with the wrong method answers 405.

**Signing in.** `POST /auth/login` sets the session token (a JWT, 8 hours) as an httpOnly, SameSite=Strict cookie; the token is never in a response body. Other clients may send the same token as `Authorization: Bearer <token>`. Only its SHA-256 is stored, so logging out ends the session even before the token expires. Five failed attempts lock an email for a minute.

Admin API (`/api/v1`):

| Method | Path | Role | Body / result |
| --- | --- | --- | --- |
| POST | `/auth/login` · `/auth/logout` · GET `/auth/me` | any | |
| GET | `/apiHealthCheck/apihealth` | none | liveness and a database check |
| POST | `/application/getall` | any | `{pageNumber?, pageSize? (max 200), search?}` → summaries, `totalRecords` |
| GET | `/application/getbyid/:key` | any | the application with every version |
| POST | `/application/save` | editor, admin | `{key, name, description?}` → creates v1 draft from a template (201) |
| POST | `/application/newversion` | editor, admin | `{key, from?}` new draft from the latest (or given) version (201) |
| POST | `/application/availability` | admin | `{key, availability, note?}` one-click availability |
| POST | `/application/archive` | admin | `{key, reason}` |
| POST | `/secretType/getall` · GET `/secretType/getbyid/:key` · POST `/secretType/save` · `/secretType/newversion` · `/secretType/archive` | as for applications | the same routes for [secret types](#secret-types) (no availability); each route sees only its own kind |
| POST | `/docsPage/getall` · GET `/docsPage/getbyid/:key` · POST `/docsPage/save` · `/docsPage/newversion` · `/docsPage/archive` | as for applications | the same routes for [docs pages](#docs-pages) (no availability) |
| POST | `/version/getdatabyid` | any | `{key, version}` → definition, validation issues, diff, allowed actions |
| POST | `/version/save` | editor, admin | `{key, version, definition}` (drafts only) |
| POST | `/version/submit` · `/version/withdraw` | editor, admin | `{key, version}` |
| POST | `/version/approve` | publisher, admin | `{key, version, note?, acknowledgeHostChange?}`; separation of duties |
| POST | `/version/publish` | admin | as approve; draft or in review → published in one step (`DIRECT_PUBLISH_DISABLED` when `CMS_ADMIN_DIRECT_PUBLISH=false`) |
| POST | `/version/reject` | publisher, admin | `{key, version, note}`; back to draft |
| POST | `/version/preview` | any | `{key, version, operation, resource, input}` → request preview + mock response |
| POST | `/audit/getall` | any | `{application?, search?, pageNumber?, pageSize?}`, newest first |

**Adding a module** (template, section 6): an entity in `src/entities/`, a model and DTO in `src/databases/repository/<module>/`, a service extending `BaseServices` in `src/services/<module>Service/`, a controller extending `BaseController` in `src/controllers/<module>Controller/`, a prefix in `APP_ROUTES`, and the controller in `src/controllers/index.ts`. Schema changes are TypeORM migrations in `src/databases/migrations/`, listed in `dataSource.ts`; they run at start-up (`npm run db:migrate -w cms/api` runs them alone). The first one, `Baseline`, creates the schema on an empty database and records itself on databases created before TypeORM.

Public catalog (`/catalog/v1`, no authentication: definitions are not secret, they are trusted because they are signed):

| Method | Path | |
| --- | --- | --- |
| GET | `/public-key` | `{algorithm: "Ed25519", key_id, public_key_pem}` |
| GET | `/definitions` | `{key_id, generated_at, definitions: SignedDefinition[]}`, with an `ETag` (send `If-None-Match` to get 304) |
| GET | `/definitions/:key` | one `SignedDefinition` |
| GET | `/secret-types` | `{key_id, generated_at, secret_types: SignedDefinition[]}`, with an `ETag`; signed under the secret-type context |
| GET | `/secret-types/:key` | one signed secret type |
| GET | `/docs` | every published docs page, signed under `token-vault/docs-page/v1` (ETag) |
| GET | `/docs/:key` | one signed docs page |

`SignedDefinition` = `{definition, digest, signature, key_id, published_at, published_by, approved_by}`.

## Secret types

Secret types are the classification model of Secret Management ([plan](SECRET_MANAGEMENT.md), [spec §4.9.3](specs/4.9-secret-management.md)). A type decides a secret's structure: its payload fields (which are sensitive, how each is validated), the metadata kept with it, and the lifecycle operations it supports (versioning, rotation, expiration, dynamic generation). The schema is `secretTypeDefinitionSchema` in `shared/src/secrets/schema.ts`.

- **Same workflow as applications.** A type is a catalog entry of kind `secret_type`: drafted by an editor, reviewed by another publisher (or published directly by an administrator), signed, versioned and audited. Applications and secret types share one key space. Secret types send credentials nowhere, so there is no host acknowledgement and no request preview; the diff flags a field that stops being sensitive (`field token (no longer sensitive)`), because summaries would then show its values.
- **Rules a type must follow.** At least one field is sensitive; patterns are anchored; enum fields list their values; metadata fields are never sensitive and do not repeat payload fields; only `dynamic` types generate credentials. Field order is explicit (`order`), because stored JSON does not keep key order.
- **Keys and certificates.** Key types listed in `SECRET_KEY_CAPABILITIES` (`aes-key`, `rsa-private-key`, `ecc-private-key`, `signing-key`, `hmac-secret`, `jwt-signing-secret`, and the externally held `vault-transit-key` and `aws-kms-key`) can be used through the agent API without being read; the webhook parses them when they are stored. Certificate types in `SECRET_CERTIFICATE_TYPES` (`tls-certificate`, `ca-certificate`, `pkcs12`) are read by the webhook when stored; their `commonName`, `issuer`, `notAfter` and `serialNumber` metadata are filled from the certificate, so keep those metadata field names when editing these types.
- **Issuers and MySQL (phase 7).** `vault-pki-issuer` (a Vault PKI role) and `acme-account` (an ACME CA account with Route 53 or Cloudflare credentials for DNS-01) can issue renewals, like a `ca-certificate` with its key (`SECRET_CERTIFICATE_ISSUERS`). `mysql-dynamic` issues MySQL users per lease; `mysql` and `mysql-dynamic` rotate at the database. Their field names are what the webhook reads: keep them when editing these types.
- **Dynamic types** (category `dynamic`, `lifecycle.dynamic`) hold the administrative credential the customer webhook creates short-lived ones with. Two are predefined: `postgresql-dynamic` (a role per lease with `VALID UNTIL` and the grant statements stored with the secret, `{{name}}` being the role) and `aws-sts-dynamic` (`sts:AssumeRole` per lease). A dynamic type needs a provider engine on the webhook; one the webhook does not know cannot issue leases (`PROVIDER_NOT_SUPPORTED`).
- **Generated fields.** A sensitive text field can carry `generate: {encoding: hex | base64 | base64url | alphanumeric, bytes: 16–256}`: the customer webhook can then create a new random value itself, so secrets of the type can rotate on schedule without a person (rotation strategy `generated`). Use it only for values the organization issues itself, never for a key a provider issues. The CMS checks that a generated value would satisfy the field's own rules (length, pattern). Nine predefined types have it since their version 2 (`api-key`, `bearer-token`, `jwt-signing-secret`, `app-auth-secret`, `aes-key`, `hmac-secret`, `webhook-signing-secret`, `webhook-auth-token`, `webhook-verification-secret`).
- **Predefined types.** The CMS seeds 51 published types covering categories A–I of the spec (API, database, authentication and OAuth, cloud, cryptographic, certificates, infrastructure and SSH, application, webhook secrets), from `shared/src/secrets/builtin-types.ts`. Existing databases get any missing ones at start-up; an archived or edited type keeps its key and is never re-added.
- **Signed apart from providers.** Secret types are signed with the same key under the context `token-vault/secret-type/v1` (providers: `token-vault/provider-definition/v1`), so a signature over one kind never verifies as the other. Key rotation re-signs both kinds.
- **Consumers.** The control plane and every customer webhook pull `/catalog/v1/secret-types` independently and verify every type against the pinned key, exactly as for definitions (all or nothing, no version rollbacks, persisted and re-verified across restarts, in row 2 of `provider_catalog_state`). The webhook validates every secret value against a type it verified itself. Without a CMS (`CMS_CATALOG_URL` unset), both use the predefined types.
- **Console.** **Secret types** in the CMS console lists the types by category, with a JSON editor, a preview of fields and metadata, and the same review workflow.

## Docs pages

The documentation site's content is a third kind of catalog entry, `docs_page`, so pages are written, reviewed and published like definitions. The schema is `docsPageDefinitionSchema` in `shared/src/docs/schema.ts`.

- **A page** is `{key, title, description, section, order, icon?, body}`. The body is GitHub-flavored Markdown with no top-level heading (the title is the page heading) and no script tags. `section` places it in the site's navigation (Get started, User guide, Guides, SDKs and tools, Security, Operations, Reference) and `order` sorts it within the section. Pages share the key space with applications and secret types; the page lives at `/<key>` on the site, and a few keys the site uses itself (`integrations`, `secret-types`, `api-reference`, ...) are refused.
- **Same workflow.** Editors draft, another publisher approves (or an administrator publishes directly), every version is signed under the context `token-vault/docs-page/v1` and audited (`docs_page.created`, `version.published` with `kind: docs_page`, ...). Pages send nothing anywhere: no host acknowledgement, no request preview. The diff lists the areas that changed (title, description, section, order, icon, body).
- **Console.** **Docs pages** lists the pages by section. A version opens in the page editor: fields for title, description, section, order and icon, the Markdown body with a preview, and an outline beside it. The JSON view edits the same document.
- **Import.** `npm run docs:import` loads the repository's Markdown files into the CMS as pages (the mapping is `scripts/docs/pages.json`), through the admin API as a CMS user: new pages start as drafts, changed ones get a new draft, unchanged ones are left alone. `-- --submit` submits them for review; `-- --publish` publishes them directly (administrators). Links between imported files become site links; links to source files become plain text. After the first import, the CMS is the source of truth.
- **The site.** `npm run docs:build` writes the Mintlify site to `docs-site/` (git-ignored) from `/catalog/v1/docs`, `/definitions` and `/secret-types`, verifying every entry against the pinned CMS key (`CMS_PUBLIC_KEY`, from the environment or `server/.env`): a bad signature stops the build; an entry this version cannot read is skipped with a warning. Besides the pages, it writes a page per integration and per secret type, catalog overviews, `docs.json`, and `openapi.json` for the API reference (built offline from the control plane's registered routes). Markdown is escaped for MDX outside code, so a page cannot run code on the site. `npm run docs:dev` builds, then keeps the site in sync with the CMS (every 5 seconds) and runs `mint dev` on http://localhost:3000. `npm run docs:check` builds, then runs `mint validate` and `mint broken-links`. Nothing is published to Mintlify's hosting.

## The Integration Catalog is data

Everything in the console's **Integration Catalog** comes from definitions:
- the tiles themselves;
- each tile's category, icon, description, tags, auth methods and docs link;
- whether it can be connected (`catalog.availability`).

Nothing about the catalog is hard-coded in Token Vault:
- **Coming soon:** an application published with availability `coming_soon` is listed but cannot be connected. The console disables Connect, and the API answers `PROVIDER_NOT_AVAILABLE`.
- **Seeded entries:** besides GitHub, the CMS seeds Slack and 30 SaaS applications as available (simulated answers until a webhook switches them to live; see [SAAS_CATALOG.md](SAAS_CATALOG.md)), and Google Workspace and OpenAI as coming soon. They are ordinary applications: edit them, change their availability, or archive them to remove the tile.
- **One-click availability (administrators):** on an application's page, **Make available** / **Mark as coming soon** publishes the next version straight away with *only* `catalog.availability` changed — same API hosts, auth and operations as the published version, so no review is needed. It is signed like any version, the previous one is superseded, and the audit log records `version.published` with `oneClick: true` and the optional note. Consoles pick it up on their next catalog poll (no reload). It is refused while a draft or review is open (set availability in that version, or withdraw it), before anything is published, and for archived applications. API: `POST /api/v1/applications/:key/availability` with `{ "availability": "available" | "coming_soon", "note"?: string }` (ADMIN only). Marking an application as coming soon blocks new connections; integrations already connected keep working.
- **Upgrading existing databases:** a CMS database from before this change gets any missing seeded entries on start-up (an archived one is never re-added). A seeded entry still exactly as the system published it gets a changed bundled definition as its next version (Slack: available, with more operations); one anyone has edited is left alone. If GitHub's published version is still the untouched system seed, the CMS publishes the next version with only the catalog listing added. The upgrade is audited.
- **Live updates:** the console refreshes the catalog every 15 seconds and when the tab regains focus. A publication or archive shows up without a reload, after the control plane's next sync.

## How Token Vault consumes the catalog

The control plane and every customer webhook pull `/catalog/v1/definitions` **independently**. Each one pins the CMS public key (`CMS_PUBLIC_KEY`, written by `npm run setup`) and verifies every definition before using it. The webhook does not trust the control plane for definitions, so nothing the control plane sends can change where a webhook sends customer credentials.

- **Start-up and polling.** Each service syncs at start-up (without blocking it) and then polls every `CMS_POLL_INTERVAL_MS` (default 30 s), using the ETag so an unchanged catalog costs a 304. The webhook also refreshes once when asked to run an operation it does not know yet.
- **All or nothing.** If any entry in a catalog snapshot fails verification, the whole snapshot is rejected and the service keeps what it had.
- **No rollbacks.** A version lower than one already accepted is refused, so an old signed definition cannot be replayed. The highest accepted version per provider is persisted, so this holds across restarts.
- **Survives restarts.** Each service stores its last verified catalog in its own database (`provider_catalog_state`: the signed envelopes plus the version marks). On start-up it restores the marks first, then **re-verifies** every stored envelope against the pinned key. If the CMS is down, the restored definitions apply until it answers. A row edited in the database, or signed with a key that is no longer pinned, is ignored: only the bundled definitions apply until the next successful sync. `POST /api/v1/provider/getall` reports `catalog.restoredFrom` when this happened. `SEED_MODE=reset` clears the stored catalog.
- **Bundled baseline.** Definitions shipped with the code (GitHub) are always available. A catalog version replaces the bundled one by key.
- **Archiving.** A provider that disappears from the catalog is removed, or falls back to its bundled version.

Once published, a provider is usable without a deploy:
- it appears in the **Integration Catalog** with a "CMS vN" badge;
- the **Connect** form is built from its auth methods (secret label, hint and format checks come from the definition);
- grants and access requests are scoped to its primary resource (for example a queue or project) and validated against its pattern;
- agents call its operations through the normal broker.

An operation can never run on an integration of another provider. This is enforced when the grant is created, by the broker, and by the webhook.

Without `CMS_CATALOG_URL`, a service uses the bundled definitions only.
