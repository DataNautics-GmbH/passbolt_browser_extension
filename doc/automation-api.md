# Automation API, contract & threat model

> Status: proposed for 5.13.0. This document is the self-contained specification and
> threat model for the programmatic automation API. It is the source of truth for the
> message contract; the implementation lives under
> `src/all/background_page/service/automation/` and
> `src/chrome-mv3/serviceWorker/automation/`.

## 1. Purpose

The automation API lets an external automation client (for example an ETL/RPA tool)
drive the extension programmatically: discover its state and fill a credential into a
login form by Passbolt resource UUID. It exists so automation does not have to script
the human UI.

The credential value never returns to the caller. The API is **opaque by design**: a
fill emits the secret only into the in-page WebIntegration worker on the target tab; no
response field ever carries a username, password, TOTP, token, or hash.

## 2. Transports

| Transport | Status | Trust basis |
|---|---|---|
| **relay** | shipping | Per-request ECDSA P-256 signature (proof-of-possession). The page is untrusted; the content-script relay forwards a signed envelope to the service worker over `chrome.runtime` messaging (`sender.id === chrome.runtime.id`). |
| **external** (`externally_connectable`) | inert | Declared with `{"ids": []}` and **no** `matches`, so no web origin can reach it. No signed-envelope arm is built; it fails closed. A CI invariant test pins this. |

The SW-side relay transport exists only on Chrome MV3. On MV2/Firefox/Safari no
automation listener is registered, so the relay degrades to an error reply by design.

## 3. Envelope & canonical signing input

The page posts a `window.postMessage` envelope tagged with channel `passbolt-automation`.
The relay forwards an explicit field extraction (never a spread of page data) to the SW.

Each call is authenticated by an ECDSA P-256 signature over a byte-exact canonical input
(UTF-8, single `0x0A` separators, no trailing newline):

```
passbolt-automation\nv1\n<action>\n<resource_id>\n<nonce>\n<timestamp>
```

- `resource_id` is the empty string for actions other than `autofill_by_uuid` (the separator stays).
- Signature encoding is raw IEEE P1363 (r and s concatenated, exactly 64 bytes). A DER
  signature is rejected with no fallback; the client must use `SHA256withECDSAinP1363Format`
  (or Web Crypto).

## 4. Actions

| Action | Edition | Locked-gate | Returns |
|---|---|---|---|
| `extension_status` | any | no | discovery data (see below); **no account identifier / PII** |
| `autofill_by_uuid` | Pro server only | yes | on `filled`: `method_used`, `submitted`, `filled_count`, never the credential |

`extension_status` returns: `version`, `edition`, `status` (`ok`/`locked`),
`supported_methods`, `supported_envelope_versions`, `supported_actions`, and
`server_time_ms` (a clock-sync anchor). It deliberately returns no account identifier, so
a stale-but-in-window replay discloses only public discovery data.

`autofill_by_uuid` is gated on the **Passbolt server edition** (Pro): this follows the
upstream open-core pattern where Pro-server capabilities are surfaced behind an edition
check. It is not a vendor licence gate. Free auto-fill of the first suggestion is unchanged.

### Gate order (autofill)

```
edition, sender/transport, signature (before resource resolution, so an unsigned caller
        cannot learn not_found vs origin_uri_mismatch), locked, resolve UUID, tab,
        URI-match (resource.isSuggestion, parent-domain, anti-phishing), method, fill,
        confirm, audit, reply
```

### One-tab fill contract (which tab gets filled)

`autofill_by_uuid` fills **the tab the signed envelope is posted into**, the relay's
sender tab (`sender.tab.id`). A caller-supplied `tab_id` is deliberately ignored for the
relay transport (it is the relay's authorization anchor; honoring it would let a signed
caller redirect a credential into an arbitrary tab). The implication for the caller:

- **Navigate the driven tab to the third-party login form first, then post the envelope
  into that same tab.** The target tab's URL must already match the resource's stored URI
  (`resource.isSuggestion`); a non-matching tab returns `origin_uri_mismatch` (collapsed to
  `not_found`).
- On the **Passbolt trusted domain**, the only valid relay action is `extension_status`.
  `autofill_by_uuid` is accepted there but cannot complete: the WebIntegration fill executor
  is excluded from the user's own Passbolt origin by design, so the fill has no executor and
  returns `filled_none`. Do not autofill into the Passbolt tab.

### Fill confirmation (`filled` vs `filled_none`)

The fill is not fire-and-forget. The SW issues a `port.request` to the WebIntegration
worker and **awaits a confirmation carrying the number of fields actually written**
(`filledCount`). The status is honest:

- `filledCount > 0` becomes `filled` (with `method_used`, `submitted`, `filled_count`).
- `filledCount === 0` becomes **`filled_none`**: the tab matched the resource URI but had no
  fillable form. This is a distinct, catchable status, not a false `filled`. It audits with
  reason `no_fillable_fields`, and a calling automation client can map it to a "no login form
  on this page" diagnostic (not the generic not-ready error).
- The worker never replies / the port is torn down by a navigation (the "disconnected port"
  case) / the request times out (`FILL_CONFIRM_TIMEOUT_MS`, 4 s) becomes `internal_error`.

A `filled` result therefore means a credential was written to a DOM field, never merely
that it was emitted. `filled_none` is not a vault-enumeration leak: the URI-match gate has
already passed, so the caller has proven it owns a resource matching the tab.

## 5. Authentication & authorization

- **Authentication.** Callers enroll an ECDSA P-256 **public** key via the extension's own
  options page (`sender` validated to the extension origin + `/options/` path, vault
  unlocked). The private key never reaches the extension. Each request is a per-call
  signature; revocation is a flag, never a delete.
- **Object-level (BOLA).** The resource UUID is **not** a capability. Resolution runs
  through the signed-in user's own resource service, so a caller can only fill resources the
  user can already decrypt, and only onto a tab whose URL the resource matches
  (`resource.isSuggestion`, the same anti-phishing matcher quick-access uses).
- **Function-level (BFLA).** Each action enforces its own transport + edition gates; the
  relay ignores any caller-supplied `tab_id` and fills `sender.tab`. An enrolled key may be
  scoped at enrollment to a subset of actions (least privilege).

## 6. Anti-abuse controls

- **Replay.** Each nonce is single-use, reserved under `navigator.locks` before `verify()`
  returns ok; a bad signature never burns a nonce. Timestamps must fall inside an
  action-aware skew window (autofill plus or minus 2 min; `extension_status` plus or minus
  1 h as a clock-sync anchor, acceptable because its response is PII-free).
- **Rate limiting (SW-side).** A global token bucket bounds total inbound message rate; a
  per-key bucket bounds a single enrolled key and is checked **before** the expensive
  signature verify, so a single hostile or replayed key cannot pin the worker. State is in
  `storage.session`, mutated under a lock. Over-limit calls return `rate_limited`. The
  limits are named constants (`GLOBAL_CAPACITY`/`KEY_CAPACITY` + refill rates); setting a
  capacity to `0` disables that bucket. Denials are audited in **aggregate** (at most one
  record per 30 s, carrying the suppressed count) so a flood cannot churn the audit log.
  Note: this guards the untrusted-page submission surface (any script on the login page can
  post envelopes the relay forwards), not the authenticated caller.
- **Audit.** Every request, success or failure, writes an append-only record with a
  monotonic `seq` (gaps are detectable), serialised under a lock. Records carry no
  credential/secret/hash. Rotation drops the oldest by size (10 000) or age (90 days) and
  stamps the dropped range on the next record.

## 7. Status vocabulary (page-facing)

`ok`, `filled`, `filled_none`, `locked`, `unauthorized`, `unsupported_edition`,
`origin_mismatch`, `origin_uri_mismatch`, `not_found`, `method_unsupported`,
`rate_limited`, `unknown_message_type`, `internal_error`.

(`filled` / `filled_none` are the page-facing autofill outcomes; the SW's internal success
status is `ok`, translated to `filled` at the relay boundary. `filled_none` means a URI-matched
tab with no fillable form, see "Fill confirmation" above.)

Granular auth/resolve reasons (e.g. `nonce_replayed`, `key_revoked`, `rate_limited_key`) go
to the **audit log only**; the page-facing status is always coarse to avoid enumeration.

---

# Threat model

## Assets
- The decrypted credential (flows only to the in-page WebIntegration worker).
- The audit log integrity.

## Trust boundaries
1. **Untrusted page and content-script relay.** The login page (and anything it hosts) is
   untrusted. The relay only forwards; it never trusts page-supplied origin/tab fields for
   authorization.
2. **Content script and service worker.** Crossed by `chrome.runtime` messaging; the SW
   accepts relay messages only from `sender.id === chrome.runtime.id` (web origins cannot
   reach it, as `externally_connectable` is inert).
3. **Caller and extension (the real auth boundary).** Enforced by the per-request ECDSA
   signature, anti-replay, rate limiting, edition/locked gates, and BOLA via the user's own
   session.

## Attacker scenarios (and the control that answers each)

| Attacker | Goal | Control |
|---|---|---|
| Malicious/compromised web page | reach the API / forge a relay message | `externally_connectable` inert; relay claims only own-extension-id messages; page-supplied fields never authorize |
| Network/page observer | replay a captured signed call | single-use nonce + skew window; status carries no PII so even an in-window replay is inert |
| Enrolled-but-hostile / flooding key | pin the worker doing crypto | per-key + global rate limiting ahead of verify; bad signature never burns a nonce |
| Caller with a valid UUID for another user's resource | read a credential it shouldn't | BOLA: resolution rides the signed-in user's own decryption authority + URI match |

## Out of scope
Server-side controls (rate limits, MFA policy, audit) remain Passbolt's; this API does not
weaken them. The autofill capability only works while the user's vault is already unlocked
in the extension; it does not introduce a headless unlock path.
