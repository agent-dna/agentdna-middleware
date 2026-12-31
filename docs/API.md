# AgentDNA Middleware API reference

Every HTTP endpoint the middleware serves, with its headers, request and response. Written from the route table (`router/router.go`, `main.go`) and the handlers.

- **Base URL:** `http://<host>:<SERVER_PORT>`
- **Notation:** structs are written as TypeScript types. `field?` means the field can be absent, `T | null` means it is present but can be `null`. `Time` is an RFC 3339 string, e.g. `"2026-01-31T10:20:30Z"` (fractional seconds may appear).

## Contents

1. [Authentication and headers](#1-authentication-and-headers)
2. [Response envelope and common errors](#2-response-envelope-and-common-errors)
3. [Endpoint index](#3-endpoint-index)
4. [Shared types](#4-shared-types)
5. [Health](#5-health)
6. [Core API (X-API-Key)](#6-core-api-x-api-key)
7. [Public dashboard endpoints](#7-public-dashboard-endpoints)
8. [Session and account](#8-session-and-account)
9. [Metrics and search](#9-metrics-and-search)
10. [Interactions and intents](#10-interactions-and-intents)
11. [Agents](#11-agents)
12. [Users and admins](#12-users-and-admins)
13. [Tools](#13-tools)
14. [Resources and credentials](#14-resources-and-credentials)
15. [Threats](#15-threats)
16. [Observability](#16-observability)
17. [Agent creation and access requests](#17-agent-creation-and-access-requests)
18. [Policies](#18-policies)
19. [Rubix proxy](#19-rubix-proxy)

---

## 1. Authentication and headers

| Auth label | Meaning | Send |
|---|---|---|
| **None** | Public | nothing |
| **API key** | Server-to-server | `X-API-Key: <api_key>` |
| **Admin service key** | AgentDNA gateway to middleware | `X-Admin-Service-Key: <secret>` |
| **Session** | Logged-in user or admin | `Cookie: agentdna_session=<token>` |
| **Session + key** | Session, and an org user's account must also have an API key. Admins are exempt. The key is read from the account; do not send it. | `Cookie: agentdna_session=<token>` |
| **Admin** | Session + key, and the caller must be an admin | `Cookie: agentdna_session=<token>` |

There is no `Authorization: Bearer` header. The cookie is set by the login endpoints; browsers send it when the request uses `credentials: "include"`.

### Request headers

| Header | When |
|---|---|
| `Cookie: agentdna_session=<token>` | Every session endpoint |
| `X-API-Key: <api_key>` | `/core/v1/*`, except `did-by-email` and `register-admin-service` |
| `X-Admin-Service-Key: <secret>` | `/core/v1/register-admin-service`; `/core/v1/admin/safelist` and `/core/v1/auth-evidence` when no `X-API-Key` is sent |
| `Content-Type: application/json` | Requests with a JSON body |
| `Content-Type: multipart/form-data; boundary=...` | File uploads (let the client set the boundary) |
| `Origin` | Set by the browser. On session endpoints, a non-GET request from an origin that is neither in `CORS_ALLOWED_ORIGINS` nor the API's own is rejected with `403`. |

### Response headers

| Header | When |
|---|---|
| `Content-Type: application/json; charset=utf-8` | All JSON responses |
| `Set-Cookie: agentdna_session=<token>; Path=/; Max-Age=604800; HttpOnly; Secure; SameSite=Lax` | Successful login (7 days). `Secure`, `SameSite` and `Domain` follow the `SESSION_COOKIE_*` settings. |
| `Set-Cookie: agentdna_session=; Path=/; Max-Age=0; ...` | Logout, or an expired/invalid session |
| `Vary: Origin` | Always |
| `Access-Control-Allow-Origin: <origin>` and `Access-Control-Allow-Credentials: true` | Allowed origin |
| `Access-Control-Allow-Origin: *` | Any other origin (no credentials) |
| `Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS, PATCH` | Always |
| `Access-Control-Allow-Headers: Accept, Content-Type, Content-Length, Accept-Encoding, X-API-Key, X-Agent-Description, X-Agent-Repo` | Always |
| `X-CBAC-Decision: allow \| deny \| error` | `authorize-action` only |

Every `OPTIONS` request returns `204` with no body.

---

## 2. Response envelope and common errors

Unless an endpoint says otherwise, every response has this shape. The endpoint sections below describe only `data`.

```ts
type Response<T> = {
  status: boolean      // true on success
  code?: string        // machine-readable error code, only on some errors
  data?: T
  message: string      // always present, "" when there is nothing to say
}
```

```json
{ "status": true, "data": { "requestID": "7c0e..." }, "message": "" }
{ "status": false, "message": "agentDID is required" }
```

### Errors any session endpoint can return

| Status | `message` | Cause |
|---|---|---|
| 401 | `not logged in` | No session cookie |
| 401 | `session expired or invalid` | Unknown or expired session, or the account is gone. The cookie is cleared. |
| 403 | `origin not allowed` | Non-GET request from a disallowed origin |
| 403 | `an API key is required to view this information` | `code: "API_KEY_REQUIRED"`. Org user with no API key, on a **Session + key** endpoint. |
| 403 | `admin access required` | Non-admin on an **Admin** endpoint |
| 403 | `not authorized` | The agent, intent or credential is not visible to the caller |
| 500 | varies | Database or upstream failure |
| 503 | `temporarily unable to verify your session, try again` | Database unavailable. The session is kept. |

### Who sees what

- **Admin:** the whole organization.
- **Org user:** agents they own or were given access to, and intents that they or an agent they deployed took part in. Where an endpoint differs, its section says so.

### Pagination

Pages start at 1. Missing or invalid values fall back to the default. Page size is fixed unless an endpoint lists a page-size parameter.

---

## 3. Endpoint index

| Method | Path | Auth |
|---|---|---|
| GET | [`/healthz`](#get-healthz) | None |
| POST | [`/core/v1/register-user`](#post-corev1register-user) | API key |
| POST | [`/core/v1/register-agent`](#post-corev1register-agent) | API key |
| POST | [`/core/v1/register-admin-service`](#post-corev1register-admin-service) | Admin service key |
| POST | [`/core/v1/admin/safelist`](#post-corev1adminsafelist) | API key or admin service key |
| GET | [`/core/v1/did-by-email`](#get-corev1did-by-email) | None |
| POST | [`/core/v1/auth-evidence`](#post-corev1auth-evidence) | API key or admin service key |
| POST | [`/dashboard/v1/login`](#post-dashboardv1login) | None |
| POST | [`/dashboard/v1/login/send-otp`](#post-dashboardv1loginsend-otp) | None |
| POST | [`/dashboard/v1/login/verify-otp`](#post-dashboardv1loginverify-otp) | None |
| POST | [`/dashboard/v1/admin-login`](#post-dashboardv1admin-login) | None |
| POST | [`/dashboard/v1/send-otp`](#post-dashboardv1send-otp) | None |
| POST | [`/dashboard/v1/forgot-password`](#post-dashboardv1forgot-password) | None |
| POST | [`/dashboard/v1/reset-password`](#post-dashboardv1reset-password) | None |
| POST | [`/dashboard/v1/register-user`](#post-dashboardv1register-user) | None |
| POST | [`/dashboard/v1/authorize-action`](#post-dashboardv1authorize-action) | None |
| GET | [`/dashboard/v1/global-stats`](#get-dashboardv1global-stats) | None |
| GET | [`/dashboard/v1/session`](#get-dashboardv1session) | Session |
| POST | [`/dashboard/v1/logout`](#post-dashboardv1logout) | Session |
| POST | [`/dashboard/v1/logout-all`](#post-dashboardv1logout-all) | Session |
| GET | [`/dashboard/v1/user-profile`](#get-dashboardv1user-profile) | Session |
| GET | [`/dashboard/v1/admin-profile`](#get-dashboardv1admin-profile) | Session |
| POST | [`/dashboard/v1/update-password`](#post-dashboardv1update-password) | Session |
| POST | [`/dashboard/v1/update-profile`](#post-dashboardv1update-profile) | Session |
| GET | [`/dashboard/v1/home-metrics`](#get-dashboardv1home-metrics) | Session + key |
| GET | [`/dashboard/v1/agent-metrics`](#get-dashboardv1agent-metrics) | Session + key |
| GET | [`/dashboard/v1/agents-apps-metrics`](#get-dashboardv1agents-apps-metrics) | Session + key |
| GET | [`/dashboard/v1/interactions/series`](#get-dashboardv1interactionsseries) | Session + key |
| GET | [`/dashboard/v1/search`](#get-dashboardv1search) | Session + key |
| GET | [`/dashboard/v1/interactions-list`](#get-dashboardv1interactions-list) | Session + key |
| GET | [`/dashboard/v1/intent-list`](#get-dashboardv1intent-list) | Session + key |
| GET | [`/dashboard/v1/user-intents`](#get-dashboardv1user-intents) | Session + key |
| GET | [`/dashboard/v1/intent-info`](#get-dashboardv1intent-info) | Session + key |
| GET | [`/dashboard/v1/intent-auth-evidence`](#get-dashboardv1intent-auth-evidence) | Session + key |
| GET | [`/dashboard/v1/intent-diagram`](#get-dashboardv1intent-diagram) | Session + key |
| POST | [`/dashboard/v1/update-intent-status`](#post-dashboardv1update-intent-status) | Session + key |
| GET | [`/dashboard/v1/agents-list`](#get-dashboardv1agents-list) | Session + key |
| GET | [`/dashboard/v1/agent-info`](#get-dashboardv1agent-info) | Session + key |
| GET | [`/dashboard/v1/agent-interactions`](#get-dashboardv1agent-interactions) | Session + key |
| GET | [`/dashboard/v1/agent-intents`](#get-dashboardv1agent-intents) | Session + key |
| GET | [`/dashboard/v1/agent-lhi-scores`](#get-dashboardv1agent-lhi-scores) | Session + key |
| POST | [`/dashboard/v1/agent-info-edit`](#post-dashboardv1agent-info-edit) | Admin |
| POST | [`/dashboard/v1/revoke-agent`](#post-dashboardv1revoke-agent) | Admin |
| POST | [`/dashboard/v1/unrevoke-agent`](#post-dashboardv1unrevoke-agent) | Admin |
| GET | [`/dashboard/v1/users-list`](#get-dashboardv1users-list) | Session + key |
| GET | [`/dashboard/v1/user-info`](#get-dashboardv1user-info) | Session + key |
| GET | [`/dashboard/v1/admins/:id`](#get-dashboardv1adminsid) | Session + key |
| POST | [`/dashboard/v1/create-user`](#post-dashboardv1create-user) | Admin |
| POST | [`/dashboard/v1/update-user-status`](#post-dashboardv1update-user-status) | Admin |
| GET | [`/dashboard/v1/tools-list`](#get-dashboardv1tools-list) | Session + key |
| GET | [`/dashboard/v1/tool-info`](#get-dashboardv1tool-info) | Session + key |
| GET | [`/dashboard/v1/tool-agent-scores`](#get-dashboardv1tool-agent-scores) | Session + key |
| GET | [`/dashboard/v1/resources-list`](#get-dashboardv1resources-list) | Session + key |
| GET | [`/dashboard/v1/resource-info`](#get-dashboardv1resource-info) | Session + key |
| POST | [`/dashboard/v1/update-resource-trust-status`](#post-dashboardv1update-resource-trust-status) | Admin |
| GET | [`/dashboard/v1/credentials-list`](#get-dashboardv1credentials-list) | Session + key |
| GET | [`/dashboard/v1/credential-info`](#get-dashboardv1credential-info) | Session + key |
| POST | [`/dashboard/v1/update-credential-status`](#post-dashboardv1update-credential-status) | Admin |
| GET | [`/dashboard/v1/threats-list`](#get-dashboardv1threats-list) | Session + key |
| GET | [`/dashboard/v1/threat-events`](#get-dashboardv1threat-events) | Session + key |
| GET | [`/dashboard/v1/top-threats`](#get-dashboardv1top-threats) | Session + key |
| GET | [`/dashboard/v1/threat-detail`](#get-dashboardv1threat-detail) | Session + key |
| GET | [`/dashboard/v1/threat-by-id`](#get-dashboardv1threat-by-id) | Session + key |
| GET | [`/dashboard/v1/top-threat-agents`](#get-dashboardv1top-threat-agents) | Session + key |
| GET | [`/dashboard/v1/observability-summary`](#get-dashboardv1observability-summary) | Session + key |
| GET | [`/dashboard/v1/observability-graph`](#get-dashboardv1observability-graph) | Session + key |
| GET | [`/dashboard/v1/observability-users`](#get-dashboardv1observability-users) | Session + key |
| GET | [`/dashboard/v1/observability-user-flow`](#get-dashboardv1observability-user-flow) | Session + key |
| GET | [`/dashboard/v1/observability-agent-flow`](#get-dashboardv1observability-agent-flow) | Session + key |
| GET | [`/dashboard/v1/observability-app-flow`](#get-dashboardv1observability-app-flow) | Session + key |
| GET | [`/dashboard/v1/observability-intents`](#get-dashboardv1observability-intents) | Session + key |
| GET | [`/dashboard/v1/observability-paths`](#get-dashboardv1observability-paths) | Session + key |
| GET | [`/dashboard/v1/agents-creation-requests-list`](#get-dashboardv1agents-creation-requests-list) | Session + key |
| GET | [`/dashboard/v1/agents-creation-requests-list-user`](#get-dashboardv1agents-creation-requests-list-user) | Session + key |
| POST | [`/dashboard/v1/agents-creation-requests-create`](#post-dashboardv1agents-creation-requests-create) | Session + key |
| POST | [`/dashboard/v1/agents-creation-requests-edit`](#post-dashboardv1agents-creation-requests-edit) | Session + key |
| POST | [`/dashboard/v1/agent-creation-request-result-submit`](#post-dashboardv1agent-creation-request-result-submit) | Admin |
| GET | [`/dashboard/v1/agent-access-requests-list-org`](#get-dashboardv1agent-access-requests-list-org) | Admin |
| GET | [`/dashboard/v1/agent-access-requests-list-user`](#get-dashboardv1agent-access-requests-list-user) | Session + key |
| POST | [`/dashboard/v1/agent-access-request-submit`](#post-dashboardv1agent-access-request-submit) | Admin |
| POST | [`/dashboard/v1/upload-user-policy`](#post-dashboardv1upload-user-policy) | Session + key |
| GET | [`/dashboard/v1/user-policy`](#get-dashboardv1user-policy) | Session + key |
| POST | [`/dashboard/v1/upload-agent-policy`](#post-dashboardv1upload-agent-policy) | Admin |
| GET | [`/dashboard/v1/agent-policy`](#get-dashboardv1agent-policy) | Session + key |
| GET | [`/dashboard/v1/agent-policy-history`](#get-dashboardv1agent-policy-history) | Session + key |
| GET | [`/dashboard/v1/agent-policy-update`](#get-dashboardv1agent-policy-update) | Session + key |
| ANY | [`/rubix/*path`](#any-rubixpath) | None |

---

## 4. Shared types

```ts
type Page = { total: number; page: number; pageSize: number; totalPages: number }
type Paged<T> = Page & { list: T[] }

// A warning on one interaction. Codes are 5101-5108.
type Warning = { code: number; title: string; severity: string }

// Warnings summed over an intent or agent. count = interactions carrying the code.
type WarningCount = Warning & { count: number }

type App = { did: string; name: string }

type Interaction = {
  interactionID: string       // "<intentID>-<branch>.<n>"
  from: string                // DID
  fromName: string
  to: string                  // DID
  toName: string
  type: string                // "trigger" | "delegate" | "response"
  direction: string           // "" for interactions stored from Rubix transactions
  threat: boolean
  threatID: string            // "" when none; pass to /threat-by-id
  warnings: Warning[]
  intentID: string
  time: Time
  message: string
}

// 0 processing (stored, not confirmed yet), 1 successful, 2 failed
type ChainStatus = 0 | 1 | 2

type IntentSummary = {
  intentID: string
  title: string               // first 5 words of titleFull
  titleFull: string
  initiatorDID: string
  initiatorName: string
  startedAt: Time
  endedAt?: Time
  status: string              // "completed" for stored intents
  chainStatus: ChainStatus    // 2 if any txn failed, else 0 if any is unresolved, else 1
  reviewStatus: "Unreviewed" | "Acknowledged" | "Flagged"
  threatDetected: boolean
  threatCount: number
  warnings: WarningCount[]
  flowType: string            // "simple" | "external_trigger" | "delegated" | "cbac" | "delegated_cbac"
  executor: string
  chainDepth: number
  interactionsCount: number
  agentsCount: number
  toolsCount: number
  appDIDs: string[]
  apps: App[]
  firstInteractionAt: Time | null
  lastInteractionAt: Time | null
  runtimeSeconds: number
}

type CredentialStatus = {
  value: "active" | "flagged" | "compromised"
  reason: string
  updatedBy: string
  updatedAt: Time | null
}

// A credential presented by a user or an agent.
type PresentedCredential = {
  credentialID: string
  authMethod: string
  sources: string[]
  requestCount: number
  intentCount: number
  firstUsedAt: Time | null
  lastUsedAt: Time | null
  status: CredentialStatus
}

// An application reached by a user or an agent, and the credentials used.
type ApplicationAccess = {
  applicationName: string
  intentCount: number
  intentIDs: string[] | null
  credentials: {
    credentialID: string
    authMethods: string[] | null
    status: string            // plain string here, not CredentialStatus
    requestCount: number
    intentCount: number
    firstUsedAt: Time | null
    lastUsedAt: Time | null
  }[]
}

type AgentVolume = {
  agentName: string
  agentID: string
  totalInteractions: number
  totalThreats: number
}

type AuthCheck = { checkType: string; status: string; message: string }
type ResInfo = { name: string; keyHash: string }

// A row of a request workflow list.
type RequestItem = {
  requestID: string
  requestType: "deploy_agent" | "agent_access"
  policy: string
  creatorDID: string
  agentDID: string
  agentName: string
  requestInfo: string
  status: "pending" | "approved" | "rejected"
  createdAt: Time
}
```

---

## 5. Health

### GET /healthz

**Auth:** None. Not wrapped in the envelope.

**200**
```json
{ "status": "ok" }
```

---

## 6. Core API (X-API-Key)

Endpoints under **API key** return `401` with `X-API-Key header is required` or `invalid API key`.

### POST /core/v1/register-user

Adds a DID to the user who owns the API key, and registers it with the admin server. The newest DID becomes the primary one.

**Auth:** API key

**Headers:** `X-API-Key`, `Content-Type: application/json`

**Body**
```ts
{ user_id: string }   // required, the DID
```

**200:** no `data`. `message` is `""`, or `"DID already registered"` on a repeat of a DID the user already holds.

**Errors:** `400` `user_id` missing · `409` DID belongs to another user, or the admin server rejected it (its message is passed through) · `500`

### POST /core/v1/register-agent

Creates a pending agent creation request and emails the org's admins.

**Auth:** API key

**Headers:** `X-API-Key`, `Content-Type: multipart/form-data`

**Form fields**

| Field | Type | Required |
|---|---|---|
| `agent_name` | text | Yes |
| `agent_id` | text (DID) | No |
| `policy` | file | No |

**200:** no `data`. `message` is `""`, or `"duplicate id"` when that agent already has a pending or approved request (nothing is created).

**Errors:** `400` `agent_name is required` · `500`

### POST /core/v1/register-admin-service

Registers the AgentDNA gateway service, here and on the admin server (`POST /agent-admin/v1/admin-services/register`), which safelists new services. Every call is forwarded, repeats included; repeating does not re-safelist a denylisted service. If the admin server does not accept it, the call fails with `502` or `504` but the service stays stored here; register again to retry. Its DID is then accepted as an actor in transactions, and interactions show its name. Safe to repeat: the same `did` with a new `name` or `type` updates it.

**Auth:** Admin service key, the middleware's `ADMIN_SERVICE_KEY`

**Headers:** `X-Admin-Service-Key`, `Content-Type: application/json`

**Body**
```ts
{
  name: string   // required
  did: string    // required
  type?: string  // default "admin:gateway", also when empty
}
```

**200** `message: "admin service registered"`, or `"admin service already registered, details updated"` on a repeat. `data`:
```ts
{ name: string; did: string; type: string }
```

**Errors:** `400` `name and did are required` or `invalid request body` · `401` `invalid or missing X-Admin-Service-Key` · `500` · `502` the admin server rejected it (its message is returned) or is unavailable · `503` the middleware has no `ADMIN_SERVICE_KEY` set · `504` the admin server timed out (60 seconds)

### POST /core/v1/admin/safelist

Splits a list of DIDs (agents, users or admin services) into safelisted and denylisted. Relays the admin server's `POST /agent-admin/v1/safelist/check`: the body is passed on and its answer returned unchanged. Duplicates are dropped, unknown DIDs are denylisted, and the order is not guaranteed.

**Auth:** `X-Admin-Service-Key` or `X-API-Key`, either one

**Headers:** one of the keys, `Content-Type: application/json`

**Body**
```ts
{ dids: string[] }   // required, at least one
```

**200**
```json
{
  "status": true,
  "message": "Safelist status retrieved for 3 actors",
  "data": { "safelist": ["<did-1>"], "denylist": ["<did-2>", "<did-3>"] }
}
```

Check `status`: when the admin server can't read its database it answers `200` with `status: false` and both lists empty.

**Errors:** `401` missing or wrong key · `413` body over 1 MB · `422` `dids` missing, empty or not strings, in the admin server's own format `{ detail: [...] }`, not the envelope · `502` admin server unreachable, or it refused the middleware's `SERVICE_API_KEY` · `504` admin server timed out

### GET /core/v1/did-by-email

**Auth:** None

**Query:** `email` (required)

**200** `data`
```ts
{
  did: string      // primary DID; "" for an unknown user or one with no DID
  dids: string[]   // every DID the user holds; [] when did is ""
}
```

An unknown email is `200` with an empty `did`, not `404`.

**Errors:** `400` `email query parameter is required`

### POST /core/v1/auth-evidence

Stores authentication evidence from an observation point (MCP server, gateway).

**Auth:** `X-Admin-Service-Key` or `X-API-Key`, either one. Records sent with the admin service key belong to the middleware's `ORG_ID`; with an API key, to its user's organization.

**Headers:** `X-Admin-Service-Key` or `X-API-Key`, `Content-Type: application/json`

**Body**
```ts
{
  records: {
    request_id: string          // required; equals the interaction's signature
    source: string              // required; "server_out" marks a server's own outbound call
    run_id?: string
    auth_method?: string        // e.g. "api_key", "basic", "none"
    credential_id?: string
    identity_id?: string | null
    identity_name?: string | null
    auth_status?: string        // e.g. "rejected"
    key_version?: string
    destination?: string        // URL called
    observed_at?: number        // Unix seconds, may be fractional; defaults to now
    intent_id?: string
    checks?: { check_type: string; status: string; message: string }[]
    res_info?: { name: string; key_hash: string }   // on "server_in" or "server_out", registers the tool
    status_code?: number | null            // HTTP answer
    sealed_credential_id?: string          // sealed credential that travelled with the call
    audience?: string[] | null
    expires_at?: number | null             // Unix seconds
    scopes?: string[] | null
    roles?: string[] | null
  }[]
}
```

**200** `data`
```ts
{ stored: number }   // newly stored records
```

Records without `request_id` or `source`, repeats of the same `(request_id, source, destination, observed_at)` (without `observed_at`, of the first three), and records that fail to store are skipped. The call still returns `200`, so compare `stored` with what you sent.

**Errors:** `400` `invalid body` · `401`

---

## 7. Public dashboard endpoints

All of these take `Content-Type: application/json` and need no auth.

### POST /dashboard/v1/login

Password login for org users. Admins use `admin-login`.

**Body**
```ts
{ email: string; password: string }   // both required
```

**200** sets the `agentdna_session` cookie. `data`:
```ts
type UserLogin = {
  did: string
  email: string
  org_id: string
  api_key: string
  nft_id: string
  is_admin: false
  agent_access_list: string[] | null   // agent DIDs
}
```

**Errors:** `400` `email and password are required` or `invalid credentials` (not `401`) · `500`

### POST /dashboard/v1/login/send-otp

Emails a 6-digit login code, valid for 5 minutes. One code per 60 seconds.

**Body**
```ts
{ email: string }   // required
```

**200:** no `data`; `message: "OTP sent to <email>"`

**Errors**

| Status | `data` | Cause |
|---|---|---|
| 400 | | `email is required` |
| 404 | `{ registered: false }` | Email not registered |
| 429 | `{ retryAfterSeconds: number }` | A code was just sent |
| 500 | | |

### POST /dashboard/v1/login/verify-otp

**Body**
```ts
{ email: string; otp: string }   // both required
```

**200:** same cookie and `UserLogin` data as [`login`](#post-dashboardv1login).

**Errors:** `400` missing field, or `invalid or expired OTP` (the code is dropped after 5 wrong attempts) · `404` with `data: { registered: false }` · `500`

### POST /dashboard/v1/admin-login

Admin login, verified by the admin server.

**Body**
```ts
{ username: string; password: string }   // both required
```

**200** sets the `agentdna_session` cookie. `message` is the admin server's. `data`:
```ts
{
  username: string
  did: string
  email: string
  org_id: string
  api_key: string
  is_admin: true
}
```

**Errors:** `400` missing field or wrong credentials · `403` admin not registered with this dashboard · `500` · `502` admin server unreachable · `504` admin server timed out

### POST /dashboard/v1/send-otp

Emails a general-purpose code, valid for 5 minutes. It cannot be used to log in.

**Body**
```ts
{ email: string }   // required
```

**200:** no `data`; `message: "OTP sent to <email>"`

**Errors:** `400` · `500`

### POST /dashboard/v1/forgot-password

Emails a password-reset code, valid for 5 minutes. Works for users and admins.

**Body**
```ts
{ email: string }   // required
```

**200:** no `data`; `message: "OTP sent to <email>"`

**Errors:** `400` · `404` `no account found with that email` · `500`

### POST /dashboard/v1/reset-password

Ends every session of the account on success.

**Body**
```ts
{
  email: string
  otp: string
  new_password: string   // at least 8 characters
}
```

**200:** no `data`; `message: "password updated successfully"`

**Errors:** `400` missing field, short password, invalid OTP, or rejected by the admin server · `404` · `409` the admin has no admin-server username yet · `500` · `502` admin server unreachable

### POST /dashboard/v1/register-user

Self-registration for org users. Does not log the user in.

**Body**
```ts
{
  name?: string      // a "user_N" name is stored when empty
  email: string      // required
  password: string   // required
  orgID: string      // required
}
```

**200** `data`
```ts
{ api_key: string; name: string; email: string; orgID: string }   // name is as sent
```

**Errors:** `400` `email, password and orgID are required` · `500` (includes an email already registered)

### POST /dashboard/v1/authorize-action

Asks the admin server whether an agent may perform an action. If allowed and `app_request` is given, forwards that request and returns the app's reply.

**Body**
```ts
{
  agent_id: string          // required
  action_intent: string     // required
  app_request?: {
    url: string             // required when app_request is sent
    method?: string         // default "POST"
    headers?: Record<string, string>
    body?: string           // raw body
  }
  envelope?: object         // passed to the admin server as agent_envelope
}
```

| Outcome | Status | `X-CBAC-Decision` | Body |
|---|---|---|---|
| Allowed, no `app_request` | 200 | `allow` | `data: { authorized: true, message: string }` |
| Allowed, app called | the app's | not set | The app's headers and body, verbatim (no envelope) |
| Denied | 403 | `deny` | `status: false`, `data: { authorized: false, message: string }` |
| Admin server or app failed | 502 | `error` | `status: false`, `message` |
| Bad request | 400 | not set | `status: false`, `message` |

### GET /dashboard/v1/global-stats

**200** `data`
```ts
{
  totalUsers: number
  totalAgents: number
  totalInteractions: number
  totalIntents: number
  totalThreats: number
}
```

---

## 8. Session and account

**Auth:** Session. An API key is not needed here.

### GET /dashboard/v1/session

Who is logged in. Call it on page load: the cookie is not readable from JavaScript.

**200** `data`
```ts
{
  email: string
  name: string
  did: string
  org_id: string
  is_admin: boolean
  has_api_key: boolean
  expiresAt: Time
}
```

### POST /dashboard/v1/logout

Ends this session and clears the cookie. No body.

**200:** no `data`; `message: "logged out"`

### POST /dashboard/v1/logout-all

Ends every session of the account, including this one. No body.

**200** `message: "logged out of all sessions"`, `data`:
```ts
{ sessionsEnded: number }
```

### GET /dashboard/v1/user-profile

**200** `data`
```ts
{
  name: string
  email: string
  dids: string[]           // oldest first
  apiKey: string
  organizationID: string
  createdAt: string        // database timestamp text, not RFC 3339
  adminEmail: string
}
```

**Errors:** `404` `user not found` (e.g. an admin-only account)

### GET /dashboard/v1/admin-profile

**200** `data`
```ts
{
  name: string
  email: string
  did: string
  organizationID: string
  apiKey: string
  agentCount: number
  intentCount: number
  threatCount: number
  totalUsers: number
  createdAt: number        // Unix seconds, 0 when unknown
}
```

**Errors:** `404` `admin not found`

### POST /dashboard/v1/update-password

Ends every other session of the account. An admin's password is changed on the admin server.

**Body**
```ts
{ new_password: string }   // required, at least 8 characters
```

**200:** no `data`; `message: "password updated successfully"`

**Errors:** `400` · `404` · `409` the admin has no admin-server username yet · `500` · `502`

### POST /dashboard/v1/update-profile

**Body** (at least one field)
```ts
{ name?: string; email?: string }   // admins cannot change name
```

**200:** no `data`; `message: "Profile updated successfully"`

**Errors:** `400` nothing to update, empty email, email already in use, or an admin sending `name`

---

## 9. Metrics and search

### GET /dashboard/v1/home-metrics

Org totals for an admin, the caller's own for a user. With a period, also everything the Home page shows for it, in `report`.

**Auth:** Session + key

**Query** (all optional)

| Param | Notes |
|---|---|
| `range` | `24h`, `7d` or `30d`, counting back from now |
| `from`, `to` | `YYYY-MM-DD`, UTC days, both included, at most 90 days. Send both, and not with `range`. |

**200** `data`
```ts
{
  agentCount: number
  intentCount: number
  interactionsCount: number
  threatCount: number
  appCount: number
  agentCount24hChange: number
  intentCount24hChange: number
  interactionsCount24hChange: number
  threatCount24hChange: number
  appCount24hChange: number
  agentList: AgentVolume[]       // top 5
  flowEnabled: boolean           // agentCount > 0
  unacknowledgedTotal: number    // intents with threats not yet Acknowledged
  report?: HomeReport            // only when a period is given
}

type Severity = "critical" | "high" | "medium" | "low"   // "Warning" and unknown codes are "low"
type CheckCount = { count: number; previous: number }
type Usage = { total: number; active: number; withIncident: number }

type HomeReport = {
  start: Time                    // included
  end: Time                      // excluded
  previousStart: Time            // the previous period is as long and ends at start
  intents: { total: number; withIncident: number }   // started in the period
  agents: Usage                  // total: as /agents-list
  tools: Usage                   // total: every tool, used or not; for a user, the tools
                                 // in their intents. active: called by an agent
  apps: Usage                    // destinations tools called. total: ever; active: in the period
  incidents: {                   // interactions with a threat, as /threats-list
    total: number
    previousTotal: number
    byCheck: {                   // adds up to total
      grade: CheckCount          // codes 2000-2999
      cbac: CheckCount           // 3000-3999, 9000-9199
      safe: CheckCount           // 1001
      other: CheckCount          // the rest
    }
    topErrors: { code: number; title: string; severity: Severity; count: number }[]   // max 4
  }
  timeline: {                    // oldest first, slots begin at start
    start: Time                  // hourly for one day, else daily
    grade: number
    cbac: number
    safe: number
    other: number
  }[]
  latestIncidents: {             // newest 12, plus the newest 12 of each topErrors code
    interactionID: string
    intentID: string
    prompt: string               // the intent's first message
    code: number                 // 0 when the incident has no code
    title: string
    severity: Severity
    time: Time
    agents: { did: string; name: string }[]   // in this interaction
    tools: { keyHash: string; name: string }[]   // of the whole intent
    apps: { id: string; name: string }[]         // of the whole intent; id as resourceID
  }[]
  latestCritical: {              // null when there is none in the period
    intentID: string
    title: string
    message: string
    fromName: string
    toName: string
    time: Time
    criticalCount: number        // critical incidents in the period
  } | null
}
```

**Errors:** `400` invalid period

### GET /dashboard/v1/agent-metrics

Org-wide for every caller.

**Auth:** Session + key

**Query:** `bestPage`, `worstPage` (default 1, page size 5)

**200** `data`
```ts
{
  agentCount: number
  interactionCount: number
  threatCount: number
  bestPerformingAgents: AgentVolume[]
  worstPerformingAgents: AgentVolume[]
  bestPage: number
  worstPage: number
  pageSize: number
}
```

### GET /dashboard/v1/agents-apps-metrics

**Auth:** Session + key

**200** `data`
```ts
type NamedVolume = { name: string; totalInteractions: number; totalThreats: number }

{
  topAgents: NamedVolume[]
  topApps: NamedVolume[]
  metrics: {
    totalInteractions: number
    totalThreats: number
    totalAgents: number
    totalApps: number
    avgReliability: number
  }
}
```

### GET /dashboard/v1/interactions/series

Interaction counts per time bucket, oldest first. Org-wide for every caller.

**Auth:** Session + key

**Query:** `range` = `24h` (default, 24 hourly buckets) or `7d` (7 daily buckets)

**200** `data`
```ts
{ safe: number[]; threats: number[] }
```

**Errors:** `400` `range must be 24h or 7d`

### GET /dashboard/v1/search

**Auth:** Session + key

**Query:** `q` (required). Agents match on name or DID, apps on name, intents on the exact intent ID.

**200** `data`
```ts
{
  agents: { did: string; name: string; orgID: string }[]   // max 20
  apps: App[]                                              // max 20
  intents: {                                               // max 5
    intentID: string
    flowType: string
    status: string
    threatDetected: boolean
    warnings: WarningCount[]
    startedAt: Time
  }[]
}
```

**Errors:** `400` `q is required`

---

## 10. Interactions and intents

### GET /dashboard/v1/interactions-list

**Auth:** Session + key

**Query:** `page` (page size 10), `intentID` (optional, only that intent)

**200** `data`
```ts
Page & { interactionList: Interaction[] }   // note: interactionList, singular
```

**Errors:** `403` intent not visible

### GET /dashboard/v1/intent-list

**Auth:** Session + key

**Query:** `page`, `pageSize` (default 10, max 100), `filter` = `all` (default), `threats`, `safe` or `failed`, and the intents' start time: `range` = `24h`, `7d`, `30d` or `all` (default), or `from` and `to` as in [Observability](#observability-dates)

**200** `data`
```ts
Page & {                      // total and totalPages follow the filter
  intentsList: IntentSummary[]
  filter: "all" | "threats" | "safe" | "failed"
  from?: string               // the dates as sent, only when from and to were used
  to?: string
  counts: {                   // within the dates, ignoring the filter
    all: number
    threats: number           // intents with at least one threat
    safe: number
    incidents: number         // interactions with a threat
    failed: number            // intents with at least one txn that failed on chain
  }
}
```

**Errors:** `400` `filter must be threats, safe, failed or all`, or a bad period as in [Observability](#observability-dates)

### GET /dashboard/v1/user-intents

The caller's own intents, also for an admin.

**Auth:** Session + key

**Query:** `page`, `pageSize` (default 10, max 100)

**200** `data`
```ts
Page & { intentsList: IntentSummary[] }
```

### GET /dashboard/v1/intent-info

**Auth:** Session + key

**Query:** `intentID` (required)

**200** `data`
```ts
{
  intentID: string
  initiatorDID: string
  initiatorName: string
  startedAt: Time
  endedAt?: Time
  status: string
  chainStatus: ChainStatus
  txns: {                          // each time this intent was sent to the chain
    branch: number                 // its interactions are <intentID>-<branch>.<n>
    chainStatus: ChainStatus
    transactionID: string          // on-chain id, "" until successful
    error: string                  // why it failed or is still unresolved, else ""
    createdAt: Time
    updatedAt: Time
  }[]                              // txns stored before this field existed are not listed; they succeeded
  reviewStatus: string
  threatDetected: boolean
  warnings: WarningCount[]
  flowType: string
  executor: string
  chainDepth: number
  interactionsCount: number
  agentsCount: number
  toolsCount: number
  appDIDs: string[]
  apps: App[]
  firstInteractionAt: Time | null
  lastInteractionAt: Time | null
  runtimeSeconds: number
  continuity: {                    // how credentials changed along the run
    startingCredential: string
    startingIdentity: string
    credentialChangedAt: string    // interactionID, "" if never
    identityChangedAt: string      // interactionID, "" if never
    identityUnknownFrom: string    // interactionID, "" if never
    identityContinued: boolean
    requestsObserved: number
    requestsTotal: number
  }
  resources: {
    resourceID: string
    name: string
    url: string                    // same as resourceID
    trustStatus: "Unreviewed" | "Flagged" | "Trusted"
    urls: string[]                 // full URLs this intent called
  }[]
  interactions: (Omit<Interaction, "intentID"> & {
    signature: string
    rawData: object                // signed envelope as received, {} if none
    authEvidence: {
      requestID: string
      source: string
      runID: string
      destination: string
      authMethod: string
      credentialID: string
      identityID: string | null
      identityName: string | null
      authStatus: string
      keyVersion: string
      observedAt: string           // Time, or "" when unknown
      intentID: string
      checks: AuthCheck[]
      resInfo: ResInfo
      statusCode: number | null    // HTTP answer; null when not seen
      sealedCredentialID: string | null
      audience: string[] | null    // this and the next three are the token's own claims,
      expiresAt: Time | null       // unverified; null means "cannot tell", not "no limits"
      scopes: string[] | null
      roles: string[] | null
    }[]
  })[]
}
```

**Errors:** `400` · `403` · `404` `intent not found`

### GET /dashboard/v1/intent-auth-evidence

Only the interactions that have evidence, branch by branch in chain order.

**Auth:** Session + key

**Query:** `intentID` (required)

**200** `data`
```ts
{
  intentID: string
  totalInteractions: number      // all interactions of the intent
  count: number                  // interactions returned
  interactions: {
    position: number             // 1-based place in its branch
    branch: string               // "1", "2", ...
    interactionID: string
    signature: string
    from: string
    fromName: string
    to: string
    toName: string
    type: string
    time: Time
    evidence: {
      requestID: string
      source: string
      runID: string
      authMethod: string
      credentialID: string
      identityID: string | null
      identityName: string | null
      authStatus: string
      keyVersion: string
      destination: string
      observedAt: Time | null    // null here, "" in /intent-info
      intentID: string
      checks: AuthCheck[]
      resInfo: ResInfo
      statusCode: number | null    // HTTP answer; null when not seen
      sealedCredentialID: string | null
      audience: string[] | null    // this and the next three are the token's own claims,
      expiresAt: Time | null       // unverified; null means "cannot tell", not "no limits"
      scopes: string[] | null
      roles: string[] | null
    }[]
  }[]
}
```

**Errors:** `400` · `403` · `404` `intent not found`

### GET /dashboard/v1/intent-diagram

**Auth:** Session + key

**Query:** `intentID` (required)

**200** `data`
```ts
{
  basicInfo: {
    intentID: string
    initiatorDID: string
    initiatorName: string
    flowType: string
    status: string
    threatDetected: boolean
    warnings: WarningCount[]
    chainDepth: number
    interactionsCount: number
    agentsCount: number
    toolsCount: number
    appDIDs: string[]
    apps: App[]
    startedAt: Time
  }
  interactions: {
    interactionID: string
    initiator: string            // sender's DID
    initiatorName: string
    to: string
    toName: string
    type: string
    message: string
    intentID: string
    threat: boolean
    threatID: string
    warnings: Warning[]
    epoch: number                // Unix seconds
    signature: string
  }[]
}
```

**Errors:** `400` · `403` · `404` `intent not found`

### POST /dashboard/v1/update-intent-status

**Auth:** Session + key (any caller who can see the intent)

**Headers:** `Content-Type: application/json`

**Body**
```ts
{
  intentID: string
  status: "Unreviewed" | "Acknowledged" | "Flagged"
}
```

**200** `data`
```ts
{ intentID: string; reviewStatus: string }
```

**Errors:** `400` · `403` · `404` `intent not found`

---

## 11. Agents

### GET /dashboard/v1/agents-list

**Auth:** Session + key

**Query:** `page`, `pageSize` (default 10, max 100)

**200** `data`
```ts
Page & {
  agentsList: {
    agentID: string              // DID
    agentName: string
    createdAt: Time
    deployer: string             // DID
    policy: string
    totalInteractions: number
    totalThreats: number
    score: number
  }[]
}
```

### GET /dashboard/v1/agent-info

**Auth:** Session + key

**Query:** `agentDID` (required), `credentialsPage`, `credentialsPageSize` (default 10, max 100)

**200** `data`
```ts
{
  agentDID: string
  agentName: string
  createdAt: Time
  deployerDID: string
  deployerName: string
  policy: string
  orgID: string
  totalInteractions: number
  totalThreats: number
  score: number
  revoked: boolean
  warnings: { total: number; list: WarningCount[] }   // interactions this agent initiated
  appsInteracted: number
  appsList: string[]
  applicationsInteracted: ApplicationAccess[]
  credentials: Paged<PresentedCredential>
}
```

**Errors:** `400` · `403` (also for an unknown agent)

### GET /dashboard/v1/agent-interactions

**Auth:** Session + key

**Query:** `agentDID` (required), `page` (page size 10)

**200** `data`
```ts
Page & { interactionsList: Interaction[] }
```

**Errors:** `400` · `403`

### GET /dashboard/v1/agent-intents

**Auth:** Session + key

**Query:** `agentDID` (required), `page`, `pageSize` (default 10, max 100)

**200** `data`
```ts
Page & { intentsList: IntentSummary[] }
```

**Errors:** `400` · `403`

### GET /dashboard/v1/agent-lhi-scores

Trust scores from the CBAC service.

**Auth:** Session + key

**Query:** `agentDID` (required)

**200** `data`
```ts
{
  agentDID: string
  scores: {
    callee_name: string
    callee_type: string
    mcp_did: string
    intent_score: number
    policy_score: number
    hallucination_score: number
    trust: number
    created_at: string
  }[] | null                     // null when the service has none
}
```

**Errors:** `400` · `403` · `500` CBAC service failed or not configured

### POST /dashboard/v1/agent-info-edit

**Auth:** Admin

**Headers:** `Content-Type: application/json`

**Body**
```ts
{
  agentDID: string     // required
  agentName: string
  policy: string
}
```

`agentName` and `policy` are both overwritten. Send the current value to keep it.

**200** `data`
```ts
{ agentDID: string }
```

**Errors:** `400` · `403` · `500`

### POST /dashboard/v1/revoke-agent

Revokes the agent on the admin server, then locally.

**Auth:** Admin

**Headers:** `Content-Type: application/json`

**Body**
```ts
{ agent_did: string }   // required
```

**200:** no `data`; `message` is the admin server's.

**Errors:** `400` missing field, or rejected by the admin server · `403` · `500`

### POST /dashboard/v1/unrevoke-agent

Reverses a revocation. Same auth, headers, body, response and errors as [`revoke-agent`](#post-dashboardv1revoke-agent).

---

## 12. Users and admins

### GET /dashboard/v1/users-list

Every user in the org, for any caller.

**Auth:** Session + key

**Query:** `page`, `pageSize` (default 10, max 100)

**200** `data`
```ts
Page & {
  usersList: {
    userID: string               // DID, "" when the user has none yet
    email: string                // pass to /user-info
    userName: string
    createdAt: Time
    totalIntents: number
    totalThreats: number
    accessAgentCount: number
  }[]
}
```

### GET /dashboard/v1/user-info

**Auth:** Session + key. A non-admin can open only their own profile.

**Query**

| Param | Notes |
|---|---|
| `email` | Required, unless `userID` is given. Wins if both are sent. |
| `userID` | Any DID of the user |
| `intentsPage`, `threatsPage`, `agentsPage`, `appsPage` | Default 1, page size 10 |
| `credentialsPage`, `credentialsPageSize` | Default 1 and 10, max 100 |

**200** `data`
```ts
type AccountInfo = {
  user: {
    userID: string               // primary DID, "" if none
    dids: string[]
    email: string
    userName: string             // also the email
    displayName: string
    createdAt: Time
    lastActive: Time | null
    isActive: boolean            // true once the user has any interaction
    status?: boolean | "No detail"
                                 // safelisted on the admin server;
                                 // "No detail" if it did not answer
    accessAgentCount: number
    totalInteractions: number
    totalThreats: number
    totalIntents: number
    totalAgentsDeployed: number
  }
  intents: Paged<IntentSummary>
  threats: Paged<Omit<Interaction, "direction" | "threatID"> & { signature: string }>
  agents: Paged<{
    agentDID: string
    agentName: string
    status: "active" | "warn" | "inactive"   // from the score: >= 80, >= 50, below or unused
    created: number                          // Unix seconds
    totalInteractions: number
    totalThreats: number
  }>
  apps: Paged<{
    appDID: string
    appName: string
    totalInteractions: number
    totalThreats: number
    intentsCount: number
    lastUsed: Time
  }>
  applicationsInteracted: ApplicationAccess[]
  credentials: Paged<PresentedCredential>
}
```

**Errors:** `400` `email is required` · `403` · `404` `user not found` · `504` took longer than 7 seconds

### GET /dashboard/v1/admins/:id

An admin's profile. `:id` is the admin's DID.

**Auth:** Admin, for their own record or an admin of their own org

**Query:** the same page parameters as [`user-info`](#get-dashboardv1user-info).

**200** `data`: `AccountInfo`, without `user.status`. Lists and totals cover the caller's org only.

**Errors:** `403` `not authorized` · `404` `admin not found` · `500`

### POST /dashboard/v1/create-user

**Auth:** Admin

**Headers:** `Content-Type: application/json`

**Body**
```ts
{
  did: string        // required, but only echoed back: it is not stored
  name?: string
  email: string      // required
  password: string   // required
  orgID: string      // required
}
```

**200** `data`
```ts
{ did: string; name: string; email: string; orgID: string }
```

An insert that conflicts with an existing user is ignored and still returns `200`. The user gets no API key from this call.

**Errors:** `400` · `403` · `500`

### POST /dashboard/v1/update-user-status

Revokes or safelists a user on the admin server, for all their DIDs.

**Auth:** Admin

**Headers:** `Content-Type: application/json`

**Body**
```ts
{
  email: string        // required
  is_active: boolean   // required; false = revoke, true = safelist
}
```

**200** `message: "user revoked"` or `"user safelisted"`, `data`:
```ts
{ email: string; is_active: boolean }
```

**Errors:** `400` missing field, or rejected by the admin server · `403` · `404` `user not found on admin server` · `500`

---

## 13. Tools

A **tool** is the MCP server or gateway an agent calls. An **app** is a destination that tool calls in turn (see [Resources](#14-resources-and-credentials)).

Tools have no DID and are not registered by any call. They come from [auth evidence](#post-corev1auth-evidence) with `source: "server_in"` or `"server_out"`: `res_info.key_hash` is the tool's id and `res_info.name` its name (the newest one wins). A tool is linked to the interactions whose signature is the evidence's `request_id`.

`totalInteractions` counts each request once; the paged `interactions` list can hold more, because it returns every stored copy.

`toolDID` has the same value as `keyHash`, and is kept for older clients. Elsewhere, fields named `apps`, `appDID` and `appDIDs` also still mean tools and hold key hashes, except in the `report` of `/home-metrics`, where `apps` are destinations.

Tool endpoints are org-wide for every caller.

### GET /dashboard/v1/tools-list

**Auth:** Session + key

**Query:** `page`, `pageSize` (default 10, max 100)

**200** `data`
```ts
Page & {
  toolsList: {
    keyHash: string
    toolDID: string             // same as keyHash
    toolName: string
    totalInteractions: number
    totalThreats: number
    totalIntents: number
    score: number
  }[]
}
```

### GET /dashboard/v1/tool-info

**Auth:** Session + key

**Query:** `keyHash` (or `toolDID`) or `name` (one required), `interactionsPage`, `intentsPage` (page size 10)

**200** `data`
```ts
{
  keyHash: string
  toolDID: string               // same as keyHash
  toolName: string
  totalInteractions: number
  totalThreats: number
  totalIntents: number
  totalAgents: number
  score: number
  lastInteractedAt: Time | null
  interactions: Paged<Omit<Interaction, "direction"> & { signature: string }>
  intents: Paged<IntentSummary>
}
```

**Errors:** `400` `keyHash or name is required` · `404` `tool not found`

### GET /dashboard/v1/tool-agent-scores

Scores of every agent that has called this tool. Scores are matched by the tool's name, and are 0 when the CBAC service has none for the pair.

**Auth:** Session + key

**Query:** `keyHash` (or `toolDID`), required

**200** `data`
```ts
{
  keyHash: string
  toolDID: string               // same as keyHash
  toolName: string
  agents: {
    agentDID: string
    agentName: string
    intentScore: number
    policyScore: number
    hallucinationScore: number
    trust: number
  }[]
}
```

**Errors:** `400` · `404` `tool not found` · `500` CBAC service failed

---

## 14. Resources and credentials

A **resource** is a destination a server called. Its ID is its base URL, so URL-encode `resourceID` in query strings.

### GET /dashboard/v1/resources-list

Org-wide for every caller, most used first.

**Auth:** Session + key

**Query:** `page`, `pageSize` (default 10, max 100), `trustStatus` = `Unreviewed`, `Flagged` or `Trusted` (optional)

**200** `data`
```ts
Page & {
  trustStatus: string            // the filter, "" when not given
  resourcesList: {
    resourceID: string
    name: string
    url: string                  // same as resourceID
    trustStatus: "Unreviewed" | "Flagged" | "Trusted"
    intentCount: number
    credentialCount: number
  }[]
}
```

**Errors:** `400` invalid `trustStatus`

### GET /dashboard/v1/resource-info

**Auth:** Session + key

**Query:** `resourceID` (required), `intentsPage`, `intentsPageSize`, `credentialsPage`, `credentialsPageSize` (sizes default 10, max 100)

**200** `data`
```ts
{
  resourceID: string
  name: string
  url: string
  trustStatus: string
  intentCount: number
  credentialCount: number
  intents: Paged<{
    intentID: string
    initiatorDID: string
    initiatorName: string
    status: string
    reviewStatus: string
    flowType: string
    threatDetected: boolean
    warnings: WarningCount[]
    startedAt: Time | null
    credentialIDs: string[]
    urls: string[]
  }>
  credentials: Paged<{
    credentialID: string
    authMethod: string
    intentCount: number
    status: string               // plain string here, not CredentialStatus
  }>
}
```

**Errors:** `400` · `404` `resource not found`

### POST /dashboard/v1/update-resource-trust-status

**Auth:** Admin

**Headers:** `Content-Type: application/json`

**Body**
```ts
{
  resourceID: string
  trustStatus: "Unreviewed" | "Flagged" | "Trusted"
}
```

**200** `data`
```ts
{ resourceID: string; name: string; url: string; trustStatus: string }
```

**Errors:** `400` · `403` · `404` `resource not found`

### GET /dashboard/v1/credentials-list

Most recently used first. A user sees only credentials used in intents they can see, and the counts cover only those uses.

**Auth:** Session + key

**Query:** `page`, `pageSize` (default 10, max 100), `status` = `active`, `flagged` or `compromised` (optional)

**200** `data`
```ts
type CredentialSummary = {
  credentialID: string
  authMethod: string
  identityID: string | null
  identityName: string | null
  sources: string[]
  requestCount: number
  intentCount: number
  userCount: number
  agentCount: number
  toolCount: number
  firstUsedAt: Time | null
  lastUsedAt: Time | null
  status: CredentialStatus
}

Page & { credentialsList: CredentialSummary[] }
```

**Errors:** `400` invalid `status`

### GET /dashboard/v1/credential-info

**Auth:** Session + key

**Query:** `credentialID` (required), `intentsPage`, `intentsPageSize` (default 10, max 100)

**200** `data`
```ts
type CredentialActor = {
  did: string
  name: string
  requestCount: number
  intentCount: number
  lastUsedAt: Time | null
}

CredentialSummary & {
  intents: Paged<{
    intentID: string
    initiatorDID: string
    initiatorName: string
    status: string
    reviewStatus: string
    threatDetected: boolean
    warnings: WarningCount[]
    startedAt: Time | null
    requestCount: number
    lastUsedAt: Time | null
  }>
  users: CredentialActor[]
  agents: CredentialActor[]
  tools: CredentialActor[]
  unknown: CredentialActor[]     // DIDs in no registry
  resources: {
    resourceID: string
    name: string
    trustStatus: string
    intentCount: number
    urls: string[]
    firstSeenAt: Time | null
    lastSeenAt: Time | null
  }[]
  destinations: {
    resourceID: string
    name: string
    trustStatus: string
    urls: string[]
    requestCount: number
    intentCount: number
    lastUsedAt: Time | null
  }[]
}
```

**Errors:** `400` · `403` exists but not visible to the caller · `404` `credential not found`

### POST /dashboard/v1/update-credential-status

**Auth:** Admin

**Headers:** `Content-Type: application/json`

**Body**
```ts
{
  credentialID: string
  status: "active" | "flagged" | "compromised"
  reason?: string      // at most 1000 bytes
}
```

**200** `data`
```ts
{ credentialID: string; status: CredentialStatus }
```

**Errors:** `400` · `403` · `404` `credential not found`

---

## 15. Threats

### GET /dashboard/v1/threats-list

Interactions that carry a threat.

**Auth:** Session + key

**Query:** `page`, `pageSize` (default 10, max 100)

**200** `data`
```ts
Page & {
  threatsList: (Interaction & {
    threatCode: number           // 0 when unknown
    threatTitle: string
    reviewStatus: string         // of the intent
  })[]
}
```

### GET /dashboard/v1/threat-events

Threat records. Field names are snake_case.

**Auth:** Session + key

**Query:** `page` (default 1), `limit` (default 10, no maximum)

**200** `data`
```ts
{
  threats: {
    id: string
    intent_id: string
    interaction_id: string       // a block ID, not an interactionID
    time: Time
    threat_code: number
    message: string
  }[]
  total: number
  page: number
  limit: number
}
```

### GET /dashboard/v1/top-threats

**Auth:** Session + key

**200** `data` is an array:
```ts
{
  threat_code: string            // a string; "0" groups all unknown codes
  title: string
  severity: string
  count: number
}[]
```

### GET /dashboard/v1/threat-detail

**Auth:** Session + key

**Query:** `threat_code` (required). `0`, `0000` or `unknown` selects all unknown codes.

**200** `data`
```ts
{
  threat_code: number | "0"      // number for a known code, "0" for unknown
  title: string
  severity: string
  description: string
  count: number
  threats: {
    id: string
    intent_id: string
    interaction_id: string
    time: Time
    message: string
  }[]
}
```

**Errors:** `400` `threat_code is required` · `404` unknown code number

### GET /dashboard/v1/threat-by-id

**Auth:** Session + key

**Query:** `threat_id` (required), the `threatID` of an interaction

**200** `data`
```ts
{
  id: string
  intent_id: string
  interaction_id: string
  time: Time
  threat_code: number
  message: string
  title?: string                 // these three are absent only if the
  severity?: string              // code lookup failed
  description?: string
}
```

**Errors:** `400` · `403` · `404`

### GET /dashboard/v1/top-threat-agents

Org-wide for every caller.

**Auth:** Session + key

**Query:** `page` (page size 5)

**200** `data`
```ts
Page & {
  agentsList: {
    agentDID: string
    agentName: string
    totalInteractions: number
    totalThreats: number
  }[]
}
```

---

## 16. Observability

**Auth:** Session + key for all. A non-admin sees only intents they can see.

**Common query parameters**

| Param | Values |
|---|---|
| `range` | `24h` (default), `7d`, `30d`, `all`. |
| `from`, `to` | `YYYY-MM-DD`, instead of `range`. |
| `status` | `all` (default), `risk` (elevated or flagged), `flagged`. Anything else means `all`. |

<a id="observability-dates"></a>**Custom dates.** `from` and `to` are UTC days, both included and at most 90 days in all.

- When they are used, `data` repeats them as `from` and `to`, also when it is empty, and the summary's `range` is `custom`.
- `400` for an unknown `range`, a bad date, only one of the two, `from` after `to`, more than 90 days, or `range` together with `from` or `to`.

**People.** The org's admins count as users here, under each of their DIDs. They are not in `/users-list`.

**Person filter.** Where an endpoint takes `email` or `userDID`:

- Either one covers all of that person's DIDs. `email` wins if both are sent.
- A non-admin can name only themselves, otherwise `403` `forbidden`.
- An email with no match returns `404` `user not found`. An unknown `userDID` also does on `user-flow` and `agent-flow`.

**Shared types**
```ts
type Outcome = "allowed" | "elevated" | "flagged"

type HopSummary = {
  count: number
  allowed: number
  elevated: number
  flagged: number
  outcome: Outcome               // the worst one
  lastAt: Time                   // "0001-01-01T00:00:00Z" when count is 0
  policies: string[]             // "<code> · <title>"
}

type GateEdge = HopSummary & {
  from: string                   // DID
  to: string                     // DID
  walls?: {                      // agent-to-app edges only
    coca: { pass: number; fail: number }
    cbac: null                   // not tracked
    whitelist: { pass: number; fail: number }
  }
}

type Peer = HopSummary & {       // counts cover direct traffic with the agent only
  agentDID: string
  agentName: string
  handle: string                 // same as agentName
  revoked: boolean
  direct: { sent: number; received: number } | null
  intentsCount: number           // intents shared with the agent
}
```

### GET /dashboard/v1/observability-summary

**Query:** `range`, `status`

**200** `data`
```ts
type GateStat = { checks: number; pass: number; fail: number; passRate: number }   // passRate is a percentage

{
  range: string
  identities: number
  agents: number
  apps: number
  toolInteractions: number
  gates: {
    gate1Coca: GateStat
    gate2Coca: GateStat
    gate2Cbac: null              // not tracked
    gate2Whitelist: GateStat
  }
}
```

### GET /dashboard/v1/observability-graph

**Query:** `range`, `status`

**200** `data`
```ts
{
  agents: {
    agentDID: string
    agentName: string
    handle: string
    usersCount: number
    revoked: boolean
  }[]
  apps: { appDID: string; appName: string; operation: string }[]   // operation = appName
  agentAppEdges: GateEdge[]      // with walls
}
```

### GET /dashboard/v1/observability-users

**Query:** `range`, `status`, `search` (name, email or DID), `page`, `pageSize` (default 30)

**200** `data`
```ts
Page & {
  usersList: {
    userDID: string
    userName: string
    email: string
    subtitle: string             // same as email
    kind: "human"
    signed: true
    lastActiveAt: Time
    agentEdges: GateEdge[]
  }[]
}
```

### GET /dashboard/v1/observability-user-flow

**Query:** `email` or `userDID` (one required), `range`, `status`

**200** `data`
```ts
{
  userDID: string                // with email: their most recently active DID
  email?: string                 // only when filtered by email
  userDIDs?: string[]            // only when filtered by email
  agentEdges: GateEdge[]
  agentAppEdges: GateEdge[]      // with walls
  involvedAgents: {
    agentDID: string
    count: number
    intentsCount: number
    outcome: Outcome
  }[]
}
```

**Errors:** `400` `email or userDID is required` · `403` · `404`

### GET /dashboard/v1/observability-agent-flow

**Query:** `email` or `userDID` (one required), `agentDID` (required), `peerDID` (optional, limits `apps` to intents shared with that peer), `range`, `status`

**200** `data`
```ts
{
  userDID: string
  email?: string                 // only when filtered by email
  userDIDs?: string[]            // only when filtered by email
  agentDID: string
  peerDID: string | null
  peers: Peer[]                  // not affected by peerDID
  apps: (HopSummary & {
    appDID: string
    appName: string
    intentsCount: number
    calledBy: { agentDID: string; count: number; outcome: Outcome }[]
  })[]
}
```

**Errors:** `400` · `403` · `404` `user not found` or `agent not found`

### GET /dashboard/v1/observability-app-flow

**Query:** `appDID`, `agentDID` (both required), `peerDID` (optional), `range`, `status`

**200** `data`
```ts
{
  appDID: string
  agentDID: string
  peerDID: string | null
  peers: Peer[]
  users: (HopSummary & {         // [] unless peerDID is given; max 200
    userDID: string
    userName: string
    email: string
    subtitle: string
    kind: "human"
    signed: true
    intentsCount: number
  })[]
  usersTotal: number             // before the 200 cap
}
```

**Errors:** `400` `appDID and agentDID are required` · `404` `app not found` or `agent not found`

### GET /dashboard/v1/observability-intents

**Query:** `email` or `userDID` (one required), `agentDID` (required), `peerDID`, `appDID` (optional), `range`, `status`, `page`, `pageSize` (default 50)

**200** `data`
```ts
Page & {
  email?: string                 // only when filtered by email
  userDIDs?: string[]            // only when filtered by email
  intentsList: {
    intentID: string
    intentTitle: string
    warnings: WarningCount[]
    outcome: Outcome
    policy: string | null        // worst "<code> · <title>"
    flags: number                // flagged hops
    interactionsCount: number
    appDIDs: string[]
    agents: { did: string; name: string }[]
    appCalls: { agentDID: string; appDID: string; count: number }[]
    startedAt: Time
    lastAt: Time
    reviewStatus: string
  }[]
}
```

**Errors:** `400` · `403` · `404`

### GET /dashboard/v1/observability-paths

**Query** (all optional): `email` or `userDID`, `agentDID`, `peerDID`, `appDID`, `intentID`, `range`, `status`, `page`, `pageSize` (default 50)

Rows are per user, agent and app, summed over intents. They become one row per intent, with `intent` filled, when `agentDID` is combined with a person filter, `peerDID` or `appDID`.

**200** `data`
```ts
Page & {
  pathsList: {
    user: { did: string; name: string; email?: string }   // email only when filtered by email
    agent: { did: string; name: string }
    peer: { did: string; name: string } | null
    app: { did: string; name: string } | null
    intent: PathIntent | null
    gate1: { result: "pass" | "fail"; count: number }
    gate2: {                     // null when app is null
      coca: { result: "pass" | "fail"; count: number }
      cbac: { result: "not_tracked"; count: number }
      whitelist: { result: "pass" | "fail"; count: number }
    } | null
    interactionsCount: number
    outcome: Outcome
    policy: string | null
  }[]
}

// Only id, title and titleFull are present if the intent could not be loaded.
type PathIntent = {
  id: string
  title: string                  // first 5 words
  titleFull: string
  initiatorDID: string
  initiatorName: string
  startedAt: Time
  status: string
  reviewStatus: string
  threatDetected: boolean
  warnings: WarningCount[]
  flowType: string
  executor: string
  chainDepth: number
  interactionsCount: number
  agentsCount: number
  toolsCount: number
  firstInteractionAt: Time | null
  lastInteractionAt: Time | null
  runtimeSeconds: number
  interactions: (Omit<Interaction, "intentID"> & { signature: string })[]
}
```

**Errors:** `403` · `404`

---

## 17. Agent creation and access requests

### GET /dashboard/v1/agents-creation-requests-list

Requests of every type: the whole org for an admin, the caller's own for a user.

**Auth:** Session + key

**Query:** `page`, `pageSize` (default 10, max 100)

**200** `data`
```ts
Page & { requestsList: RequestItem[] }
```

A user with no DID gets `200` with `status: false`, `message: "no_did"`, `data: { email: string }`.

### GET /dashboard/v1/agents-creation-requests-list-user

The caller's own `deploy_agent` requests. Same auth, query, response and `no_did` case as [`agents-creation-requests-list`](#get-dashboardv1agents-creation-requests-list).

### POST /dashboard/v1/agents-creation-requests-create

Creates a pending request and emails the org's admins.

**Auth:** Session + key

**Headers:** `Content-Type: application/json` or `multipart/form-data`

**Body** (JSON)
```ts
{
  agentName: string       // required
  agentID?: string        // agent DID
  requestInfo?: string
  policy?: string
}
```

As multipart, send the same field names. `policy` can be a file or text.

**200** `data`
```ts
{ requestID: string }     // "duplicate" if the agent already has a pending or approved request
```

**Errors:** `400` `agentName is required` · `401` the caller has no DID · `500`

### POST /dashboard/v1/agents-creation-requests-edit

Only the creator can edit, and only while pending.

**Auth:** Session + key

**Headers:** `Content-Type: application/json`

**Body**
```ts
{
  requestID: string       // required
  agentName: string
  policy: string
  requestInfo: string
}
```

The last three are all overwritten. Send the current value to keep it.

**200** `data`
```ts
{ requestID: string }
```

**Errors:** `400` missing ID or not pending · `401` the caller has no DID · `403` not the creator · `404` `request not found`

### POST /dashboard/v1/agent-creation-request-result-submit

Approving creates the agent through the agent service. The requester is emailed the result.

**Auth:** Admin

**Headers:** `Content-Type: application/json`

**Body**
```ts
{ requestID: string; status: "approved" | "rejected" }
```

**200** `data`
```ts
{ requestID: string; status: string }
```

**Errors:** `400` · `403` · `404` `request not found` · `500` (includes agent service failures)

### GET /dashboard/v1/agent-access-requests-list-org

The org's `agent_access` requests.

**Auth:** Admin

**Query:** `page` (page size 10)

**200** `data`
```ts
Page & { requestsList: RequestItem[] }
```

### GET /dashboard/v1/agent-access-requests-list-user

The caller's own `agent_access` requests.

**Auth:** Session + key

**Query:** `page` (page size 10)

**200** `data`
```ts
Page & { requestsList: RequestItem[] }
```

**Errors:** `401` the caller has no DID

### POST /dashboard/v1/agent-access-request-submit

Approving adds the agent to the requester's access list.

**Auth:** Admin

**Headers:** `Content-Type: application/json`

**Body**
```ts
{ requestID: string; status: "approved" | "rejected" }
```

**200** `data`
```ts
{ requestID: string; status: string }
```

**Errors:** `400` invalid body, or the request has no user or agent · `403` · `404` `request not found` · `500`

---

## 18. Policies

Uploaded files must be `.md` or `.txt`, at most 10 MB.

### POST /dashboard/v1/upload-user-policy

Stores the caller's own policy.

**Auth:** Session + key

**Headers:** `Content-Type: multipart/form-data`

**Form fields:** `file` (file, required)

**200** `data`
```ts
{ message: "user policy updated" }
```

**Errors:** `400` missing, wrong type or too large · `401` the caller has no DID · `500`

### GET /dashboard/v1/user-policy

**Auth:** Session + key

**200** `data`
```ts
{ policy: string }
```

**Errors:** `401` the caller has no DID · `500`

### POST /dashboard/v1/upload-agent-policy

Updates the agent service first, then stores the policy locally.

**Auth:** Admin

**Headers:** `Content-Type: multipart/form-data`

**Form fields:** `agentDID` (text, required), `file` (file, required)

**200** `data`
```ts
{ message: "agent policy updated"; agentDID: string }
```

**Errors:** `400` · `403` · `500` (includes `agent not found`)

### GET /dashboard/v1/agent-policy

**Auth:** Session + key

**Query:** `agentDID` (required)

**200** `data`
```ts
{ agentDID: string; policy: string }
```

**Errors:** `400` · `403`

### GET /dashboard/v1/agent-policy-history

Policy versions from the agent's NFT chain on the Rubix node.

**Auth:** Session + key

**Query:** `agentDID` (required)

**200** `data`
```ts
{
  agentDID: string
  nftID: string
  history: { updateID: string; time: number }[] | null   // time in Unix seconds; null when empty
}
```

**Errors:** `400` · `403` · `404` `agent NFT not found` · `500`

### GET /dashboard/v1/agent-policy-update

The policy text of one version.

**Auth:** Session + key

**Query:** `agentDID`, `updateID` (both required; `updateID` comes from `agent-policy-history`)

**200** `data`
```ts
{ updateID: string; time: number; policy: string }
```

**Errors:** `400` · `403` · `404` `agent NFT not found` or `updateID not found in chain` · `500`

---

## 19. Rubix proxy

### ANY /rubix/*path

Forwards the request to `RUBIX_NODE_URL` with its method, path, query, headers and body, and returns the node's response unchanged. The middleware adds no authentication.

**Auth:** None at the middleware

`POST` bodies are also inspected. When `tokens.nft` has an entry, the first one is handled by the `type` inside its `data`:

| `type` | Effect |
|---|---|
| `agent_nft` | Saves the agent, then forwards |
| `intent_workflow` | Checks and stores the intent, then forwards. An invalid transaction is rejected and never reaches the node. |
| anything else | Forwards only |

**Body the middleware reads** (`POST /rubix/v1/tx`)
```ts
{
  initiator: string
  owner: string
  memo: string
  tokens: {
    rbt: number
    ft: { ftName: string; numberOfFts: number; creatorDID: string }[]
    nft: {
      nftId: string
      value: number
      data: string               // JSON-encoded AgentNFT or IntentWorkflow
      parentNFTId?: string       // used when nftId is empty
    }[]
    smartContract: { smartContractId: string; value: number; data: string }[]
    transferNftOwnership: boolean
  }
}

type AgentNFT = {
  type: "agent_nft"
  agent_did: string
  policy: string
  agent_metadata: { orgId: string; deployer: string; agent_name: string }   // all required to be saved
}

type IntentWorkflow = {
  type: "intent_workflow"
  id: string                     // required, becomes intentID
  version: string
  remarks: string
  info: object
  envelope: Envelope             // required
}

type Envelope = {
  from: string                   // required, sender's DID
  to?: string
  payload: any                   // text, or [{ type: "text", text: string }]
  epoch: number                  // Unix seconds
  status_code: number            // 0 or 1000 = success, otherwise a threat code
  run_id: string
  hash: string
  signature: string              // required
  parent_envelope: Envelope[]
}
```

**Fields read from the node's replies**
```ts
// POST /rubix/v1/tx
{ status: boolean; message: string; result: { id: string } }

// POST /rubix/v1/signature   (request body: { id: string }, the id from /tx)
{
  status: boolean
  result: { transactionID: string; mintedNFTChildren: { childNFTId: string }[] }
}
```

The intent is stored before it is sent, with `chainStatus` 0. `/signature` succeeding sets 1. `/tx` or `/signature` failing sets 2 and records the reason. Nothing is deleted: a failed transaction stays visible and counted. If the node's reply to `/signature` is missing or unreadable, the status stays 0, because the transaction may be on chain.

**Errors added by the middleware** (standard envelope, except `502`)

| Status | `code` | Cause |
|---|---|---|
| 400 | | `invalid intent_workflow transaction: <reason>` |
| 403 | `UNREGISTERED_ACTOR` | A DID is not a registered user, agent or admin service. `data: { unregisteredDIDs: string[] }` |
| 503 | `ACTOR_CHECK_FAILED` | The registration check failed. Safe to retry. |
| 503 | `STORE_FAILED` | The intent could not be stored, so it was not sent to the node. Safe to retry. |
| 502 | | Node unreachable. Empty body. |
