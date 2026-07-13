# User Management System

A full-featured user management API built in Go, following clean
architecture principles: domain-driven business rules, RBAC, 2FA,
audit logging, rate limiting, and signed webhook event delivery.

## Tech Stack

- **Go 1.22+**, PostgreSQL, Redis
- Clean architecture: `domain` → `usecase` → `repository`/`security`/`handler`
- JWT access tokens + rotating refresh tokens
- TOTP-based two-factor authentication
- Docker + Docker Compose (multi-instance capable, via shared Redis)

## Getting Started

### Prerequisites

- Go 1.22+
- PostgreSQL
- Redis
- (optional) Docker + Docker Compose for the full containerized stack

### Environment variables

Copy the example file and fill in real values before running:

```bash
cp .env.example .env
```

Generate secrets for `JWT_SECRET` and `SETUP_TOKEN`:

```bash
openssl rand -hex 32
```

### Local development

```bash
export APP_ENV=local
export DB_PASSWORD=postgres
export REDIS_PASSWORD=your-local-redis-password
export JWT_SECRET=dev-secret-change-me
export SETUP_TOKEN=dev-setup-token-change-me

go run cmd/api/main.go
```

### Running migrations

```bash
make migrate-up
```

### Running with Docker Compose

```bash
docker-compose up --build
# or, to test multi-instance behavior:
docker-compose up --build --scale api=3
```

### Running tests

```bash
make test
```

## API Documentation

Interactive Swagger UI is available at `GET /docs` once the server is
running, backed by the OpenAPI spec at `GET /docs/openapi.json`.

## Features

- Full auth lifecycle: registration, email verification, login,
  password reset, account lockout
- JWT access tokens (short-lived) + rotating refresh tokens (long-lived)
- TOTP-based two-factor authentication with recovery codes
- Role-based access control (RBAC) with granular permissions
- Full admin CRUD for users and roles, with search/filter/pagination
- Audit logging for all admin actions
- Multi-layer rate limiting (per-IP, per-account lockout, per-challenge)
- Instant, multi-instance-safe session revocation via Redis
- Signed webhook event delivery for external integrations

---

## Webhooks

External systems can subscribe to account lifecycle events
(registration, deactivation, role changes, etc.) via signed HTTP
callbacks, managed through the `/admin/webhooks` endpoints (requires
the `webhooks:manage` permission).

### How signing works

When a subscription is created via `POST /admin/webhooks`, you receive
a `secret` **once** in the response. This secret is used to compute an
HMAC-SHA256 signature over the raw JSON body of every delivery sent to
your endpoint.

**Header format:**
```
X-Webhook-Signature: sha256=<hex-encoded HMAC-SHA256 of the raw request body>
```

### Verifying a delivery

1. Read the **raw, unparsed** request body exactly as received — do not
   re-serialize it, reformat it, or parse-then-re-stringify the JSON.
   Signature verification is byte-sensitive; even whitespace differences
   will cause a mismatch.
2. Compute `HMAC-SHA256(raw_body, your_secret)`.
3. Compare the hex-encoded result to the value after `sha256=` in the
   header, using a **constant-time comparison** (not `==`/`.Equals()`),
   to avoid leaking timing information about how much of the signature
   matched.
4. If they don't match, reject the request.

### Example: verifying in Go

```go
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"strings"
)

func verifyWebhookSignature(r *http.Request, secret string) (bool, []byte) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return false, nil
	}

	header := r.Header.Get("X-Webhook-Signature")
	expectedPrefix := "sha256="
	if !strings.HasPrefix(header, expectedPrefix) {
		return false, body
	}
	receivedSig := strings.TrimPrefix(header, expectedPrefix)

	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	computedSig := hex.EncodeToString(mac.Sum(nil))

	return hmac.Equal([]byte(receivedSig), []byte(computedSig)), body
}
```

### Example: verifying in Node.js

```javascript
const crypto = require('crypto');

function verifyWebhookSignature(rawBody, signatureHeader, secret) {
  const expected = 'sha256=' + crypto
    .createHmac('sha256', secret)
    .update(rawBody)
    .digest('hex');

  return crypto.timingSafeEqual(
    Buffer.from(signatureHeader),
    Buffer.from(expected)
  );
}
```

### Example: verifying in Python

```python
import hmac
import hashlib

def verify_webhook_signature(raw_body: bytes, signature_header: str, secret: str) -> bool:
    expected = "sha256=" + hmac.new(
        secret.encode(), raw_body, hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(signature_header, expected)
```

### Manually testing with `openssl`

```bash
echo -n '<exact raw request body>' | openssl dgst -sha256 -hmac "<your webhook secret>"
```

Compare the output hex string to the value after `sha256=` in the
received header.

### Payload shape

```json
{
  "event": "user.registered",
  "timestamp": 1783976463,
  "data": {
    "user_id": "...",
    "email": "..."
  }
}
```

- `event` — one of the registered event types (see the `POST
  /admin/webhooks` request schema in `/docs` for the full enum)
- `timestamp` — Unix seconds, when the event occurred (not when it was
  delivered — retries reuse the original timestamp)
- `data` — event-specific fields; shape varies by `event` type

### Delivery behavior

- Deliveries are sent **asynchronously** — they never block the API
  request that triggered the event.
- Failed deliveries (non-2xx response, timeout, connection error) are
  retried up to **3 times** with linear backoff (2s, 4s).
- Delivery attempts are logged internally (`webhook_deliveries` table)
  for auditing.
- There is currently no dead-letter queue or manual redelivery endpoint
  — a subscription that fails all 3 attempts for a given event will not
  receive that specific event again.