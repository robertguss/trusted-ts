# `edge-tls-gateway`: Zero-Downtime HTTPS / mTLS Edge API Gateway (`v0.19.0`)

`edge-tls-gateway` is a cross-platform (`boxes: []`, Linux & macOS) mutual-TLS API gateway built on `trusted-ts` `v0.19.0` (Engine Contract v17 + Box Contract v19).

## Capabilities Showcased

- **Symmetric Inbound & Outbound Mutual TLS + Live `SIGHUP` Rotation**:
  - `listen[0]` (`https_edge`): native `rustls` TLS 1.2/1.3 + `clientCa` mTLS client-certificate verification, `O_NOFOLLOW` non-symlink + `mode & 0o004 == 0` private-key guards, `hsts` (`Strict-Transport-Security: max-age=63072000; includeSubDomains`), `allowCidrs`, exact-origin `cors` preflight `OPTIONS`, bounded per-IP `rateLimit`, and `maxBodyBytes`.
  - `http[0]` (`backend`): outbound mTLS (`ca`, `cert`, `key`), HTTP/1.1 `keepAlive` socket pooling (atomically flushed on `SIGHUP`), bounded idempotent `retry` (`GET`/`PUT`), and `circuitBreaker` (`circuit_open` fast-fail + half-open probe recovery).
  - `listen[1]` (`admin`): TLS + HSTS `/healthz`, `/readyz` (`200` ready vs `503` graceful `SIGTERM` drain while in-flight requests finish), and 21-metric Prometheus `/metrics`.
- **End-to-End W3C `traceparent` & `X-Request-Id` Correlation**: validated at the host edge, logged in `--log-format=json`, inspected in `gateway.ts`, and automatically forwarded onto outbound `backend` HTTP calls.
- **Engine Contract v17 Built-ins**: `Object.is(raw, -0)` / `Object.is(raw, Number.NaN)` `SameValue` validation, `resource.codePointAt(0)` + `String.fromCodePoint(cp)` BMP/astral scalar inspection, and `32 - Math.clz32(bytes)` logarithmic payload-size bucketing.

## Verify (`check`, `test`, `sim`, `prove`)

`tts check`, `tts test`, `tts sim`, and `tts prove` run directly on a clean checkout without generating certificates:

```sh
target/release/tts check --json examples/edge-tls-gateway/gateway.ts examples/edge-tls-gateway/gateway.test.ts
target/release/tts test --jobs=4 --compare-node examples/edge-tls-gateway/gateway.test.ts
target/release/tts sim --seeds=1..50 examples/edge-tls-gateway/manifest.json
target/release/tts prove --jobs=2 --sarif=/tmp/gateway.sarif --cert=/tmp/gateway-cert.md examples/edge-tls-gateway/manifest.json
```

## Ephemeral Self-Signed mTLS Certificates, `doctor` & Live `serve`

Because private keys are never committed to Git (and `tts-box` refuses world-readable `0644` private keys), generate ephemeral `0600` PEM bundles in `examples/edge-tls-gateway/certs/` (gitignored) before running `tts-box doctor` or `tts-box serve`:

```sh
CERT_DIR="examples/edge-tls-gateway/certs"
mkdir -p "$CERT_DIR"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$CERT_DIR/client-ca.key" -out "$CERT_DIR/client-ca.crt" -days 2 -subj "/CN=edge-client-ca"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$CERT_DIR/upstream-ca.key" -out "$CERT_DIR/upstream-ca.crt" -days 2 -subj "/CN=upstream-ca"
printf "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n" > "$CERT_DIR/srv.ext"
openssl req -newkey rsa:2048 -nodes -keyout "$CERT_DIR/gateway.key" -out "$CERT_DIR/gateway.csr" -subj "/CN=localhost"
openssl x509 -req -in "$CERT_DIR/gateway.csr" -CA "$CERT_DIR/client-ca.crt" -CAkey "$CERT_DIR/client-ca.key" -CAcreateserial -out "$CERT_DIR/gateway.crt" -days 2 -extfile "$CERT_DIR/srv.ext"
printf "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n" > "$CERT_DIR/cli.ext"
openssl req -newkey rsa:2048 -nodes -keyout "$CERT_DIR/gateway-client.key" -out "$CERT_DIR/gateway-client.csr" -subj "/CN=edge-gateway-client"
openssl x509 -req -in "$CERT_DIR/gateway-client.csr" -CA "$CERT_DIR/upstream-ca.crt" -CAkey "$CERT_DIR/upstream-ca.key" -CAcreateserial -out "$CERT_DIR/gateway-client.crt" -days 2 -extfile "$CERT_DIR/cli.ext"
chmod 600 "$CERT_DIR"/*.key

# Validate TLS/mTLS PEM chains, 0600 key modes, manifest schema, and actor compilation
target/release/tts-box doctor --json examples/edge-tls-gateway/manifest.json

# Serve mTLS gateway (reload rotated certificates live with `kill -HUP <pid>`, drain cleanly on `kill -TERM <pid>`)
target/release/tts-box serve --db=/tmp/edge-gateway.db --log-format=json examples/edge-tls-gateway/manifest.json
```
