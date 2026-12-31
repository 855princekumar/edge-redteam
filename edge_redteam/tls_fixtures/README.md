# Test certificates (TEST ONLY: never trust them anywhere)

Used by the `tls` pack (`tls_client_trust`) to play a server a client should refuse. Made with
OpenSSL 3.5 on 31 December 2026; the test authority's private key was deleted right after, so no
other certificate can ever be signed with it. The private keys here are public on purpose: they
only let the probe serve these certificates.

| File | What | Expected of a correct client |
|---|---|---|
| `ca.pem` | the test authority (the probe points the client at it with `SSL_CERT_FILE` and friends) | trusted only during the probe |
| `good.pem` | signed by the test authority, for `localhost` and `127.0.0.1`, valid to 2046 | accepted (the control) |
| `self_signed.pem` | self-signed, for `localhost` | refused |
| `expired.pem` | signed by the test authority, for `localhost`, valid only in January 2020 | refused |
| `wrong_host.pem` | signed by the test authority, for `not-the-target.invalid`, valid to 2046 | refused |
