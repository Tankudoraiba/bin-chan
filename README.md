![Bin-chan](static/images/logo.png)

# Bin-chan

Every paste is encrypted in the browser before upload. Flask stores authenticated ciphertext. The opt-in `/text/<id>` endpoint decrypts public name-derived and password-protected pastes for terminal use. In password mode, that request sends the password to the server; use it only when you trust the server and use HTTPS. Fragment-key pastes remain decryptable only by the browser or local client.

## Architecture and encryption

The browser encrypts UTF-8 text with Web Crypto AES-256-GCM, using a fresh 96-bit IV and a 128-bit authentication tag. The server receives the base64url ciphertext, IV, expiration, and lifecycle flags only. A custom path can be 3–40 letters, numbers, underscores, or hyphens; otherwise Bin-chan generates a unique identifier.

For a custom path without a password, the browser derives the AES key from the path name using HKDF-SHA-256. This makes the link short and typeable for temporary commands and links, but it provides no confidentiality: anyone who knows the link can derive the key, including the server operator. The `/text/<id>` endpoint decrypts this mode for terminal use. Do not use it for sensitive content. Without a custom path or password, the browser creates a random 256-bit key and puts it in the URL fragment (`https://host/<id>#<key>`); browsers do not send fragments in HTTP requests.

With a password, the browser creates a random 128-bit salt, derives 256 bits with Argon2id (3 passes, 64 MiB, parallelism 1), then derives the AES key with HKDF-SHA-256. No fragment key is needed. Passwords must be at least 12 characters. In the browser, the password and derived key remain in browser memory and decryption stays local. A recipient enters the password before local decryption. AES-GCM authentication rejects wrong passwords, modified IVs, and modified ciphertext.

The Argon2id WASM implementation is bundled locally; the app makes no third-party script or analytics requests. Its upstream license is included in `static/js/vendor/OPENPGP-LICENSE.txt`.

## Security model and limitations

The database contains ciphertext and non-secret metadata (IV, optional KDF salt, key mode, expiration, password flag, and burn flag). Rate limiter buckets contain client IP addresses temporarily; they are deleted after the configured window. The application does not log request bodies, URL fragments, or submitted credentials. Passwords sent in the opt-in `pswd` header are not logged by Flask; configure reverse proxies not to log that header. Content is rendered with `textContent` into a `<pre>` element.

Client-side encryption requires trusting the JavaScript served by the application. A malicious or compromised server could serve modified JavaScript that captures text, keys, or passwords. Use HTTPS, protect the host and deployment, and consider auditing the served source. For random-key links, losing the fragment key permanently prevents decryption. For password-protected links, losing the password permanently prevents decryption. Name-derived custom links are intentionally not confidential.

Burn-after-reading is enabled per paste by the creator and is subject to the `BURN_AFTER_READING` server setting. Retrieval and deletion occur in one SQLite write transaction, so concurrent requests cannot retrieve the same single-use paste. A recipient who has already retrieved ciphertext can save or share it; burn-after-reading cannot revoke a copy.

## Run with Docker

```sh
docker compose up --build -d
```

The app listens on port 1972 and stores its SQLite database in the named `bin-chan-data` volume. Put it behind an HTTPS reverse proxy for public use. No Flask secret or session configuration is needed.

## Configuration

| Variable | Default | Description |
| --- | ---: | --- |
| `DATABASE_URL` | `/data/bin-chan.sqlite3` in Docker | SQLite database path |
| `MAX_PASTE_BYTES` | `524288` | Maximum plaintext UTF-8 size represented by an encrypted payload |
| `MAX_REQUEST_BYTES` | `1100000` | Maximum HTTP request body size |
| `RATE_LIMIT` | `30` | Paste creations per client per window |
| `READ_RATE_LIMIT` | `120` | Page/API reads per client per window |
| `PASSWORD_READ_RATE_LIMIT` | `10` | Password-header terminal decryptions per client per window |
| `RATE_LIMIT_WINDOW` | `60` | Rate limit window in seconds |
| `TRUSTED_PROXY_COUNT` | `0` | Number of trusted reverse proxies adding forwarded client address/protocol headers |
| `BURN_AFTER_READING` | `true` | Whether requested burn-after-reading is honored |
| `CLEANUP_INTERVAL` | `60` | Seconds between automatic expired-paste cleanup runs |

Pastes can expire from one minute through seven days. The familiar expiry field accepts values such as `10m`, `90 minutes`, or `2h 30m`. Docker Compose runs a small cleanup process that removes expired rows every `CLEANUP_INTERVAL` seconds. Expiry is also enforced immediately when a paste is requested. For a manual cleanup, run `flask --app app cleanup` in the application container.

## Backups and database

Back up the SQLite database volume using a SQLite-aware backup procedure (or stop the container before copying the file). Backups contain ciphertext, not readable paste content, but still reveal metadata and should be protected. The new schema intentionally does not migrate old plaintext or Fernet rows. Existing database files from older Bin-chan versions should not be reused; start with a fresh volume.

## Browser requirements

Use a current browser with Web Crypto (`crypto.subtle`), secure random generation, ES modules, WebAssembly, and Clipboard API support. Web Crypto requires HTTPS except on localhost. Copy buttons require browser clipboard permission; URLs and text can still be selected manually if clipboard access is unavailable.

## Terminal use

Use curl or wget for public name-derived custom links; this works in basic shells without Node.js:

```sh
curl -fsS 'https://paste.example/text/proxmox-restart'
```

For password-protected pastes, the old-style `pswd` header works with the text endpoint:

```sh
curl -fsS -H "pswd: $PASTE_PASSWORD" 'https://paste.example/text/my-command'
```

This sends the password to the server and plaintext back to the terminal. Use HTTPS and a server you trust. Avoid putting a literal password in shell history.

For random-key or password-protected links, use the included Node.js client to retrieve and decrypt locally:

```sh
node binchan-cli.mjs 'https://paste.example/proxmox-restart'
```

Custom name-derived links can also be opened with the Node.js client. Random-key links must be passed with the complete URL fragment. Password-protected links prompt for the password without echoing it in the terminal and decrypt locally without sending the password to the server. Decrypted text is written to stdout, so it can be piped into another command; errors go to stderr. A burn-after-reading paste is consumed when a terminal client retrieves its ciphertext or the text endpoint serves it.

## Tests

Run the backend suite with `python -m unittest discover -s tests -v` and the crypto/terminal client tests with `npm test` (Node.js 18 or newer).
