# Toolkit PHP SDK

PHP client for the self-hosted **Toolkit** auth & licensing platform. Authenticate your software's end-users and validate license keys against the Toolkit `/v2` API.

## Requirements

- **PHP 8.1+**
- PHP extensions (all standard, bundled with mainstream PHP builds):
  - **`ext-sodium`** (libsodium) — X25519 ECDH (`sodium_crypto_box_keypair`, `sodium_crypto_scalarmult`) and Ed25519 PASETO verification (`sodium_crypto_sign_verify_detached`).
  - **`ext-openssl`** — AES-256-GCM (`openssl_encrypt` / `openssl_decrypt`, cipher `aes-256-gcm`).
  - **`ext-curl`** — HTTPS transport (you can inject your own transport instead).
  - **`ext-json`** — request/response serialization.
- HKDF-SHA256 and HMAC-SHA256 use PHP's built-in `hash_hkdf()` / `hash_hmac()`.

No third-party crypto is required: every primitive comes from libsodium or OpenSSL. A
self-contained **PASETO v4.public verifier** ships in `src/Paseto.php`.

### Optional: maintained PASETO library

If you prefer a maintained PASETO implementation over the bundled verifier, install:

```bash
composer require paragonie/paseto:^3.0
```

…then swap `Paseto::verifyV4Public()` for `paragonie/paseto`'s public parser (see the
doc-comment at the top of `src/Paseto.php`). The bundled verifier exists so the SDK runs
with only the standard PHP extensions.

## Install

**With Composer** (PSR-4 autoloading, namespace `Toolkit\`):

```bash
composer require toolkit/sdk
# then: require 'vendor/autoload.php';
```

**Without Composer** — use the bundled autoloader:

```php
require __DIR__ . '/autoload.php';
```

## Quickstart (init → login → check)

```php
<?php
require __DIR__ . '/autoload.php';

use Toolkit\Toolkit;
use Toolkit\ToolkitException;

// app_id + app Ed25519 PUBLIC key (base64) are safe to embed. NO secret is embedded.
$client = new Toolkit(
    appId:           'app_abc123',
    appPublicKeyB64: 'BASE64_ED25519_PUBLIC_KEY==',
    // baseUrl defaults to https://toolkits.info/api/v2
);

try {
    $client->init();                                   // X25519 handshake -> session subkeys
    $claims = $client->login('alice', 'hunter2');      // PASETO token verified OFFLINE
    echo "Logged in as: " . $client->getCurrentUser() . PHP_EOL;

    $client->check();                                  // re-validate session (call periodically)
    $client->heartbeat();                              // keep the session alive
} catch (ToolkitException $e) {
    fwrite(STDERR, "Auth failed: " . $e->getError()->value . PHP_EOL);
    exit(1);
}
```

## API

`new Toolkit(string $appId, string $appPublicKeyB64, ?string $baseUrl = null, ?callable $transport = null)`

| Method | Endpoint | Notes |
|---|---|---|
| `init()` | `POST /init` | X25519 ECDH handshake; derives HMAC + AES subkeys via HKDF-SHA256. Required first. |
| `register($user, $pass, $licenseKey, $hwid?)` | `POST /register` | Creates the end-user from a license key, binds HWID. `password` + `license_key` are AES-GCM encrypted. |
| `login($user, $pass, $hwid?)` | `POST /login` | Returns + caches a PASETO v4.public token, **verified offline** with the app Ed25519 key. `password` encrypted. |
| `check()` | `POST /check` | Re-validates the session (local PASETO sig+exp, then server revocation). High-frequency. |
| `heartbeat()` | `POST /heartbeat` | Keeps the session alive. |
| `license($key)` | `POST /license` | Redeem/upgrade a key onto the logged-in user. `license_key` encrypted. |
| `resetHwid()` | `POST /hwid/reset` | Reset HWID (decrements remaining resets). |
| `log($event, $details=[])` | `POST /log` | Push a custom audit event. |
| `getHwid()` | — | Stable per-machine SHA-256 fingerprint (override-able). |
| `getToken()` / `getClaims()` / `getCurrentUser()` / `isAuthenticated()` | — | Session accessors. |

### Wire protocol

1. **`/init`** — generate an ephemeral X25519 keypair, send `{ app_id, client_pubkey }`.
   From the server pubkey compute `shared = X25519(client_priv, server_pubkey)`, then
   `HKDF-SHA256(ikm=shared, salt=handshake_id, info="toolkit-v1")` → 64 bytes →
   `hmacKey = first 32`, `aesKey = last 32`. The server's advertised Ed25519 key is
   checked (constant-time) against the embedded key.
2. **Signed requests** — canonical message
   `app_id . "." . handshake_id . "." . nonce . "." . timestamp . "." . rawJsonBody`;
   `X-Signature = HMAC-SHA256(hmacKey, canonical)` (hex). Headers: `X-App-Id`,
   `X-Handshake-Id`, `X-Nonce` (16 random bytes hex), `X-Timestamp` (unix seconds),
   `X-Signature`, `Content-Type: application/json`.
3. **Encryption** — sensitive request fields and the whole response body are
   **AES-256-GCM** with `aesKey` and a fresh random 96-bit IV, transmitted as
   `base64(iv || ciphertext || tag)`. The GCM tag is verified on every response.

## HWID

`getHwid()` derives a **stable per-machine fingerprint** from OS-appropriate stable
identifiers, then SHA-256 hashes it (only the digest ever leaves the machine):

- **Windows** — `MachineGuid` (registry) + `C:` volume serial
- **Linux** — `/etc/machine-id` (or `/var/lib/dbus/machine-id`)
- **macOS** — `IOPlatformUUID` (via `ioreg`)
- **Fallback** — primary MAC address, else `php_uname()`

To **override**, pass an explicit `$hwid` to `register()` / `login()`, or compute your own
value and hash it yourself. Keep your HWID strategy consistent across calls or users will
trip `hwid_mismatch`.

## Error handling

Every failure throws a single `Toolkit\ToolkitException` carrying a `Toolkit\ToolkitError`
enum. The server returns opaque, uniform errors (no user enumeration); the SDK maps
them, plus its own local verification failures, onto stable cases:

```php
use Toolkit\ToolkitError;

try {
    $client->login($u, $p);
} catch (ToolkitException $e) {
    match ($e->getError()) {
        ToolkitError::INVALID_CREDENTIALS,
        ToolkitError::HWID_MISMATCH,
        ToolkitError::BANNED,
        ToolkitError::EXPIRED,
        ToolkitError::RATE_LIMITED,
        ToolkitError::INVALID_SIGNATURE,
        ToolkitError::REPLAY_DETECTED => /* deny access */ null,
        default                       => /* network / internal */ null,
    };
}
```

Any signature, nonce, timestamp, decryption, or token-verification failure is treated
as a hard denial. The replay window is ±30s and nonces are single-use server-side.

## Anti-tamper model

Session authorization is a server-signed PASETO v4.public token that this client
verifies with the app's Ed25519 public key. A cracked or patched binary cannot forge a
valid session: bypassing the local check yields no valid server token, so every
server-gated feature still fails. The server is the source of truth; the client only
verifies. Don't add client-side obfuscation expecting it to be the security boundary.

## License

MIT.
