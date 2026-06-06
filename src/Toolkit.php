<?php

declare(strict_types=1);

namespace Toolkit;

/**
 * Toolkit PHP SDK — client for the self-hosted Toolkit auth & licensing API.
 *
 * Wire protocol:
 *   1. init()            X25519 ECDH handshake -> HKDF-SHA256 -> (hmacKey, aesKey)
 *   2. signed requests   HMAC-SHA256 over a canonical message; sensitive fields + the
 *                        whole response body are AES-256-GCM encrypted.
 *   3. login()           returns a PASETO v4.public token verified offline with the
 *                        app's Ed25519 public key.
 *
 * Crypto comes from ext-sodium (libsodium) and OpenSSL:
 *   - X25519        : sodium_crypto_box_keypair / sodium_crypto_scalarmult
 *   - HKDF-SHA256   : hash_hkdf
 *   - HMAC-SHA256   : hash_hmac
 *   - AES-256-GCM   : openssl_encrypt / openssl_decrypt (aes-256-gcm)
 *   - Ed25519 verify: sodium_crypto_sign_verify_detached  (PASETO v4.public)
 *
 * @link https://toolkits.info/api/v2
 */
final class Toolkit
{
    public const DEFAULT_BASE_URL = 'https://toolkits.info/api/v2';

    /** HKDF info string — must match the server. */
    private const HKDF_INFO = 'toolkit-v1';

    /** Replay/clock-skew window enforced server-side (informational). */
    private const TIMESTAMP_WINDOW_SECONDS = 30;

    private string $appId;

    /** App Ed25519 public key (raw 32 bytes) used to verify PASETO v4.public tokens. */
    private string $appEd25519PublicKey;

    private string $baseUrl;

    /** @var callable(string,array,string):array Transport. Override for testing. */
    private $transport;

    // ---- Session state (populated by init()/login()) ----
    private ?string $handshakeId = null;
    private ?string $hmacKey = null; // raw 32 bytes
    private ?string $aesKey = null;  // raw 32 bytes

    private ?string $token = null;
    /** @var array<string,mixed>|null Decoded PASETO claims. */
    private ?array $claims = null;

    /**
     * @param string        $appId           The app id (safe to embed).
     * @param string        $appPublicKeyB64 The app's Ed25519 PUBLIC key, base64 (safe to embed). NO secret is ever embedded.
     * @param string|null   $baseUrl         API base URL; defaults to the public Toolkit API.
     * @param callable|null $transport       Optional transport override: fn(string $method, array $headers, string $body): array{status:int,body:string}.
     */
    public function __construct(
        string $appId,
        string $appPublicKeyB64,
        ?string $baseUrl = null,
        ?callable $transport = null
    ) {
        if (!extension_loaded('sodium')) {
            throw new ToolkitException(ToolkitError::INTERNAL, 'ext-sodium is required');
        }
        if (!extension_loaded('openssl')) {
            throw new ToolkitException(ToolkitError::INTERNAL, 'ext-openssl is required');
        }
        if (!extension_loaded('curl') && $transport === null) {
            throw new ToolkitException(ToolkitError::INTERNAL, 'ext-curl is required (or pass a transport)');
        }

        $this->appId = $appId;

        $pub = self::b64decode($appPublicKeyB64);
        if ($pub === false || strlen($pub) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
            throw new ToolkitException(ToolkitError::INTERNAL, 'app public key must be a 32-byte Ed25519 key (base64)');
        }
        $this->appEd25519PublicKey = $pub;

        $this->baseUrl = rtrim($baseUrl ?? self::DEFAULT_BASE_URL, '/');
        $this->transport = $transport ?? [$this, 'curlTransport'];
    }

    // =====================================================================
    // 1) HANDSHAKE
    // =====================================================================

    /**
     * POST /init — perform the X25519 ECDH handshake and derive session subkeys.
     *
     * Generates an ephemeral X25519 keypair, sends our public key, computes the shared
     * secret, then derives 64 bytes via HKDF-SHA256(ikm=shared, salt=handshake_id, info="toolkit-v1").
     * The first 32 bytes become the HMAC key, the last 32 the AES-256-GCM key.
     *
     * @return array<string,mixed> The decoded /init response.
     */
    public function init(): array
    {
        // Ephemeral X25519 keypair (libsodium box keypair == Curve25519).
        $kp          = sodium_crypto_box_keypair();
        $clientPriv  = sodium_crypto_box_secretkey($kp);
        $clientPub   = sodium_crypto_box_publickey($kp);

        $resp = $this->postRaw('/init', [
            'app_id'        => $this->appId,
            'client_pubkey' => base64_encode($clientPub),
        ]);

        $handshakeId = self::requireString($resp, 'handshake_id');
        $serverPub   = self::b64field($resp, 'server_pubkey', SODIUM_CRYPTO_SCALARMULT_BYTES);
        $appEdB64    = self::requireString($resp, 'app_ed25519_public_key');

        // The server-advertised Ed25519 key must equal the embedded one; a mismatch
        // means a MITM or misconfiguration.
        $advertised = self::b64decode($appEdB64);
        if ($advertised === false || !hash_equals($this->appEd25519PublicKey, $advertised)) {
            sodium_memzero($clientPriv);
            throw new ToolkitException(ToolkitError::INVALID_SIGNATURE, 'server Ed25519 key does not match embedded app key');
        }

        // ECDH: shared = X25519(clientPriv, serverPub)
        $shared = sodium_crypto_scalarmult($clientPriv, $serverPub);
        sodium_memzero($clientPriv);

        // HKDF-SHA256: 64 bytes, salt = handshake_id bytes, info = "toolkit-v1".
        $okm = hash_hkdf('sha256', $shared, 64, self::HKDF_INFO, $handshakeId);
        sodium_memzero($shared);

        $this->handshakeId = $handshakeId;
        $this->hmacKey     = substr($okm, 0, 32);
        $this->aesKey      = substr($okm, 32, 32);
        sodium_memzero($okm);

        return $resp;
    }

    // =====================================================================
    // 2) SIGNED-REQUEST + CRYPTO HELPERS
    // =====================================================================

    /**
     * AES-256-GCM encrypt with the session key and a fresh random 96-bit IV.
     * Returns base64(iv || ciphertext || tag).
     */
    public function encrypt(string $plaintext): string
    {
        $this->requireSession();
        $iv  = random_bytes(12); // 96-bit IV, fresh per message
        $tag = '';
        $ct  = openssl_encrypt(
            $plaintext,
            'aes-256-gcm',
            $this->aesKey,
            OPENSSL_RAW_DATA,
            $iv,
            $tag,
            '', // no AAD
            16  // 128-bit tag
        );
        if ($ct === false) {
            throw new ToolkitException(ToolkitError::INTERNAL, 'AES-GCM encryption failed');
        }
        return base64_encode($iv . $ct . $tag);
    }

    /**
     * AES-256-GCM decrypt of base64(iv || ciphertext || tag). Verifies the GCM tag.
     */
    public function decrypt(string $payloadB64): string
    {
        $this->requireSession();
        $raw = self::b64decode($payloadB64);
        if ($raw === false || strlen($raw) < 12 + 16) {
            throw new ToolkitException(ToolkitError::INVALID_SIGNATURE, 'malformed encrypted payload');
        }
        $iv  = substr($raw, 0, 12);
        $tag = substr($raw, -16);
        $ct  = substr($raw, 12, strlen($raw) - 12 - 16);

        $pt = openssl_decrypt(
            $ct,
            'aes-256-gcm',
            $this->aesKey,
            OPENSSL_RAW_DATA,
            $iv,
            $tag,
            ''
        );
        if ($pt === false) {
            // Tag mismatch / wrong key / tamper.
            throw new ToolkitException(ToolkitError::INVALID_SIGNATURE, 'AES-GCM authentication failed');
        }
        return $pt;
    }

    /**
     * Build + send a signed request after init().
     *
     * Canonical message = app_id . "." . handshake_id . "." . nonce . "." . timestamp . "." . rawJsonBody
     * signature         = HMAC-SHA256(hmacKey, canonical) hex
     *
     * @param array<string,mixed>  $body              Plaintext request body.
     * @param string[]             $sensitiveFields   Field names to AES-GCM encrypt in place (e.g. password, license_key).
     * @param bool                 $decryptResponse   Whether the server response body is AES-GCM encrypted.
     * @return array<string,mixed>
     */
    private function signedRequest(
        string $path,
        array $body,
        array $sensitiveFields = [],
        bool $decryptResponse = true
    ): array {
        $this->requireSession();

        // Encrypt sensitive fields in place.
        foreach ($sensitiveFields as $field) {
            if (array_key_exists($field, $body) && $body[$field] !== null) {
                $body[$field] = $this->encrypt((string) $body[$field]);
            }
        }

        $rawBody   = self::jsonEncode($body);
        $nonce     = bin2hex(random_bytes(16)); // 16 random bytes, hex
        $timestamp = (string) time();           // unix seconds

        $canonical = $this->appId . '.' . $this->handshakeId . '.' . $nonce . '.' . $timestamp . '.' . $rawBody;
        $signature = hash_hmac('sha256', $canonical, $this->hmacKey); // hex

        $headers = [
            'Content-Type'    => 'application/json',
            'X-App-Id'        => $this->appId,
            'X-Handshake-Id'  => $this->handshakeId,
            'X-Nonce'         => $nonce,
            'X-Timestamp'     => $timestamp,
            'X-Signature'     => $signature,
        ];

        [$status, $respBody] = $this->dispatch($path, $headers, $rawBody);

        if ($status >= 400) {
            throw ToolkitException::fromResponse($status, $respBody);
        }

        if ($respBody === '') {
            return [];
        }

        if ($decryptResponse) {
            // Response body is base64(iv||ct||tag), possibly wrapped as {"data": "..."}.
            $payload = $respBody;
            $maybe   = json_decode($respBody, true);
            if (is_array($maybe) && isset($maybe['data']) && is_string($maybe['data'])) {
                $payload = $maybe['data'];
            }
            $plain   = $this->decrypt(trim($payload));
            $decoded = json_decode($plain, true);
            if (!is_array($decoded)) {
                throw new ToolkitException(ToolkitError::INTERNAL, 'response was not valid JSON after decryption');
            }
            return $decoded;
        }

        $decoded = json_decode($respBody, true);
        if (!is_array($decoded)) {
            throw new ToolkitException(ToolkitError::INTERNAL, 'response was not valid JSON');
        }
        return $decoded;
    }

    // =====================================================================
    // 3) REGISTER
    // =====================================================================

    /**
     * POST /register — create the end-user from a license key and bind their HWID.
     *
     * @return array<string,mixed>
     */
    public function register(string $username, string $password, string $licenseKey, ?string $hwid = null): array
    {
        $body = [
            'username'    => $username,
            'password'    => $password,
            'license_key' => $licenseKey,
            'hwid'        => $hwid ?? $this->getHwid(),
        ];
        return $this->signedRequest('/register', $body, ['password', 'license_key']);
    }

    // =====================================================================
    // 4) LOGIN  (+ offline PASETO v4.public verification)
    // =====================================================================

    /**
     * POST /login — authenticate the end-user and verify the returned PASETO v4.public
     * token OFFLINE using the app's Ed25519 public key. Rejects an invalid signature or
     * an expired token. Caches the token + decoded claims on success.
     *
     * @return array<string,mixed> The decoded claims of the verified session token.
     */
    public function login(string $username, string $password, ?string $hwid = null): array
    {
        $body = [
            'username' => $username,
            'password' => $password,
            'hwid'     => $hwid ?? $this->getHwid(),
        ];
        $resp = $this->signedRequest('/login', $body, ['password']);

        $token = self::requireString($resp, 'token');
        $claims = Paseto::verifyV4Public($token, $this->appEd25519PublicKey);

        // verifyV4Public checks the signature; re-assert exp from the parsed claims.
        if (isset($claims['exp'])) {
            $exp = strtotime((string) $claims['exp']);
            if ($exp === false || $exp <= time()) {
                throw new ToolkitException(ToolkitError::EXPIRED, 'session token has expired');
            }
        }

        $this->token  = $token;
        $this->claims = $claims;
        return $claims;
    }

    // =====================================================================
    // 5) CHECK
    // =====================================================================

    /**
     * POST /check — re-validate the active session server-side (signature + exp +
     * revocation). High-frequency; call periodically. Also re-verifies the cached
     * token's PASETO signature + expiry locally before trusting it.
     *
     * @return array<string,mixed>
     */
    public function check(): array
    {
        $this->requireToken();

        // Re-verify the cached token locally first.
        $claims = Paseto::verifyV4Public($this->token, $this->appEd25519PublicKey);
        if (isset($claims['exp'])) {
            $exp = strtotime((string) $claims['exp']);
            if ($exp === false || $exp <= time()) {
                throw new ToolkitException(ToolkitError::EXPIRED, 'session token has expired');
            }
        }
        $this->claims = $claims;

        return $this->signedRequest('/check', ['token' => $this->token]);
    }

    // =====================================================================
    // 6) HEARTBEAT / LICENSE / HWID RESET / LOG
    // =====================================================================

    /** POST /heartbeat — keep the session alive. @return array<string,mixed> */
    public function heartbeat(): array
    {
        $this->requireToken();
        return $this->signedRequest('/heartbeat', ['token' => $this->token]);
    }

    /**
     * POST /license — redeem/upgrade a license key onto the logged-in user
     * (extend time / raise level).
     *
     * @return array<string,mixed>
     */
    public function license(string $key): array
    {
        $this->requireToken();
        return $this->signedRequest('/license', [
            'token'       => $this->token,
            'license_key' => $key,
        ], ['license_key']);
    }

    /** POST /hwid/reset — reset HWID (decrements the user's remaining resets). @return array<string,mixed> */
    public function resetHwid(): array
    {
        $this->requireToken();
        return $this->signedRequest('/hwid/reset', ['token' => $this->token]);
    }

    /**
     * POST /log — push a custom audit event.
     *
     * @param array<string,mixed> $details
     * @return array<string,mixed>
     */
    public function log(string $event, array $details = []): array
    {
        $this->requireToken();
        return $this->signedRequest('/log', [
            'token'   => $this->token,
            'event'   => $event,
            'details' => $details,
        ]);
    }

    // =====================================================================
    // 7) HWID
    // =====================================================================

    /**
     * Derive a stable per-machine fingerprint from OS-appropriate stable identifiers,
     * hashed with SHA-256. Override by passing an explicit $hwid to register/login, or
     * by subclassing / supplying your own value.
     *
     * Identifiers used (best-effort, OS-dependent):
     *   - Windows : MachineGuid (registry) + C: volume serial
     *   - Linux   : /etc/machine-id (or /var/lib/dbus/machine-id)
     *   - macOS   : IOPlatformUUID (ioreg)
     * Falls back to the primary MAC address if the above are unavailable. The raw value
     * is never transmitted — only its SHA-256 hex digest leaves the machine.
     */
    public function getHwid(): string
    {
        $raw = self::collectMachineId();
        if ($raw === '') {
            $raw = self::primaryMac() ?: php_uname();
        }
        return hash('sha256', $raw);
    }

    // =====================================================================
    // ACCESSORS
    // =====================================================================

    /** The cached PASETO session token, or null if not logged in. */
    public function getToken(): ?string
    {
        return $this->token;
    }

    /**
     * The decoded, verified claims of the current session, or null.
     * @return array<string,mixed>|null
     */
    public function getClaims(): ?array
    {
        return $this->claims;
    }

    /** Convenience: the current end-user's id/subject from the token claims, if present. */
    public function getCurrentUser(): ?string
    {
        if ($this->claims === null) {
            return null;
        }
        foreach (['sub', 'user_id', 'username'] as $k) {
            if (isset($this->claims[$k]) && is_string($this->claims[$k])) {
                return $this->claims[$k];
            }
        }
        return null;
    }

    public function isAuthenticated(): bool
    {
        return $this->token !== null;
    }

    /** The active handshake id, or null if init() has not run. */
    public function getHandshakeId(): ?string
    {
        return $this->handshakeId;
    }

    // =====================================================================
    // INTERNAL: transport
    // =====================================================================

    /** Unsigned POST used only by /init. @param array<string,mixed> $body @return array<string,mixed> */
    private function postRaw(string $path, array $body): array
    {
        $headers = ['Content-Type' => 'application/json'];
        [$status, $respBody] = $this->dispatch($path, $headers, self::jsonEncode($body));
        if ($status >= 400) {
            throw ToolkitException::fromResponse($status, $respBody);
        }
        $decoded = json_decode($respBody, true);
        if (!is_array($decoded)) {
            throw new ToolkitException(ToolkitError::INTERNAL, '/init response was not valid JSON');
        }
        return $decoded;
    }

    /**
     * @param array<string,string> $headers
     * @return array{0:int,1:string} [statusCode, responseBody]
     */
    private function dispatch(string $path, array $headers, string $body): array
    {
        $url = $this->baseUrl . $path;
        $res = ($this->transport)($url, $headers, $body);
        $status = (int) ($res['status'] ?? 0);
        $respBody = (string) ($res['body'] ?? '');
        return [$status, $respBody];
    }

    /**
     * Default cURL transport.
     * @param array<string,string> $headers
     * @return array{status:int,body:string}
     */
    private function curlTransport(string $url, array $headers, string $body): array
    {
        $ch = curl_init($url);
        $headerLines = [];
        foreach ($headers as $k => $v) {
            $headerLines[] = $k . ': ' . $v;
        }
        curl_setopt_array($ch, [
            CURLOPT_POST           => true,
            CURLOPT_POSTFIELDS     => $body,
            CURLOPT_HTTPHEADER     => $headerLines,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT        => 30,
            CURLOPT_CONNECTTIMEOUT => 10,
            // Always verify the server certificate + hostname.
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
        ]);
        $respBody = curl_exec($ch);
        if ($respBody === false) {
            $err = curl_error($ch);
            curl_close($ch);
            throw new ToolkitException(ToolkitError::NETWORK, 'transport error: ' . $err);
        }
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);
        return ['status' => $status, 'body' => (string) $respBody];
    }

    // =====================================================================
    // INTERNAL: HWID collection
    // =====================================================================

    private static function collectMachineId(): string
    {
        $os = strtoupper(substr(PHP_OS, 0, 3));

        if ($os === 'WIN') {
            $parts = [];
            $guid = @shell_exec('reg query "HKLM\\SOFTWARE\\Microsoft\\Cryptography" /v MachineGuid 2>NUL');
            if (is_string($guid) && preg_match('/MachineGuid\s+REG_SZ\s+([0-9A-Fa-f-]+)/', $guid, $m)) {
                $parts[] = $m[1];
            }
            $vol = @shell_exec('cmd /c vol C: 2>NUL');
            if (is_string($vol) && preg_match('/([0-9A-Fa-f]{4}-[0-9A-Fa-f]{4})/', $vol, $m)) {
                $parts[] = $m[1];
            }
            return implode('|', $parts);
        }

        if ($os === 'DAR') { // Darwin / macOS
            $out = @shell_exec('ioreg -rd1 -c IOPlatformExpertDevice 2>/dev/null');
            if (is_string($out) && preg_match('/IOPlatformUUID"\s*=\s*"([^"]+)"/', $out, $m)) {
                return $m[1];
            }
            return '';
        }

        // Linux / other Unix.
        foreach (['/etc/machine-id', '/var/lib/dbus/machine-id'] as $f) {
            if (is_readable($f)) {
                $id = trim((string) @file_get_contents($f));
                if ($id !== '') {
                    return $id;
                }
            }
        }
        return '';
    }

    private static function primaryMac(): string
    {
        $os = strtoupper(substr(PHP_OS, 0, 3));
        $out = $os === 'WIN'
            ? @shell_exec('getmac 2>NUL')
            : @shell_exec('ip link 2>/dev/null || ifconfig 2>/dev/null');
        if (is_string($out) && preg_match('/([0-9A-Fa-f]{2}([:-])[0-9A-Fa-f]{2}(\2[0-9A-Fa-f]{2}){4})/', $out, $m)) {
            return strtoupper(str_replace('-', ':', $m[1]));
        }
        return '';
    }

    // =====================================================================
    // INTERNAL: small helpers
    // =====================================================================

    private function requireSession(): void
    {
        if ($this->handshakeId === null || $this->hmacKey === null || $this->aesKey === null) {
            throw new ToolkitException(ToolkitError::INTERNAL, 'call init() before signed requests');
        }
    }

    private function requireToken(): void
    {
        $this->requireSession();
        if ($this->token === null) {
            throw new ToolkitException(ToolkitError::INVALID_CREDENTIALS, 'call login() first');
        }
    }

    /** @param array<string,mixed> $a */
    private static function requireString(array $a, string $key): string
    {
        if (!isset($a[$key]) || !is_string($a[$key]) || $a[$key] === '') {
            throw new ToolkitException(ToolkitError::INTERNAL, "missing field: {$key}");
        }
        return $a[$key];
    }

    /**
     * @param array<string,mixed> $a
     * @return string raw decoded bytes
     */
    private static function b64field(array $a, string $key, int $expectedLen): string
    {
        $raw = self::b64decode(self::requireString($a, $key));
        if ($raw === false || strlen($raw) !== $expectedLen) {
            throw new ToolkitException(ToolkitError::INTERNAL, "field {$key} is not {$expectedLen} bytes");
        }
        return $raw;
    }

    /** Strict base64 decode; also tolerant of base64url. @return string|false */
    private static function b64decode(string $s)
    {
        // Accept base64url too.
        $s = strtr($s, '-_', '+/');
        $pad = strlen($s) % 4;
        if ($pad > 0) {
            $s .= str_repeat('=', 4 - $pad);
        }
        return base64_decode($s, true);
    }

    /** @param array<string,mixed> $v */
    private static function jsonEncode(array $v): string
    {
        $s = json_encode($v, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if ($s === false) {
            throw new ToolkitException(ToolkitError::INTERNAL, 'json encode failed: ' . json_last_error_msg());
        }
        return $s;
    }
}
