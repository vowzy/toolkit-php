<?php

declare(strict_types=1);

namespace Toolkit;

/**
 * PASETO v4.public verifier (Ed25519 signatures).
 *
 * Only verification is implemented; the SDK never signs tokens. It verifies the
 * server-issued session token with the app's Ed25519 public key. Signing happens
 * server-side with the private key.
 *
 * Spec: https://github.com/paseto-standard/paseto-spec
 * Format:  v4.public.<base64url(message || signature)>[.<base64url(footer)>]
 * Signed:  PAE([ "v4.public", message, footer, implicit_assertion ]) with Ed25519.
 *
 * To use a maintained library instead, install `paragonie/paseto` (^3.x) and replace
 * verifyV4Public() with its public parser:
 *
 *     $key   = new \ParagonIE\Paseto\Keys\Version4\AsymmetricPublicKey($rawPubKey);
 *     $token = \ParagonIE\Paseto\Parser::getPublic($key)->parse($tokenString);
 *     $claims = $token->getClaims();
 */
final class Paseto
{
    private const HEADER = 'v4.public.';

    /**
     * Verify a PASETO v4.public token offline and return its decoded claims.
     *
     * @param string $token        The full `v4.public.…` token string.
     * @param string $publicKeyRaw Raw 32-byte Ed25519 public key.
     * @param string $footer       Expected footer (default empty).
     * @param string $implicit     Implicit assertion (default empty).
     * @return array<string,mixed> Decoded claims.
     *
     * @throws ToolkitException INVALID_SIGNATURE on any malformed token / bad signature.
     */
    public static function verifyV4Public(
        string $token,
        string $publicKeyRaw,
        string $footer = '',
        string $implicit = ''
    ): array {
        if (strlen($publicKeyRaw) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
            throw new ToolkitException(ToolkitError::INVALID_SIGNATURE, 'invalid Ed25519 public key length');
        }
        if (!str_starts_with($token, self::HEADER)) {
            throw new ToolkitException(ToolkitError::INVALID_SIGNATURE, 'not a v4.public token');
        }

        $parts = explode('.', $token);
        // v4 . public . payload [ . footer ]
        if (count($parts) !== 3 && count($parts) !== 4) {
            throw new ToolkitException(ToolkitError::INVALID_SIGNATURE, 'malformed token');
        }

        $rawPayload = self::b64urlDecode($parts[2]);
        if ($rawPayload === false || strlen($rawPayload) <= SODIUM_CRYPTO_SIGN_BYTES) {
            throw new ToolkitException(ToolkitError::INVALID_SIGNATURE, 'malformed token payload');
        }

        $providedFooter = '';
        if (count($parts) === 4) {
            $decodedFooter = self::b64urlDecode($parts[3]);
            if ($decodedFooter === false) {
                throw new ToolkitException(ToolkitError::INVALID_SIGNATURE, 'malformed footer');
            }
            $providedFooter = $decodedFooter;
        }

        // Constant-time footer check.
        if (!hash_equals($footer, $providedFooter)) {
            throw new ToolkitException(ToolkitError::INVALID_SIGNATURE, 'footer mismatch');
        }

        $sigLen    = SODIUM_CRYPTO_SIGN_BYTES; // 64
        $message   = substr($rawPayload, 0, strlen($rawPayload) - $sigLen);
        $signature = substr($rawPayload, -$sigLen);

        // Pre-Auth Encoding over the v4.public header, message, footer, implicit assertion.
        $m2 = self::pae(['v4.public', $message, $providedFooter, $implicit]);

        $ok = sodium_crypto_sign_verify_detached($signature, $m2, $publicKeyRaw);
        if (!$ok) {
            throw new ToolkitException(ToolkitError::INVALID_SIGNATURE, 'PASETO signature verification failed');
        }

        $claims = json_decode($message, true);
        if (!is_array($claims)) {
            throw new ToolkitException(ToolkitError::INVALID_SIGNATURE, 'token payload is not valid JSON');
        }
        return $claims;
    }

    /**
     * PASETO Pre-Authentication Encoding (PAE).
     * PAE(pieces) = LE64(count) || foreach piece: LE64(len(piece)) || piece
     *
     * @param string[] $pieces
     */
    private static function pae(array $pieces): string
    {
        $out = self::le64(count($pieces));
        foreach ($pieces as $p) {
            $out .= self::le64(strlen($p)) . $p;
        }
        return $out;
    }

    /** Little-endian unsigned 64-bit length, high bit of MSB cleared per PASETO PAE. */
    private static function le64(int $n): string
    {
        $out = '';
        for ($i = 0; $i < 8; $i++) {
            if ($i === 7) {
                $n &= 0x7F; // clear the top bit of the most-significant byte
            }
            $out .= chr($n & 0xFF);
            $n >>= 8;
        }
        return $out;
    }

    /** @return string|false */
    private static function b64urlDecode(string $s)
    {
        $s = strtr($s, '-_', '+/');
        $pad = strlen($s) % 4;
        if ($pad > 0) {
            $s .= str_repeat('=', 4 - $pad);
        }
        return base64_decode($s, true);
    }
}
