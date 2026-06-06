<?php

declare(strict_types=1);

namespace Toolkit;

/**
 * The error taxonomy surfaced by the SDK.
 *
 * The server returns opaque, uniform errors (no user enumeration). The SDK maps those,
 * plus its own local verification failures, onto this enum. Any signature, nonce,
 * timestamp, decryption, or token failure is a hard authorization failure.
 */
enum ToolkitError: string
{
    case INVALID_CREDENTIALS = 'invalid_credentials';
    case HWID_MISMATCH       = 'hwid_mismatch';
    case BANNED              = 'banned';
    case EXPIRED             = 'expired';
    case RATE_LIMITED        = 'rate_limited';
    case INVALID_SIGNATURE   = 'invalid_signature';
    case REPLAY_DETECTED     = 'replay_detected';

    // Transport / local-only conditions (not server taxonomy but useful to callers).
    case NETWORK  = 'network';
    case INTERNAL = 'internal';

    /** Map a server-provided error code string onto the enum, defaulting to INTERNAL. */
    public static function fromCode(?string $code): self
    {
        if ($code === null) {
            return self::INTERNAL;
        }
        foreach (self::cases() as $c) {
            if ($c->value === $code) {
                return $c;
            }
        }
        return self::INTERNAL;
    }

    /** Map an HTTP status to a reasonable default when no explicit code is provided. */
    public static function fromHttpStatus(int $status): self
    {
        return match ($status) {
            401, 403 => self::INVALID_CREDENTIALS,
            409      => self::REPLAY_DETECTED,
            429      => self::RATE_LIMITED,
            default  => self::INTERNAL,
        };
    }
}
