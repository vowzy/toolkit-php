<?php

declare(strict_types=1);

namespace Toolkit;

/**
 * The single exception type thrown by the SDK. Carries a {@see ToolkitError} so callers
 * can branch on a stable enum (e.g. invalid_credentials, hwid_mismatch, banned, expired,
 * rate_limited, invalid_signature, replay_detected) without parsing strings.
 */
final class ToolkitException extends \RuntimeException
{
    private ToolkitError $error;

    public function __construct(ToolkitError $error, string $message = '', ?\Throwable $previous = null)
    {
        parent::__construct($message !== '' ? $message : $error->value, 0, $previous);
        $this->error = $error;
    }

    public function getError(): ToolkitError
    {
        return $this->error;
    }

    /** True when the error code matches the given enum case. */
    public function is(ToolkitError $error): bool
    {
        return $this->error === $error;
    }

    /**
     * Build an exception from an HTTP error response. Reads an optional
     * `{ "error": "<code>" }` and otherwise falls back to the HTTP status.
     */
    public static function fromResponse(int $status, string $body): self
    {
        $code = null;
        $decoded = json_decode($body, true);
        if (is_array($decoded)) {
            foreach (['error', 'code', 'error_code'] as $k) {
                if (isset($decoded[$k]) && is_string($decoded[$k])) {
                    $code = $decoded[$k];
                    break;
                }
            }
        }
        $error = $code !== null
            ? ToolkitError::fromCode($code)
            : ToolkitError::fromHttpStatus($status);

        return new self($error, "request failed (HTTP {$status}): {$error->value}");
    }
}
