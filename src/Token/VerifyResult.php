<?php
/**
 * @license MIT
 */

namespace FormGuard\Sdk\Token;

/**
 * Result of verifying a verdict token (spec §6, token v2).
 *
 * Token-level reasons (token unusable, caller falls back to fail_mode):
 *   malformed, sodium_missing, unknown_kid, bad_signature, bad_version, not_yet_valid,
 *   expired, site_mismatch, site_key_mismatch
 * Field-level reasons (token valid, but a field is not covered or not accepted):
 *   field_missing, type_mismatch, hash_mismatch, domain_mismatch, unhashable, status_rejected
 */
final class VerifyResult
{
    public const OK = 'ok';

    /** @var bool */
    public $accepted;
    /** @var string */
    public $reason;
    /** @var array<string,mixed>|null decoded payload when the signature was valid */
    public $payload;
    /** @var array<string,FieldVerdict> by field name */
    public $fields = [];

    /**
     * @param array<string,mixed>|null $payload
     * @param array<string,FieldVerdict> $fields
     */
    public function __construct(bool $accepted, string $reason, ?array $payload = null, array $fields = [])
    {
        $this->accepted = $accepted;
        $this->reason = $reason;
        $this->payload = $payload;
        $this->fields = $fields;
    }

    /** The token itself is authentic, current and for this site (fields may still fail). */
    public function tokenValid(): bool
    {
        return $this->payload !== null && !in_array($this->reason, self::tokenReasons(), true);
    }

    /** @return string[] */
    public static function tokenReasons(): array
    {
        return ['malformed', 'sodium_missing', 'unknown_kid', 'bad_signature', 'bad_version',
            'not_yet_valid', 'expired', 'site_mismatch', 'site_key_mismatch'];
    }

    public function field(string $name): ?FieldVerdict
    {
        return $this->fields[$name] ?? null;
    }
}
