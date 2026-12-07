<?php
/**
 * Offline verification of FormGuard verdict tokens (protocol v1 §6).
 *
 * token = base64url(payload_json) "." base64url(ed25519_signature(payload_json))
 *
 * @license MIT
 */

namespace FormGuard\Sdk\Token;

use FormGuard\Sdk\Base64Url;
use FormGuard\Sdk\Email;
use FormGuard\Sdk\Hash;

final class Verifier
{
    public const MAX_TOKEN_LENGTH = 16384;

    /** @var KeySet */
    private $keys;
    /** @var string */
    private $siteKey;
    /** @var int */
    private $skew;
    /** @var callable():int */
    private $clock;

    public function __construct(KeySet $keys, string $siteKey, int $skewSeconds = 60, ?callable $clock = null)
    {
        $this->keys = $keys;
        $this->siteKey = $siteKey;
        $this->skew = $skewSeconds;
        $this->clock = $clock ?: static function (): int {
            return time();
        };
    }

    /**
     * Check signature, version, time window and site key. Does not look at fields.
     */
    public function decode(string $token): VerifyResult
    {
        if (strlen($token) > self::MAX_TOKEN_LENGTH || substr_count($token, '.') !== 1) {
            return new VerifyResult(false, 'malformed');
        }
        [$p64, $s64] = explode('.', $token, 2);
        $payloadJson = Base64Url::decode($p64);
        $sig = Base64Url::decode($s64);
        if ($payloadJson === null || $sig === null || strlen($sig) !== 64) {
            return new VerifyResult(false, 'malformed');
        }
        $payload = json_decode($payloadJson, true);
        if (!is_array($payload) || !isset($payload['kid']) || !is_string($payload['kid'])) {
            return new VerifyResult(false, 'malformed');
        }
        if (!function_exists('sodium_crypto_sign_verify_detached')) {
            return new VerifyResult(false, 'sodium_missing');
        }
        $pub = $this->keys->get($payload['kid']);
        if ($pub === null) {
            return new VerifyResult(false, 'unknown_kid');
        }
        try {
            $ok = sodium_crypto_sign_verify_detached($sig, $payloadJson, $pub);
        } catch (\Throwable $e) {
            $ok = false;
        }
        if (!$ok) {
            return new VerifyResult(false, 'bad_signature');
        }
        // From here on the payload is authentic.
        if (($payload['v'] ?? null) !== 1) {
            return new VerifyResult(false, 'bad_version', $payload);
        }
        if (!is_int($payload['iat'] ?? null) || !is_int($payload['exp'] ?? null)) {
            return new VerifyResult(false, 'malformed', $payload);
        }
        $now = (int) call_user_func($this->clock);
        if ($payload['iat'] > $now + $this->skew) {
            return new VerifyResult(false, 'not_yet_valid', $payload);
        }
        if ($now >= $payload['exp'] + $this->skew) {
            return new VerifyResult(false, 'expired', $payload);
        }
        if (!is_string($payload['sk'] ?? null) || !hash_equals($this->siteKey, $payload['sk'])) {
            return new VerifyResult(false, 'site_key_mismatch', $payload);
        }
        if (!isset($payload['f']) || !is_array($payload['f'])) {
            return new VerifyResult(false, 'malformed', $payload);
        }
        return new VerifyResult(true, VerifyResult::OK, $payload);
    }

    /**
     * Full §6 verification.
     *
     * @param array<int,array{name:string,type:string,value:string}> $fields the protected
     *        fields of the submission (type email|phone|url, value as submitted)
     * @param string[] $acceptStatuses API statuses the site accepts (`unknown` never blocks
     *        per §5, so it is always accepted)
     */
    public function verify(string $token, array $fields, array $acceptStatuses = ['valid', 'unknown']): VerifyResult
    {
        $base = $this->decode($token);
        if (!$base->accepted) {
            return $base;
        }
        if (!in_array('unknown', $acceptStatuses, true)) {
            $acceptStatuses[] = 'unknown';
        }
        $entries = $base->payload['f'];
        $verdicts = [];
        $reason = VerifyResult::OK;
        foreach ($fields as $field) {
            $name = (string) $field['name'];
            $type = (string) $field['type'];
            $value = (string) $field['value'];
            $fv = $this->bindField($entries, $name, $type, $value, $acceptStatuses);
            $verdicts[$name] = $fv;
            if ($reason === VerifyResult::OK && $fv->isProblem()) {
                $reason = $fv->binding === FieldVerdict::BOUND ? 'status_rejected'
                    : ($fv->binding === FieldVerdict::MISSING ? 'field_missing' : 'hash_mismatch');
            }
        }
        return new VerifyResult($reason === VerifyResult::OK, $reason, $base->payload, $verdicts);
    }

    /**
     * @param array<int,mixed> $entries
     * @param string[] $acceptStatuses
     */
    private function bindField(array $entries, string $name, string $type, string $value, array $acceptStatuses): FieldVerdict
    {
        $trimmed = Email::trim($value);
        if ($trimmed === null || $trimmed === '') {
            return new FieldVerdict($name, $type, FieldVerdict::EMPTY_VALUE);
        }
        $hash = Hash::forField($type, $value);
        if ($hash === null) {
            // Email not hashable: either a syntax error (local checks reject it) or ext-intl is
            // missing for an internationalised address (local checks decide).
            return new FieldVerdict($name, $type, FieldVerdict::UNHASHABLE);
        }
        $sameName = false;
        foreach ($entries as $e) {
            if (!is_array($e) || ($e['n'] ?? null) !== $name) {
                continue;
            }
            $sameName = true;
            if (!is_string($e['h'] ?? null) || !hash_equals(strtolower($e['h']), $hash)) {
                continue;
            }
            $fv = new FieldVerdict($name, $type, FieldVerdict::BOUND);
            $fv->status = is_string($e['s'] ?? null) ? $e['s'] : 'unknown';
            $fv->reasons = isset($e['r']) && is_array($e['r']) ? array_values(array_filter($e['r'], 'is_string')) : [];
            $fv->statusAccepted = in_array($fv->status, $acceptStatuses, true);
            return $fv;
        }
        return new FieldVerdict($name, $type, $sameName ? FieldVerdict::HASH_MISMATCH : FieldVerdict::MISSING);
    }
}
