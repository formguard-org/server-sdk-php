<?php
/**
 * Local verification of FormGuard verdict tokens (spec §6, token v2).
 *
 * token = base64url(payload_json) "." base64url(ed25519_signature(payload_json))
 *
 * Payload: {"v": 2, "kid", "sd", "sk"?, "iat", "exp", "f": [...]}. The verifier is configured
 * with the site's domain (`sd`, already a site domain, must equal Site::normalize() of it) and
 * optionally a site key (then `sk` must equal it). Only `v` 2 is accepted. An email entry binds
 * both the hash and the checked domain `d` (spec §2 step 3) to the submitted value.
 *
 * @license MIT
 */

namespace FormGuard\Sdk\Token;

use FormGuard\Sdk\Base64Url;
use FormGuard\Sdk\Email;
use FormGuard\Sdk\Hash;
use FormGuard\Sdk\Site;

final class Verifier
{
    public const MAX_TOKEN_LENGTH = 16384;

    private const FIELD_REASON = [
        FieldVerdict::BOUND => 'status_rejected',
        FieldVerdict::MISSING => 'field_missing',
        FieldVerdict::TYPE_MISMATCH => 'type_mismatch',
        FieldVerdict::HASH_MISMATCH => 'hash_mismatch',
        FieldVerdict::DOMAIN_MISMATCH => 'domain_mismatch',
        FieldVerdict::UNHASHABLE => 'unhashable',
    ];

    /** @var KeySet */
    private $keys;
    /** @var string */
    private $site;
    /** @var string|null */
    private $siteKey;
    /** @var int */
    private $skew;
    /** @var callable():int */
    private $clock;

    /**
     * new Verifier($keys, 'example.com'), or with a site key: new Verifier($keys, 'example.com', 'fg_pub_…').
     */
    public function __construct(KeySet $keys, string $site, ?string $siteKey = null, int $skewSeconds = 60, ?callable $clock = null)
    {
        $this->keys = $keys;
        $this->site = Site::normalize($site);
        $this->siteKey = ($siteKey === null || $siteKey === '') ? null : $siteKey;
        $this->skew = $skewSeconds;
        $this->clock = $clock ?: static function (): int {
            return time();
        };
    }

    /**
     * Check signature, version, time window, site and site key. Does not look at fields.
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
        if (($payload['v'] ?? null) !== 2) {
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
        if ($this->site === '' || !is_string($payload['sd'] ?? null)
            || !hash_equals($this->site, $payload['sd'])) {
            return new VerifyResult(false, 'site_mismatch', $payload);
        }
        if ($this->siteKey !== null
            && (!is_string($payload['sk'] ?? null) || !hash_equals($this->siteKey, $payload['sk']))) {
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
                $reason = self::FIELD_REASON[$fv->binding];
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
        $domain = null;
        if ($type === 'email') {
            $c = Email::canonicalize($value);
            if ($c === null) {
                // Not hashable (spec §2): never sent to the API, a syntax error in every mode.
                // (Also when only ext-intl is missing for an internationalised address: then no
                // binding is possible here; FormGuard::verify() treats that as "no verdict".)
                $fv = new FieldVerdict($name, $type, FieldVerdict::UNHASHABLE);
                $fv->reasons = ['syntax'];
                $fv->statusAccepted = false;
                return $fv;
            }
            $hash = hash('sha256', $c['canonical']);
            $domain = $c['domain'];
        } else {
            $hash = Hash::value($value);
        }
        $sameName = false;
        $sameType = false;
        $sameHash = false;
        foreach ($entries as $e) {
            if (!is_array($e) || ($e['n'] ?? null) !== $name) {
                continue;
            }
            $sameName = true;
            // The type the API checked (`t`) must be the type the site declared for this field
            // (spec §6): a verdict for an email does not cover a phone or URL field, whatever its hash.
            if (($e['t'] ?? null) !== $type) {
                continue;
            }
            $sameType = true;
            if (!is_string($e['h'] ?? null) || !hash_equals(strtolower($e['h']), $hash)) {
                continue;
            }
            // The token binds the domain the API checked (`d`, spec §2 step 3): googlemail.com
            // and gmail.com addresses share a hash but are different domains.
            if ($domain !== null && (!is_string($e['d'] ?? null) || !hash_equals($domain, strtolower($e['d'])))) {
                $sameHash = true;
                continue;
            }
            $fv = new FieldVerdict($name, $type, FieldVerdict::BOUND);
            $fv->status = is_string($e['s'] ?? null) ? $e['s'] : 'unknown';
            $fv->reasons = isset($e['r']) && is_array($e['r']) ? array_values(array_filter($e['r'], 'is_string')) : [];
            $fv->statusAccepted = in_array($fv->status, $acceptStatuses, true);
            if ($type === 'phone' && is_string($e['c'] ?? null) && preg_match('/^[A-Z]{2}$/', $e['c'])) {
                $fv->country = $e['c'];
            }
            return $fv;
        }
        if ($sameHash) {
            return new FieldVerdict($name, $type, FieldVerdict::DOMAIN_MISMATCH);
        }
        if ($sameType) {
            return new FieldVerdict($name, $type, FieldVerdict::HASH_MISMATCH);
        }
        return new FieldVerdict($name, $type, $sameName ? FieldVerdict::TYPE_MISMATCH : FieldVerdict::MISSING);
    }
}
