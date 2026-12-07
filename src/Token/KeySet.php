<?php
/**
 * Public Ed25519 keys by kid, as published at {api}/v1/keys.json.
 *
 * @license MIT
 */

namespace FormGuard\Sdk\Token;

use FormGuard\Sdk\Base64Url;

final class KeySet
{
    /** @var array<string,string> kid => raw 32-byte public key */
    private $keys = [];

    /**
     * @param array<string,string> $keys kid => base64url raw 32-byte key
     */
    public function __construct(array $keys = [])
    {
        foreach ($keys as $kid => $b64) {
            $this->add((string) $kid, (string) $b64);
        }
    }

    /**
     * Parse the key document (protocol v1 §6):
     *   {"v": 1, "alg": "Ed25519", "keys": {"<kid>": "<base64url raw 32-byte key>"}}
     * Anything else (other version/algorithm, invalid keys) yields an empty or partial set.
     */
    public static function fromJson(string $json): self
    {
        $data = json_decode($json, true);
        $set = new self();
        if (!is_array($data) || ($data['v'] ?? null) !== 1 || ($data['alg'] ?? null) !== 'Ed25519'
            || !isset($data['keys']) || !is_array($data['keys'])) {
            return $set;
        }
        foreach ($data['keys'] as $kid => $b64) {
            if (is_string($b64)) {
                $set->add((string) $kid, $b64);
            }
        }
        return $set;
    }

    /** @return bool false when the key is not a valid base64url 32-byte key */
    public function add(string $kid, string $b64url): bool
    {
        $raw = Base64Url::decode($b64url);
        if ($kid === '' || $raw === null || strlen($raw) !== 32) {
            return false;
        }
        $this->keys[$kid] = $raw;
        return true;
    }

    public function get(string $kid): ?string
    {
        return $this->keys[$kid] ?? null;
    }

    public function isEmpty(): bool
    {
        return $this->keys === [];
    }

    /** @return array<string,string> kid => base64url (for caching) */
    public function toArray(): array
    {
        $out = [];
        foreach ($this->keys as $kid => $raw) {
            $out[$kid] = Base64Url::encode($raw);
        }
        return $out;
    }
}
