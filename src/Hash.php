<?php
/**
 * FormGuard protocol v1, §2–3: binding hashes.
 *
 * @license MIT
 */

namespace FormGuard\Sdk;

final class Hash
{
    /** §2 email hash (null when not hashable). */
    public static function email(string $raw): ?string
    {
        return Email::hash($raw);
    }

    /** §3 value hash for phone/URL: sha256 hex of the trimmed raw string. */
    public static function value(string $raw): string
    {
        // Ported from open/spec/gen_vectors.py value_hash(): Python str.strip() semantics.
        $t = Email::trim($raw);
        return hash('sha256', $t === null ? trim($raw) : $t);
    }

    /** Binding hash for a field type: 'email' uses §2, everything else §3. */
    public static function forField(string $type, string $raw): ?string
    {
        return $type === 'email' ? self::email($raw) : self::value($raw);
    }
}
