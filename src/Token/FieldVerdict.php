<?php
/**
 * @license MIT
 */

namespace FormGuard\Sdk\Token;

/** Outcome of binding one submitted field to the token. */
final class FieldVerdict
{
    public const BOUND = 'bound';                 // entry found, hash matches
    public const MISSING = 'missing';             // no entry with this name
    public const TYPE_MISMATCH = 'type_mismatch'; // entry found, but the API checked it as another type (`t`)
    public const HASH_MISMATCH = 'hash_mismatch'; // entry found, value changed after the check
    public const DOMAIN_MISMATCH = 'domain_mismatch'; // email hash matches, but the API checked another domain (`d`)
    public const UNHASHABLE = 'unhashable';       // email cannot be hashed (spec §2; or no ext-intl): never binds
    public const EMPTY_VALUE = 'empty';           // nothing submitted: nothing to bind

    /** @var string */
    public $name;
    /** @var string email|phone|url */
    public $type;
    /** @var string one of the constants above */
    public $binding;
    /** @var string|null API status from the token (valid|invalid|risky|unknown) when bound */
    public $status;
    /** @var string[] API reason codes from the token when bound */
    public $reasons = [];
    /** @var bool status is one the site accepts */
    public $statusAccepted = true;
    /**
     * @var string|null phone only, when bound: the number's country as the API resolved it
     * (token `c`, ISO 3166-1 alpha-2), present whenever the API read a valid number; null
     * otherwise and in tokens from an API before 2026-12-08 (spec §6).
     */
    public $country = null;

    public function __construct(string $name, string $type, string $binding)
    {
        $this->name = $name;
        $this->type = $type;
        $this->binding = $binding;
    }

    /** True when this field blocks acceptance of the token. */
    public function isProblem(): bool
    {
        if (in_array($this->binding, [self::MISSING, self::TYPE_MISMATCH, self::HASH_MISMATCH, self::DOMAIN_MISMATCH, self::UNHASHABLE], true)) {
            return true;
        }
        return $this->binding === self::BOUND && !$this->statusAccepted;
    }
}
