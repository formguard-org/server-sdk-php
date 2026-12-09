<?php
/**
 * @license MIT
 */

namespace FormGuard\Sdk;

/** The decision for one submitted field. */
final class FieldOutcome
{
    /** @var string */
    public $name;
    /** @var string email|phone|url */
    public $type;
    /** @var bool false when the field blocks the submission */
    public $accepted = true;
    /** @var string[] blocking reasons in message order; empty when accepted */
    public $blocking = [];
    /** @var string valid|invalid|risky|unknown — the API status from the token (unknown without one) */
    public $status = 'unknown';
    /** @var string[] the API's reason codes */
    public $reasons = [];
    /** @var string local (value syntax, spec §2.1: status invalid, reasons[0] the syntax reason) | api (verdict from the token) | none (no usable verdict) | empty (nothing submitted) */
    public $source = 'none';
    /** @var string|null token binding (bound|missing|type_mismatch|hash_mismatch|domain_mismatch|unhashable|empty); null without a usable token */
    public $binding;
    /** @var string|null visitor message for blocking[0]; null when accepted */
    public $message;

    public function __construct(string $name, string $type)
    {
        $this->name = $name;
        $this->type = $type;
    }
}
