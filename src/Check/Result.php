<?php
/**
 * @license MIT
 */

namespace FormGuard\Sdk\Check;

/** Outcome of a local check. Reason codes are the protocol v1 §5 codes. */
final class Result
{
    public const VALID = 'valid';
    public const INVALID = 'invalid';
    public const RISKY = 'risky';

    /** @var string email|phone|url */
    public $type;
    /** @var string valid|invalid|risky */
    public $status = self::VALID;
    /** @var string[] */
    public $reasons = [];
    /** @var string|null corrected domain for typo_suspected */
    public $suggestion;
    /** @var array<string,mixed> e.g. domain, host, calling_code, typo_source */
    public $details = [];

    public function __construct(string $type)
    {
        $this->type = $type;
    }

    public function add(string $reason, string $status): void
    {
        if (!in_array($reason, $this->reasons, true)) {
            $this->reasons[] = $reason;
        }
        if ($status === self::INVALID || ($status === self::RISKY && $this->status === self::VALID)) {
            $this->status = $status;
        }
    }

    public function has(string $reason): bool
    {
        return in_array($reason, $this->reasons, true);
    }
}
