<?php
/**
 * @license MIT
 */

namespace FormGuard\Sdk;

use FormGuard\Sdk\Token\VerifyResult;

/** The decision for one form submission (FormGuard::verify / FormGuard::verifyFields). */
final class Decision
{
    /** @var bool */
    public $accepted;
    /** @var array<int,array{field:string,reason:string}> one per blocking reason; field '' = the whole form */
    public $reasons;
    /** @var FieldOutcome[] */
    public $fields;
    /** @var string|null form-level visitor message when the form is blocked without a field to show it on */
    public $message;
    /** @var bool a token was submitted */
    public $tokenPresent;
    /** @var bool the token is authentic, current and for this site */
    public $tokenValid;
    /** @var string 'absent', 'ok', or a token/field reason (see VerifyResult) */
    public $tokenReason;
    /** @var VerifyResult|null low-level token result */
    public $result;

    /**
     * @param array<int,array{field:string,reason:string}> $reasons
     * @param FieldOutcome[] $fields
     */
    public function __construct(array $reasons, array $fields, ?string $message, bool $present, ?VerifyResult $result)
    {
        $this->accepted = $reasons === [];
        $this->reasons = $reasons;
        $this->fields = $fields;
        $this->message = $message;
        $this->tokenPresent = $present;
        $this->result = $result;
        $this->tokenValid = $result !== null && $result->tokenValid();
        $this->tokenReason = $result === null ? 'absent' : $result->reason;
    }

    public function blocked(): bool
    {
        return !$this->accepted;
    }

    public function field(string $name): ?FieldOutcome
    {
        foreach ($this->fields as $f) {
            if ($f->name === $name) {
                return $f;
            }
        }
        return null;
    }

    /** @return array<string,string> field name => visitor message, for the blocking fields */
    public function errors(): array
    {
        $out = [];
        foreach ($this->fields as $f) {
            if (!$f->accepted) {
                $out[$f->name] = (string) $f->message;
            }
        }
        return $out;
    }
}
