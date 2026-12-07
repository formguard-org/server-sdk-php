<?php
/**
 * Local email checks (protocol v1 §7): syntax, disposable, role account, free provider,
 * typo suggestion. No network access.
 *
 * Syntax is pragmatic, not RFC 5322 complete: internationalised local parts and domains
 * (RFC 6531 / IDNA) are allowed; comments, IP-literal domains and dotless domains are not.
 *
 * @license MIT
 */

namespace FormGuard\Sdk\Check;

use FormGuard\Sdk\Email;

final class EmailCheck
{
    /** RFC 5322 atext plus any Unicode letter, mark or number. */
    private const ATOM = '[\p{L}\p{M}\p{N}!#$%&\'*+\/=?^_`{|}~-]+';

    /** @var Lists */
    private $lists;

    public function __construct(Lists $lists)
    {
        $this->lists = $lists;
    }

    public function check(string $raw): Result
    {
        $r = new Result('email');
        $s = Email::trim($raw);
        if ($s === null || $s === '' || !self::syntaxValid($s)) {
            $r->add('syntax', Result::INVALID);
            return $r;
        }
        $at = strrpos($s, '@');
        $local = substr($s, 0, $at);
        $domain = mb_strtolower(substr($s, $at + 1), 'UTF-8');
        if (substr($domain, -1) === '.') {
            $domain = substr($domain, 0, -1);
        }
        $unsupported = false;
        $ascii = Email::toAscii($domain, $unsupported);
        if ($ascii === null && !$unsupported) {
            $r->add('syntax', Result::INVALID);
            return $r;
        }
        // Without ext-intl a Unicode domain cannot be converted; list lookups then use the
        // Unicode form, which will simply not match the (ASCII) lists.
        $domain = $ascii ?? $domain;
        $r->details['domain'] = $domain;

        if ($this->lists->isDisposable($domain)) {
            $r->add('disposable', Result::RISKY);
        }
        if ($this->lists->isRole($local)) {
            $r->add('role_account', Result::RISKY);
        }
        if ($this->lists->isFreeProvider($domain)) {
            $r->add('free_provider', Result::RISKY);
        }
        $typo = $this->lists->typoMapLookup($domain);
        if ($typo !== null && $typo !== $domain) {
            $r->add('typo_suspected', Result::RISKY);
            $r->suggestion = $typo;
            $r->details['typo_source'] = 'map';
        } elseif ($typo === null && !$this->lists->isFreeProvider($domain) && !$this->lists->isDisposable($domain)) {
            // ($typo === $domain: a pinned real domain, e.g. skype.com, max.com — never "corrected")
            $near = $this->nearestTopDomain($domain);
            if ($near !== null) {
                $r->add('typo_suspected', Result::RISKY);
                $r->suggestion = $near;
                $r->details['typo_source'] = 'distance';
            }
        }
        return $r;
    }

    public static function syntaxValid(string $s): bool
    {
        if (mb_strlen($s, 'UTF-8') > 254 || preg_match('/[\p{Cc}\p{Zl}\p{Zp}]/u', $s)) {
            return false;
        }
        $at = strrpos($s, '@');
        if ($at === false || $at === 0 || $at === strlen($s) - 1) {
            return false;
        }
        $local = substr($s, 0, $at);
        $domain = substr($s, $at + 1);
        if (strlen($local) > 64) {
            return false;
        }
        $dotAtom = '/^' . self::ATOM . '(?:\.' . self::ATOM . ')*$/u';
        $quoted = '/^"(?:[^"\\\\\p{Cc}]|\\\\[^\p{Cc}])*"$/u';
        if (!preg_match($dotAtom, $local) && !preg_match($quoted, $local)) {
            return false;
        }
        if (substr($domain, -1) === '.') {
            $domain = substr($domain, 0, -1);
        }
        $label = '[\p{L}\p{M}\p{N}](?:[\p{L}\p{M}\p{N}-]*[\p{L}\p{M}\p{N}])?';
        // At least two labels; the TLD is letters (any script) or a punycode label.
        $re = '/^(?:' . $label . '\.)+(?:\p{L}[\p{L}\p{M}]+|xn--[a-z0-9-]+)$/iu';
        if (!preg_match($re, $domain)) {
            return false;
        }
        foreach (explode('.', $domain) as $l) {
            if (mb_strlen($l, 'UTF-8') > 63) {
                return false;
            }
        }
        return true;
    }

    /** A top domain at Damerau (OSA) distance 1, when the domain is not itself a top domain. */
    private function nearestTopDomain(string $domain): ?string
    {
        $top = $this->lists->topDomains();
        if (in_array($domain, $top, true) || strlen($domain) < 6) {
            return null;
        }
        foreach ($top as $t) {
            if (abs(strlen($t) - strlen($domain)) <= 1 && self::osaDistance($domain, $t) === 1) {
                return $t;
            }
        }
        return null;
    }

    /** Optimal string alignment distance (Levenshtein plus adjacent transposition), byte-wise. */
    public static function osaDistance(string $a, string $b): int
    {
        $la = strlen($a);
        $lb = strlen($b);
        $d = [];
        for ($i = 0; $i <= $la; $i++) {
            $d[$i] = [$i];
        }
        for ($j = 0; $j <= $lb; $j++) {
            $d[0][$j] = $j;
        }
        for ($i = 1; $i <= $la; $i++) {
            for ($j = 1; $j <= $lb; $j++) {
                $cost = $a[$i - 1] === $b[$j - 1] ? 0 : 1;
                $d[$i][$j] = min($d[$i - 1][$j] + 1, $d[$i][$j - 1] + 1, $d[$i - 1][$j - 1] + $cost);
                if ($i > 1 && $j > 1 && $a[$i - 1] === $b[$j - 2] && $a[$i - 2] === $b[$j - 1]) {
                    $d[$i][$j] = min($d[$i][$j], $d[$i - 2][$j - 2] + 1);
                }
            }
        }
        return $d[$la][$lb];
    }
}
