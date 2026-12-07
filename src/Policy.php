<?php
/**
 * Site rules: which reasons block a submission.
 *
 * The same rules apply to local results and to API verdicts carried in a token, so a site
 * that does not block free-mail providers is not overruled by an API verdict.
 *
 * Reason classes:
 *  - hard: the value is unusable (syntax, unparseable, domain_not_found, ...) — always blocks
 *  - ruled: blocks only when the matching rule is on (disposable, role_account, ...)
 *  - other API reasons: block when the API status is `invalid`, or `risky` with block_risky
 *
 * @license MIT
 */

namespace FormGuard\Sdk;

final class Policy
{
    public const HARD = [
        'email' => ['syntax', 'domain_not_found', 'no_mx', 'null_mx'],
        'phone' => ['unparseable', 'invalid_for_region', 'too_short', 'too_long', 'country_not_allowed'],
        'url' => ['syntax', 'unsupported_scheme', 'domain_not_found', 'private_address'],
    ];

    /** reason => rule name */
    public const RULED = [
        'disposable' => 'block_disposable',
        'role_account' => 'block_role',
        'free_provider' => 'block_free',
        'typo_suspected' => 'block_typos',
        'voip' => 'block_voip',
        'premium_rate' => 'block_premium_rate',
        'parked_domain' => 'block_parked',
        'gibberish' => 'block_gibberish',
        'unreachable' => 'block_unreachable',
    ];

    public const DEFAULTS = [
        'block_disposable' => true,
        'block_role' => false,
        'block_free' => false,
        'block_typos' => true,
        'block_voip' => false,
        'block_premium_rate' => true,
        'block_parked' => false,
        'block_gibberish' => false,
        'block_unreachable' => false,
        'block_risky' => false,
    ];

    /** @var array<string,bool> */
    private $rules;

    /**
     * @param array<string,bool> $rules overrides of DEFAULTS
     */
    public function __construct(array $rules = [])
    {
        $this->rules = array_merge(self::DEFAULTS, array_map('boolval', array_intersect_key($rules, self::DEFAULTS)));
    }

    public function rule(string $name): bool
    {
        return !empty($this->rules[$name]);
    }

    /**
     * Reasons that block, given the field type, reason codes and (optional) API status.
     *
     * @param string[] $reasons
     * @param array<string,mixed> $details local check details (typo_source)
     * @return string[] blocking reasons, empty = accept
     */
    public function blocking(string $type, array $reasons, ?string $apiStatus = null, array $details = []): array
    {
        if ($apiStatus === 'unknown') {
            return []; // §5: unknown never blocks
        }
        $hard = self::HARD[$type] ?? [];
        $out = [];
        $unclassified = [];
        foreach ($reasons as $reason) {
            if (in_array($reason, $hard, true)) {
                $out[] = $reason;
            } elseif (isset(self::RULED[$reason])) {
                // Edit-distance typo guesses are suggestions only; only typo-map hits block.
                if ($reason === 'typo_suspected' && ($details['typo_source'] ?? 'map') !== 'map') {
                    continue;
                }
                if ($this->rule(self::RULED[$reason])) {
                    $out[] = $reason;
                }
            } else {
                $unclassified[] = $reason;
            }
        }
        if ($apiStatus === 'invalid' || ($apiStatus === 'risky' && $this->rule('block_risky'))) {
            $out = array_merge($out, $unclassified);
            if (!$out && $apiStatus === 'invalid' && !$reasons) {
                $out[] = 'invalid';
            }
        }
        return array_values(array_unique($out));
    }
}
