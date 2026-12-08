<?php
/**
 * Site rules: which of the API's reasons block a submission — the one blocking table of
 * open/spec/README.md §5. The SDK keeps no list of "hard" reasons of its
 * own; the decision is driven by the API's status, exactly as the browser script does it
 * (open/widget/src/verdict.ts blockingReasons()/riskyRule(), defaults from
 * open/widget/src/config.ts defaults()); ported from
 * open/server-sdk/python/src/formguard_verify/policy.py:
 *
 *  - `invalid` always blocks, for all its reasons except the informational `free_provider` and `typo_confirmed`
 *    (no reason given: `invalid`);
 *  - `risky` blocks for the reasons whose site rule is on; a risky reason not in the table
 *    (added later) blocks only with block_risky; `free_provider` and `typo_confirmed` never block;
 *  - `valid` and `unknown` never block.
 *
 * Unknown rule names (also the v1 block_role / block_gibberish, removed with their reasons) are
 * accepted and ignored.
 *
 * @license MIT
 */

namespace FormGuard\Sdk;

final class Policy
{
    /** Risky reasons and their rules per field type (spec §5 table). */
    public const RULED = [
        'email' => ['typo_suspected' => 'block_typos', 'parked_domain' => 'block_parked'],
        'phone' => ['premium_rate' => 'block_premium_rate', 'voip' => 'block_voip'],
        'url' => ['unreachable' => 'block_unreachable', 'parked_domain' => 'block_parked'],
    ];

    /** Spec §5 defaults (the same as the widget's). */
    public const DEFAULTS = [
        'block_typos' => true,
        'block_premium_rate' => true,
        'block_parked' => false,
        'block_voip' => false,
        'block_unreachable' => false,
        'block_risky' => false,
    ];

    private const INFORMATIONAL = ['free_provider', 'typo_confirmed'];

    /** @var array<string,bool> */
    private $rules;

    /**
     * @param array<string,mixed> $rules overrides of DEFAULTS (snake_case, or the Node SDK's camelCase)
     */
    public function __construct(array $rules = [])
    {
        $this->rules = self::DEFAULTS;
        foreach ($rules as $k => $v) {
            $k = strtolower((string) preg_replace('/(?<!^)[A-Z]/', '_$0', (string) $k));
            if ($k === 'block_typo') {
                $k = 'block_typos'; // the widget's name (blockTypo)
            }
            if (array_key_exists($k, self::DEFAULTS) && $v !== null) {
                $this->rules[$k] = (bool) $v;
            }
        }
    }

    public function rule(string $name): bool
    {
        return !empty($this->rules[$name]);
    }

    /**
     * Reasons that block (empty = accept), from the API's status and reasons for a field.
     *
     * @param string[] $reasons
     * @return string[]
     */
    public function blocking(string $type, array $reasons, ?string $apiStatus = null): array
    {
        $out = [];
        if ($apiStatus === 'invalid') {
            foreach ($reasons as $r) {
                if (!in_array($r, self::INFORMATIONAL, true)) {
                    $out[] = $r;
                }
            }
            return $out ? array_values(array_unique($out)) : ['invalid'];
        }
        if ($apiStatus === 'risky') {
            $table = self::RULED[$type] ?? [];
            foreach ($reasons as $r) {
                if (!in_array($r, self::INFORMATIONAL, true) && $this->rule($table[$r] ?? 'block_risky')) {
                    $out[] = $r;
                }
            }
            return array_values(array_unique($out));
        }
        return []; // valid, unknown (§5: never blocks)
    }
}
