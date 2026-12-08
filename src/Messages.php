<?php
/**
 * Visitor messages for reason codes, from src/messages.json — a byte-for-byte copy of the single
 * source open/spec/messages.json (tests/MessagesTest.php fails when the copy is stale; refresh it
 * with `cp open/spec/messages.json open/server-sdk/php/src/messages.json`).
 *
 * Logic ported from open/server-sdk/node/src/messages.ts (messageKey(), orderReasons(),
 * pickLanguage(), messageFor()), which open/spec/gen_messages.mjs generates.
 *
 * @license MIT
 */

namespace FormGuard\Sdk;

final class Messages
{
    /** @var array<string,mixed>|null */
    private static $data;

    /** @return array<string,mixed> */
    private static function data(): array
    {
        if (self::$data === null) {
            $d = json_decode((string) file_get_contents(__DIR__ . '/messages.json'), true);
            self::$data = is_array($d) ? $d : [];
        }
        return self::$data;
    }

    /** @return string[] built-in languages */
    public static function languages(): array
    {
        return self::data()['languages'] ?? ['en'];
    }

    /** Message key for a blocking reason (a typo without a suggestion gets the plain variant). */
    public static function key(string $type, string $reason, bool $hasSuggestion = true): string
    {
        $d = self::data();
        $key = $d['reasons'][$type][$reason] ?? $d['reasons']['any'][$reason] ?? ($d['fallback'] ?? 'generic');
        if (!$hasSuggestion && isset($d['without_suggestion'][$key]) && is_string($d['without_suggestion'][$key])) {
            return $d['without_suggestion'][$key];
        }
        return $key;
    }

    /**
     * Blocking reasons in message order (stable): typo_suspected first with a suggestion, last
     * without one; codes not in the priority list after the listed ones.
     *
     * @param string[] $reasons
     * @return string[]
     */
    public static function order(array $reasons, bool $hasSuggestion): array
    {
        $prio = self::data()['priority']['order'] ?? [];
        $n = count($prio);
        $ranked = [];
        foreach (array_values($reasons) as $i => $r) {
            $p = array_search($r, $prio, true);
            $rank = ($r === 'typo_suspected' && !$hasSuggestion) ? $n + 1 : ($p === false ? $n : $p);
            $ranked[] = [$rank, $i, $r];
        }
        usort($ranked, static function ($a, $b) {
            return $a[0] <=> $b[0] ?: $a[1] <=> $b[1];
        });
        return array_map(static function ($x) {
            return $x[2];
        }, $ranked);
    }

    /** Language base code ("nl-BE", "de-DE,de;q=0.9" -> "nl", "de"); "en" without a translation. */
    public static function language(?string $lang): string
    {
        $tag = strtolower(trim(explode(';', explode(',', (string) $lang)[0])[0]));
        $base = preg_split('/[-_]/', $tag)[0];
        return in_array($base, self::languages(), true) ? $base : 'en';
    }

    /**
     * Visitor message for a blocking reason. $suggestion is the full corrected value;
     * $overrides replaces texts by key; $lang picks a built-in language.
     *
     * @param array<string,string> $overrides
     */
    public static function forReason(string $type, string $reason, ?string $suggestion = null, array $overrides = [], ?string $lang = 'en'): string
    {
        $d = self::data();
        $key = self::key($type, $reason, $suggestion !== null && $suggestion !== '');
        $custom = [];
        foreach ($overrides as $k => $v) {
            if (!is_string($v) || $v === '') {
                continue;
            }
            $alias = $d['aliases'][$k] ?? null;
            if (is_string($alias)) {
                $custom[$alias] = $custom[$alias] ?? $v;
            } else {
                $custom[$k] = $v;
            }
        }
        $l = self::language($lang);
        $fallback = $d['fallback'] ?? 'generic';
        $text = $custom[$key] ?? $d['messages'][$key][$l] ?? $d['messages'][$key]['en']
            ?? $d['messages'][$fallback]['en'] ?? '';
        return ($suggestion !== null && $suggestion !== '') ? str_replace('{suggestion}', $suggestion, $text) : $text;
    }
}
