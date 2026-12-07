<?php
/**
 * FormGuard protocol v1, §2: email canonicalisation and hash.
 *
 * Ported from the reference implementation open/spec/gen_vectors.py, canonical_email()
 * and email_hash(). Must produce identical output for every vector in open/spec/vectors.json.
 *
 * Without ext-intl, IDNA (UTS-46) and NFC are not available. Then only ASCII domains with
 * an ASCII local part can be hashed; anything else is reported as "unsupported" (see
 * isUnsupported()) and callers skip token binding for that field and rely on local checks.
 *
 * @license MIT
 */

namespace FormGuard\Sdk;

final class Email
{
    /** Characters Python's str.strip() treats as whitespace. */
    private const WS = '\x{09}-\x{0D}\x{1C}-\x{20}\x{85}\x{A0}\x{1680}\x{2000}-\x{200A}\x{2028}\x{2029}\x{202F}\x{205F}\x{3000}';

    /** @var bool|null test hook: force the no-intl code path */
    public static $forceNoIntl = null;

    public static function intlAvailable(): bool
    {
        if (self::$forceNoIntl === true) {
            return false;
        }
        return function_exists('idn_to_ascii') && class_exists('Normalizer');
    }

    /** Unicode-aware trim matching Python str.strip(). Returns null on invalid UTF-8. */
    public static function trim(string $s): ?string
    {
        $r = preg_replace('/^[' . self::WS . ']+|[' . self::WS . ']+$/u', '', $s);
        return $r === null ? null : $r;
    }

    /**
     * Unicode lowercase matching Python str.lower(), including the Final_Sigma rule
     * (Unicode §3.13): U+03A3 becomes U+03C2 (ς) when preceded by a cased letter
     * (skipping case-ignorable characters) and not followed by one, else U+03C3 (σ).
     * mb_strtolower() only applies that rule from PHP 8.3 on; older PHP always gives σ.
     * The rule is applied here on every version so all PHP releases agree with the
     * vectors. Without ext-intl (no IntlChar properties) this is plain mb_strtolower().
     *
     * Ported from CPython Objects/unicodeobject.c, handle_capital_sigma().
     */
    public static function lower(string $s): string
    {
        // "\xCE\xA3" = U+03A3 GREEK CAPITAL LETTER SIGMA in UTF-8
        if (strpos($s, "\xCE\xA3") === false || !class_exists('IntlChar') || self::$forceNoIntl === true) {
            return mb_strtolower($s, 'UTF-8');
        }
        $chars = preg_split('//u', $s, -1, PREG_SPLIT_NO_EMPTY);
        if ($chars === false) {
            return mb_strtolower($s, 'UTF-8');
        }
        $cps = array_map('mb_ord', $chars);
        $n = count($cps);
        $out = '';
        for ($i = 0; $i < $n; $i++) {
            if ($cps[$i] !== 0x03A3) {
                $out .= mb_strtolower($chars[$i], 'UTF-8');
                continue;
            }
            $j = $i - 1;
            while ($j >= 0 && self::caseIgnorable($cps[$j])) {
                $j--;
            }
            $final = $j >= 0 && self::cased($cps[$j]);
            if ($final) {
                $j = $i + 1;
                while ($j < $n && self::caseIgnorable($cps[$j])) {
                    $j++;
                }
                $final = $j === $n || !self::cased($cps[$j]);
            }
            $out .= $final ? "\u{03C2}" : "\u{03C3}";
        }
        return $out;
    }

    private static function cased(int $cp): bool
    {
        return (bool) \IntlChar::hasBinaryProperty($cp, \IntlChar::PROPERTY_CASED);
    }

    private static function caseIgnorable(int $cp): bool
    {
        return (bool) \IntlChar::hasBinaryProperty($cp, \IntlChar::PROPERTY_CASE_IGNORABLE);
    }

    /**
     * @return array{domain:string,canonical:string}|null null when not hashable
     */
    public static function canonicalize(string $raw): ?array
    {
        $r = self::run($raw);
        return is_array($r) ? $r : null;
    }

    /** Lowercase hex SHA-256 of the canonical address, or null when not hashable. */
    public static function hash(string $raw): ?string
    {
        $c = self::canonicalize($raw);
        return $c === null ? null : hash('sha256', $c['canonical']);
    }

    /**
     * True when the address could not be hashed only because ext-intl is missing
     * (non-ASCII domain or local part). Such fields skip token binding.
     */
    public static function isUnsupported(string $raw): bool
    {
        return self::run($raw) === 'unsupported';
    }

    /**
     * The domain as sent to the API (§2 step 3), or null.
     */
    public static function domain(string $raw): ?string
    {
        $c = self::canonicalize($raw);
        return $c === null ? null : $c['domain'];
    }

    /**
     * Convert a (lowercased) domain to ASCII per UTS-46 non-transitional.
     * Returns null when invalid, 'unsupported' marker via $unsupported when intl is missing.
     */
    public static function toAscii(string $domain, ?bool &$unsupported = null): ?string
    {
        $unsupported = false;
        if ($domain === '') {
            return null;
        }
        if (self::intlAvailable()) {
            $info = [];
            // Exactly the flags named in protocol v1 §2 step 3.
            $flags = IDNA_NONTRANSITIONAL_TO_ASCII | IDNA_USE_STD3_RULES | IDNA_CHECK_BIDI
                | IDNA_CHECK_CONTEXTJ;
            $out = idn_to_ascii($domain, $flags, INTL_IDNA_VARIANT_UTS46, $info);
            if ($out === false || !empty($info['errors'])) {
                return null;
            }
            // Python's idna rejects empty labels; ICU tolerates some of them.
            foreach (explode('.', $out) as $label) {
                if ($label === '') {
                    return null;
                }
            }
            // ICU's UTS-46 accepts symbols and emoji (e.g. ☃.com) that IDNA2008 marks
            // DISALLOWED and the reference implementation rejects. Re-check the mapped labels:
            // no symbol code points (general category S*). Other IDNA2008 DISALLOWED classes
            // are not re-checked here; see README "Known differences".
            if (strpos($out, 'xn--') !== false) {
                $u = idn_to_utf8($out, IDNA_NONTRANSITIONAL_TO_UNICODE, INTL_IDNA_VARIANT_UTS46);
                if ($u === false || preg_match('/\p{S}/u', $u)) {
                    return null;
                }
            }
            return $out;
        }
        if (preg_match('/[^\x00-\x7F]/', $domain)) {
            $unsupported = true;
            return null;
        }
        return self::asciiDomainValid($domain) ? $domain : null;
    }

    /** LDH validation equivalent to what Python idna enforces on ASCII labels. */
    public static function asciiDomainValid(string $domain): bool
    {
        if (strlen($domain) > 253) {
            return false;
        }
        foreach (explode('.', $domain) as $label) {
            $len = strlen($label);
            if ($len === 0 || $len > 63) {
                return false;
            }
            if (!preg_match('/^[a-z0-9-]+$/', $label)) {
                return false;
            }
            if ($label[0] === '-' || $label[$len - 1] === '-') {
                return false;
            }
            if ($len >= 4 && substr($label, 2, 2) === '--' && strncmp($label, 'xn--', 4) !== 0) {
                return false;
            }
        }
        return true;
    }

    /**
     * @return array{domain:string,canonical:string}|string|null  array on success,
     *         'unsupported' when intl is needed but missing, null when not hashable
     */
    private static function run(string $raw)
    {
        // 1. trim (Unicode whitespace)
        $s = self::trim($raw);
        if ($s === null) {
            return null;
        }
        // 2. split at the last @
        $at = strrpos($s, '@');
        if ($at === false || $at === 0 || $at === strlen($s) - 1) {
            return null;
        }
        $local = substr($s, 0, $at);
        $domain = substr($s, $at + 1);

        // 3. domain: lowercase, strip one trailing dot, IDNA
        $domain = self::lower($domain);
        if (substr($domain, -1) === '.') {
            $domain = substr($domain, 0, -1);
        }
        $unsupported = false;
        $ascii = self::toAscii($domain, $unsupported);
        if ($ascii === null) {
            return $unsupported ? 'unsupported' : null;
        }
        $domain = $ascii;

        // 4. local part: NFC, lowercase
        if (self::intlAvailable()) {
            $nfc = \Normalizer::normalize($local, \Normalizer::FORM_C);
            if ($nfc === false || $nfc === null) {
                return null;
            }
            $local = $nfc;
        } elseif (preg_match('/[^\x00-\x7F]/', $local)) {
            return 'unsupported';
        }
        $local = self::lower($local);

        // 5. drop +tag (only when something remains before the +)
        $plus = strpos($local, '+');
        if ($plus !== false && $plus > 0) {
            $local = substr($local, 0, $plus);
        }

        // 6. gmail dot rule; the reference keeps the original if removing dots empties it
        $canonDomain = $domain;
        if ($domain === 'gmail.com' || $domain === 'googlemail.com') {
            $nodots = str_replace('.', '', $local);
            if ($nodots !== '') {
                $local = $nodots;
            }
            $canonDomain = 'gmail.com';
        }

        return ['domain' => $domain, 'canonical' => $local . '@' . $canonDomain];
    }
}
