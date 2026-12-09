<?php
/**
 * FormGuard value syntax (spec open/spec/README.md §2.1): email, phone and URL.
 *
 * Ported from the reference implementation open/spec/syntax.py (check(), fallback(), email(),
 * phone(), phone_digits(), url(), host_shape(), _local_ok(), _phone_split()). Must give the
 * same answer for every case in open/spec/syntax-vectors.json (tests/SyntaxTest.php).
 *
 * Every client decides syntax itself: the API never sees an email's local part (§1), and a
 * check that needs no network also works when the API is down. The WordPress plugin bundles
 * this class (open/wordpress/build.sh copies src/ to formguard/lib/sdk/).
 *
 *     Syntax::check($type, $value)    null (passes) or 'syntax' | 'unsupported_scheme'
 *     Syntax::fallback($type, $value) the same, plus 'too_short' / 'too_long' for a phone
 *                                     number; only when the API gave no answer for the value
 *
 * An empty value is not a value: callers skip it (check() of '' gives 'syntax' for email and
 * phone, like the reference). Invalid UTF-8 gives 'syntax'.
 *
 * PHP >= 7.4, ext-mbstring, PCRE with Unicode properties (\p{L} …). Character categories come
 * from PCRE's Unicode tables; the vectors avoid code points assigned after Unicode 15.0.
 *
 * @license MIT
 */

namespace FormGuard\Sdk;

final class Syntax
{
    /** Maximum length per type, in code points (after trimming). */
    public const MAX_LENGTH = ['email' => 254, 'phone' => 64, 'url' => 2048];

    /** Phone digit bounds for the fallback (no API answer): [min, max] Nd digits. */
    public const PHONE_DIGITS = ['plus' => [6, 17], 'national' => [4, 17]];

    /**
     * Extension words, in the order of syntax-vectors.json `phone_extension_words`
     * (syntax.py EXT_WORDS); matched longest first, case-insensitive.
     */
    public const EXTENSION_WORDS = ['ext', 'ext.', 'ex', 'extension', 'extensión', 'x', '#', 'dw', 'dw.', 'доб',
        'доб.', 'вн', 'вн.', 'poste', 'int', 'int.', 'wew', 'wew.', 'w.', 'ต่อ', 'เบอร์ต่อ', 'داخلی', 'שלוחה'];

    /** RFC 5322 atext (syntax.py ATEXT), as a PCRE character class body. */
    private const ATEXT = 'A-Za-z0-9!#$%&\'*+\/=?^_`{|}~\-';

    /** Label separators UTS-46 maps to "." (syntax.py DOTS). */
    private const DOTS = '.\x{3002}\x{FF0E}\x{FF61}';

    /** IDNA2008 CONTEXTO/CONTEXTJ code points allowed in a host label (syntax.py HOST_CONTEXT). */
    private const HOST_CONTEXT = '\x{00B7}\x{0375}\x{05F3}\x{05F4}\x{30FB}\x{200C}\x{200D}';

    /** Space separators, general category Zs (syntax.py SPACES). */
    private const SPACES = '\x{0020}\x{00A0}\x{1680}\x{2000}-\x{200A}\x{202F}\x{205F}\x{3000}';

    /** Plus signs (syntax.py PLUS). */
    private const PLUS = ['+', "\u{FF0B}"];

    /** Phone punctuation besides digits, spaces and Cf (syntax.py PHONE_PUNCT). */
    private const PHONE_PUNCT = '+\x{FF0B}\-\x{2010}-\x{2015}\x{2212}\x{FF0D}().\x{FF08}\x{FF09}\/\x{FF0F}\x{FF0E}';

    /** @var string|null */
    private static $extRe = null;

    /**
     * §2.1 syntax of one value: null when it passes, else the reason code.
     *
     * @param string $type 'email' | 'phone' | 'url'
     */
    public static function check(string $type, string $value): ?string
    {
        switch ($type) {
            case 'email':
                return self::email($value);
            case 'phone':
                return self::phone($value);
            case 'url':
                return self::url($value);
        }
        throw new \InvalidArgumentException('FormGuard Syntax::check(): type must be email, phone or url');
    }

    /**
     * §2.1 fallback, used only when the API gave no answer for the value (unreachable, timeout,
     * 429, 5xx; on a server: no valid token): check() plus the phone digit bounds.
     */
    public static function fallback(string $type, string $value): ?string
    {
        $r = self::check($type, $value);
        if ($r !== null || $type !== 'phone') {
            return $r;
        }
        [$n, $plus] = self::phoneDigits($value);
        [$lo, $hi] = self::PHONE_DIGITS[$plus ? 'plus' : 'national'];
        return $n < $lo ? 'too_short' : ($n > $hi ? 'too_long' : null);
    }

    /**
     * Number of Nd digits in the phone number (without an extension) and whether it has a plus.
     *
     * @return array{0:int,1:bool}
     */
    public static function phoneDigits(string $value): array
    {
        $s = Email::trim($value);
        if ($s === null) {
            return [0, false];
        }
        [$num] = self::phoneSplit($s);
        $n = preg_match_all('/\p{Nd}/u', $num);
        return [(int) $n, self::hasPlus($num)];
    }

    // ------------------------------------------------------------------ email

    private static function email(string $value): ?string
    {
        $s = Email::trim($value);
        if ($s === null || mb_strlen($s, 'UTF-8') > self::MAX_LENGTH['email']) {
            return 'syntax';
        }
        $at = strrpos($s, '@');
        if ($at === false) {
            return 'syntax';
        }
        if (!self::localOk(substr($s, 0, $at)) || !self::hostShape(substr($s, $at + 1), false)) {
            return 'syntax';
        }
        return null;
    }

    private static function localOk(string $local): bool
    {
        $bytes = strlen($local);
        if ($bytes < 1 || $bytes > 64) {
            return false;
        }
        foreach (explode('.', $local) as $atom) {
            // Each atom: atext, or a non-ASCII letter, mark or number. '' = a leading, trailing
            // or double dot.
            if (!preg_match('/^(?:[' . self::ATEXT . ']|(?![\x00-\x7F])[\p{L}\p{M}\p{N}])+$/uD', $atom)) {
                return false;
            }
        }
        return true;
    }

    /** §2.1 domain shape (email domain, URL host). */
    private static function hostShape(string $host, bool $trailingDot): bool
    {
        if ($trailingDot) {
            $host = (string) preg_replace('/[' . self::DOTS . ']$/uD', '', $host, 1);
        }
        $len = mb_strlen($host, 'UTF-8');
        if ($host === '' || $len > 253) {
            return false;
        }
        $labels = preg_split('/[' . self::DOTS . ']/u', $host);
        if ($labels === false || count($labels) < 2) {
            return false;
        }
        foreach ($labels as $lab) {
            if (!preg_match('/^[\p{L}\p{M}\p{Nd}\-' . self::HOST_CONTEXT . ']{1,63}$/uD', $lab)) {
                return false;
            }
            if (preg_match('/^[\-\p{M}]|-$/uD', $lab)) {
                return false; // starts with '-' or a mark, or ends with '-'
            }
            if (mb_substr($lab, 2, 2, 'UTF-8') === '--' && strtolower(substr($lab, 0, 4)) !== 'xn--') {
                return false;
            }
        }
        $tld = (string) end($labels);
        if (strtolower(substr($tld, 0, 4)) === 'xn--') {
            return strlen($tld) > 4 && preg_match('/^[A-Za-z0-9\-]+$/D', $tld) === 1;
        }
        return mb_strlen($tld, 'UTF-8') >= 2 && preg_match('/^[\p{L}\p{M}]+$/uD', $tld) === 1;
    }

    // ------------------------------------------------------------------ phone

    private static function phone(string $value): ?string
    {
        $s = Email::trim($value);
        if ($s === null || mb_strlen($s, 'UTF-8') > self::MAX_LENGTH['phone']) {
            return 'syntax';
        }
        [$num] = self::phoneSplit($s);
        // At least one digit; otherwise only Nd, Zs, Cf (invisible characters copied numbers
        // carry: ignored, never refused) and the phone punctuation.
        if (!preg_match('/\p{Nd}/u', $num)
            || !preg_match('/^[\p{Nd}\p{Zs}\p{Cf}' . self::PHONE_PUNCT . ']*$/uD', $num)) {
            return 'syntax';
        }
        $chars = preg_split('//u', $num, -1, PREG_SPLIT_NO_EMPTY) ?: [];
        $plus = [];
        foreach ($chars as $i => $c) {
            if (in_array($c, self::PLUS, true)) {
                $plus[] = $i;
            }
        }
        if (count($plus) > 1) {
            return 'syntax';
        }
        if ($plus) {
            // '+' only first (also right after an opening '(': "(+31) 6 …"), or last: right-to-left
            // pages write "966 5…+" so that it shows as "+966 5…". Spaces and Cf are ignored.
            $head = preg_replace('/[\p{Zs}\p{Cf}]/u', '', implode('', array_slice($chars, 0, $plus[0])));
            $tail = preg_replace('/[\p{Zs}\p{Cf}]/u', '', implode('', array_slice($chars, $plus[0] + 1)));
            if (!in_array($head, ['', '(', "\u{FF08}"], true) && $tail !== '') {
                return 'syntax';
            }
        }
        return null;
    }

    /**
     * (number part, extension digits or '').
     *
     * @return array{0:string,1:string}
     */
    private static function phoneSplit(string $s): array
    {
        if (preg_match(self::extRe(), $s, $m) && $m['num'] !== '' && preg_match('/\p{Nd}/u', $m['num'])) {
            return [$m['num'], $m['ext']];
        }
        return [$s, ''];
    }

    private static function extRe(): string
    {
        if (self::$extRe === null) {
            // Longest first; equal lengths keep the list order (Python's stable sort).
            $words = self::EXTENSION_WORDS;
            $order = array_keys($words);
            usort($order, static function (int $a, int $b) use ($words): int {
                $d = mb_strlen($words[$b], 'UTF-8') - mb_strlen($words[$a], 'UTF-8');
                return $d !== 0 ? $d : $a - $b;
            });
            $alt = [];
            foreach ($order as $i) {
                // Python's re.I also matches U+0130 and U+0131 for "i"; PCRE's /iu does not.
                // (Every other character of the words folds the same way in both.)
                $alt[] = str_replace('i', '[i\x{130}\x{131}]', preg_quote($words[$i], '/'));
            }
            // Python's '.' does not match "\n"; '$' matches at the end (the value is trimmed).
            self::$extRe = '/^(?P<num>[^\n]*?)[' . self::SPACES . ',;]*(?:' . implode('|', $alt) . '):?['
                . self::SPACES . ']*(?P<ext>\p{Nd}{1,7})$/iu';
        }
        return self::$extRe;
    }

    private static function hasPlus(string $s): bool
    {
        return strpos($s, '+') !== false || strpos($s, "\u{FF0B}") !== false;
    }

    // ------------------------------------------------------------------ URL

    private static function url(string $value): ?string
    {
        $s = Email::trim($value);
        if ($s === null || mb_strlen($s, 'UTF-8') > self::MAX_LENGTH['url']) {
            return 'syntax';
        }
        if (preg_match('/^([A-Za-z][A-Za-z0-9+\-]*):/', $s, $m) && !preg_match('/^[^\/?#:]+:[0-9]{1,5}(?:[\/?#]|$)/', $s)) {
            if (!in_array(strtolower($m[1]), ['http', 'https'], true)) {
                return 'unsupported_scheme'; // mailto:, javascript:, ftp:, tel: …
            }
            $rest = substr($s, strlen($m[0]));
            if (strncmp($rest, '//', 2) !== 0) {
                return 'syntax'; // http:example.com
            }
            $rest = substr($rest, 2);
        } else {
            $rest = $s;
        }
        $i = strcspn($rest, '/?#');
        $authority = substr($rest, 0, $i);
        $tail = substr($rest, $i);
        if ($authority === '' || strpos($authority, '@') !== false) {
            return 'syntax'; // userinfo / an email address / nothing before the path
        }
        $host = $authority;
        $colon = strrpos($authority, ':');
        if ($colon !== false) {
            $host = substr($authority, 0, $colon);
            $port = substr($authority, $colon + 1);
            if (!preg_match('/^[0-9]{1,5}$/D', $port) || (int) $port < 1 || (int) $port > 65535) {
                return 'syntax';
            }
        }
        if (!self::hostShape($host, true)) {
            return 'syntax'; // also IP literals, localhost, '_', spaces in the host
        }
        // Path, query, fragment: no < > " ` and no Z (every space) or C (controls, format …).
        if (preg_match('/[<>"`\p{Z}\p{C}]/u', $tail)) {
            return 'syntax';
        }
        return null;
    }
}
