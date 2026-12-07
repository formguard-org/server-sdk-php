<?php
/**
 * BASIC phone plausibility only — digits and length sanity, plus a coarse calling-code
 * rule for allowed countries. This is NOT libphonenumber: it cannot tell whether a number
 * is valid for its region, nor its line type (mobile/VoIP). The API does that; this check
 * only catches obvious garbage when the API is not used or unreachable.
 *
 * @license MIT
 */

namespace FormGuard\Sdk\Check;

final class PhoneCheck
{
    // Shortest valid numbers in libphonenumber metadata: 4 national digits (NU 7012, SH/TA/TK,
    // AC/CK/FK 5) and 6 international digits (+43 1110, +49 1640). Same values in the Node and
    // Python SDKs and the widget's checkPhoneBasic.
    public const MIN_DIGITS = 4;
    public const MIN_DIGITS_INTL = 6;
    public const MAX_DIGITS = 15; // E.164 maximum

    /** @var bool test hook: use the no-intl digit mapping */
    public static $forceNoIntl = false;

    /** @var string[] ISO alpha-2, upper case; empty = all allowed */
    private $allowedCountries;

    /**
     * @param string[] $allowedCountries
     */
    public function __construct(array $allowedCountries = [])
    {
        $this->allowedCountries = array_values(array_filter(array_map(static function ($c) {
            $c = strtoupper(trim((string) $c));
            return preg_match('/^[A-Z]{2}$/', $c) ? $c : '';
        }, $allowedCountries)));
    }

    public function check(string $raw): Result
    {
        $r = new Result('phone');
        $s = \FormGuard\Sdk\Email::trim($raw);
        if ($s === null || $s === '') {
            $r->add('unparseable', Result::INVALID);
            return $r;
        }
        // Split off an extension: "ext. 12", "x12", "#12".
        $main = preg_replace('/\s*(?:ext\.?|extension|x|#)\s*\p{Nd}{1,6}$/iu', '', $s);
        // Allowed: any decimal digit (any script), spaces, - . / ( ), one leading + .
        if ($main === null || !preg_match('/^\+?[\p{Nd}\s\-.\/()\x{2010}-\x{2015}\x{00A0}]+$/u', $main)) {
            $r->add('unparseable', Result::INVALID);
            return $r;
        }
        $digits = self::asciiDigits($main);
        $intl = $main[0] === '+';
        if (!$intl && strncmp($digits, '00', 2) === 0) {
            $intl = true;
            $digits = substr($digits, 2);
        }
        $n = strlen($digits);
        if ($n === 0) {
            $r->add('unparseable', Result::INVALID);
            return $r;
        }
        if ($n < ($intl ? self::MIN_DIGITS_INTL : self::MIN_DIGITS)) {
            $r->add('too_short', Result::INVALID);
            return $r;
        }
        if ($n > self::MAX_DIGITS) {
            $r->add('too_long', Result::INVALID);
            return $r;
        }
        if ($intl) {
            $code = CallingCodes::match($digits);
            if ($code === null) {
                $r->add('invalid_for_region', Result::INVALID);
                return $r;
            }
            $r->details['calling_code'] = $code;
            if ($this->allowedCountries) {
                $regions = CallingCodes::regions($code);
                if (!array_intersect($regions, $this->allowedCountries)) {
                    $r->add('country_not_allowed', Result::INVALID);
                }
            }
        }
        return $r;
    }

    /** Map decimal digits of any script to ASCII, dropping everything else. */
    public static function asciiDigits(string $s): string
    {
        preg_match_all('/\p{Nd}/u', $s, $m);
        $out = '';
        foreach ($m[0] as $ch) {
            if (strlen($ch) === 1) {
                $out .= $ch;
                continue;
            }
            if (class_exists('IntlChar') && !self::$forceNoIntl) {
                $v = \IntlChar::charDigitValue($ch);
            } else {
                // Without intl: Unicode guarantees decimal digits (Nd) come in contiguous runs
                // of ten, 0..9, so the value is the number of Nd code points before it, mod 10.
                $cp = self::ord($ch);
                $k = 0;
                while ($k < 60 && preg_match('/^\p{Nd}$/u', self::chr($cp - $k - 1))) {
                    $k++;
                }
                $v = $k % 10;
            }
            $out .= ($v >= 0 && $v <= 9) ? (string) $v : '0';
        }
        return $out;
    }

    /** Code point of one UTF-8 character (no mbstring/intl needed). */
    private static function ord(string $ch): int
    {
        $b = array_values(unpack('C*', $ch));
        $n = count($b);
        if ($n === 2) {
            return (($b[0] & 0x1F) << 6) | ($b[1] & 0x3F);
        }
        if ($n === 3) {
            return (($b[0] & 0x0F) << 12) | (($b[1] & 0x3F) << 6) | ($b[2] & 0x3F);
        }
        return (($b[0] & 0x07) << 18) | (($b[1] & 0x3F) << 12) | (($b[2] & 0x3F) << 6) | ($b[3] & 0x3F);
    }

    /** UTF-8 encoding of a code point. */
    private static function chr(int $cp): string
    {
        if ($cp < 0x80) {
            return chr($cp);
        }
        if ($cp < 0x800) {
            return chr(0xC0 | ($cp >> 6)) . chr(0x80 | ($cp & 0x3F));
        }
        if ($cp < 0x10000) {
            return chr(0xE0 | ($cp >> 12)) . chr(0x80 | (($cp >> 6) & 0x3F)) . chr(0x80 | ($cp & 0x3F));
        }
        return chr(0xF0 | ($cp >> 18)) . chr(0x80 | (($cp >> 12) & 0x3F)) . chr(0x80 | (($cp >> 6) & 0x3F)) . chr(0x80 | ($cp & 0x3F));
    }
}
