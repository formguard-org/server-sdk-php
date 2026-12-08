<?php
/**
 * Site domain (spec §4.1).
 *
 * Site::domain() is the spec's site domain of a host, ported from open/spec/gen_vectors.py
 * site_domain() (and open/server-sdk/python/src/formguard_verify/site.py): trim; an IP literal
 * gives its canonical text form; else lowercase, strip one trailing dot, IDNA to ASCII exactly as
 * for email domains, and strip ONE leading "www." only when what remains still contains a dot.
 * As a convenience for the configured value, Site::normalize() first reduces a URL
 * ("https://www.example.com/contact") or "host:port" to its host.
 *
 * Only the configured domain is normalised: the token's `sd` is already a site domain and is
 * compared as-is. Shared cases: open/spec/vectors.json `sites`, open/server-sdk/testdata/v2.json
 * `sites`.
 *
 * @license MIT
 */

namespace FormGuard\Sdk;

final class Site
{
    /**
     * " https://www.Example.com/contact " -> "example.com"; "müller.de" -> "xn--mller-kva.de"
     * (a non-ASCII domain needs ext-intl). '' when empty or invalid.
     *
     * @param mixed $site
     */
    public static function normalize($site): string
    {
        if (!is_string($site)) {
            return '';
        }
        $s = Email::trim($site);
        return $s === null ? '' : (self::domain(self::host($s)) ?? '');
    }

    /**
     * Spec §4.1 for a host; null when it is invalid.
     *
     * @param mixed $host
     */
    public static function domain($host): ?string
    {
        if (!is_string($host)) {
            return null;
        }
        $raw = Email::trim($host);
        if ($raw === null) {
            return null;
        }
        $ip = self::ipLiteral($raw);
        if ($ip !== null) {
            return $ip;
        }
        $d = Email::lower($raw);
        if (substr($d, -1) === '.') {
            $d = substr($d, 0, -1);
        }
        if ($d === '' || substr($d, -1) === '.') {
            return null;
        }
        $a = Email::toAscii($d);
        if ($a === null) {
            return null;
        }
        if (strncmp($a, 'www.', 4) === 0 && strpos(substr($a, 4), '.') !== false) {
            $a = substr($a, 4);
        }
        return $a;
    }

    /** Host part of a configured value: drops scheme, path/query/fragment, userinfo and port. */
    private static function host(string $s): string
    {
        if (preg_match('~^[A-Za-z][A-Za-z0-9+.-]*://~', $s)) {
            $s = (string) preg_replace('~^[A-Za-z][A-Za-z0-9+.-]*://~', '', $s, 1);
            $s = (string) preg_split('~[/?#]~', $s, 2)[0];
            $at = strrpos($s, '@');
            if ($at !== false) {
                $s = substr($s, $at + 1);
            }
        } else {
            $s = (string) preg_split('~[/?#]~', $s, 2)[0];
        }
        if (strncmp($s, '[', 1) === 0) {
            $end = strpos($s, ']');
            return $end !== false ? substr($s, 0, $end + 1) : $s;
        }
        if (substr_count($s, ':') === 1) {
            $s = explode(':', $s, 2)[0];
        }
        return $s;
    }

    /** Canonical text of an IP literal, as Python's ipaddress writes it ([::1] -> ::1); else null. */
    private static function ipLiteral(string $raw): ?string
    {
        $s = (strncmp($raw, '[', 1) === 0 && substr($raw, -1) === ']') ? substr($raw, 1, -1) : $raw;
        if (filter_var($s, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            return $s;
        }
        if (filter_var($s, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false) {
            return null;
        }
        $bin = @inet_pton($s);
        if (!is_string($bin) || strlen($bin) !== 16) {
            return null;
        }
        // RFC 5952: lowercase hex, no leading zeros, the longest run (>= 2) of zero groups as
        // "::" (the first one on a tie); no dotted IPv4 tail (Python writes ::ffff:102:304).
        $groups = array_values(unpack('n8', $bin));
        $best = -1;
        $bestLen = 0;
        for ($i = 0; $i < 8; $i++) {
            $j = $i;
            while ($j < 8 && $groups[$j] === 0) {
                $j++;
            }
            if ($j - $i > $bestLen) {
                $best = $i;
                $bestLen = $j - $i;
            }
            $i = $j;
        }
        $hex = array_map('dechex', $groups);
        if ($bestLen < 2) {
            return implode(':', $hex);
        }
        return implode(':', array_slice($hex, 0, $best)) . '::' . implode(':', array_slice($hex, $best + $bestLen));
    }
}
