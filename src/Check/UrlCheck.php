<?php
/**
 * Local URL checks: syntax, unsupported scheme, private address. No network access
 * (reachability, parking and DNS are API checks).
 *
 * A missing scheme is accepted ("example.org/about" means http(s)://example.org/about).
 *
 * @license MIT
 */

namespace FormGuard\Sdk\Check;

use FormGuard\Sdk\Email;

final class UrlCheck
{
    /** Schemes recognised even without "//" so that "javascript:..." is not read as a host. */
    private const KNOWN_SCHEMES = ['javascript', 'data', 'vbscript', 'mailto', 'tel', 'sms', 'file', 'ftp',
        'ftps', 'sftp', 'ssh', 'about', 'blob', 'chrome', 'irc', 'news', 'telnet', 'ws', 'wss', 'git'];

    public function check(string $raw): Result
    {
        $r = new Result('url');
        $s = Email::trim($raw);
        if ($s === null || $s === '' || preg_match('/[\s\p{Cc}]/u', $s)) {
            $r->add('syntax', Result::INVALID);
            return $r;
        }
        if (preg_match('/^([a-z][a-z0-9+.\-]*):(\/\/)?/i', $s, $m)) {
            $scheme = strtolower($m[1]);
            $hasSlashes = isset($m[2]) && $m[2] !== '';
            if ($hasSlashes || in_array($scheme, self::KNOWN_SCHEMES, true)) {
                if ($scheme !== 'http' && $scheme !== 'https') {
                    $r->add('unsupported_scheme', Result::INVALID);
                    return $r;
                }
            } else {
                $s = 'http://' . $s; // host:port/path without scheme
            }
        } elseif (strncmp($s, '//', 2) === 0) {
            $s = 'http:' . $s;
        } else {
            $s = 'http://' . $s;
        }

        $host = self::extractHost($s);
        if ($host === null) {
            $r->add('syntax', Result::INVALID);
            return $r;
        }
        $r->details['host'] = $host;

        $ip = $host;
        if ($ip !== '' && $ip[0] === '[') {
            $ip = substr($ip, 1, -1);
            if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
                $r->add('syntax', Result::INVALID);
                return $r;
            }
        }
        if (filter_var($ip, FILTER_VALIDATE_IP)) {
            if (self::isPrivateIp($ip)) {
                $r->add('private_address', Result::INVALID);
            }
            return $r;
        }

        $h = mb_strtolower($host, 'UTF-8');
        if (substr($h, -1) === '.') {
            $h = substr($h, 0, -1);
        }
        if ($h === 'localhost' || preg_match('/\.(localhost|local|internal|lan|home\.arpa|localdomain)$/', $h)) {
            $r->add('private_address', Result::INVALID);
            return $r;
        }
        $label = '[\p{L}\p{M}\p{N}_](?:[\p{L}\p{M}\p{N}_-]*[\p{L}\p{M}\p{N}])?';
        if (!preg_match('/^(?:' . $label . '\.)+(?:\p{L}[\p{L}\p{M}]+|xn--[a-z0-9-]+)$/u', $h)) {
            $r->add('syntax', Result::INVALID);
            return $r;
        }
        return $r;
    }

    /**
     * Non-public address ranges (private, loopback, link-local, CGNAT, documentation, benchmark,
     * multicast, reserved). One explicit table instead of PHP's FILTER_FLAG_NO_PRIV_RANGE /
     * NO_RES_RANGE, whose coverage changes between PHP versions (CGNAT, documentation and
     * benchmark ranges, multicast were missed on some).
     *
     * Ported from open/server-sdk/node/src/checks.ts (PRIVATE table + isPrivateIp()), same as
     * open/server-sdk/python/src/formguard_verify/checks.py (_PRIVATE_NETS + is_private_ip()).
     */
    private const PRIVATE_NETS = [
        ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
        ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.88.99.0', 24],
        ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24],
        ['224.0.0.0', 4], ['240.0.0.0', 4],
        ['::', 128], ['::1', 128], ['100::', 64], ['2001:db8::', 32], ['fc00::', 7], ['fe80::', 10],
        ['ff00::', 8],
    ];

    /**
     * True when an IPv4/IPv6 literal is in a non-public range. An IPv4-mapped IPv6 address
     * (::ffff:a.b.c.d, also in hex form) is judged by its IPv4 address.
     *
     * Port of isPrivateIp() in open/server-sdk/node/src/checks.ts (is_private_ip() in
     * open/server-sdk/python/src/formguard_verify/checks.py).
     */
    public static function isPrivateIp(string $ip): bool
    {
        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            return false;
        }
        $bin = @inet_pton($ip);
        if ($bin === false) {
            return false;
        }
        if (strlen($bin) === 16 && substr($bin, 0, 12) === str_repeat("\0", 10) . "\xff\xff") {
            $bin = substr($bin, 12); // IPv4-mapped
        }
        foreach (self::PRIVATE_NETS as [$net, $bits]) {
            $n = inet_pton($net);
            if (strlen($n) !== strlen($bin)) {
                continue;
            }
            $bytes = intdiv($bits, 8);
            if (substr($bin, 0, $bytes) !== substr($n, 0, $bytes)) {
                continue;
            }
            $rest = $bits % 8;
            if ($rest === 0) {
                return true;
            }
            $mask = (0xff << (8 - $rest)) & 0xff;
            if ((ord($bin[$bytes]) & $mask) === (ord($n[$bytes]) & $mask)) {
                return true;
            }
        }
        return false;
    }

    /** Host part of an absolute http(s) URL, or null when it cannot be parsed. */
    private static function extractHost(string $url): ?string
    {
        // parse_url is byte-based and handles UTF-8 hosts; strip userinfo and port ourselves
        // to avoid its quirks with Unicode.
        if (!preg_match('~^[a-z][a-z0-9+.\-]*://([^/?#]*)~i', $url, $m)) {
            return null;
        }
        $authority = $m[1];
        $at = strrpos($authority, '@');
        if ($at !== false) {
            $authority = substr($authority, $at + 1);
        }
        if ($authority === '') {
            return null;
        }
        if ($authority[0] === '[') {
            $end = strpos($authority, ']');
            if ($end === false) {
                return null;
            }
            $rest = substr($authority, $end + 1);
            if ($rest !== '' && !preg_match('/^:\d{1,5}$/', $rest)) {
                return null;
            }
            return substr($authority, 0, $end + 1);
        }
        $colon = strrpos($authority, ':');
        if ($colon !== false) {
            $port = substr($authority, $colon + 1);
            if ($port !== '' && !preg_match('/^\d{1,5}$/', $port)) {
                return null;
            }
            $authority = substr($authority, 0, $colon);
        }
        return $authority === '' ? null : $authority;
    }
}
