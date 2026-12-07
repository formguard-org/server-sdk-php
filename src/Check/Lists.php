<?php
/**
 * The open lists (open/lists/): disposable domains, free providers, role prefixes,
 * domain typo map, top domains. Files are read lazily; a missing file is an empty list.
 *
 * @license MIT
 */

namespace FormGuard\Sdk\Check;

use FormGuard\Sdk\Email;

final class Lists
{
    /** Used for edit-distance typo suggestions when top_domains.txt is missing. */
    private const FALLBACK_TOP = ['gmail.com', 'yahoo.com', 'hotmail.com', 'outlook.com', 'icloud.com',
        'aol.com', 'live.com', 'msn.com', 'gmx.de', 'web.de', 'yandex.ru', 'mail.ru', 'qq.com',
        '163.com', 'protonmail.com', 'proton.me', 'hotmail.co.uk', 'yahoo.co.uk', 'orange.fr', 'free.fr'];

    /** @var string|null */
    private $dir;
    /** @var array<string,array<string,true>> */
    private $sets = [];
    /** @var array<string,string>|null */
    private $typos;
    /** @var string[]|null */
    private $top;

    private function __construct(?string $dir)
    {
        $this->dir = $dir === null ? null : rtrim($dir, '/\\');
    }

    public static function fromDirectory(string $dir): self
    {
        return new self($dir);
    }

    /**
     * In-memory lists (tests, or callers with their own storage).
     *
     * @param string[] $disposable
     * @param string[] $free
     * @param string[] $rolePrefixes
     * @param array<string,string> $typos
     * @param string[]|null $top
     */
    public static function fromArrays(array $disposable, array $free, array $rolePrefixes, array $typos = [], ?array $top = null): self
    {
        $l = new self(null);
        $l->sets['disposable_domains'] = self::toSet($disposable);
        $l->sets['free_providers'] = self::toSet($free);
        $l->sets['role_prefixes'] = self::toSet($rolePrefixes);
        $l->typos = array_change_key_case($typos, CASE_LOWER);
        $l->top = $top;
        return $l;
    }

    /** True for the domain itself or any parent domain on the list (sub.mailinator.com). */
    public function isDisposable(string $domain): bool
    {
        $set = $this->set('disposable_domains');
        $d = strtolower($domain);
        while (true) {
            if (isset($set[$d])) {
                return true;
            }
            $dot = strpos($d, '.');
            if ($dot === false) {
                return false;
            }
            $d = substr($d, $dot + 1);
            if (strpos($d, '.') === false) {
                return false; // never match a bare TLD
            }
        }
    }

    public function isFreeProvider(string $domain): bool
    {
        return isset($this->set('free_providers')[strtolower($domain)]);
    }

    /** Local part (without +tag) equals a role prefix, also ignoring . _ - (no-reply = noreply). */
    public function isRole(string $local): bool
    {
        $set = $this->set('role_prefixes');
        $l = Email::lower($local);
        $plus = strpos($l, '+');
        if ($plus !== false && $plus > 0) {
            $l = substr($l, 0, $plus);
        }
        if (isset($set[$l])) {
            return true;
        }
        $squashed = str_replace(['.', '_', '-'], '', $l);
        return $squashed !== $l && isset($set[$squashed]);
    }

    /** Intended domain from the typo map, or null. */
    public function typoMapLookup(string $domain): ?string
    {
        if ($this->typos === null) {
            $this->typos = [];
            $json = $this->read('domain_typos.json');
            $data = $json === null ? null : json_decode($json, true);
            if (is_array($data)) {
                foreach ($data as $k => $v) {
                    if (is_string($v)) {
                        $this->typos[strtolower((string) $k)] = strtolower($v);
                    }
                }
            }
        }
        return $this->typos[strtolower($domain)] ?? null;
    }

    /** @return string[] */
    public function topDomains(): array
    {
        if ($this->top === null) {
            $lines = $this->lines('top_domains.txt');
            $this->top = $lines ?: self::FALLBACK_TOP;
        }
        return $this->top;
    }

    /** @return array<string,true> */
    private function set(string $name): array
    {
        if (!isset($this->sets[$name])) {
            $this->sets[$name] = self::toSet($this->lines($name . '.txt'));
        }
        return $this->sets[$name];
    }

    /** @return string[] */
    private function lines(string $file): array
    {
        $raw = $this->read($file);
        if ($raw === null) {
            return [];
        }
        $out = [];
        foreach (preg_split('/\R/', $raw) as $line) {
            $line = trim($line);
            if ($line !== '' && $line[0] !== '#') {
                $out[] = $line;
            }
        }
        return $out;
    }

    private function read(string $file): ?string
    {
        if ($this->dir === null) {
            return null;
        }
        $path = $this->dir . '/' . $file;
        if (!is_file($path) || !is_readable($path)) {
            return null;
        }
        $raw = file_get_contents($path);
        return $raw === false ? null : $raw;
    }

    /**
     * @param string[] $items
     * @return array<string,true>
     */
    private static function toSet(array $items): array
    {
        $set = [];
        foreach ($items as $i) {
            $i = strtolower(trim((string) $i));
            if ($i !== '') {
                $set[$i] = true;
            }
        }
        return $set;
    }
}
