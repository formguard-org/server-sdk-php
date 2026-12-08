<?php
/**
 * keys.json fetching and caching (spec §6: cache 24 h, refetch once on an unknown kid).
 *
 * Behaviour of the Node/Python KeyStore (open/server-sdk/node/src/keystore.ts), adapted to PHP,
 * where a static variable only lives for one request (PHP resets it at the end of every
 * request, also under PHP-FPM). So the keys are also kept outside PHP's memory, in the first
 * usable of:
 *
 * 1. `cache_dir` when you pass one: a private directory (below);
 * 2. APCu, only when you opt in with `'apcu' => true` and the extension is loaded and enabled
 *    (`apc.enabled`, and `apc.enable_cli` on the command line);
 * 3. a private directory `formguard-<uid>` in sys_get_temp_dir() (uid = the effective user id of
 *    the PHP process), unless `cache_dir` is false;
 * 4. nothing: memory only (one request).
 *
 * A cache directory is created 0700 when missing; files in it are written 0600 (atomically). It
 * is used only when it is a real directory (not a symlink) owned by the current uid and not
 * writable by group or others; a file in it only when it is a regular file owned by the current
 * uid and not writable by group or others. Anything else is ignored and nothing is written: a
 * directory planted in the shared temp directory by another user of the machine therefore
 * cannot supply keys or a marker that stops refetches. Ownership needs ext-posix; without it
 * no directory is used.
 *
 * APCu is opt-in (review L7): its memory is shared by every PHP-FPM pool of one PHP-FPM master,
 * so on a host where code of other people runs in another pool of the same master, another
 * tenant could read or plant the cached keys. Turn it on only when the master is yours alone.
 *
 * A fetch is attempted at most once per refresh interval (default 10 min, in this request and in the
 * shared cache), successful or not, so an API outage or a stream of tokens with a bogus kid
 * cannot make every request wait. A failed fetch keeps the old keys.
 *
 * @license MIT
 */

namespace FormGuard\Sdk\Token;

final class KeyStore
{
    public const DEFAULT_API = 'https://api.formguard.org';

    /** @var array<string,array{0:KeySet,1:int}> url => [keys, loaded at] (per process) */
    private static $memory = [];

    /** @var array<string,int> url => last fetch attempt (per process) */
    private static $lastAttempt = [];

    /** @var string */
    private $url;
    /** @var string|null */
    private $cacheDir;
    /** @var bool */
    private $useApcu;
    /** @var int */
    private $ttl;
    /** @var int */
    private $interval;
    /** @var float */
    private $timeout;
    /** @var callable(string,float):?string */
    private $fetch;
    /** @var callable():int */
    private $clock;
    /** @var KeySet|null */
    private $fixed;

    /**
     * @param array{api_base?:string,url?:string,cache_dir?:string|false|null,apcu?:bool,temp_dir?:string,
     *              ttl?:int,refresh_interval?:int,timeout?:float,fetch?:callable,clock?:callable} $options
     *        cache_dir: a private directory to share keys between processes (default null: APCu if
     *        opted in and usable, else sys_get_temp_dir()/formguard-<uid>; false: no directory);
     *        apcu: true to use APCu (default false: opt-in, see above); temp_dir: instead of sys_get_temp_dir(); fetch(url, timeout): body for
     *        HTTP 200, else null
     */
    public function __construct(array $options = [])
    {
        if (array_key_exists('cache_file', $options)) {
            throw new \InvalidArgumentException('FormGuard KeyStore: cache_file was replaced by cache_dir (a private directory)');
        }
        $this->url = $options['url'] ?? rtrim($options['api_base'] ?? self::DEFAULT_API, '/') . '/v1/keys.json';
        $dir = $options['cache_dir'] ?? null;
        $explicit = is_string($dir) && $dir !== '';
        $this->useApcu = !$explicit && ($options['apcu'] ?? false) === true && self::apcuUsable();
        if ($explicit) {
            $this->cacheDir = rtrim($dir, '/\\');
        } elseif ($dir === false || $this->useApcu || !function_exists('posix_geteuid')) {
            $this->cacheDir = null;
        } else {
            $tmp = isset($options['temp_dir']) ? (string) $options['temp_dir'] : sys_get_temp_dir();
            $this->cacheDir = rtrim($tmp, '/\\') . '/formguard-' . posix_geteuid();
        }
        $this->ttl = (int) ($options['ttl'] ?? 86400);
        $this->interval = (int) ($options['refresh_interval'] ?? 600);
        $this->timeout = (float) ($options['timeout'] ?? 5);
        $this->fetch = $options['fetch'] ?? [self::class, 'httpGet'];
        $this->clock = $options['clock'] ?? 'time';
    }

    /**
     * A store with fixed keys that never fetches.
     *
     * @param KeySet|string|array<string,mixed> $keys a KeySet or a keys.json document
     */
    public static function fixed($keys): self
    {
        $s = new self();
        $s->fixed = $keys instanceof KeySet ? $keys
            : KeySet::fromJson(is_string($keys) ? $keys : (string) json_encode($keys));
        return $s;
    }

    /** Where keys are shared between processes: 'directory', 'apcu' or 'memory' (none). */
    public function cacheKind(): string
    {
        if ($this->fixed !== null) {
            return 'memory';
        }
        return $this->useApcu ? 'apcu' : ($this->cachePath('json') !== null ? 'directory' : 'memory');
    }

    /** Current keys: memory, then APCu or the private cache directory, then the network. Never throws. */
    public function keySet(): KeySet
    {
        if ($this->fixed !== null) {
            return $this->fixed;
        }
        $now = $this->now();
        $mem = self::$memory[$this->url] ?? null;
        if ($mem !== null && $now - $mem[1] < $this->ttl) {
            return $mem[0];
        }
        $shared = $this->readShared();
        if ($shared !== null) {
            [$json, $mtime] = $shared;
            $mtime = min($mtime, $now);
            $set = KeySet::fromJson($json);
            if (!$set->isEmpty() && $now - $mtime < $this->ttl) {
                self::$memory[$this->url] = [$set, $mtime];
                return $set;
            }
            if (!$set->isEmpty() && $mem === null) {
                $mem = [$set, $mtime];
                self::$memory[$this->url] = $mem;
            }
        }
        return $this->refresh() ?? ($mem[0] ?? new KeySet());
    }

    /**
     * Fetch keys.json now (unknown kid, stale cache). Rate-limited to one attempt per refresh
     * interval. Returns the new set, or null (rate limit or failure).
     */
    public function refresh(): ?KeySet
    {
        if ($this->fixed !== null) {
            return null;
        }
        $now = $this->now();
        $last = self::$lastAttempt[$this->url] ?? null;
        $m = $this->readAttempt();
        if ($m !== null && $m <= $now) { // a marker from the future is not trusted to suppress fetches
            $last = max((int) $last, $m);
        }
        if ($last !== null && $last <= $now && $now - $last < $this->interval) {
            return null;
        }
        self::$lastAttempt[$this->url] = $now;
        $this->writeAttempt($now);
        try {
            $body = call_user_func($this->fetch, $this->url, $this->timeout);
        } catch (\Throwable $e) {
            $body = null;
        }
        $set = is_string($body) ? KeySet::fromJson($body) : new KeySet();
        if ($set->isEmpty()) {
            return null;
        }
        self::$memory[$this->url] = [$set, $now];
        $this->writeShared((string) json_encode(['v' => 1, 'alg' => 'Ed25519', 'keys' => $set->toArray()]), $now);
        return $set;
    }

    /** APCu is loaded and enabled for this SAPI. */
    private static function apcuUsable(): bool
    {
        return function_exists('apcu_fetch') && function_exists('apcu_enabled') && apcu_enabled();
    }

    private function apcuKey(string $what): string
    {
        return 'formguard-keys:' . $what . ':' . sha1($this->url);
    }

    /** @return array{0:string,1:int}|null keys.json text and when it was fetched */
    private function readShared(): ?array
    {
        if ($this->useApcu) {
            $v = apcu_fetch($this->apcuKey('json'), $ok);
            return ($ok && is_array($v) && is_string($v[0] ?? null) && is_int($v[1] ?? null)) ? [$v[0], $v[1]] : null;
        }
        $file = $this->cachePath('json');
        if ($file === null || !self::trustedFile($file)) {
            return null;
        }
        return [(string) @file_get_contents($file), (int) @filemtime($file)];
    }

    private function writeShared(string $json, int $now): void
    {
        if ($this->useApcu) {
            apcu_store($this->apcuKey('json'), [$json, $now], $this->ttl * 2);
            return;
        }
        $file = $this->cachePath('json');
        if ($file !== null) {
            self::writePrivate($file, $json, $now);
        }
    }

    private function readAttempt(): ?int
    {
        if ($this->useApcu) {
            $v = apcu_fetch($this->apcuKey('attempt'), $ok);
            return ($ok && is_int($v)) ? $v : null;
        }
        $marker = $this->cachePath('attempt');
        return ($marker !== null && self::trustedFile($marker)) ? (int) @filemtime($marker) : null;
    }

    private function writeAttempt(int $now): void
    {
        if ($this->useApcu) {
            apcu_store($this->apcuKey('attempt'), $now, max(1, $this->interval));
            return;
        }
        $marker = $this->cachePath('attempt');
        if ($marker !== null) {
            self::writePrivate($marker, '', $now);
        }
    }

    /** Path of a cache file in the private directory, or null (no usable directory). */
    private function cachePath(string $ext): ?string
    {
        if ($this->cacheDir === null || !self::privateDir($this->cacheDir)) {
            return null;
        }
        return $this->cacheDir . '/formguard-keys-' . substr(sha1($this->url), 0, 12) . '.' . $ext;
    }

    /** The directory exists (or is created 0700), is ours, not a symlink, not group/other-writable. */
    private static function privateDir(string $dir): bool
    {
        if (!function_exists('posix_geteuid')) {
            return false;
        }
        if (!file_exists($dir) && !is_link($dir)) {
            $old = umask(0077);
            @mkdir($dir, 0700, true);
            umask($old);
        }
        clearstatcache(true, $dir);
        if (is_link($dir) || !is_dir($dir)) {
            return false;
        }
        $st = @stat($dir);
        return is_array($st) && $st['uid'] === posix_geteuid() && ($st['mode'] & 0022) === 0;
    }

    /** A regular file (not a symlink) owned by us and not writable by group/others. */
    private static function trustedFile(string $file): bool
    {
        clearstatcache(true, $file);
        if (is_link($file) || !is_file($file)) {
            return false;
        }
        $st = @stat($file);
        return is_array($st) && function_exists('posix_geteuid') && $st['uid'] === posix_geteuid()
            && ($st['mode'] & 0022) === 0;
    }

    /** Write atomically: a new 0600 temp file in the same directory, then rename. */
    private static function writePrivate(string $file, string $content, int $mtime): void
    {
        $tmp = $file . '.' . getmypid() . '.' . bin2hex(random_bytes(4)) . '.tmp';
        $old = umask(0077);
        try {
            $h = @fopen($tmp, 'x'); // fails if anything (e.g. a planted symlink) is already there
            if ($h === false) {
                return;
            }
            $ok = @fwrite($h, $content) === strlen($content);
            @fclose($h);
            @chmod($tmp, 0600);
            if (!$ok || !@touch($tmp, $mtime) || !@rename($tmp, $file)) {
                @unlink($tmp);
            }
        } finally {
            umask($old);
        }
    }

    /** Forget the per-process memory (tests). */
    public static function reset(): void
    {
        self::$memory = [];
        self::$lastAttempt = [];
    }

    private function now(): int
    {
        return (int) call_user_func($this->clock);
    }

    /** Default fetcher: GET with curl, else PHP streams. Body for HTTP 200, else null. */
    public static function httpGet(string $url, float $timeout): ?string
    {
        $headers = ['Accept: application/json', 'User-Agent: formguard-php/0.1.0'];
        if (function_exists('curl_init')) {
            $ch = curl_init($url);
            curl_setopt_array($ch, [
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_TIMEOUT_MS => (int) ($timeout * 1000),
                CURLOPT_CONNECTTIMEOUT_MS => (int) ($timeout * 1000),
                CURLOPT_HTTPHEADER => $headers,
                CURLOPT_FOLLOWLOCATION => false,
            ]);
            $body = curl_exec($ch);
            $code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
            curl_close($ch);
            return ($code === 200 && is_string($body)) ? $body : null;
        }
        $ctx = stream_context_create(['http' => [
            'method' => 'GET', 'header' => implode("\r\n", $headers), 'timeout' => $timeout, 'ignore_errors' => true,
        ]]);
        $body = @file_get_contents($url, false, $ctx);
        $status = isset($http_response_header[0]) ? $http_response_header[0] : '';
        return (is_string($body) && preg_match('~^HTTP/\S+\s+200\b~', $status)) ? $body : null;
    }
}
