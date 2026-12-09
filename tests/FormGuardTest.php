<?php

namespace FormGuard\Sdk\Tests;

use FormGuard\Sdk\Base64Url;
use FormGuard\Sdk\Email;
use FormGuard\Sdk\FormGuard;
use FormGuard\Sdk\Hash;
use FormGuard\Sdk\Messages;
use FormGuard\Sdk\Policy;
use FormGuard\Sdk\Site;
use FormGuard\Sdk\Token\KeySet;
use FormGuard\Sdk\Token\KeyStore;
use FormGuard\Sdk\Token\Verifier;
use PHPUnit\Framework\TestCase;

/**
 * FormGuard::verify()/verifyFields(): value syntax (spec §2.1) + token v2 + Policy + fail_mode
 * (open/spec/README.md §7); the shared cases in open/server-sdk/testdata/v2.json (also run by the
 * Node and Python SDKs); KeyStore; messages. Port of open/server-sdk/python/tests/test_verify.py.
 */
final class FormGuardTest extends TestCase
{
    private const SITE = 'example.com';
    private const NOW = 1765100100;

    /** @var string */
    private static $secret;
    /** @var string */
    private static $public;

    public static function setUpBeforeClass(): void
    {
        $kp = sodium_crypto_sign_keypair();
        self::$secret = sodium_crypto_sign_secretkey($kp);
        self::$public = sodium_crypto_sign_publickey($kp);
    }

    /** @return array<string,mixed>|null */
    private static function v2(): ?array
    {
        $p = getenv('FORMGUARD_V2') ?: __DIR__ . '/../../testdata/v2.json';
        return is_file($p) ? json_decode((string) file_get_contents($p), true) : null;
    }

    /** @return array<string,array{0:array<string,mixed>}> */
    public static function sharedTokens(): array
    {
        $out = [];
        foreach ((self::v2()['tokens'] ?? []) as $c) {
            $out[$c['name']] = [$c];
        }
        return $out ?: ['outside the monorepo' => [[]]];
    }

    /**
     * @dataProvider sharedTokens
     * @param array<string,mixed> $c
     */
    public function testSharedToken(array $c): void
    {
        if ($c === []) {
            $this->markTestSkipped('open/server-sdk/testdata/v2.json not found');
        }
        $now = $c['now'];
        $v = new Verifier(KeySet::fromJson((string) json_encode(self::v2()['keys'])), $c['site'], $c['site_key'], 60,
            static function () use ($now) {
                return $now;
            });
        $r = $v->verify($c['token'], $c['fields'], $c['accept'] ?? ['valid', 'unknown']);
        $this->assertSame([$c['accepted'], $c['reason'], $c['token_valid']], [$r->accepted, $r->reason, $r->tokenValid()]);
        foreach (($c['bindings'] ?? []) as $name => $binding) {
            $this->assertSame($binding, $r->field($name)->binding, $name);
        }
    }

    public function testSharedSites(): void
    {
        $d = self::v2();
        if ($d === null) {
            $this->markTestSkipped('open/server-sdk/testdata/v2.json not found');
        }
        foreach ($d['sites'] as [$raw, $want]) {
            $this->assertSame($want, Site::normalize($raw), json_encode($raw));
        }
    }

    public function testSpecSites(): void
    {
        $p = __DIR__ . '/../../../spec/vectors.json';
        if (!is_file($p)) {
            $this->markTestSkipped('outside the monorepo');
        }
        foreach (json_decode((string) file_get_contents($p), true)['sites'] as $v) {
            $this->assertSame($v['site_domain'], Site::domain($v['input']), json_encode($v['input']));
            $this->assertSame($v['site_domain'] ?? '', Site::normalize($v['input']), json_encode($v['input']));
        }
        $this->assertSame('2001:db8::1:0:0:1', Site::domain('[2001:DB8:0:0:1:0:0:1]'));
        $this->assertSame('::ffff:102:304', Site::domain('::FFFF:1.2.3.4'));
        $this->assertSame('1:0:2:3:4:5:6:7', Site::domain('1:0:2:3:4:5:6:7'));
    }

    // ------------------------------------------------------------ helpers

    /** @param array<int,array<string,mixed>> $entries */
    private static function token(array $entries, array $override = []): string
    {
        $p = array_merge(['v' => 2, 'kid' => 'k1', 'sd' => self::SITE, 'iat' => self::NOW, 'exp' => self::NOW + 1800, 'f' => $entries], $override);
        $json = (string) json_encode($p, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        return Base64Url::encode($json) . '.' . Base64Url::encode(sodium_crypto_sign_detached($json, self::$secret));
    }

    /** @return array<string,mixed> */
    private static function entry(string $value, string $s = 'valid', array $r = [], string $n = 'email'): array
    {
        return ['n' => $n, 't' => 'email', 'h' => Email::hash($value), 'd' => Email::domain($value), 's' => $s, 'r' => $r];
    }

    /** @return array<string,mixed> */
    private static function opts(array $more = []): array
    {
        return array_merge([
            'keys' => ['v' => 1, 'alg' => 'Ed25519', 'keys' => ['k1' => Base64Url::encode(self::$public)]],
            'clock' => static function () {
                return self::NOW;
            },
            'lang' => 'en',
        ], $more);
    }

    /** @return array<int,array<string,string>> */
    private static function email(string $v): array
    {
        return [['name' => 'email', 'type' => 'email', 'value' => $v]];
    }

    // ------------------------------------------------------------ verifyFields()

    public function testBoundValid(): void
    {
        $d = FormGuard::verifyFields(self::token([self::entry('a@company.org')]), self::email('a@company.org'), self::SITE, self::opts());
        $this->assertTrue($d->accepted);
        $this->assertTrue($d->tokenValid);
        $this->assertSame('api', $d->field('email')->source);
        $this->assertSame('bound', $d->field('email')->binding);
    }

    public function testApiInvalidBlocksWithMessage(): void
    {
        $t = self::token([self::entry('a@company.org', 'invalid', ['no_mx'])]);
        $d = FormGuard::verifyFields($t, self::email('a@company.org'), self::SITE, self::opts());
        $this->assertTrue($d->blocked());
        $this->assertSame([['field' => 'email', 'reason' => 'no_mx']], $d->reasons);
        $this->assertStringContainsString('can’t receive email', $d->field('email')->message);
        $this->assertSame(['email' => $d->field('email')->message], $d->errors());
        $d = FormGuard::verifyFields($t, self::email('a@company.org'), self::SITE, self::opts(['lang' => 'nl-BE']));
        $this->assertStringStartsWith('Op dit adres', $d->field('email')->message);
    }

    public function testSiteRulesApply(): void
    {
        $t = self::token([self::entry('a@info.org', 'risky', ['parked_domain'])]);
        $this->assertTrue(FormGuard::verifyFields($t, self::email('a@info.org'), self::SITE, self::opts())->accepted);
        $d = FormGuard::verifyFields($t, self::email('a@info.org'), self::SITE, self::opts(['rules' => ['block_parked' => true]]));
        $this->assertSame(['parked_domain'], $d->field('email')->blocking);
        $t = self::token([self::entry('a@gmail.com', 'valid', ['free_provider'])]);
        $this->assertTrue(FormGuard::verifyFields($t, self::email('a@gmail.com'), self::SITE, self::opts(['rules' => ['block_free' => true]]))->accepted);
        $t = self::token([self::entry('a@company.org', 'unknown')]);
        $this->assertTrue(FormGuard::verifyFields($t, self::email('a@company.org'), self::SITE, self::opts(['fail_mode' => 'closed']))->accepted);
    }

    public function testNoTokenFailModes(): void
    {
        $d = FormGuard::verifyFields('', self::email('x@mailinator.com'), self::SITE, self::opts());
        $this->assertTrue($d->accepted, 'a well-formed value without a token is not judged (fail open)');
        $this->assertSame('absent', $d->tokenReason);
        $this->assertSame('none', $d->field('email')->source);
        $d = FormGuard::verifyFields(null, self::email('a@company.org'), self::SITE, self::opts(['fail_mode' => 'closed']));
        $this->assertSame(['unverified'], $d->field('email')->blocking);
        $this->assertStringContainsString('submit again', $d->field('email')->message);
    }

    public function testBadTokensFallBack(): void
    {
        foreach ([['exp' => self::NOW - 3600, 'iat' => self::NOW - 5400], ['sd' => 'other.example'], ['v' => 1]] as $o) {
            $t = self::token([self::entry('a@company.org')], $o);
            $this->assertTrue(FormGuard::verifyFields($t, self::email('a@company.org'), self::SITE, self::opts())->accepted);
            $d = FormGuard::verifyFields($t, self::email('a@company.org'), self::SITE, self::opts(['fail_mode' => 'closed']));
            $this->assertFalse($d->accepted);
            $this->assertFalse($d->tokenValid);
        }
    }

    public function testHashOrDomainMismatchIsUnverified(): void
    {
        $closed = self::opts(['fail_mode' => 'closed']);
        $d = FormGuard::verifyFields(self::token([self::entry('a@company.org')]), self::email('b@company.org'), self::SITE, $closed);
        $this->assertSame('hash_mismatch', $d->field('email')->binding);
        $this->assertSame(['unverified'], $d->field('email')->blocking);
        $t = self::token([array_merge(self::entry('firstlast@gmail.com'), ['d' => 'googlemail.com'])]);
        $d = FormGuard::verifyFields($t, self::email('firstlast@gmail.com'), self::SITE, self::opts());
        $this->assertTrue($d->accepted);
        $this->assertSame('domain_mismatch', $d->field('email')->binding);
        $d = FormGuard::verifyFields($t, self::email('firstlast@gmail.com'), self::SITE, $closed);
        $this->assertSame(['unverified'], $d->field('email')->blocking);
    }

    public function testTypeMismatchIsUnverified(): void
    {
        $t = self::token([self::entry('firstlast@gmail.com')]);
        $phone = [['name' => 'email', 'type' => 'phone', 'value' => 'firstlast@gmail.com']];
        $d = FormGuard::verifyFields($t, $phone, self::SITE, self::opts());
        $this->assertSame('type_mismatch', $d->field('email')->binding);
        // An address is never a phone number: §2.1 blocks it before the token is looked at.
        $this->assertSame('local', $d->field('email')->source);
        $this->assertSame(['syntax'], $d->field('email')->blocking);
        // A type mismatch on a value that passes §2.1 is no verdict: fail_mode decides.
        $t = self::token([['n' => 'tel', 't' => 'url', 'h' => Hash::value('+31 6 12345678'), 's' => 'valid', 'r' => []]]);
        $f = [['name' => 'tel', 'type' => 'phone', 'value' => '+31 6 12345678']];
        $d = FormGuard::verifyFields($t, $f, self::SITE, self::opts());
        $this->assertSame('type_mismatch', $d->field('tel')->binding);
        $this->assertSame('none', $d->field('tel')->source);
        $this->assertTrue($d->accepted);
        $d = FormGuard::verifyFields($t, $f, self::SITE, self::opts(['fail_mode' => 'closed']));
        $this->assertSame(['unverified'], $d->field('tel')->blocking);
    }

    // ------------------------------------------------------------ value syntax (spec §2.1)

    /** The reported case: a junk local part on a real domain, with a valid token bound to it. */
    public function testJunkLocalPartWithAValidTokenBlocksSyntax(): void
    {
        $junk = '>!@#$%^&*().t t@example.com';
        $this->assertNotNull(Email::hash($junk), 'hashable, so the browser could send it and get a token');
        foreach (['open', 'closed'] as $mode) {
            $t = self::token([self::entry($junk, 'valid')]);
            $d = FormGuard::verifyFields($t, self::email($junk), self::SITE, self::opts(['fail_mode' => $mode]));
            $this->assertTrue($d->tokenValid);
            $this->assertSame('bound', $d->field('email')->binding);
            $this->assertTrue($d->blocked(), $mode);
            $this->assertSame([['field' => 'email', 'reason' => 'syntax']], $d->reasons);
            $this->assertSame('local', $d->field('email')->source);
            $this->assertSame('invalid', $d->field('email')->status);
            $this->assertStringContainsString('name@example.com', (string) $d->field('email')->message);
        }
        // The API's other reasons are kept, but do not change the decision.
        $t = self::token([self::entry($junk, 'risky', ['typo_suspected'])]);
        $o = FormGuard::verifyFields($t, self::email($junk), self::SITE, self::opts())->field('email');
        $this->assertSame(['syntax'], $o->blocking);
        $this->assertSame(['syntax', 'typo_suspected'], $o->reasons);
    }

    public function testJunkWithoutATokenBlocksInFailModeOpen(): void
    {
        foreach (['', null, 'garbage', self::token([self::entry('a@company.org')], ['sd' => 'other.example'])] as $t) {
            $d = FormGuard::verifyFields($t, self::email('>!@#$%^&*().t t@example.com'), self::SITE, self::opts());
            $this->assertTrue($d->blocked());
            $this->assertSame([['field' => 'email', 'reason' => 'syntax']], $d->reasons);
        }
        // Unhashable values are syntax errors too (no '@', empty parts, a bad domain), with or without a token.
        foreach (['not an email', 'a@', '@x.com', 'x@#.co', 'x@a_b.com', 'x@localhost'] as $v) {
            foreach (['', self::token([])] as $t) {
                $this->assertSame(['syntax'], FormGuard::verifyFields($t, self::email($v), self::SITE, self::opts())->field('email')->blocking, $v);
            }
        }
        // Phone and URL, without a token: the fallback adds the digit bounds.
        $f = [
            ['name' => 'tel', 'type' => 'phone', 'value' => '1-800-FLOWERS'],
            ['name' => 'short', 'type' => 'phone', 'value' => '123'],
            ['name' => 'site', 'type' => 'url', 'value' => 'javascript:alert(1)'],
            ['name' => 'site2', 'type' => 'url', 'value' => 'https://example.com/<x>'],
        ];
        $d = FormGuard::verifyFields('', $f, self::SITE, self::opts());
        $this->assertSame([
            ['field' => 'tel', 'reason' => 'syntax'],
            ['field' => 'short', 'reason' => 'too_short'],
            ['field' => 'site', 'reason' => 'unsupported_scheme'],
            ['field' => 'site2', 'reason' => 'syntax'],
        ], $d->reasons);
        $this->assertSame(Messages::forReason('phone', 'syntax'), $d->field('tel')->message);
        $this->assertStringContainsString('phone number', (string) $d->field('tel')->message);
        $this->assertSame(Messages::forReason('url', 'syntax'), $d->field('site')->message);
        // With a valid token bound to the value the digit bounds are the API's business.
        $t = self::token([['n' => 'short', 't' => 'phone', 'h' => Hash::value('123'), 's' => 'valid', 'r' => []]]);
        $this->assertTrue(FormGuard::verifyFields($t, [$f[1]], self::SITE, self::opts())->accepted);
        // Decided per field: a valid token that does not list the field, or binds another value,
        // is no API answer for it -> fallback.
        foreach ([self::token([self::entry('a@company.org')]), self::token([['n' => 'short', 't' => 'phone', 'h' => Hash::value('1234567'), 's' => 'valid', 'r' => []]])] as $t) {
            $d = FormGuard::verifyFields($t, [$f[1]], self::SITE, self::opts());
            $this->assertTrue($d->tokenValid);
            $this->assertSame([['field' => 'short', 'reason' => 'too_short']], $d->reasons);
        }
        // Invalid UTF-8 is a syntax error, not an empty field.
        $this->assertSame(['syntax'], FormGuard::verifyFields('', self::email("a\xC3(@example.com"), self::SITE, self::opts())->field('email')->blocking);
    }

    public function testValidAddressWithoutATokenPassesInFailModeOpen(): void
    {
        $d = FormGuard::verifyFields('', self::email('jan@example.com'), self::SITE, self::opts());
        $this->assertTrue($d->accepted);
        $this->assertSame('none', $d->field('email')->source);
        $d = FormGuard::verifyFields('', [['name' => 'tel', 'type' => 'phone', 'value' => '+31 6 12345678 ext. 12']], self::SITE, self::opts());
        $this->assertTrue($d->accepted);
    }

    public function testUnhashableButWellFormedEmailFollowsFailMode(): void
    {
        // Passes §2.1, but IDNA (spec §2) refuses it: `unhashable`, no verdict, never `syntax`.
        foreach (['a@xn--zz.com', "a@\u{05E9}\u{05DC}\u{05D5}\u{05DD}abc.com"] as $v) {
            $this->assertNull(Email::hash($v));
            foreach (['', self::token([])] as $t) {
                $d = FormGuard::verifyFields($t, self::email($v), self::SITE, self::opts());
                $this->assertTrue($d->accepted, $v);
                $d = FormGuard::verifyFields($t, self::email($v), self::SITE, self::opts(['fail_mode' => 'closed']));
                $this->assertSame(['unverified'], $d->field('email')->blocking, $v);
            }
            $this->assertSame('unhashable', FormGuard::verifyFields(self::token([]), self::email($v), self::SITE, self::opts())->field('email')->binding);
        }
        // Without ext-intl an internationalised address is no verdict either (fail_mode).
        Email::$forceNoIntl = true;
        try {
            $this->assertTrue(FormGuard::verifyFields('', self::email('jörg@müller.de'), self::SITE, self::opts())->accepted);
            $d = FormGuard::verifyFields('', self::email('jörg@müller.de'), self::SITE, self::opts(['fail_mode' => 'closed']));
            $this->assertSame(['unverified'], $d->field('email')->blocking);
        } finally {
            Email::$forceNoIntl = null;
        }
    }

    public function testVerifyChecksDeclaredFieldsTheTokenDoesNotName(): void
    {
        $form = ['email' => 'a@company.org', 'phone' => 'call me', 'formguard_token' => self::token([self::entry('a@company.org')])];
        $d = FormGuard::verify($form, self::SITE, self::opts(['fields' => ['email' => 'email', 'phone' => 'phone']]));
        $this->assertSame([['field' => 'phone', 'reason' => 'syntax']], $d->reasons);
        // Without `fields` only the token's fields are examined (README: always pass `fields`).
        $this->assertTrue(FormGuard::verify($form, self::SITE, self::opts())->accepted);
    }

    public function testPhoneUrlBinding(): void
    {
        $t = self::token([
            ['n' => 'tel', 't' => 'phone', 'h' => Hash::value('+31 6 12345678'), 's' => 'risky', 'r' => ['voip']],
            ['n' => 'site', 't' => 'url', 'h' => Hash::value('example.org'), 's' => 'valid', 'r' => []],
        ]);
        $f = [['name' => 'tel', 'type' => 'phone', 'value' => ' +31 6 12345678'], ['name' => 'site', 'type' => 'url', 'value' => 'example.org ']];
        $this->assertTrue(FormGuard::verifyFields($t, $f, self::SITE, self::opts())->accepted);
        $d = FormGuard::verifyFields($t, $f, self::SITE, self::opts(['rules' => ['block_voip' => true]]));
        $this->assertSame([['field' => 'tel', 'reason' => 'voip']], $d->reasons);
    }

    public function testSiteKey(): void
    {
        $t = self::token([self::entry('a@company.org')], ['sk' => 'fg_pub_testsite0000000']);
        $this->assertTrue(FormGuard::verifyFields($t, self::email('a@company.org'), self::SITE, self::opts(['site_key' => 'fg_pub_testsite0000000']))->tokenValid);
        $d = FormGuard::verifyFields($t, self::email('a@company.org'), self::SITE, self::opts(['site_key' => 'fg_pub_other00000000000']));
        $this->assertSame('site_key_mismatch', $d->tokenReason);
    }

    // ------------------------------------------------------------ verify()

    public function testVerifyUsesTokenFields(): void
    {
        $t = self::token([self::entry('a@company.org', 'invalid', ['disposable'], 'your-email')]);
        $form = ['your-email' => 'a@company.org', 'message' => 'hi', 'formguard_token' => $t];
        $d = FormGuard::verify($form, 'www.example.com', self::opts());
        $this->assertTrue($d->blocked());
        $this->assertSame(['disposable'], $d->field('your-email')->blocking);
        $this->assertCount(1, $d->fields);
        $o = self::opts();
        unset($o['lang']);
        $_SERVER['HTTP_ACCEPT_LANGUAGE'] = 'de-DE,de;q=0.9';
        try {
            $this->assertStringStartsWith('Das sieht', FormGuard::verify($form, self::SITE, $o)->field('your-email')->message);
        } finally {
            unset($_SERVER['HTTP_ACCEPT_LANGUAGE']);
        }
    }

    public function testVerifyExplicitFields(): void
    {
        $form = ['email' => 'a@company.org', 'phone' => '+31 6 12345678', 'formguard_token' => self::token([self::entry('a@company.org')])];
        $fields = ['email' => 'email', 'phone' => 'phone'];
        $d = FormGuard::verify($form, self::SITE, self::opts(['fields' => $fields, 'fail_mode' => 'closed']));
        $this->assertTrue($d->field('email')->accepted);
        $this->assertSame(['unverified'], $d->field('phone')->blocking);
        $this->assertTrue(FormGuard::verify($form, self::SITE, self::opts(['fields' => $fields]))->accepted);
    }

    public function testVerifyWithoutToken(): void
    {
        $d = FormGuard::verify(['email' => 'a@company.org'], self::SITE, self::opts());
        $this->assertTrue($d->accepted);
        $this->assertSame([], $d->fields);
        $d = FormGuard::verify(['email' => 'a@company.org'], self::SITE, self::opts(['fail_mode' => 'closed']));
        $this->assertSame([['field' => '', 'reason' => 'unverified']], $d->reasons);
        $this->assertStringContainsString('submit again', (string) $d->message);
        $this->expectException(\InvalidArgumentException::class);
        FormGuard::verify([], '');
    }

    // ------------------------------------------------------------ KeyStore

    /** @return array{0:callable,1:\ArrayObject<int,int>} a fetcher serving $docs in turn (the last one repeats) and its call count */
    private static function fetcher(array $docs): array
    {
        $calls = new \ArrayObject([0]);
        $f = static function () use ($calls, $docs) {
            $d = $docs[min($calls[0], count($docs) - 1)];
            $calls[0]++;
            return $d === null ? null : (string) json_encode($d);
        };
        return [$f, $calls];
    }

    private static function tmpDir(): string
    {
        return sys_get_temp_dir() . '/fg-keys-test-' . getmypid() . '-' . bin2hex(random_bytes(6));
    }

    private static function rmTree(string $dir): void
    {
        if (is_link($dir) || is_file($dir)) {
            @unlink($dir);
            return;
        }
        if (!is_dir($dir)) {
            return;
        }
        @chmod($dir, 0700);
        foreach (scandir($dir) ?: [] as $f) {
            if ($f !== '.' && $f !== '..') {
                self::rmTree($dir . '/' . $f);
            }
        }
        @rmdir($dir);
    }

    private static function doc(string ...$kids): array
    {
        $keys = [];
        foreach ($kids as $k) {
            $keys[$k] = Base64Url::encode(self::$public);
        }
        return ['v' => 1, 'alg' => 'Ed25519', 'keys' => $keys];
    }

    public function testKeyStoreFetchesCachesAndRefetchesOnUnknownKid(): void
    {
        KeyStore::reset();
        $kp2 = sodium_crypto_sign_keypair();
        $calls = 0;
        $pub = Base64Url::encode(self::$public);
        $pub2 = Base64Url::encode(sodium_crypto_sign_publickey($kp2));
        $fetch = static function (string $url, float $timeout) use (&$calls, $pub, $pub2) {
            $calls++;
            $keys = $calls === 1 ? ['k1' => $pub] : ['k1' => $pub, 'k2' => $pub2];
            return (string) json_encode(['v' => 1, 'alg' => 'Ed25519', 'keys' => $keys]);
        };
        $store = new KeyStore(['url' => 'https://keys.test/' . mt_rand(), 'fetch' => $fetch, 'refresh_interval' => 0,
            'cache_dir' => false, 'apcu' => false]);
        $this->assertNotNull($store->keySet()->get('k1'));
        $this->assertSame(1, $calls);
        $store->keySet();
        $this->assertSame(1, $calls, 'cached in memory');

        $json = (string) json_encode(['v' => 2, 'kid' => 'k2', 'sd' => self::SITE, 'iat' => self::NOW, 'exp' => self::NOW + 1800,
            'f' => [self::entry('a@company.org')]]);
        $t = Base64Url::encode($json) . '.' . Base64Url::encode(sodium_crypto_sign_detached($json, sodium_crypto_sign_secretkey($kp2)));
        $d = FormGuard::verifyFields($t, self::email('a@company.org'), self::SITE, ['keys' => $store, 'clock' => static function () {
            return self::NOW;
        }]);
        $this->assertTrue($d->tokenValid);
        $this->assertSame(2, $calls);
    }

    public function testKeyStoreDefaultUsesAPrivateDirInTheTempDir(): void
    {
        if (!function_exists('posix_geteuid')) {
            $this->markTestSkipped('ext-posix missing');
        }
        $tmp = self::tmpDir();
        mkdir($tmp, 0700);
        $url = 'https://keys.test/default' . mt_rand();
        $name = '/formguard-keys-' . substr(sha1($url), 0, 12);
        $dir = $tmp . '/formguard-' . posix_geteuid();
        try {
            // A keys file straight in the temp dir (where anyone can write) is never read.
            file_put_contents($tmp . $name . '.json', (string) json_encode(self::doc('evil')));
            touch($tmp . $name . '.attempt', time() + 86400);
            KeyStore::reset();
            [$fetch, $calls] = self::fetcher([self::doc('k1')]);
            $store = new KeyStore(['url' => $url, 'fetch' => $fetch, 'temp_dir' => $tmp, 'apcu' => false]);
            $set = $store->keySet();
            $this->assertNotNull($set->get('k1'));
            $this->assertNull($set->get('evil'));
            $this->assertSame(1, $calls[0], 'a planted marker does not suppress the fetch');
            $this->assertSame('directory', $store->cacheKind());
            // ... the keys go to <temp>/formguard-<uid>, created 0700, files 0600
            $this->assertSame(0700, fileperms($dir) & 0777);
            $this->assertSame(0600, fileperms($dir . $name . '.json') & 0777);

            // A new request (static memory gone) reads them from there, without the network.
            KeyStore::reset();
            $boom = static function () {
                throw new \RuntimeException('no network');
            };
            $this->assertNotNull((new KeyStore(['url' => $url, 'fetch' => $boom, 'temp_dir' => $tmp, 'apcu' => false]))
                ->keySet()->get('k1'));

            // cache_dir false: memory only, nothing written.
            KeyStore::reset();
            $tmp2 = self::tmpDir();
            mkdir($tmp2, 0700);
            [$fetch, $calls] = self::fetcher([self::doc('k1')]);
            $s2 = new KeyStore(['url' => $url, 'fetch' => $fetch, 'temp_dir' => $tmp2, 'apcu' => false, 'cache_dir' => false]);
            $this->assertNotNull($s2->keySet()->get('k1'));
            $this->assertSame('memory', $s2->cacheKind());
            $this->assertSame(['.', '..'], scandir($tmp2));
            self::rmTree($tmp2);
        } finally {
            self::rmTree($tmp);
        }
    }

    public function testKeyStoreDefaultDirPlantedByOthersIsRefused(): void
    {
        if (!function_exists('posix_geteuid')) {
            $this->markTestSkipped('ext-posix missing');
        }
        $tmp = self::tmpDir();
        mkdir($tmp, 0700);
        $url = 'https://keys.test/planted' . mt_rand();
        $name = '/formguard-keys-' . substr(sha1($url), 0, 12);
        // Someone pre-created formguard-<uid> writable for everybody, with keys and a marker in it.
        $dir = $tmp . '/formguard-' . posix_geteuid();
        mkdir($dir);
        chmod($dir, 0777);
        file_put_contents($dir . $name . '.json', (string) json_encode(self::doc('evil')));
        chmod($dir . $name . '.json', 0600);
        touch($dir . $name . '.attempt', time());
        chmod($dir . $name . '.attempt', 0600);
        try {
            KeyStore::reset();
            [$fetch, $calls] = self::fetcher([self::doc('k1')]);
            $store = new KeyStore(['url' => $url, 'fetch' => $fetch, 'temp_dir' => $tmp, 'apcu' => false]);
            $set = $store->keySet();
            $this->assertNull($set->get('evil'));
            $this->assertNotNull($set->get('k1'));
            $this->assertSame(1, $calls[0]);
            $this->assertSame('memory', $store->cacheKind());
            $this->assertSame((string) json_encode(self::doc('evil')), file_get_contents($dir . $name . '.json'), 'nothing written');
        } finally {
            self::rmTree($tmp);
        }
    }

    public function testKeyStoreApcuIsOptIn(): void
    {
        $s = new KeyStore(['url' => 'https://keys.test/optin', 'temp_dir' => self::tmpDir(), 'fetch' => static function () {
            return null;
        }]);
        $this->assertNotSame('apcu', $s->cacheKind(), 'APCu is never used by default');
        $s = new KeyStore(['url' => 'https://keys.test/optin', 'apcu' => 'yes', 'cache_dir' => false]);
        $this->assertSame('memory', $s->cacheKind(), "only a real true turns APCu on");
    }

    public function testKeyStoreUsesApcuWhenAvailable(): void
    {
        if (!function_exists('apcu_enabled') || !apcu_enabled()) {
            $this->markTestSkipped('APCu not loaded or not enabled (apc.enable_cli=1)');
        }
        $url = 'https://keys.test/apcu' . mt_rand();
        $tmp = self::tmpDir();
        mkdir($tmp, 0700);
        try {
            KeyStore::reset();
            [$fetch, $calls] = self::fetcher([self::doc('k1')]);
            $store = new KeyStore(['url' => $url, 'fetch' => $fetch, 'temp_dir' => $tmp, 'apcu' => true]);
            $this->assertSame('apcu', $store->cacheKind());
            $this->assertNotNull($store->keySet()->get('k1'));
            KeyStore::reset();
            $boom = static function () {
                throw new \RuntimeException('no network');
            };
            $this->assertNotNull((new KeyStore(['url' => $url, 'fetch' => $boom, 'temp_dir' => $tmp, 'apcu' => true]))->keySet()->get('k1'));
            $this->assertSame(1, $calls[0]);
            $this->assertSame(['.', '..'], scandir($tmp), 'no directory when APCu is used');
            // opt-in (review L7): without 'apcu' => true the directory is used, never APCu
            $this->assertNotSame('apcu', (new KeyStore(['url' => $url, 'fetch' => $fetch, 'temp_dir' => $tmp]))->cacheKind());
        } finally {
            self::rmTree($tmp);
        }
    }

    public function testKeyStoreCacheDirIsPrivate(): void
    {
        if (!function_exists('posix_geteuid')) {
            $this->markTestSkipped('ext-posix missing');
        }
        KeyStore::reset();
        $dir = self::tmpDir() . '/nested';
        $url = 'https://keys.test/dir' . mt_rand();
        try {
            [$fetch, $calls] = self::fetcher([self::doc('k1')]);
            $this->assertNotNull((new KeyStore(['url' => $url, 'cache_dir' => $dir, 'fetch' => $fetch]))->keySet()->get('k1'));
            $this->assertSame(0700, fileperms($dir) & 0777);
            $files = glob($dir . '/formguard-keys-*') ?: [];
            $this->assertCount(2, $files, 'keys + attempt marker');
            foreach ($files as $f) {
                $this->assertSame(0600, fileperms($f) & 0777, $f);
            }
            // a fresh process reads the private cache instead of the network
            KeyStore::reset();
            $boom = static function () {
                throw new \RuntimeException('no network');
            };
            $this->assertNotNull((new KeyStore(['url' => $url, 'cache_dir' => $dir, 'fetch' => $boom]))->keySet()->get('k1'));
            $this->assertSame(1, $calls[0]);
        } finally {
            self::rmTree(dirname($dir));
        }
    }

    public function testKeyStoreRefusesUnsafeCacheDirs(): void
    {
        if (!function_exists('posix_geteuid')) {
            $this->markTestSkipped('ext-posix missing');
        }
        $root = self::tmpDir();
        mkdir($root, 0700);
        try {
            $cases = [];
            // writable by others
            mkdir($root . '/open');
            chmod($root . '/open', 0777);
            $cases['other-writable dir'] = $root . '/open';
            mkdir($root . '/group');
            chmod($root . '/group', 0770);
            $cases['group-writable dir'] = $root . '/group';
            // a symlink to a private dir
            mkdir($root . '/real', 0700);
            symlink($root . '/real', $root . '/link');
            $cases['symlinked dir'] = $root . '/link';
            if (posix_geteuid() !== 0 && is_dir('/usr') && fileowner('/usr') !== posix_geteuid()) {
                $cases['dir owned by someone else'] = '/usr';
            }
            foreach ($cases as $what => $dir) {
                KeyStore::reset();
                $url = 'https://keys.test/unsafe' . mt_rand();
                $name = '/formguard-keys-' . substr(sha1($url), 0, 12);
                if (is_writable($dir) && !is_link($dir)) {
                    file_put_contents($dir . $name . '.json', (string) json_encode(self::doc('evil')));
                    touch($dir . $name . '.attempt', time() + 86400);
                }
                [$fetch, $calls] = self::fetcher([self::doc('k1')]);
                $set = (new KeyStore(['url' => $url, 'cache_dir' => $dir, 'fetch' => $fetch]))->keySet();
                $this->assertNotNull($set->get('k1'), $what);
                $this->assertNull($set->get('evil'), $what);
                $this->assertSame(1, $calls[0], $what);
                $this->assertSame([], glob($root . '/real/formguard-keys-*') ?: [], $what . ': nothing written through the link');
            }
        } finally {
            self::rmTree($root);
        }
    }

    public function testKeyStoreRefusesUnsafeFilesAndPlantedMarkers(): void
    {
        if (!function_exists('posix_geteuid')) {
            $this->markTestSkipped('ext-posix missing');
        }
        $dir = self::tmpDir();
        mkdir($dir, 0700);
        try {
            $url = 'https://keys.test/files' . mt_rand();
            $base = $dir . '/formguard-keys-' . substr(sha1($url), 0, 12);
            // A keys file writable by others is not trusted.
            file_put_contents($base . '.json', (string) json_encode(self::doc('evil')));
            chmod($base . '.json', 0666);
            KeyStore::reset();
            [$fetch, $calls] = self::fetcher([self::doc('k1')]);
            $set = (new KeyStore(['url' => $url, 'cache_dir' => $dir, 'fetch' => $fetch]))->keySet();
            $this->assertNull($set->get('evil'));
            $this->assertNotNull($set->get('k1'));
            $this->assertSame(0600, fileperms($base . '.json') & 0777, 'replaced by our own 0600 file');

            // A marker from the future does not suppress the refetch.
            touch($base . '.attempt', time() + 86400);
            KeyStore::reset();
            [$fetch, $calls] = self::fetcher([self::doc('k2')]);
            $this->assertNotNull((new KeyStore(['url' => $url, 'cache_dir' => $dir, 'fetch' => $fetch, 'ttl' => 0]))->keySet()->get('k2'));
            $this->assertSame(1, $calls[0]);

            // A group/other-writable marker is ignored too.
            touch($base . '.attempt', time());
            chmod($base . '.attempt', 0666);
            KeyStore::reset();
            [$fetch, $calls] = self::fetcher([self::doc('k3')]);
            $this->assertNotNull((new KeyStore(['url' => $url, 'cache_dir' => $dir, 'fetch' => $fetch, 'ttl' => 0]))->keySet()->get('k3'));
            $this->assertSame(1, $calls[0]);

            // Our own fresh marker does rate-limit (one attempt per interval across processes).
            KeyStore::reset();
            [$fetch, $calls] = self::fetcher([self::doc('k4')]);
            $s = new KeyStore(['url' => $url, 'cache_dir' => $dir, 'fetch' => $fetch, 'ttl' => 0]);
            $this->assertNull($s->refresh());
            $this->assertSame(0, $calls[0]);

            // A symlinked keys file is not followed.
            unlink($base . '.json');
            file_put_contents($dir . '/target.json', (string) json_encode(self::doc('evil')));
            chmod($dir . '/target.json', 0600);
            symlink($dir . '/target.json', $base . '.json');
            unlink($base . '.attempt');
            KeyStore::reset();
            [$fetch, $calls] = self::fetcher([self::doc('k5')]);
            $set = (new KeyStore(['url' => $url, 'cache_dir' => $dir, 'fetch' => $fetch]))->keySet();
            $this->assertNull($set->get('evil'));
            $this->assertNotNull($set->get('k5'));
        } finally {
            self::rmTree($dir);
        }
    }

    public function testKeyStoreRejectsOldCacheFileOption(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new KeyStore(['cache_file' => '/tmp/x.json']);
    }

    public function testKeyStoreFailureIsRateLimited(): void
    {
        KeyStore::reset();
        $calls = 0;
        $store = new KeyStore(['url' => 'https://keys.test/down' . mt_rand(), 'cache_dir' => false, 'apcu' => false, 'fetch' => static function () use (&$calls) {
            $calls++;
            return null;
        }]);
        $this->assertTrue($store->keySet()->isEmpty());
        $this->assertTrue($store->keySet()->isEmpty());
        $this->assertNull($store->refresh());
        $this->assertSame(1, $calls);
    }

    // ------------------------------------------------------------ messages and policy

    public function testMessagesCopyIsCurrent(): void
    {
        $spec = __DIR__ . '/../../../spec/messages.json';
        if (!is_file($spec)) {
            $this->markTestSkipped('outside the monorepo');
        }
        $this->assertFileEquals($spec, __DIR__ . '/../src/messages.json',
            'run: cp open/spec/messages.json open/server-sdk/php/src/messages.json');
    }

    public function testMessages(): void
    {
        $this->assertSame('Did you mean a@gmail.com?', Messages::forReason('email', 'typo_suspected', 'a@gmail.com'));
        $this->assertSame('Please double-check this email address.', Messages::forReason('email', 'typo_suspected'));
        $this->assertSame('Bedoelde je a@gmail.com?', Messages::forReason('email', 'typo_suspected', 'a@gmail.com', [], 'nl-BE'));
        $this->assertSame(Messages::forReason('email', 'no_mx'), Messages::forReason('email', 'no_mx', null, [], 'ja'));
        $this->assertSame(Messages::forReason('url', 'brand_new_code'), Messages::forReason('phone', 'other_new_code'));
        $this->assertSame('Old', Messages::forReason('phone', 'voip', null, ['phone_voip' => 'Old']));
        $this->assertSame('New', Messages::forReason('phone', 'voip', null, ['phone_voip' => 'Old', 'phone_type' => 'New']));
        $this->assertSame(['typo_suspected', 'disposable'], Messages::order(['disposable', 'typo_suspected'], true));
        $this->assertSame(['disposable', 'typo_suspected'], Messages::order(['typo_suspected', 'disposable'], false));
    }

    public function testPolicy(): void
    {
        $p = new Policy();
        $this->assertSame(['no_mx'], $p->blocking('email', ['no_mx'], 'invalid'));
        $this->assertSame(['invalid'], $p->blocking('url', [], 'invalid'));
        $this->assertSame(['invalid'], $p->blocking('email', ['free_provider'], 'invalid'));
        $this->assertSame(['disposable'], $p->blocking('email', ['disposable', 'free_provider'], 'invalid'));
        // "use my address anyway" (spec §5.1): typo_confirmed is informational
        $this->assertSame(['domain_not_found'], $p->blocking('email', ['domain_not_found', 'typo_confirmed'], 'invalid'));
        $this->assertSame([], $p->blocking('email', ['typo_confirmed'], 'valid'));
        $this->assertSame([], (new Policy(['block_risky' => true]))->blocking('email', ['typo_confirmed'], 'risky'));
        $this->assertSame(['domain_not_found'], $p->blocking('url', ['domain_not_found'], 'invalid'));
        $this->assertSame(['something_new'], $p->blocking('email', ['something_new'], 'invalid'));
        foreach (['valid', 'unknown'] as $st) {
            $this->assertSame([], $p->blocking('email', ['no_mx', 'free_provider'], $st));
        }
        $this->assertSame(['typo_suspected'], $p->blocking('email', ['typo_suspected'], 'risky'));
        $this->assertSame(['premium_rate'], $p->blocking('phone', ['premium_rate'], 'risky'));
        foreach ([['email', 'parked_domain'], ['phone', 'voip'],
            ['url', 'unreachable'], ['url', 'parked_domain'], ['email', 'something_new'], ['email', 'free_provider'],
            ['email', 'disposable']] as [$t, $r]) {
            $this->assertSame([], $p->blocking($t, [$r], 'risky'), "$t $r");
        }
        $this->assertSame([], (new Policy(['blockTypo' => false]))->blocking('email', ['typo_suspected'], 'risky'));
        $this->assertSame([], (new Policy(['block_typos' => false]))->blocking('email', ['typo_suspected'], 'risky'));
        $this->assertSame([], (new Policy(['block_typo' => false]))->blocking('email', ['typo_suspected'], 'risky')); // spec §5 name
        // v1 options (block_role, block_gibberish) are accepted and ignored; their reasons are gone (L3)
        $this->assertSame([], (new Policy(['blockRole' => true, 'block_gibberish' => true]))->blocking('email', ['role_account', 'gibberish'], 'risky'));
        $this->assertFalse((new Policy(['block_role' => true]))->rule('block_role'));
        $this->assertSame(['parked_domain'], (new Policy(['block_parked' => true]))->blocking('url', ['parked_domain'], 'risky'));
        $this->assertSame(['something_new'], (new Policy(['block_risky' => true]))->blocking('email', ['something_new', 'free_provider'], 'risky'));
        $this->assertSame([], (new Policy(['block_risky' => true]))->blocking('phone', ['voip'], 'risky'));
    }
}
