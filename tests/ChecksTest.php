<?php

namespace FormGuard\Sdk\Tests;

use FormGuard\Sdk\Check\EmailCheck;
use FormGuard\Sdk\Check\Lists;
use FormGuard\Sdk\Check\PhoneCheck;
use FormGuard\Sdk\Check\UrlCheck;
use FormGuard\Sdk\Policy;
use PHPUnit\Framework\TestCase;

final class ChecksTest extends TestCase
{
    private function lists(): Lists
    {
        return Lists::fromDirectory(__DIR__ . '/fixtures/lists');
    }

    /** @return array<string,array{0:string}> */
    public static function validEmails(): array
    {
        return array_map(static function ($e) {
            return [$e];
        }, array_combine($l = [
            'user@example.com', 'first.last@example.co.uk', "o'brien@example.ie", 'user+tag@example.org',
            '"quoted@local"@example.com', 'jörg@müller.de', '用户@例子.中国', 'δοκιμή@παράδειγμα.δοκιμή',
            'user@xn--mller-kva.de', 'user@example.com.', 'пользователь@пример.рф', 'मेल@उदाहरण.भारत',
        ], $l));
    }

    /** @return array<string,array{0:string}> */
    public static function invalidEmails(): array
    {
        return array_map(static function ($e) {
            return [$e];
        }, array_combine($l = [
            '', 'plainaddress', '@example.com', 'user@', 'user@exa mple.com', 'user@localhost', 'a..b@example.com',
            '.a@example.com', 'a.@example.com', 'user@-example.com', 'user@example', 'user@[127.0.0.1]',
            'us er@example.com', "user\n@example.com", str_repeat('a', 65) . '@example.com', 'user@exa_mple.com',
            'user@example.c0m', 'user@@example.com',
        ], $l));
    }

    /** @dataProvider validEmails */
    public function testValidEmailSyntax(string $e): void
    {
        $r = (new EmailCheck($this->lists()))->check($e);
        $this->assertNotContains('syntax', $r->reasons, $e);
    }

    /** @dataProvider invalidEmails */
    public function testInvalidEmailSyntax(string $e): void
    {
        $r = (new EmailCheck($this->lists()))->check($e);
        $this->assertSame(['syntax'], $r->reasons, $e);
        $this->assertSame('invalid', $r->status);
    }

    public function testDisposable(): void
    {
        $c = new EmailCheck($this->lists());
        $this->assertContains('disposable', $c->check('x@mailinator.com')->reasons);
        $this->assertContains('disposable', $c->check('x@foo.mailinator.com')->reasons);
        $this->assertNotContains('disposable', $c->check('x@notmailinator.com')->reasons);
        $this->assertSame('risky', $c->check('x@mailinator.com')->status);
    }

    public function testRole(): void
    {
        $c = new EmailCheck($this->lists());
        $this->assertContains('role_account', $c->check('Info@example.com')->reasons);
        $this->assertContains('role_account', $c->check('no-reply@example.com')->reasons);
        $this->assertContains('role_account', $c->check('sales+eu@example.com')->reasons);
        $this->assertNotContains('role_account', $c->check('information.desk@example.com')->reasons);
    }

    public function testFreeProvider(): void
    {
        $c = new EmailCheck($this->lists());
        $this->assertContains('free_provider', $c->check('a@GMX.de')->reasons);
        $this->assertNotContains('free_provider', $c->check('a@company.de')->reasons);
    }

    public function testTypoPinNeverCorrected(): void
    {
        // A typo-map key mapped to itself is a known real domain (benchmark: max.com -> mac.com).
        $l = Lists::fromArrays([], ['mac.com', 'sky.com'], [], ['max.com' => 'max.com', 'mxa.com' => 'mac.com'], ['mac.com', 'sky.com']);
        $c = new EmailCheck($l);
        $this->assertSame([], $c->check('a@max.com')->reasons);
        $this->assertNull($c->check('a@max.com')->suggestion);
        $this->assertSame('mac.com', $c->check('a@mxa.com')->suggestion);
        $this->assertSame('mac.com', $c->check('a@mbc.com')->suggestion, 'distance still runs for others');
        $real = new EmailCheck(Lists::fromDirectory(__DIR__ . '/../../../lists'));
        foreach (['max.com', 'skype.com'] as $d) {
            $this->assertNull($real->check('a@' . $d)->suggestion, $d);
        }
        $this->assertSame('gmail.com', $real->check('a@gmial.com')->suggestion);
    }

    public function testTypoMapAndDistance(): void
    {
        $c = new EmailCheck($this->lists());
        $r = $c->check('john@gmial.com');
        $this->assertContains('typo_suspected', $r->reasons);
        $this->assertSame('gmail.com', $r->suggestion);
        $this->assertSame('map', $r->details['typo_source']);
        $r = $c->check('john@hotmial.com');
        $this->assertSame('hotmail.com', $r->suggestion);
        $this->assertSame('distance', $r->details['typo_source']);
        $this->assertNull($c->check('john@gmail.com')->suggestion);
        $this->assertNull($c->check('john@mail.com')->suggestion, 'listed provider is not a typo');
        $this->assertNull($c->check('john@acme-corp.com')->suggestion);
    }

    public function testMissingListsTolerated(): void
    {
        $c = new EmailCheck(Lists::fromDirectory('/nonexistent/dir'));
        $r = $c->check('x@mailinator.com');
        $this->assertSame('valid', $r->status);
        // fallback top domains still give suggestions
        $this->assertSame('gmail.com', $c->check('x@gmai.com')->suggestion);
    }

    public function testFromArrays(): void
    {
        $c = new EmailCheck(Lists::fromArrays(['trash.test'], [], ['webmaster'], ['yaho.com' => 'yahoo.com']));
        $this->assertSame(['disposable'], $c->check('a@trash.test')->reasons);
        $this->assertSame(['role_account'], $c->check('webmaster@x.org')->reasons);
        $this->assertSame('yahoo.com', $c->check('a@yaho.com')->suggestion);
    }

    /** @return array<string,array{0:string,1:string[]}> */
    public static function phones(): array
    {
        return [
            'nl intl' => ['+31 6 12345678', []],
            'nl national' => ['06-12345678', []],
            'us' => ['(212) 555-0123', []],
            '00 prefix' => ['0049 30 1234567', []],
            'ext' => ['+44 20 7946 0958 ext. 12', []],
            'arabic-indic digits' => ['+٩٧١ ٥٠ ١٢٣ ٤٥٦٧', []],
            'devanagari digits' => ['+९१ ९८७६५ ४३२१०', []],
            'letters' => ['call me', ['unparseable']],
            'mixed letters' => ['+31 6 1234 abc', ['unparseable']],
            'short' => ['123', ['too_short']],
            // Shortest valid numbers (benchmark rows p00001, p00295, p01135; libphonenumber lengths).
            'short national NU' => ['7012', []],
            'short national CK' => ['21 234', []],
            'short national AC' => ['62889', []],
            'short intl AT' => ['+43 1110', []],
            'short intl too short' => ['+43 111', ['too_short']],
            'ascension intl' => ['+247 6 2889', []],
            'tristan da cunha intl' => ['+290 8 999', []],
            'intl freephone' => ['+800 1234 5678', []],
            'long' => ['+1 234 567 890 123 456', ['too_long']],
            'bad code' => ['+999 1234567', ['invalid_for_region']],
            'empty' => ['', ['unparseable']],
        ];
    }

    /**
     * @dataProvider phones
     * @param string[] $reasons
     */
    public function testPhone(string $raw, array $reasons): void
    {
        $this->assertSame($reasons, (new PhoneCheck())->check($raw)->reasons, $raw);
    }

    public function testShortRegionsHaveCallingCodes(): void
    {
        $this->assertSame('247', (new PhoneCheck())->check('+247 6 2889')->details['calling_code']);
        $this->assertSame([], (new PhoneCheck(['TA']))->check('+290 8 999')->reasons);
        $this->assertSame(['country_not_allowed'], (new PhoneCheck(['NL']))->check('+800 1234 5678')->reasons);
    }

    public function testDigitMappingWithoutIntl(): void
    {
        PhoneCheck::$forceNoIntl = true;
        try {
            $this->assertSame('971501234567', PhoneCheck::asciiDigits('+٩٧١ ٥٠ ١٢٣ ٤٥٦٧'));
            $this->assertSame('919876543210', PhoneCheck::asciiDigits('+९१ ९८७६५ ४३२१०'));
            $this->assertSame('0123456789', PhoneCheck::asciiDigits('０１２３４５６７８９'));
        } finally {
            PhoneCheck::$forceNoIntl = false;
        }
    }

    public function testPhoneAllowedCountries(): void
    {
        $c = new PhoneCheck(['nl', 'BE']);
        $this->assertSame([], $c->check('+31 6 12345678')->reasons);
        $this->assertSame([], $c->check('+32 470 12 34 56')->reasons);
        $this->assertSame(['country_not_allowed'], $c->check('+49 30 1234567')->reasons);
        $this->assertSame([], $c->check('030 1234567')->reasons, 'national format: region unknown, allowed');
        $this->assertSame('971', (new PhoneCheck())->check('+٩٧١ ٥٠ ١٢٣ ٤٥٦٧')->details['calling_code']);
    }

    /** @return array<string,array{0:string,1:string[]}> */
    public static function urls(): array
    {
        return [
            'https' => ['https://example.org/a?b=c', []],
            'no scheme' => ['example.org', []],
            'no scheme path' => ['example.org/about', []],
            'idn' => ['ümlaut.example/päth', []],
            'cyrillic' => ['http://пример.рф', []],
            'port' => ['example.org:8080/x', []],
            'userinfo' => ['https://user:pw@example.org/', []],
            'public ip' => ['http://8.8.8.8/', []],
            'javascript' => ['javascript:alert(1)', ['unsupported_scheme']],
            'ftp' => ['ftp://example.org/file', ['unsupported_scheme']],
            'mailto' => ['mailto:a@example.org', ['unsupported_scheme']],
            'localhost' => ['http://localhost:3000', ['private_address']],
            'private ip' => ['http://192.168.1.1/admin', ['private_address']],
            'loopback v6' => ['http://[::1]/', ['private_address']],
            'dot local' => ['printer.local', ['private_address']],
            // One explicit range table, same as the Node/Python SDKs (not PHP's filter flags).
            'cgnat' => ['http://100.64.1.1/', ['private_address']],
            'multicast' => ['http://224.0.0.1/', ['private_address']],
            'documentation' => ['http://203.0.113.5/', ['private_address']],
            'benchmarking' => ['http://198.19.0.1/', ['private_address']],
            'this network' => ['http://0.1.2.3/', ['private_address']],
            'reserved 240/4' => ['http://250.1.1.1/', ['private_address']],
            'link-local' => ['http://169.254.169.254/latest', ['private_address']],
            'v4-mapped private' => ['http://[::ffff:10.0.0.1]/', ['private_address']],
            'v4-mapped hex' => ['http://[::ffff:a00:1]/', ['private_address']],
            'v4-mapped public' => ['http://[::ffff:8.8.8.8]/', []],
            'ula' => ['http://[fd12:3456::1]/', ['private_address']],
            'v6 link-local' => ['http://[fe80::1]/', ['private_address']],
            'v6 documentation' => ['http://[2001:db8::1]/', ['private_address']],
            'v6 public' => ['http://[2606:4700::1111]/', []],
            'cgnat edge outside' => ['http://100.128.0.1/', []],
            'spaces' => ['exa mple.org', ['syntax']],
            'no tld' => ['http://intranet/', ['syntax']],
            'empty' => ['', ['syntax']],
            'bad port' => ['http://example.org:abc/', ['syntax']],
        ];
    }

    /**
     * @dataProvider urls
     * @param string[] $reasons
     */
    public function testUrl(string $raw, array $reasons): void
    {
        $this->assertSame($reasons, (new UrlCheck())->check($raw)->reasons, $raw);
    }

    public function testPrivateIpTable(): void
    {
        foreach (['100.64.1.1', '224.0.0.1', '203.0.113.5', '::ffff:10.0.0.1', '198.18.0.0', '198.19.255.255', '192.0.2.1', '198.51.100.7', '::', '::1', 'fc00::1', 'ff02::1', '100::1'] as $ip) {
            $this->assertTrue(UrlCheck::isPrivateIp($ip), $ip);
        }
        foreach (['8.8.8.8', '100.63.255.255', '198.20.0.0', '::ffff:1.1.1.1', '2a00:1450::1', 'not an ip', ''] as $ip) {
            $this->assertFalse(UrlCheck::isPrivateIp($ip), $ip);
        }
    }

    public function testPolicy(): void
    {
        $p = new Policy();
        $this->assertSame(['disposable'], $p->blocking('email', ['disposable', 'free_provider']));
        $this->assertSame([], $p->blocking('email', ['role_account']));
        $this->assertSame(['role_account'], (new Policy(['block_role' => true]))->blocking('email', ['role_account']));
        $this->assertSame(['syntax'], $p->blocking('email', ['syntax']));
        $this->assertSame([], $p->blocking('email', ['typo_suspected'], null, ['typo_source' => 'distance']));
        $this->assertSame(['typo_suspected'], $p->blocking('email', ['typo_suspected'], null, ['typo_source' => 'map']));
        // API statuses
        $this->assertSame(['no_mx'], $p->blocking('email', ['no_mx'], 'invalid'));
        $this->assertSame([], $p->blocking('email', ['no_mx'], 'unknown'));
        $this->assertSame([], $p->blocking('email', ['free_provider'], 'invalid'), 'site rules win over API');
        $this->assertSame(['something_new'], $p->blocking('email', ['something_new'], 'invalid'));
        $this->assertSame([], $p->blocking('phone', ['voip'], 'risky'));
        $this->assertSame(['voip'], (new Policy(['block_voip' => true]))->blocking('phone', ['voip'], 'risky'));
        $this->assertSame(['something_new'], (new Policy(['block_risky' => true]))->blocking('url', ['something_new'], 'risky'));
        $this->assertSame(['invalid'], $p->blocking('url', [], 'invalid'));
    }
}
