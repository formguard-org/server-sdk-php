<?php

namespace FormGuard\Sdk\Tests;

use FormGuard\Sdk\Base64Url;
use FormGuard\Sdk\Email;
use FormGuard\Sdk\Hash;
use FormGuard\Sdk\Token\FieldVerdict;
use FormGuard\Sdk\Token\KeySet;
use FormGuard\Sdk\Token\Verifier;
use PHPUnit\Framework\TestCase;

final class TokenTest extends TestCase
{
    private const SITE = 'example.com';
    private const KEY = 'fg_pub_testsite0000000';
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

    /** @param array<string,mixed> $payload */
    public static function sign(array $payload, ?string $secret = null): string
    {
        $json = json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        $sig = sodium_crypto_sign_detached($json, $secret ?? self::$secret);
        return Base64Url::encode($json) . '.' . Base64Url::encode($sig);
    }

    /** @return array<string,mixed> */
    private function payload(array $override = []): array
    {
        return array_merge([
            'v' => 2, 'kid' => 'k1', 'sd' => self::SITE, 'iat' => self::NOW - 100, 'exp' => self::NOW + 1700,
            'f' => [
                ['n' => 'your-email', 't' => 'email', 'h' => Email::hash('First.Last@Gmail.com'), 'd' => 'gmail.com',
                    's' => 'valid', 'r' => []],
                ['n' => 'tel', 't' => 'phone', 'h' => Hash::value('+31 6 12345678'), 's' => 'valid', 'r' => []],
            ],
        ], $override);
    }

    private function verifier(int $now = self::NOW): Verifier
    {
        $keys = new KeySet(['k1' => Base64Url::encode(self::$public)]);
        return new Verifier($keys, self::SITE, null, 60, static function () use ($now) {
            return $now;
        });
    }

    /** @return array<int,array{name:string,type:string,value:string}> */
    private function fields(string $email = 'firstlast+x@gmail.com', string $tel = ' +31 6 12345678 '): array
    {
        return [
            ['name' => 'your-email', 'type' => 'email', 'value' => $email],
            ['name' => 'tel', 'type' => 'phone', 'value' => $tel],
        ];
    }

    public function testValidToken(): void
    {
        $r = $this->verifier()->verify(self::sign($this->payload()), $this->fields());
        $this->assertTrue($r->accepted, $r->reason);
        $this->assertSame('ok', $r->reason);
        $this->assertSame(FieldVerdict::BOUND, $r->field('your-email')->binding);
        $this->assertSame('valid', $r->field('tel')->status);
    }

    public function testExpired(): void
    {
        $tok = self::sign($this->payload());
        $this->assertSame('expired', $this->verifier(self::NOW + 1700 + 60)->verify($tok, $this->fields())->reason);
        // within the 60 s skew it is still accepted
        $this->assertTrue($this->verifier(self::NOW + 1700 + 59)->verify($tok, $this->fields())->accepted);
    }

    public function testNotYetValid(): void
    {
        $tok = self::sign($this->payload(['iat' => self::NOW + 61]));
        $this->assertSame('not_yet_valid', $this->verifier()->verify($tok, $this->fields())->reason);
        $tok = self::sign($this->payload(['iat' => self::NOW + 60]));
        $this->assertTrue($this->verifier()->verify($tok, $this->fields())->accepted);
    }

    public function testWrongSite(): void
    {
        $r = $this->verifier()->verify(self::sign($this->payload(['sd' => 'other.example'])), $this->fields());
        $this->assertFalse($r->accepted);
        $this->assertSame('site_mismatch', $r->reason);
        $this->assertFalse($r->tokenValid());
        // sd is already a site domain: compared as-is, only the configured value is normalised
        $this->assertSame('site_mismatch', $this->verifier()->verify(self::sign($this->payload(['sd' => 'WWW.Example.com'])), $this->fields())->reason);
        $v = new Verifier(new KeySet(['k1' => Base64Url::encode(self::$public)]), 'WWW.Example.com.', null, 60, static function () {
            return self::NOW;
        });
        $this->assertTrue($v->verify(self::sign($this->payload()), $this->fields())->accepted);
    }

    public function testSiteKeyIsOptional(): void
    {
        $clock = static function () {
            return self::NOW;
        };
        $withKey = new Verifier(new KeySet(['k1' => Base64Url::encode(self::$public)]), 'www.example.com', self::KEY, 60, $clock);
        $this->assertTrue($withKey->verify(self::sign($this->payload(['sk' => self::KEY])), $this->fields())->accepted);
        $r = $withKey->verify(self::sign($this->payload(['sk' => 'fg_pub_someoneelse'])), $this->fields());
        $this->assertSame('site_key_mismatch', $r->reason);
        $this->assertFalse($r->tokenValid());
        $this->assertSame('site_key_mismatch', $withKey->verify(self::sign($this->payload()), $this->fields())->reason);
        $this->assertTrue($this->verifier()->verify(self::sign($this->payload(['sk' => 'fg_pub_someoneelse'])), $this->fields())->accepted);
    }

    public function testTamperedPayload(): void
    {
        [$p, $s] = explode('.', self::sign($this->payload()));
        $json = Base64Url::decode($p);
        $json = preg_replace('/"s":"valid"/', '"s":"risky"', $json, 1);
        $this->assertStringContainsString('risky', $json);
        $this->assertSame('bad_signature', $this->verifier()->verify(Base64Url::encode($json) . '.' . $s, $this->fields())->reason);
        // swapping in another payload with the original signature
        $other = Base64Url::encode((string) json_encode($this->payload(['exp' => self::NOW + 99999])));
        $this->assertSame('bad_signature', $this->verifier()->verify($other . '.' . $s, $this->fields())->reason);
    }

    public function testTamperedSignature(): void
    {
        [$p, $s] = explode('.', self::sign($this->payload()));
        $sig = Base64Url::decode($s);
        $sig[10] = chr(ord($sig[10]) ^ 1);
        $this->assertSame('bad_signature', $this->verifier()->verify($p . '.' . Base64Url::encode($sig), $this->fields())->reason);
    }

    public function testSignedByOtherKey(): void
    {
        $other = sodium_crypto_sign_secretkey(sodium_crypto_sign_keypair());
        $this->assertSame('bad_signature', $this->verifier()->verify(self::sign($this->payload(), $other), $this->fields())->reason);
    }

    public function testHashMismatch(): void
    {
        $r = $this->verifier()->verify(self::sign($this->payload()), $this->fields('someone.else@gmail.com'));
        $this->assertFalse($r->accepted);
        $this->assertSame('hash_mismatch', $r->reason);
        $this->assertTrue($r->tokenValid());
        $this->assertSame(FieldVerdict::HASH_MISMATCH, $r->field('your-email')->binding);
        $this->assertSame(FieldVerdict::BOUND, $r->field('tel')->binding);
    }

    public function testFieldMissing(): void
    {
        $fields = $this->fields();
        $fields[] = ['name' => 'website', 'type' => 'url', 'value' => 'https://example.org'];
        $r = $this->verifier()->verify(self::sign($this->payload()), $fields);
        $this->assertSame('field_missing', $r->reason);
    }

    public function testEmptyFieldNeedsNoEntry(): void
    {
        $fields = $this->fields();
        $fields[] = ['name' => 'website', 'type' => 'url', 'value' => '  '];
        $r = $this->verifier()->verify(self::sign($this->payload()), $fields);
        $this->assertTrue($r->accepted, $r->reason);
        $this->assertSame(FieldVerdict::EMPTY_VALUE, $r->field('website')->binding);
    }

    public function testUnknownKid(): void
    {
        $tok = self::sign($this->payload(['kid' => 'k9']));
        $this->assertSame('unknown_kid', $this->verifier()->verify($tok, $this->fields())->reason);
    }

    public function testStatusRejected(): void
    {
        $p = $this->payload();
        $p['f'][0]['s'] = 'invalid';
        $p['f'][0]['r'] = ['no_mx'];
        $r = $this->verifier()->verify(self::sign($p), $this->fields());
        $this->assertFalse($r->accepted);
        $this->assertSame('status_rejected', $r->reason);
        $this->assertSame(['no_mx'], $r->field('your-email')->reasons);
        // unknown always accepted, risky only when the site accepts it
        $p['f'][0]['s'] = 'unknown';
        $this->assertTrue($this->verifier()->verify(self::sign($p), $this->fields(), ['valid'])->accepted);
        $p['f'][0]['s'] = 'risky';
        $this->assertFalse($this->verifier()->verify(self::sign($p), $this->fields())->accepted);
        $this->assertTrue($this->verifier()->verify(self::sign($p), $this->fields(), ['valid', 'risky'])->accepted);
    }

    public function testBadVersion(): void
    {
        $this->assertSame('bad_version', $this->verifier()->verify(self::sign($this->payload(['v' => 1])), $this->fields())->reason);
    }

    public function testMalformed(): void
    {
        $v = $this->verifier();
        foreach (['', 'abc', 'a.b.c', '!!!.###', Base64Url::encode('{}') . '.' . Base64Url::encode('short'),
            Base64Url::encode('not json') . '.' . Base64Url::encode(str_repeat("\0", 64))] as $tok) {
            $this->assertSame('malformed', $v->verify($tok, $this->fields())->reason, $tok);
        }
    }

    public function testUnhashableEmailNeverBinds(): void
    {
        $r = $this->verifier()->verify(self::sign($this->payload()), $this->fields('not-an-email'));
        $this->assertSame(FieldVerdict::UNHASHABLE, $r->field('your-email')->binding);
        $this->assertSame([false, 'unhashable', true], [$r->accepted, $r->reason, $r->tokenValid()]);
        $p = $this->payload();
        $p['f'][0]['h'] = '';
        $this->assertSame('unhashable', $this->verifier()->verify(self::sign($p), $this->fields('a@'))->reason);
    }

    public function testEmailDomainBinding(): void
    {
        // googlemail.com and gmail.com addresses share a hash, but the API checked another domain
        $r = $this->verifier()->verify(self::sign($this->payload()), $this->fields('firstlast@googlemail.com'));
        $this->assertSame([false, 'domain_mismatch', FieldVerdict::DOMAIN_MISMATCH],
            [$r->accepted, $r->reason, $r->field('your-email')->binding]);
        $p = $this->payload();
        unset($p['f'][0]['d']);
        $this->assertSame('domain_mismatch', $this->verifier()->verify(self::sign($p), $this->fields())->reason);
        $p['f'][0]['d'] = null;
        $this->assertSame('domain_mismatch', $this->verifier()->verify(self::sign($p), $this->fields())->reason);
        $p['f'][0]['d'] = 'GMAIL.com';
        $this->assertTrue($this->verifier()->verify(self::sign($p), $this->fields())->accepted);
        $this->assertSame('hash_mismatch', $this->verifier()->verify(self::sign($this->payload()), $this->fields('x@mailinator.com'))->reason);
    }

    public function testNoIntlSkipsBindingForIdn(): void
    {
        $p = $this->payload();
        $p['f'][0]['h'] = Email::hash('jörg@müller.de');
        $p['f'][0]['d'] = 'xn--mller-kva.de';
        $tok = self::sign($p);
        $this->assertSame(FieldVerdict::BOUND, $this->verifier()->verify($tok, $this->fields('jörg@müller.de'))->field('your-email')->binding);
        $p['f'][0]['d'] = 'müller.de';
        $this->assertSame(FieldVerdict::DOMAIN_MISMATCH,
            $this->verifier()->verify(self::sign($p), $this->fields('jörg@müller.de'))->field('your-email')->binding);
        Email::$forceNoIntl = true;
        try {
            $r = $this->verifier()->verify($tok, $this->fields('jörg@müller.de'));
            $this->assertSame(FieldVerdict::UNHASHABLE, $r->field('your-email')->binding);
        } finally {
            Email::$forceNoIntl = null;
        }
    }

    public function testKeySetDocument(): void
    {
        $b = Base64Url::encode(self::$public);
        $doc = ['v' => 1, 'alg' => 'Ed25519', 'keys' => ['k1' => $b, 'k2' => $b]];
        $set = KeySet::fromJson((string) json_encode($doc));
        $this->assertSame(self::$public, $set->get('k1'));
        $this->assertNotNull($set->get('k2'));
        $this->assertTrue(KeySet::fromJson((string) json_encode(['k1' => $b]))->isEmpty(), 'bare map is not the spec shape');
        $this->assertTrue(KeySet::fromJson((string) json_encode(array_merge($doc, ['v' => 2])))->isEmpty());
        $this->assertTrue(KeySet::fromJson((string) json_encode(array_merge($doc, ['alg' => 'RS256'])))->isEmpty());
        $this->assertTrue(KeySet::fromJson('{"v":1,"alg":"Ed25519","keys":{"k1":"tooshort"}}')->isEmpty());
        $this->assertTrue(KeySet::fromJson('nonsense')->isEmpty());
    }

    public function testPhoneCountry(): void
    {
        // Token `c` (spec §6, 2026-12-08): the phone number's country, exposed as $country.
        $with = function (int $i, $c): string {
            $p = $this->payload();
            $p['f'][$i]['c'] = $c;
            return self::sign($p);
        };
        $r = $this->verifier()->verify($with(1, 'NL'), $this->fields());
        $this->assertSame('NL', $r->field('tel')->country);
        $this->assertNull($r->field('your-email')->country);
        $this->assertNull($this->verifier()->verify(self::sign($this->payload()), $this->fields())->field('tel')->country);
        foreach (['nl', 'NLD', 31, null] as $bad) {
            $this->assertNull($this->verifier()->verify($with(1, $bad), $this->fields())->field('tel')->country);
        }
        $this->assertNull($this->verifier()->verify($with(0, 'NL'), $this->fields())->field('your-email')->country);
    }
}
