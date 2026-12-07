<?php

namespace FormGuard\Sdk\Tests;

use FormGuard\Sdk\Email;
use FormGuard\Sdk\Hash;
use PHPUnit\Framework\TestCase;

/** Every vector in open/spec/vectors.json (protocol v1 §2–3). */
final class VectorsTest extends TestCase
{
    public static function vectorsPath(): string
    {
        $candidates = [
            getenv('FORMGUARD_VECTORS') ?: '',
            __DIR__ . '/../../../spec/vectors.json',
            __DIR__ . '/fixtures/vectors.json',
        ];
        foreach ($candidates as $p) {
            if ($p !== '' && is_file($p)) {
                return $p;
            }
        }
        self::fail('vectors.json not found');
    }

    /** @return array<string,array{0:array<string,mixed>}> */
    public static function emailVectors(): array
    {
        $d = json_decode((string) file_get_contents(self::vectorsPath()), true);
        $out = [];
        foreach ($d['emails'] as $i => $v) {
            $out['email#' . $i . ' ' . $v['input']] = [$v];
        }
        return $out;
    }

    /** @return array<string,array{0:array<string,mixed>}> */
    public static function valueVectors(): array
    {
        $d = json_decode((string) file_get_contents(self::vectorsPath()), true);
        $out = [];
        foreach ($d['values'] as $i => $v) {
            $out['value#' . $i . ' ' . $v['input']] = [$v];
        }
        return $out;
    }

    /**
     * @dataProvider emailVectors
     * @param array<string,mixed> $v
     */
    public function testEmailVector(array $v): void
    {
        if (!Email::intlAvailable()) {
            $this->markTestSkipped('ext-intl missing');
        }
        $c = Email::canonicalize($v['input']);
        $this->assertSame($v['hashable'], $c !== null);
        $this->assertSame($v['domain'], $c['domain'] ?? null);
        $this->assertSame($v['canonical'], $c['canonical'] ?? null);
        $this->assertSame($v['hash'], Email::hash($v['input']));
        $this->assertSame($v['hash'], Hash::email($v['input']));
    }

    /**
     * Without intl: ASCII vectors still match; non-ASCII ones are "unsupported", never wrong.
     *
     * @dataProvider emailVectors
     * @param array<string,mixed> $v
     */
    public function testEmailVectorWithoutIntl(array $v): void
    {
        Email::$forceNoIntl = true;
        try {
            $c = Email::canonicalize($v['input']);
            if ($c === null) {
                $this->assertTrue(!$v['hashable'] || Email::isUnsupported($v['input']));
                if (Email::isUnsupported($v['input'])) {
                    $this->assertMatchesRegularExpression('/[^\x00-\x7F]/', $v['input']);
                }
            } else {
                $this->assertSame($v['canonical'], $c['canonical']);
                $this->assertSame($v['hash'], Email::hash($v['input']));
            }
        } finally {
            Email::$forceNoIntl = null;
        }
    }

    /**
     * @dataProvider valueVectors
     * @param array<string,mixed> $v
     */
    public function testValueVector(array $v): void
    {
        $this->assertSame($v['hash'], Hash::value($v['input']));
    }

    public function testUnicodeWhitespaceTrimmed(): void
    {
        $this->assertSame(Email::hash('user@example.com'), Email::hash("\u{00A0}\u{3000}user@example.com\u{2003}\n"));
    }

    public function testInvalidUtf8IsNotHashable(): void
    {
        $this->assertNull(Email::hash("us\xFFer@example.com"));
    }

    /** Cases the reference (Python idna, IDNA2008) rejects; checked against gen_vectors.py by hand. */
    public function testReferenceRejectsTheseDomains(): void
    {
        if (!Email::intlAvailable()) {
            $this->markTestSkipped('ext-intl missing');
        }
        foreach (['a@my_host.com', "a@\u{2603}.com", "a@\u{1F600}.com", 'a@-abc.com', 'a@abc-.com', 'a@ab--cd.com', 'a@a..b.com', 'a@xn--.com'] as $e) {
            $this->assertNull(Email::canonicalize($e), $e);
        }
    }

    public function testTrimMatchesPythonStrip(): void
    {
        $this->assertSame(Email::hash('a@x.com'), Email::hash("\u{1F}a@x.com\u{85}"));
        $this->assertNotSame(Email::hash('a@x.com'), Email::hash("\u{FEFF}a@x.com"), 'U+FEFF is not whitespace for str.strip()');
    }

    /**
     * Email::lower() follows Python str.lower() incl. Greek final sigma on every PHP version
     * (mb_strtolower() only does so from PHP 8.3). Expected values from CPython str.lower().
     */
    public function testLowerMatchesPythonFinalSigma(): void
    {
        if (!class_exists('IntlChar')) {
            $this->markTestSkipped('ext-intl missing');
        }
        $cases = [
            ['ΣΊΣΥΦΟΣ', 'σίσυφος'],
            ['Σ', 'σ'],
            ['ΣΣ', 'σς'],
            ['AΣ.', 'aς.'],
            ['AΣ.b', 'aσ.b'],
            ['AΣ\'', 'aς\''],
            ['OΔΥΣΣΕΥΣ', 'oδυσσευς'],
            ['AΣ́', 'aς́'],
            ['ÁΣ', 'áς'],
            ['ΣA', 'σa'],
            ['1Σ', '1σ'],
            ['aΣ1', 'aς1'],
            ['xΣ-y', 'xς-y'],
            ['ΣΑΣ@', 'σας@'],
            ['ΚΑΛΗΜΈΡΑ', 'καλημέρα'],
        ];
        foreach ($cases as [$in, $want]) {
            $this->assertSame($want, Email::lower($in), $in);
        }
    }
}
