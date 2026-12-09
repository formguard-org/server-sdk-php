<?php

namespace FormGuard\Sdk\Tests;

use FormGuard\Sdk\Syntax;
use PHPUnit\Framework\TestCase;

/**
 * Value syntax (spec §2.1): every case in open/spec/syntax-vectors.json, read from the spec
 * directory itself (not a copy), plus the PHP-specific edges.
 */
final class SyntaxTest extends TestCase
{
    /** @return array<string,mixed>|null */
    public static function data(): ?array
    {
        $p = getenv('FORMGUARD_SYNTAX_VECTORS') ?: __DIR__ . '/../../../spec/syntax-vectors.json';
        return is_file($p) ? json_decode((string) file_get_contents($p), true) : null;
    }

    /** @return array<string,array{0:array<string,mixed>}> */
    public static function vectors(): array
    {
        $out = [];
        foreach ((self::data()['vectors'] ?? []) as $i => $v) {
            $out[sprintf('%s#%d %s', $v['type'], $i, $v['note'] ?? '')] = [$v];
        }
        return $out ?: ['outside the monorepo' => [[]]];
    }

    /**
     * @dataProvider vectors
     * @param array<string,mixed> $v
     */
    public function testVector(array $v): void
    {
        if ($v === []) {
            $this->markTestSkipped('open/spec/syntax-vectors.json not found');
        }
        $this->assertSame($v['syntax'], Syntax::check($v['type'], $v['input']), 'check ' . json_encode($v['input']));
        $this->assertSame($v['fallback'], Syntax::fallback($v['type'], $v['input']), 'fallback ' . json_encode($v['input']));
    }

    public function testConstantsMatchTheVectorFile(): void
    {
        $d = self::data();
        if ($d === null) {
            $this->markTestSkipped('open/spec/syntax-vectors.json not found');
        }
        $this->assertSame($d['max_length'], Syntax::MAX_LENGTH);
        $this->assertSame($d['phone_digits'], Syntax::PHONE_DIGITS);
        $this->assertSame($d['phone_extension_words'], Syntax::EXTENSION_WORDS);
    }

    public function testReportedCase(): void
    {
        $this->assertSame('syntax', Syntax::check('email', '>!@#$%^&*().t t@example.com'));
        $this->assertNull(Syntax::check('email', 'jan@example.com'));
    }

    public function testInvalidUtf8IsSyntax(): void
    {
        foreach (['email', 'phone', 'url'] as $t) {
            $this->assertSame('syntax', Syntax::check($t, "ab\xC3\x28@example.com"), $t);
        }
    }

    public function testNewlineInsideIsSyntax(): void
    {
        // PCRE '$' also matches before a final "\n": every anchored pattern must not let one through.
        $this->assertSame('syntax', Syntax::check('email', "a\nb@example.com"));
        $this->assertSame('syntax', Syntax::check('email', "jan@example.com\n.x"));
        $this->assertSame('syntax', Syntax::check('phone', "06 1234\n5678"));
        $this->assertSame('syntax', Syntax::check('url', "https://exa\nmple.com/"));
    }

    public function testUnknownTypeThrows(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        Syntax::check('name', 'x');
    }
}
