<?php

declare(strict_types = 1);

namespace Tests\Unit\Verification;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use SineMacula\Laravel\Mfa\Enums\SubmissionKind;
use SineMacula\Laravel\Mfa\Verification\Submission;
use Tests\Fixtures\Verification\Dumps;

/**
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(Submission::class)]
final class SubmissionTest extends TestCase
{
    /** @var string The secret a submission holds. */
    private const string CODE = '123456';

    /**
     * @return void
     */
    public function testEachKindHoldsWhatItsRouteNeeds(): void
    {
        $factor = Submission::factor('factor-1', self::CODE);

        self::assertSame(SubmissionKind::FACTOR, $factor->kind);
        self::assertSame('factor-1', $factor->factorId);
        self::assertSame(self::CODE, $factor->code());
        self::assertNull($factor->challengeId);
        self::assertNull($factor->factorType);
        self::assertSame([], $factor->response());

        $preferred = Submission::preferredFactor('totp', self::CODE);

        self::assertSame(SubmissionKind::PREFERRED_FACTOR, $preferred->kind);
        self::assertSame('totp', $preferred->factorType);
        self::assertNull($preferred->factorId);
        self::assertSame(self::CODE, $preferred->code());

        $challenge = Submission::challenge('factor-1', 'challenge-1', self::CODE);

        self::assertSame(SubmissionKind::CHALLENGE, $challenge->kind);
        self::assertSame('factor-1', $challenge->factorId);
        self::assertSame('challenge-1', $challenge->challengeId);
        self::assertSame(self::CODE, $challenge->code());

        $recovery = Submission::recoveryCode(self::CODE);

        self::assertSame(SubmissionKind::RECOVERY_CODE, $recovery->kind);
        self::assertNull($recovery->factorId);
        self::assertSame(self::CODE, $recovery->code());

        $assertion = Submission::assertion('factor-1', ['id' => 'credential']);

        self::assertSame(SubmissionKind::ASSERTION, $assertion->kind);
        self::assertSame('factor-1', $assertion->factorId);
        self::assertSame(['id' => 'credential'], $assertion->response());
        self::assertNull($assertion->code());

        $passkey = Submission::passkeyAssertion(['id' => 'credential']);

        self::assertSame(SubmissionKind::PASSKEY_ASSERTION, $passkey->kind);
        self::assertNull($passkey->factorId);
        self::assertSame(['id' => 'credential'], $passkey->response());
        self::assertNull($passkey->code());
    }

    /**
     * @return void
     */
    public function testADumpLeavesOutTheSecrets(): void
    {
        $code      = Submission::challenge('factor-1', 'challenge-1', self::CODE);
        $assertion = Submission::assertion('factor-1', ['signature' => 'signed-by-the-key']);

        ob_start();
        var_dump($code, $assertion); // phpcs:ignore SineMaculaLaravel.Debug.DisallowDebugStatements.Found
        $dumped = (string) ob_get_clean();

        self::assertStringNotContainsString(self::CODE, $dumped);
        self::assertStringNotContainsString('signed-by-the-key', $dumped);
        self::assertStringContainsString('challenge-1', $dumped);
        self::assertStringNotContainsString(self::CODE, print_r($code, true));
        self::assertSame(['kind' => 'challenge', 'factor_id' => 'factor-1', 'factor_type' => null, 'challenge_id' => 'challenge-1'], $code->__debugInfo());
    }

    /**
     * Laravel's dump helpers and an array cast included.
     *
     * @return void
     */
    public function testNoDumpShowsTheSecrets(): void
    {
        foreach (Dumps::of(Submission::challenge('factor-1', 'challenge-1', self::CODE)) as $way => $shown) {
            self::assertStringNotContainsString(self::CODE, $shown, $way);
            self::assertStringContainsString('challenge-1', $shown, $way);
        }

        foreach (Dumps::of(Submission::assertion('factor-1', ['signature' => 'signed-by-the-key'])) as $way => $shown) {
            self::assertStringNotContainsString('signed-by-the-key', $shown, $way);
        }
    }

    /**
     * @return void
     */
    public function testJsonLeavesOutTheSecrets(): void
    {
        $encoded = (string) json_encode(Submission::assertion('factor-1', ['signature' => 'signed-by-the-key']));

        self::assertSame('{"kind":"assertion","factor_id":"factor-1","factor_type":null,"challenge_id":null}', $encoded);

        $preferred = (string) json_encode(Submission::preferredFactor('totp', self::CODE));

        self::assertSame('{"kind":"preferred_factor","factor_id":null,"factor_type":"totp","challenge_id":null}', $preferred);
    }

    /**
     * @return void
     */
    public function testSerializingIsRefused(): void
    {
        $this->expectException(\LogicException::class);
        $this->expectExceptionMessage('A submission holds a secret, so it is never serialised.');

        serialize(Submission::recoveryCode(self::CODE));
    }

    /**
     * @return void
     */
    public function testUnserializingIsRefused(): void
    {
        $this->expectException(\LogicException::class);
        $this->expectExceptionMessage('A submission holds a secret, so it is never serialised.');

        Submission::recoveryCode(self::CODE)->__unserialize([]);
    }
}
