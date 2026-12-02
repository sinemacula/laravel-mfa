<?php

declare(strict_types = 1);

namespace Tests\Unit\Exceptions;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use SineMacula\Laravel\Mfa\Enums\FailureReason;
use SineMacula\Laravel\Mfa\Exceptions\SignInChangedException;

/**
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(SignInChangedException::class)]
final class SignInChangedExceptionTest extends TestCase
{
    /**
     * @return void
     */
    public function testCarriesTheReason(): void
    {
        $exception = new SignInChangedException(FailureReason::ACTION_NOT_ALLOWED);

        self::assertTrue((new \ReflectionClass(SignInChangedException::class))->isFinal());
        self::assertInstanceOf(\RuntimeException::class, $exception);
        self::assertSame(FailureReason::ACTION_NOT_ALLOWED, $exception->reason);
        self::assertSame('The sign-in changed before the identity\'s lock was held.', $exception->getMessage());
    }
}
