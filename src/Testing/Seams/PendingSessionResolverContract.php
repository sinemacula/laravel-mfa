<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Mfa\Testing\Seams;

use Illuminate\Auth\AuthenticationException;
use Illuminate\Http\Request;
use PHPUnit\Framework\Assert;
use SineMacula\Laravel\Mfa\Context\PendingContext;
use SineMacula\Laravel\Mfa\Contracts\PendingSessionResolver;
use SineMacula\Laravel\Mfa\Proofs\ProofOwner;

/**
 * What every `PendingSessionResolver` must guarantee: a request that does not
 * authenticate with a pending credential has no pending session, a missing or
 * invalid one throws rather than reads as none, and a session that no longer
 * stands does not revalidate.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @api
 */
final class PendingSessionResolverContract
{
    /**
     * @param  \SineMacula\Laravel\Mfa\Contracts\PendingSessionResolver  $resolver
     * @param  \Illuminate\Http\Request  $request
     * @param  string  $guard
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public static function assertNoCredentialMeansNoPendingSession(PendingSessionResolver $resolver, Request $request, string $guard): void
    {
        Assert::assertNull($resolver->fromRequest($request, $guard), 'A request not authenticating with a pending credential must have no pending session.');
    }

    /**
     * Throws an `AuthenticationException`. A resolver with no pending
     * credentials is given `null` and must answer none for any request.
     *
     * @param  \SineMacula\Laravel\Mfa\Contracts\PendingSessionResolver  $resolver
     * @param  ?\Illuminate\Http\Request  $request
     * @param  string  $guard
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public static function assertAnInvalidCredentialIsRefused(PendingSessionResolver $resolver, ?Request $request, string $guard): void
    {
        self::assertRefused($resolver, $request, $guard, 'A pending credential that does not validate must be refused with an AuthenticationException, not answered.');
    }

    /**
     * A request authenticating with a pending credential it does not carry
     * throws an `AuthenticationException`, never falls back to the guard's
     * user. A resolver with no pending credentials is given `null` and must
     * answer none for any request.
     *
     * @param  \SineMacula\Laravel\Mfa\Contracts\PendingSessionResolver  $resolver
     * @param  ?\Illuminate\Http\Request  $request
     * @param  string  $guard
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public static function assertAMissingCredentialIsRefused(PendingSessionResolver $resolver, ?Request $request, string $guard): void
    {
        self::assertRefused($resolver, $request, $guard, 'A missing pending credential must be refused with an AuthenticationException, not answered.');
    }

    /**
     * `$end` ends the pending session the request's credential resolves to. A
     * resolver with no pending credentials is given `null` and must answer none
     * for any request.
     *
     * @param  \SineMacula\Laravel\Mfa\Contracts\PendingSessionResolver  $resolver
     * @param  ?\Illuminate\Http\Request  $request
     * @param  string  $guard
     * @param  \Closure(\SineMacula\Laravel\Mfa\Context\PendingContext): void  $end
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    public static function assertAnEndedSessionDoesNotRevalidate(PendingSessionResolver $resolver, ?Request $request, string $guard, \Closure $end): void
    {
        if ($request === null) {
            Assert::assertNull($resolver->fromRequest(Request::create('/'), $guard), 'A resolver with no pending credentials must answer none.');

            return;
        }

        $pending = $resolver->fromRequest($request, $guard);

        Assert::assertNotNull($pending, 'A valid pending credential must resolve a pending session.');

        $now = $resolver->revalidate($pending);

        Assert::assertNotNull($now, 'A pending session that still stands must revalidate.');
        Assert::assertSame(self::sessionOf($pending), self::sessionOf($now), 'A pending session must revalidate as the same identity, application and session.');

        $end($pending);

        Assert::assertNull($resolver->revalidate($pending), 'A pending session that no longer stands must not revalidate.');
    }

    /**
     * @param  \SineMacula\Laravel\Mfa\Contracts\PendingSessionResolver  $resolver
     * @param  ?\Illuminate\Http\Request  $request
     * @param  string  $guard
     * @param  string  $message
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    private static function assertRefused(PendingSessionResolver $resolver, ?Request $request, string $guard, string $message): void
    {
        if ($request === null) {
            Assert::assertNull($resolver->fromRequest(Request::create('/'), $guard), 'A resolver with no pending credentials must answer none.');

            return;
        }

        try {
            $resolver->fromRequest($request, $guard);
        } catch (\Throwable $exception) {
            Assert::assertInstanceOf(AuthenticationException::class, $exception, $message);

            return;
        }

        Assert::fail($message);
    }

    /**
     * @param  \SineMacula\Laravel\Mfa\Context\PendingContext  $pending
     * @return list<string>
     */
    private static function sessionOf(PendingContext $pending): array
    {
        $owner = ProofOwner::of($pending->identity);

        return [$owner->type, $owner->key, $pending->application, $pending->sessionId];
    }
}
