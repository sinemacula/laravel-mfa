<?php

declare(strict_types = 1);

namespace Tests\Fixtures\Context;

use Illuminate\Auth\AuthenticationException;
use Illuminate\Http\Request;
use SineMacula\Laravel\Mfa\Context\PendingContext;
use SineMacula\Laravel\Mfa\Contracts\PendingSessionResolver;

/**
 * Answers the same pending session, or none, for every request, or refuses
 * every request's credential.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final readonly class FixedPendingSessionResolver implements PendingSessionResolver
{
    /**
     * @param  ?\SineMacula\Laravel\Mfa\Context\PendingContext  $pending
     * @param  bool  $invalid
     * @param  ?string  $guard
     */
    public function __construct(

        /** `null` for none. */
        private ?PendingContext $pending = null,

        /** Whether every request carries a credential that does not validate. */
        private bool $invalid = false,

        /** The one guard the pending session is on, or `null` for every guard. */
        private ?string $guard = null,
    ) {}

    /**
     * @param  \Illuminate\Http\Request  $request
     * @param  string  $guard
     * @return ?\SineMacula\Laravel\Mfa\Context\PendingContext
     *
     * @throws \Illuminate\Auth\AuthenticationException
     */
    #[\Override]
    public function fromRequest(Request $request, string $guard): ?PendingContext
    {
        if ($this->invalid) {
            throw new AuthenticationException('The pending credential does not validate.', [$guard]);
        }

        return $this->guard === null || $this->guard === $guard ? $this->pending : null;
    }

    /**
     * @param  \SineMacula\Laravel\Mfa\Context\PendingContext  $pending
     * @return ?\SineMacula\Laravel\Mfa\Context\PendingContext
     */
    #[\Override]
    public function revalidate(PendingContext $pending): ?PendingContext
    {
        return !$this->invalid && $this->pending?->sessionId === $pending->sessionId ? $this->pending : null;
    }
}
