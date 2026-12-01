<?php

declare(strict_types = 1);

namespace Tests\Fixtures\Seams;

use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\TestCase;
use SineMacula\Laravel\Mfa\Assurance\ObservedProperties;
use SineMacula\Laravel\Mfa\Contracts\MultiFactorAuthenticatable;
use SineMacula\Laravel\Mfa\Contracts\PasskeyGateway;
use SineMacula\Laravel\Mfa\Enums\Purpose;
use SineMacula\Laravel\Mfa\Passkeys\PasskeyAssertion;
use SineMacula\Laravel\Mfa\Proofs\ProofBinding;
use SineMacula\Laravel\Mfa\Testing\Seams\Concerns\PasskeyGatewayTests;
use Tests\Fixtures\Identities\NonEloquentIdentity;
use Tests\Fixtures\Passkeys\FakePasskeyGateway;

/**
 * The passkey gateway kit over a gateway that answers from a credential the
 * request did not allow, for running its checks as PHPUnit does.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversNothing]
final class AllowlistPasskeyGatewayKit extends TestCase
{
    use PasskeyGatewayTests;

    /** @var string The credential the request allows. */
    private const string REQUESTED = 'Y3JlZGVudGlhbC1vbmU';

    /** @var string The credential that answers. */
    private const string OTHER = 'Y3JlZGVudGlhbC10d28';

    /** @var bool Whether the gateway keeps the allowlist it issued. */
    public bool $checksIssued = true;

    /**
     * @return \SineMacula\Laravel\Mfa\Contracts\PasskeyGateway
     */
    #[\Override]
    protected function passkeyGateway(): PasskeyGateway
    {
        $answer = new PasskeyAssertion(self::OTHER, new ObservedProperties(userPresence: true));

        return new FakePasskeyGateway([self::REQUESTED, self::OTHER], $answer, checksIssued: $this->checksIssued);
    }

    /**
     * @return \SineMacula\Laravel\Mfa\Contracts\MultiFactorAuthenticatable
     */
    #[\Override]
    protected function passkeyIdentity(): MultiFactorAuthenticatable
    {
        return new NonEloquentIdentity;
    }

    /**
     * @return \SineMacula\Laravel\Mfa\Proofs\ProofBinding
     */
    #[\Override]
    protected function passkeyBinding(): ProofBinding
    {
        return new ProofBinding(NonEloquentIdentity::class, 'plain-1', 'web', 'sign-in-1', Purpose::STEP_UP);
    }

    /**
     * @return array{requested: string, other: string, response: array<string, mixed>}
     */
    #[\Override]
    protected function passkeyResponseOutsideTheAllowlist(): array
    {
        return ['requested' => self::REQUESTED, 'other' => self::OTHER, 'response' => ['id' => self::OTHER]];
    }
}
