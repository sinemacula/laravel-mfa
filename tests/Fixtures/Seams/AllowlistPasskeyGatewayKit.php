<?php

declare(strict_types = 1);

namespace Tests\Fixtures\Seams;

use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\TestCase;
use SineMacula\Laravel\Mfa\Contracts\MultiFactorAuthenticatable;
use SineMacula\Laravel\Mfa\Contracts\PasskeyGateway;
use SineMacula\Laravel\Mfa\Enums\Purpose;
use SineMacula\Laravel\Mfa\Proofs\ProofBinding;
use SineMacula\Laravel\Mfa\Testing\Seams\Concerns\PasskeyGatewayTests;
use Tests\Fixtures\Identities\NonEloquentIdentity;
use Tests\Fixtures\Passkeys\CeremonyPasskeyGateway;

/**
 * The passkey gateway kit over a gateway that runs each ceremony, for running
 * its checks as PHPUnit does.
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
    public bool $keepsAllowlist = true;

    /** @var bool Whether the gateway verifies a valid response at all. */
    public bool $verifies = true;

    /** @var ?string Named by every response instead of its own credential. */
    public ?string $names = null;

    /** @var bool Whether naming a response's credential ends its ceremony. */
    public bool $namingEndsCeremony = false;

    /**
     * @return \SineMacula\Laravel\Mfa\Contracts\PasskeyGateway
     */
    #[\Override]
    protected function passkeyGateway(): PasskeyGateway
    {
        return new CeremonyPasskeyGateway([self::REQUESTED, self::OTHER], $this->keepsAllowlist, $this->verifies, $this->names, $this->namingEndsCeremony);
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
     * @return array{requested: string, other: string, respond: \Closure(string, array<string, mixed>): array<string, mixed>}
     */
    #[\Override]
    protected function passkeyCredentialsToAssert(): array
    {
        $respond = static fn (string $credential, array $options): array => ['challenge' => $options['challenge'] ?? null, 'credential' => ['id' => $credential]];

        return ['requested' => self::REQUESTED, 'other' => self::OTHER, 'respond' => $respond];
    }
}
