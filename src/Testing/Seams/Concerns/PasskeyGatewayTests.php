<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Mfa\Testing\Seams\Concerns;

use SineMacula\Laravel\Mfa\Context\ClientContext;
use SineMacula\Laravel\Mfa\Contracts\MultiFactorAuthenticatable;
use SineMacula\Laravel\Mfa\Contracts\PasskeyGateway;
use SineMacula\Laravel\Mfa\Proofs\ProofBinding;
use SineMacula\Laravel\Mfa\Testing\Seams\PasskeyGatewayContract;

/**
 * The `PasskeyGateway` contract kit; each check delegates to
 * `PasskeyGatewayContract`.
 *
 * @phpstan-require-extends \PHPUnit\Framework\TestCase
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @api
 */
trait PasskeyGatewayTests
{
    /**
     * @return void
     */
    public function testPasskeyGatewayListsNothingWhenUnavailable(): void
    {
        PasskeyGatewayContract::assertAnUnavailableGatewayListsNothing($this->passkeyGateway(), $this->passkeyIdentity(), $this->passkeyBinding()->application);
    }

    /**
     * @return void
     */
    public function testPasskeyGatewayVerifiesNothingWithoutAnAllowedCredential(): void
    {
        PasskeyGatewayContract::assertNothingVerifiesWithoutAnAllowedCredential(
            $this->passkeyGateway(),
            $this->passkeyIdentity(),
            $this->passkeyBinding(),
            ['id' => 'contract'],
            $this->passkeyClient(),
        );
    }

    /**
     * @return void
     */
    public function testPasskeyGatewayNeverVerifiesAnEmptyResponse(): void
    {
        PasskeyGatewayContract::assertAnEmptyResponseNeverVerifies($this->passkeyGateway(), $this->passkeyIdentity(), $this->passkeyBinding(), $this->passkeyClient());
    }

    /**
     * @return void
     */
    public function testPasskeyGatewayNeverVerifiesACredentialTheRequestDidNotAllow(): void
    {
        $credentials = $this->passkeyCredentialsToAssert();

        if ($credentials === null) {
            PasskeyGatewayContract::assertListsNoPasskeys($this->passkeyGateway(), $this->passkeyIdentity(), $this->passkeyBinding()->application);

            return;
        }

        PasskeyGatewayContract::assertACredentialTheRequestDidNotAllowNeverVerifies(
            $this->passkeyGateway(),
            $this->passkeyIdentity(),
            $this->passkeyBinding(),
            $credentials['requested'],
            $credentials['other'],
            $credentials['respond'],
            $this->passkeyClient(),
        );
    }

    /**
     * @return void
     */
    public function testPasskeyGatewayNamesNoCredentialForAnEmptyResponse(): void
    {
        PasskeyGatewayContract::assertAnEmptyResponseNamesNoCredential($this->passkeyGateway());
    }

    /**
     * @return void
     */
    public function testPasskeyGatewayNamesTheCredentialAResponseIsFrom(): void
    {
        $credentials = $this->passkeyCredentialsToAssert();

        if ($credentials === null) {
            PasskeyGatewayContract::assertListsNoPasskeys($this->passkeyGateway(), $this->passkeyIdentity(), $this->passkeyBinding()->application);

            return;
        }

        PasskeyGatewayContract::assertAResponseNamesItsCredentialWithoutEndingTheCeremony(
            $this->passkeyGateway(),
            $this->passkeyIdentity(),
            $this->passkeyBinding(),
            $credentials['requested'],
            $credentials['other'],
            $credentials['respond'],
            $this->passkeyClient(),
        );
    }

    /**
     * The client the ceremonies are for; by default an unknown one.
     *
     * @return \SineMacula\Laravel\Mfa\Context\ClientContext
     */
    protected function passkeyClient(): ClientContext
    {
        return ClientContext::unknown();
    }

    /**
     * @return \SineMacula\Laravel\Mfa\Contracts\PasskeyGateway
     */
    abstract protected function passkeyGateway(): PasskeyGateway;

    /**
     * An identity the gateway knows.
     *
     * @return \SineMacula\Laravel\Mfa\Contracts\MultiFactorAuthenticatable
     */
    abstract protected function passkeyIdentity(): MultiFactorAuthenticatable;

    /**
     * @return \SineMacula\Laravel\Mfa\Proofs\ProofBinding
     */
    abstract protected function passkeyBinding(): ProofBinding;

    /**
     * Two credentials of the identity and a closure answering the options a
     * request issued as either, in the gateway's own response format, or `null`
     * for a gateway that lists no passkeys.
     *
     * @return ?array{requested: string, other: string, respond: \Closure(string, array<string, mixed>): array<string, mixed>}
     */
    abstract protected function passkeyCredentialsToAssert(): ?array;
}
