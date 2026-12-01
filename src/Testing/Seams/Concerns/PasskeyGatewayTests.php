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
        $outside = $this->passkeyResponseOutsideTheAllowlist();

        if ($outside === null) {
            $this->addToAssertionCount(1);

            return;
        }

        PasskeyGatewayContract::assertACredentialTheRequestDidNotAllowNeverVerifies(
            $this->passkeyGateway(),
            $this->passkeyIdentity(),
            $this->passkeyBinding(),
            $outside['requested'],
            $outside['other'],
            $outside['response'],
            $this->passkeyClient(),
        );
    }

    /**
     * A credential of the identity to request, another of its, and a response
     * the gateway would verify from the other; `null` (the default) for a
     * gateway that cannot make one, and the check holds trivially.
     *
     * @return ?array{requested: string, other: string, response: array<string, mixed>}
     */
    protected function passkeyResponseOutsideTheAllowlist(): ?array
    {
        return null;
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
}
