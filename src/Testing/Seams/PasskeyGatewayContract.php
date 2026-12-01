<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Mfa\Testing\Seams;

use PHPUnit\Framework\Assert;
use SineMacula\Laravel\Mfa\Context\ClientContext;
use SineMacula\Laravel\Mfa\Contracts\MultiFactorAuthenticatable;
use SineMacula\Laravel\Mfa\Contracts\PasskeyGateway;
use SineMacula\Laravel\Mfa\Enums\FailureReason;
use SineMacula\Laravel\Mfa\Exceptions\OperationRefusedException;
use SineMacula\Laravel\Mfa\Proofs\ProofBinding;

/**
 * What every `PasskeyGateway` must guarantee: an unavailable gateway lists no
 * passkeys, neither an empty allowlist nor an empty response verifies, and a
 * credential the request did not allow never does.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @api
 */
final class PasskeyGatewayContract
{
    /**
     * @param  \SineMacula\Laravel\Mfa\Contracts\PasskeyGateway  $gateway
     * @param  \SineMacula\Laravel\Mfa\Contracts\MultiFactorAuthenticatable  $identity
     * @param  string  $application
     * @return void
     */
    public static function assertAnUnavailableGatewayListsNothing(PasskeyGateway $gateway, MultiFactorAuthenticatable $identity, string $application): void
    {
        Assert::assertTrue($gateway->isAvailable() || $gateway->credentialIds($identity, $application) === [], 'An unavailable gateway must list no passkeys.');
    }

    /**
     * A kit that gives no response outside the allowlist claims the gateway has
     * no passkeys to make one from.
     *
     * @param  \SineMacula\Laravel\Mfa\Contracts\PasskeyGateway  $gateway
     * @param  \SineMacula\Laravel\Mfa\Contracts\MultiFactorAuthenticatable  $identity
     * @param  string  $application
     * @return void
     */
    public static function assertListsNoPasskeys(PasskeyGateway $gateway, MultiFactorAuthenticatable $identity, string $application): void
    {
        Assert::assertSame([], $gateway->credentialIds($identity, $application), 'A gateway that lists passkeys must give a response outside the allowlist to check.');
    }

    /**
     * @param  \SineMacula\Laravel\Mfa\Contracts\PasskeyGateway  $gateway
     * @param  \SineMacula\Laravel\Mfa\Contracts\MultiFactorAuthenticatable  $identity
     * @param  \SineMacula\Laravel\Mfa\Proofs\ProofBinding  $binding
     * @param  array<string, mixed>  $response
     * @param  \SineMacula\Laravel\Mfa\Context\ClientContext  $client
     * @return void
     */
    public static function assertNothingVerifiesWithoutAnAllowedCredential(
        PasskeyGateway $gateway,
        MultiFactorAuthenticatable $identity,
        ProofBinding $binding,
        array $response,
        ClientContext $client,
    ): void {
        self::assertDoesNotVerify(
            static fn () => $gateway->verifyAssertion($identity, $binding, [], $response, $client),
            'An assertion must never verify against an empty allowlist.',
        );
    }

    /**
     * @param  \SineMacula\Laravel\Mfa\Contracts\PasskeyGateway  $gateway
     * @param  \SineMacula\Laravel\Mfa\Contracts\MultiFactorAuthenticatable  $identity
     * @param  \SineMacula\Laravel\Mfa\Proofs\ProofBinding  $binding
     * @param  \SineMacula\Laravel\Mfa\Context\ClientContext  $client
     * @return void
     */
    public static function assertAnEmptyResponseNeverVerifies(PasskeyGateway $gateway, MultiFactorAuthenticatable $identity, ProofBinding $binding, ClientContext $client): void
    {
        $credentialIds = $gateway->credentialIds($identity, $binding->application);

        self::assertDoesNotVerify(static fn () => $gateway->verifyAssertion($identity, $binding, $credentialIds, [], $client), 'An empty response must never verify.');
    }

    /**
     * Requests an assertion allowing `$requested` alone, then verifies a
     * response from `$other` with `$other` allowed at verification.
     *
     * @param  \SineMacula\Laravel\Mfa\Contracts\PasskeyGateway  $gateway
     * @param  \SineMacula\Laravel\Mfa\Contracts\MultiFactorAuthenticatable  $identity
     * @param  \SineMacula\Laravel\Mfa\Proofs\ProofBinding  $binding
     * @param  string  $requested
     * @param  string  $other
     * @param  array<string, mixed>  $response
     * @param  \SineMacula\Laravel\Mfa\Context\ClientContext  $client
     * @return void
     */
    public static function assertACredentialTheRequestDidNotAllowNeverVerifies(
        PasskeyGateway $gateway,
        MultiFactorAuthenticatable $identity,
        ProofBinding $binding,
        string $requested,
        string $other,
        array $response,
        ClientContext $client,
    ): void {
        $gateway->requestAssertion($identity, $binding, [$requested], $client);

        self::assertDoesNotVerify(
            static fn () => $gateway->verifyAssertion($identity, $binding, [$other], $response, $client),
            'An assertion from a credential the request did not allow must never verify.',
        );
    }

    /**
     * A reason or an `OperationRefusedException`, never an assertion.
     *
     * @param  \Closure(): (\SineMacula\Laravel\Mfa\Enums\FailureReason|\SineMacula\Laravel\Mfa\Passkeys\PasskeyAssertion)  $verification
     * @param  string  $message
     * @return void
     */
    private static function assertDoesNotVerify(\Closure $verification, string $message): void
    {
        try {
            Assert::assertInstanceOf(FailureReason::class, $verification(), $message);
        } catch (OperationRefusedException) {
            return;
        }
    }
}
