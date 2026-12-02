<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Mfa\Testing\Seams;

use PHPUnit\Framework\Assert;
use SineMacula\Laravel\Mfa\Context\ClientContext;
use SineMacula\Laravel\Mfa\Contracts\MultiFactorAuthenticatable;
use SineMacula\Laravel\Mfa\Contracts\PasskeyGateway;
use SineMacula\Laravel\Mfa\Enums\FailureReason;
use SineMacula\Laravel\Mfa\Exceptions\OperationRefusedException;
use SineMacula\Laravel\Mfa\Passkeys\PasskeyAssertion;
use SineMacula\Laravel\Mfa\Proofs\ProofBinding;

/**
 * What every `PasskeyGateway` must guarantee: an unavailable gateway lists no
 * passkeys, neither an empty allowlist nor an empty response verifies, a
 * credential the request did not allow never does, and a response names the
 * credential it is from without ending its ceremony.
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
     * Each ceremony allows `$requested` alone: a response from it verifies,
     * then one from `$other` does not, though `$other` is allowed at
     * verification. `$respond` answers the options just issued as the
     * credential named.
     *
     * @param  \SineMacula\Laravel\Mfa\Contracts\PasskeyGateway  $gateway
     * @param  \SineMacula\Laravel\Mfa\Contracts\MultiFactorAuthenticatable  $identity
     * @param  \SineMacula\Laravel\Mfa\Proofs\ProofBinding  $binding
     * @param  string  $requested
     * @param  string  $other
     * @param  \Closure(string, array<string, mixed>): array<string, mixed>  $respond
     * @param  \SineMacula\Laravel\Mfa\Context\ClientContext  $client
     * @return void
     */
    public static function assertACredentialTheRequestDidNotAllowNeverVerifies(
        PasskeyGateway $gateway,
        MultiFactorAuthenticatable $identity,
        ProofBinding $binding,
        string $requested,
        string $other,
        \Closure $respond,
        ClientContext $client,
    ): void {
        $options = $gateway->requestAssertion($identity, $binding, [$requested], $client);

        Assert::assertInstanceOf(
            PasskeyAssertion::class,
            $gateway->verifyAssertion($identity, $binding, [$requested], $respond($requested, $options), $client),
            'An assertion from the credential the request allowed must verify, or the check below proves nothing.',
        );

        $options = $gateway->requestAssertion($identity, $binding, [$requested], $client);

        self::assertDoesNotVerify(
            static fn () => $gateway->verifyAssertion($identity, $binding, [$other], $respond($other, $options), $client),
            'An assertion from a credential the request did not allow must never verify.',
        );
    }

    /**
     * @param  \SineMacula\Laravel\Mfa\Contracts\PasskeyGateway  $gateway
     * @return void
     */
    public static function assertAnEmptyResponseNamesNoCredential(PasskeyGateway $gateway): void
    {
        Assert::assertNull($gateway->credentialIdOf([]), 'An empty response must name no credential.');
    }

    /**
     * A ceremony allows both credentials: `$respond`'s response as either names
     * it, and the one from `$requested` still verifies afterwards.
     *
     * @param  \SineMacula\Laravel\Mfa\Contracts\PasskeyGateway  $gateway
     * @param  \SineMacula\Laravel\Mfa\Contracts\MultiFactorAuthenticatable  $identity
     * @param  \SineMacula\Laravel\Mfa\Proofs\ProofBinding  $binding
     * @param  string  $requested
     * @param  string  $other
     * @param  \Closure(string, array<string, mixed>): array<string, mixed>  $respond
     * @param  \SineMacula\Laravel\Mfa\Context\ClientContext  $client
     * @return void
     */
    public static function assertAResponseNamesItsCredentialWithoutEndingTheCeremony(
        PasskeyGateway $gateway,
        MultiFactorAuthenticatable $identity,
        ProofBinding $binding,
        string $requested,
        string $other,
        \Closure $respond,
        ClientContext $client,
    ): void {
        $options  = $gateway->requestAssertion($identity, $binding, [$requested, $other], $client);
        $response = $respond($requested, $options);

        Assert::assertSame($other, $gateway->credentialIdOf($respond($other, $options)), 'A response must name the credential it is from.');
        Assert::assertSame($requested, $gateway->credentialIdOf($response), 'A response must name the credential it is from.');

        Assert::assertInstanceOf(
            PasskeyAssertion::class,
            $gateway->verifyAssertion($identity, $binding, [$requested, $other], $response, $client),
            'Naming the credential must leave the response to verify.',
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
