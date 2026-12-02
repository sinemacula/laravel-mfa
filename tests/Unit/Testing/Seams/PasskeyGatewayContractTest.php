<?php

declare(strict_types = 1);

namespace Tests\Unit\Testing\Seams;

use PHPUnit\Framework\AssertionFailedError;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\CoversTrait;
use PHPUnit\Framework\Attributes\DataProvider;
use SineMacula\Laravel\Mfa\Assurance\ObservedProperties;
use SineMacula\Laravel\Mfa\Context\ClientContext;
use SineMacula\Laravel\Mfa\Contracts\MultiFactorAuthenticatable;
use SineMacula\Laravel\Mfa\Contracts\PasskeyGateway;
use SineMacula\Laravel\Mfa\Enums\FailureReason;
use SineMacula\Laravel\Mfa\Enums\Purpose;
use SineMacula\Laravel\Mfa\Exceptions\OperationRefusedException;
use SineMacula\Laravel\Mfa\Passkeys\PasskeyAssertion;
use SineMacula\Laravel\Mfa\Passkeys\UnavailablePasskeyGateway;
use SineMacula\Laravel\Mfa\Proofs\ProofBinding;
use SineMacula\Laravel\Mfa\Testing\Seams\Concerns\PasskeyGatewayTests;
use SineMacula\Laravel\Mfa\Testing\Seams\PasskeyGatewayContract;
use Tests\Fixtures\Identities\NonEloquentIdentity;
use Tests\Fixtures\Passkeys\FakePasskeyGateway;
use Tests\Fixtures\Seams\AllowlistPasskeyGatewayKit;
use Tests\TestCase;

/**
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(PasskeyGatewayContract::class)]
#[CoversClass(UnavailablePasskeyGateway::class)]
#[CoversTrait(PasskeyGatewayTests::class)]
final class PasskeyGatewayContractTest extends TestCase
{
    use PasskeyGatewayTests;

    /**
     * It lists nothing, refuses to verify counting nothing, and refuses to
     * start a ceremony.
     *
     * @return void
     */
    public function testTheDefaultIsUnavailable(): void
    {
        $gateway = new UnavailablePasskeyGateway;

        self::assertFalse($gateway->isAvailable());
        self::assertSame([], $gateway->credentialIds($this->passkeyIdentity(), $this->passkeyBinding()->application));

        try {
            $gateway->verifyAssertion($this->passkeyIdentity(), $this->passkeyBinding(), ['Y3JlZGVudGlhbC1vbmU'], ['id' => 'x'], ClientContext::unknown());

            self::fail('The default must refuse to verify.');
        } catch (OperationRefusedException $exception) {
            self::assertSame(FailureReason::TYPE_NOT_ENABLED, $exception->reason);
        }

        $this->expectException(\LogicException::class);
        $this->expectExceptionMessage('Passkeys are unavailable: bind a passkey gateway to ' . PasskeyGateway::class . '.');

        $gateway->requestAssertion($this->passkeyIdentity(), $this->passkeyBinding(), ['Y3JlZGVudGlhbC1vbmU'], ClientContext::unknown());
    }

    /**
     * Only a non-empty response against a non-empty allowlist.
     *
     * @return void
     */
    public function testAcceptsAGatewayThatVerifiesOnlyItsAllowlist(): void
    {
        $gateway = self::verifying(true);

        PasskeyGatewayContract::assertAnUnavailableGatewayListsNothing($gateway, $this->passkeyIdentity(), $this->passkeyBinding()->application);
        PasskeyGatewayContract::assertNothingVerifiesWithoutAnAllowedCredential(
            $gateway,
            $this->passkeyIdentity(),
            $this->passkeyBinding(),
            ['id' => 'x'],
            ClientContext::unknown(),
        );
        PasskeyGatewayContract::assertAnEmptyResponseNeverVerifies($gateway, $this->passkeyIdentity(), $this->passkeyBinding(), ClientContext::unknown());
    }

    /**
     * One that refuses to verify at all passes, as the default does.
     *
     * @return void
     */
    public function testAcceptsAGatewayThatRefusesOrSaysWhy(): void
    {
        $gateway = new FakePasskeyGateway(['Y3JlZGVudGlhbC1vbmU'], refusal: new OperationRefusedException(FailureReason::TYPE_NOT_ENABLED, 'Unavailable.'));

        PasskeyGatewayContract::assertNothingVerifiesWithoutAnAllowedCredential(
            $gateway,
            $this->passkeyIdentity(),
            $this->passkeyBinding(),
            ['id' => 'x'],
            ClientContext::unknown(),
        );
        PasskeyGatewayContract::assertAnEmptyResponseNeverVerifies(
            new FakePasskeyGateway(['Y3JlZGVudGlhbC1vbmU']),
            $this->passkeyIdentity(),
            $this->passkeyBinding(),
            ClientContext::unknown(),
        );
    }

    /**
     * @return void
     */
    public function testRejectsAnUnavailableGatewayThatListsPasskeys(): void
    {
        $this->expectException(AssertionFailedError::class);

        PasskeyGatewayContract::assertAnUnavailableGatewayListsNothing(self::verifying(false), $this->passkeyIdentity(), $this->passkeyBinding()->application);
    }

    /**
     * @return void
     */
    public function testRejectsAGatewayThatVerifiesWithoutAnAllowlist(): void
    {
        $gateway = new FakePasskeyGateway([], new PasskeyAssertion('Y3JlZGVudGlhbC1vbmU', new ObservedProperties(userPresence: true)), checksAllowlist: false);

        $this->expectException(AssertionFailedError::class);

        PasskeyGatewayContract::assertNothingVerifiesWithoutAnAllowedCredential(
            $gateway,
            $this->passkeyIdentity(),
            $this->passkeyBinding(),
            ['id' => 'x'],
            ClientContext::unknown(),
        );
    }

    /**
     * @return void
     */
    public function testRejectsAGatewayThatVerifiesAnEmptyResponse(): void
    {
        $gateway = new FakePasskeyGateway(['Y3JlZGVudGlhbC1vbmU'], new PasskeyAssertion('Y3JlZGVudGlhbC1vbmU', new ObservedProperties(userPresence: true)), checksResponse: false);

        $this->expectException(AssertionFailedError::class);

        PasskeyGatewayContract::assertAnEmptyResponseNeverVerifies($gateway, $this->passkeyIdentity(), $this->passkeyBinding(), ClientContext::unknown());
    }

    /**
     * Whatever list verification is given.
     *
     * @return void
     */
    public function testAcceptsAGatewayThatKeepsTheAllowlistItIssued(): void
    {
        (new AllowlistPasskeyGatewayKit('kit'))->testPasskeyGatewayNeverVerifiesACredentialTheRequestDidNotAllow();
    }

    /**
     * @return void
     */
    public function testRejectsAGatewayThatVerifiesACredentialTheRequestDidNotAllow(): void
    {
        $kit = new AllowlistPasskeyGatewayKit('kit');

        $kit->keepsAllowlist = false;

        $this->expectException(AssertionFailedError::class);
        $this->expectExceptionMessage('An assertion from a credential the request did not allow must never verify.');

        $kit->testPasskeyGatewayNeverVerifiesACredentialTheRequestDidNotAllow();
    }

    /**
     * So a gateway refusing everything cannot pass for one that keeps the
     * allowlist.
     *
     * @return void
     */
    public function testRejectsAGatewayThatVerifiesNothingTheRequestAllowed(): void
    {
        $kit = new AllowlistPasskeyGatewayKit('kit');

        $kit->verifies = false;

        $this->expectException(AssertionFailedError::class);
        $this->expectExceptionMessage('An assertion from the credential the request allowed must verify, or the check below proves nothing.');

        $kit->testPasskeyGatewayNeverVerifiesACredentialTheRequestDidNotAllow();
    }

    /**
     * @return void
     */
    public function testAcceptsAGatewayThatNamesTheCredentialAResponseIsFrom(): void
    {
        $kit = new AllowlistPasskeyGatewayKit('kit');

        $kit->testPasskeyGatewayNamesTheCredentialAResponseIsFrom();
        $kit->testPasskeyGatewayNamesNoCredentialForAnEmptyResponse();
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideCredentialsNamedForEveryResponse(): iterable
    {
        yield 'the requested credential' => ['Y3JlZGVudGlhbC1vbmU'];
        yield 'the other credential' => ['Y3JlZGVudGlhbC10d28'];
    }

    /**
     * Whichever credential answered.
     *
     * @param  string  $names
     * @return void
     */
    #[DataProvider('provideCredentialsNamedForEveryResponse')]
    public function testRejectsAGatewayThatNamesOneCredentialForEveryResponse(string $names): void
    {
        $kit = new AllowlistPasskeyGatewayKit('kit');

        $kit->names = $names;

        $this->expectException(AssertionFailedError::class);
        $this->expectExceptionMessage('A response must name the credential it is from.');

        $kit->testPasskeyGatewayNamesTheCredentialAResponseIsFrom();
    }

    /**
     * @return void
     */
    public function testRejectsAGatewayThatNamesACredentialForAnEmptyResponse(): void
    {
        $kit = new AllowlistPasskeyGatewayKit('kit');

        $kit->names = 'Y3JlZGVudGlhbC1vbmU';

        $this->expectException(AssertionFailedError::class);
        $this->expectExceptionMessage('An empty response must name no credential.');

        $kit->testPasskeyGatewayNamesNoCredentialForAnEmptyResponse();
    }

    /**
     * @return void
     */
    public function testRejectsAGatewayWhoseNamingEndsTheCeremony(): void
    {
        $kit = new AllowlistPasskeyGatewayKit('kit');

        $kit->namingEndsCeremony = true;

        $this->expectException(AssertionFailedError::class);
        $this->expectExceptionMessage('Naming the credential must leave the response to verify.');

        $kit->testPasskeyGatewayNamesTheCredentialAResponseIsFrom();
    }

    /**
     * Only a gateway listing no passkeys may give none.
     *
     * @return void
     */
    public function testRejectsAGatewayThatListsPasskeysWithoutAResponseToCheck(): void
    {
        $gateway = new FakePasskeyGateway(['Y3JlZGVudGlhbC1vbmU']);

        PasskeyGatewayContract::assertListsNoPasskeys(new FakePasskeyGateway, $this->passkeyIdentity(), 'web');

        $this->expectException(AssertionFailedError::class);
        $this->expectExceptionMessage('A gateway that lists passkeys must give a response outside the allowlist to check.');

        PasskeyGatewayContract::assertListsNoPasskeys($gateway, $this->passkeyIdentity(), 'web');
    }

    /**
     * The default lists none.
     *
     * @return null
     */
    #[\Override]
    protected function passkeyCredentialsToAssert(): null
    {
        return null;
    }

    /**
     * @return \SineMacula\Laravel\Mfa\Contracts\PasskeyGateway
     */
    #[\Override]
    protected function passkeyGateway(): PasskeyGateway
    {
        return $this->container()->make(PasskeyGateway::class);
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
     * @param  bool  $available
     * @return \Tests\Fixtures\Passkeys\FakePasskeyGateway
     */
    private static function verifying(bool $available): FakePasskeyGateway
    {
        return new FakePasskeyGateway(['Y3JlZGVudGlhbC1vbmU'], new PasskeyAssertion('Y3JlZGVudGlhbC1vbmU', new ObservedProperties(userPresence: true)), $available);
    }
}
