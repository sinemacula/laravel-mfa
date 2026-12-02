<?php

declare(strict_types = 1);

namespace Tests\Feature\Passkeys;

use Carbon\CarbonImmutable;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use SineMacula\Laravel\Mfa\Assurance\ObservedProperties;
use SineMacula\Laravel\Mfa\Contracts\ActiveStateResolver;
use SineMacula\Laravel\Mfa\Enums\FailureReason;
use SineMacula\Laravel\Mfa\Events\VerificationFailed;
use SineMacula\Laravel\Mfa\Events\VerificationPassed;
use SineMacula\Laravel\Mfa\Models\IdentityState;
use SineMacula\Laravel\Mfa\Passkeys\PasskeyAssertion;
use SineMacula\Laravel\Mfa\Passkeys\PasskeyAssertions;
use SineMacula\Laravel\Mfa\Proofs\ProofOwner;
use SineMacula\Laravel\Mfa\Verification\Submission;
use SineMacula\Laravel\Mfa\Verification\SubmissionRoutes;
use SineMacula\Laravel\Mfa\Verification\VerificationService;
use Tests\Fixtures\Context\Callers;
use Tests\Fixtures\Context\InvertedActiveState;
use Tests\Fixtures\Identities\TestUser;
use Tests\Fixtures\Passkeys\FakePasskeyGateway;
use Tests\Fixtures\Verification\Concerns\ArrangesVerification;
use Tests\TestCase;

/**
 * A ceremony allowing every passkey, verified as the passkey that answered.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(VerificationService::class)]
#[CoversClass(SubmissionRoutes::class)]
#[CoversClass(PasskeyAssertions::class)]
final class AnyPasskeyVerificationServiceTest extends TestCase
{
    use ArrangesVerification;

    /** @var string Canonical credential id. */
    private const string OTHER = 'Y3JlZGVudGlhbC10d28';

    /** @var string Canonical credential id nobody holds. */
    private const string UNKNOWN = 'dW5rbm93bi1jcmVkZW50aWFs';

    /** @var \Tests\Fixtures\Passkeys\FakePasskeyGateway */
    private FakePasskeyGateway $gateway;

    /** @var \Tests\Fixtures\Identities\TestUser */
    private TestUser $user;

    /**
     * A signed-in person with two passkeys the gateway lists.
     *
     * @return void
     */
    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();

        $this->arrangeVerification();

        $this->gateway             = $this->enablePasskeys();
        $this->gateway->registered = [self::CREDENTIAL, self::OTHER];
        $this->user                = $this->signedInPerson();

        $this->recordFirstFactor($this->user);
    }

    /**
     * Its proof names it, as do the events.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testThePasskeyThatAnsweredIsVerified(): void
    {
        $this->passkeyFactor($this->user);

        $other = $this->passkeyFactor($this->user, self::OTHER);

        $this->gateway->assertion = new PasskeyAssertion(self::OTHER, new ObservedProperties(userPresence: true, userVerification: true));

        $this->mfa()->requestPasskeyAssertion(Callers::current());

        $result = $this->mfa()->verify(Callers::current(), Submission::passkeyAssertion(['id' => self::OTHER, 'rawId' => self::OTHER]));

        self::assertTrue($result->isVerified());
        self::assertSame($other->id, $result->proof?->reference);
        self::assertSame('passkey', $result->type);
        self::assertSame([self::OTHER], $this->gateway->verified[0]);

        $passed = array_values(array_filter($this->reported, static fn (object $event): bool => $event instanceof VerificationPassed));

        self::assertCount(1, $passed);
        self::assertSame($other->id, $passed[0]->factor?->id);
    }

    /**
     * @return iterable<string, array{array<string, mixed>}>
     */
    public static function provideUnknownResponses(): iterable
    {
        yield 'no credential' => [['type' => 'public-key']];
        yield 'a credential that is not a string' => [['id' => 7]];
        yield 'a credential in another form' => [['id' => 'Y3JlZGVudGlhbC1vbmU=']];
        yield 'a raw id that differs' => [['id' => 'Y3JlZGVudGlhbC1vbmU', 'rawId' => 'Y3JlZGVudGlhbC10d28']];
        yield 'a credential nobody holds' => [['id' => 'dW5rbm93bi1jcmVkZW50aWFs']];
    }

    /**
     * Without reaching the gateway or any factor.
     *
     * @param  array<string, mixed>  $response
     * @return void
     *
     * @throws \Throwable
     */
    #[DataProvider('provideUnknownResponses')]
    public function testAnAssertionFromNoPasskeyOfTheIdentityCountsAgainstItAlone(array $response): void
    {
        $factor = $this->passkeyFactor($this->user);

        $result = $this->mfa()->verify(Callers::current(), Submission::passkeyAssertion($response));

        self::assertSame(FailureReason::INVALID_CODE, $result->reason);
        self::assertSame([], $this->gateway->verified);
        self::assertSame(1, IdentityState::query()->sole()->consecutive_failures);
        self::assertSame(0, $factor->refresh()->consecutive_failures);
        self::assertSame(1, $this->addressHits('127.0.0.1'));

        $failed = array_values(array_filter($this->reported, static fn (object $event): bool => $event instanceof VerificationFailed));

        self::assertCount(1, $failed);
        self::assertNull($failed[0]->factor);
        self::assertSame('passkey', $failed[0]->type);
    }

    /**
     * Another person's passkey is none of this one's.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAnotherPersonsPasskeyCountsAgainstTheIdentityAlone(): void
    {
        $other = $this->person('other@example.test');

        $this->passkeyFactor($other, self::OTHER);

        $result = $this->mfa()->verify(Callers::current(), Submission::passkeyAssertion(['id' => self::OTHER]));

        self::assertSame(FailureReason::INVALID_CODE, $result->reason);
        self::assertSame([], $this->gateway->verified);
        self::assertSame(1, IdentityState::query()->where('authenticatable_id', ProofOwner::of($this->user)->key)->sole()->consecutive_failures);
    }

    /**
     * At the identity's failure ceiling, as a recovery code is.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAnUnknownPasskeyIsRefusedAtTheIdentitysCeiling(): void
    {
        config()->set('mfa.attempts.failure_ceiling', 1);

        $submission = Submission::passkeyAssertion(['id' => self::UNKNOWN]);

        $this->mfa()->verify(Callers::current(), $submission);

        self::assertSame(FailureReason::LOCKED, $this->mfa()->verify(Callers::current(), $submission)->reason);
        self::assertSame(1, IdentityState::query()->sole()->consecutive_failures);
    }

    /**
     * Counting nothing.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAnInactiveIdentityVerifiesNoUnknownPasskey(): void
    {
        $this->container()->instance(ActiveStateResolver::class, new InvertedActiveState);

        $result = $this->mfa()->verify(Callers::current(), Submission::passkeyAssertion(['id' => self::UNKNOWN]));

        self::assertSame(FailureReason::IDENTITY_INACTIVE, $result->reason);
        self::assertSame(0, IdentityState::query()->count());
    }

    /**
     * The gateway keeps what it issued, so one added or unlocked since cannot
     * answer; the failure counts against it.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAPasskeyTheRequestDidNotAllowIsRefused(): void
    {
        $this->passkeyFactor($this->user);

        $other = $this->passkeyFactor($this->user, self::OTHER);

        $other->update(['disabled_at' => CarbonImmutable::now()]);

        $this->mfa()->requestPasskeyAssertion(Callers::current());

        $other->update(['disabled_at' => null]);

        $this->gateway->assertion = new PasskeyAssertion(self::OTHER, new ObservedProperties(userPresence: true));

        $result = $this->mfa()->verify(Callers::current(), Submission::passkeyAssertion(['id' => self::OTHER]));

        self::assertSame([[self::CREDENTIAL]], $this->gateway->requested);
        self::assertSame(FailureReason::INVALID_CODE, $result->reason);
        self::assertSame(1, $other->refresh()->consecutive_failures);
    }

    /**
     * Refused by its admission, counting nothing.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAPasskeyNoLongerUsableIsRefused(): void
    {
        $this->passkeyFactor($this->user);

        $other = $this->passkeyFactor($this->user, self::OTHER);

        $this->mfa()->requestPasskeyAssertion(Callers::current());

        $other->update(['disabled_at' => CarbonImmutable::now()]);

        $this->gateway->assertion = new PasskeyAssertion(self::OTHER, new ObservedProperties(userPresence: true));

        $result = $this->mfa()->verify(Callers::current(), Submission::passkeyAssertion(['id' => self::OTHER]));

        self::assertSame(FailureReason::LOCKED, $result->reason);
        self::assertSame([], $this->gateway->verified);
        self::assertSame(0, $other->refresh()->consecutive_failures);
    }
}
