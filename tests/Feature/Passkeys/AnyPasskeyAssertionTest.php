<?php

declare(strict_types = 1);

namespace Tests\Feature\Passkeys;

use Carbon\CarbonImmutable;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Support\Facades\Event;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use SineMacula\Laravel\Mfa\Assurance\Channel;
use SineMacula\Laravel\Mfa\Assurance\ObservedProperties;
use SineMacula\Laravel\Mfa\Contracts\ActiveStateResolver;
use SineMacula\Laravel\Mfa\Contracts\CombinationPolicy;
use SineMacula\Laravel\Mfa\Contracts\ProofStore;
use SineMacula\Laravel\Mfa\Database\TableNames;
use SineMacula\Laravel\Mfa\Enums\ChannelKind;
use SineMacula\Laravel\Mfa\Enums\FailureReason;
use SineMacula\Laravel\Mfa\Enums\ProofKind;
use SineMacula\Laravel\Mfa\Enums\Purpose;
use SineMacula\Laravel\Mfa\Events\VerificationFailed;
use SineMacula\Laravel\Mfa\Events\VerificationPassed;
use SineMacula\Laravel\Mfa\Exceptions\OperationRefusedException;
use SineMacula\Laravel\Mfa\Models\Factor;
use SineMacula\Laravel\Mfa\Models\IdentityState;
use SineMacula\Laravel\Mfa\Passkeys\PasskeyAssertion;
use SineMacula\Laravel\Mfa\Passkeys\PasskeyAssertions;
use SineMacula\Laravel\Mfa\Proofs\Proof;
use SineMacula\Laravel\Mfa\Proofs\ProofBinding;
use SineMacula\Laravel\Mfa\Proofs\ProofOwner;
use SineMacula\Laravel\Mfa\Verification\ChallengeRequests;
use SineMacula\Laravel\Mfa\Verification\Submission;
use SineMacula\Laravel\Mfa\Verification\SubmissionRoutes;
use SineMacula\Laravel\Mfa\Verification\VerificationService;
use Tests\Fixtures\Assurance\RefusingCombinationPolicy;
use Tests\Fixtures\Context\Callers;
use Tests\Fixtures\Context\InvertedActiveState;
use Tests\Fixtures\Identities\TestUser;
use Tests\Fixtures\Passkeys\FakePasskeyGateway;
use Tests\Fixtures\Verification\Concerns\ArrangesVerification;
use Tests\TestCase;

/**
 * One ceremony allowing every passkey that can take part, verified as the
 * passkey that answered.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(ChallengeRequests::class)]
#[CoversClass(PasskeyAssertions::class)]
#[CoversClass(VerificationService::class)]
#[CoversClass(SubmissionRoutes::class)]
final class AnyPasskeyAssertionTest extends TestCase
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
     * And nothing that is not a passkey.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testEveryPasskeyThatCanTakePartIsAllowed(): void
    {
        $this->passkeyFactor($this->user);
        $this->passkeyFactor($this->user, self::OTHER);
        $this->totpFactor($this->user);

        $request = $this->mfa()->requestPasskeyAssertion(Callers::current());

        self::assertTrue($request->hasStarted());
        self::assertCount(1, $this->gateway->requested);
        self::assertEqualsCanonicalizing([self::CREDENTIAL, self::OTHER], $this->gateway->requested[0]);
    }

    /**
     * So it cannot be the sign-in's second factor.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testTheSignInsOwnPasskeyIsLeftOut(): void
    {
        $this->passkeyFactor($this->user);
        $this->passkeyFactor($this->user, self::OTHER);
        $this->signInWithPasskey(self::CREDENTIAL);

        self::assertTrue($this->mfa()->requestPasskeyAssertion(Callers::current())->hasStarted());
        self::assertSame([[self::OTHER]], $this->gateway->requested);
    }

    /**
     * @return void
     *
     * @throws \Throwable
     */
    public function testAPasskeyThatCannotBeChallengedIsLeftOut(): void
    {
        $this->passkeyFactor($this->user)->update(['disabled_at' => CarbonImmutable::now()]);
        $this->passkeyFactor($this->user, self::OTHER)->update(['locked_until' => CarbonImmutable::now()->addMinutes(15)]);
        $this->passkeyFactor($this->user, 'dXNhYmxlLWNyZWRlbnRpYWw');

        $this->gateway->registered[] = 'dXNhYmxlLWNyZWRlbnRpYWw';

        self::assertTrue($this->mfa()->requestPasskeyAssertion(Callers::current())->hasStarted());
        self::assertSame([['dXNhYmxlLWNyZWRlbnRpYWw']], $this->gateway->requested);
    }

    /**
     * Never an empty allowlist.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testWithNoneLeftTheReasonTheyShareIsGiven(): void
    {
        $this->passkeyFactor($this->user)->update(['disabled_at' => CarbonImmutable::now()]);
        $this->passkeyFactor($this->user, self::OTHER)->update(['locked_until' => CarbonImmutable::now()->addMinutes(15)]);

        self::assertSame(FailureReason::LOCKED, $this->mfa()->requestPasskeyAssertion(Callers::current())->reason);
        self::assertSame([], $this->gateway->requested);
    }

    /**
     * Or with none at all.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testWithNoneLeftForDifferentReasonsItIsNotFound(): void
    {
        self::assertSame(FailureReason::NOT_FOUND, $this->mfa()->requestPasskeyAssertion(Callers::current())->reason);

        $this->passkeyFactor($this->user)->update(['disabled_at' => CarbonImmutable::now()]);
        $this->passkeyFactor($this->user, self::OTHER)->update(['status' => 'pending']);

        self::assertSame(FailureReason::NOT_FOUND, $this->mfa()->requestPasskeyAssertion(Callers::current())->reason);

        $this->gateway->registered = [];

        Factor::query()->update(['disabled_at' => null, 'status' => 'confirmed']);

        self::assertSame(FailureReason::NOT_FOUND, $this->mfa()->requestPasskeyAssertion(Callers::current())->reason);
        self::assertSame([], $this->gateway->requested);
    }

    /**
     * @return void
     *
     * @throws \Throwable
     */
    public function testAnInactiveIdentityRequestsNothing(): void
    {
        $this->passkeyFactor($this->user);
        $this->container()->instance(ActiveStateResolver::class, new InvertedActiveState);

        self::assertSame(FailureReason::IDENTITY_INACTIVE, $this->mfa()->requestPasskeyAssertion(Callers::current())->reason);
        self::assertSame([], $this->gateway->requested);
    }

    /**
     * Asked once per passkey after the admission's own question.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testACombinationPolicysOwnRefusalPropagates(): void
    {
        $this->passkeyFactor($this->user);
        $this->container()->instance(CombinationPolicy::class, new RefusingCombinationPolicy($this->container()->make(CombinationPolicy::class), 2));

        $this->expectException(OperationRefusedException::class);

        $this->mfa()->requestPasskeyAssertion(Callers::current());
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

    /**
     * One factor's request holds the identity's lock too, so a temporary
     * lockout refuses it.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testALockedPasskeyIsRequestedNothing(): void
    {
        $factor = $this->passkeyFactor($this->user);

        $factor->update(['locked_until' => CarbonImmutable::now()->addMinutes(15)]);

        self::assertSame(FailureReason::LOCKED, $this->mfa()->requestAssertion(Callers::current(), $factor->id)->reason);
        self::assertSame([], $this->gateway->requested);
    }

    /**
     * Either kind of request.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testTheAddressThrottleRefusesARequest(): void
    {
        config()->set('mfa.attempts.ip_limit', 1);

        $factor = $this->passkeyFactor($this->user);

        $this->mfa()->verify(Callers::current(), Submission::passkeyAssertion(['id' => self::UNKNOWN]));

        self::assertSame(FailureReason::LOCKED, $this->mfa()->requestAssertion(Callers::current(), $factor->id)->reason);
        self::assertSame(FailureReason::LOCKED, $this->mfa()->requestPasskeyAssertion(Callers::current())->reason);
        self::assertSame([], $this->gateway->requested);
        self::assertSame(1, $this->addressHits('127.0.0.1'));
    }

    /**
     * A sign-in replaced before the lock was held requests nothing.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testASignInChangedBeforeTheLockIsNotFound(): void
    {
        $factor = $this->passkeyFactor($this->user);
        $states = TableNames::of(TableNames::IDENTITY_STATES);
        $store  = $this->container()->make(ProofStore::class);
        $user   = $this->user;
        $done   = false;

        Event::listen(QueryExecuted::class, static function (QueryExecuted $query) use ($states, $store, $user, &$done): void {
            if ($done || !str_starts_with(strtolower($query->sql), 'insert') || !str_contains($query->sql, $states)) {
                return;
            }

            $done = true;

            $store->begin($user, self::APPLICATION, 'sign-in-2');
        });

        self::assertSame(FailureReason::NOT_FOUND, $this->mfa()->requestAssertion(Callers::current(), $factor->id)->reason);
        self::assertTrue($done);
        self::assertSame([], $this->gateway->requested);
    }

    /**
     * @param  string  $credential
     * @return void
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     */
    private function signInWithPasskey(string $credential): void
    {
        $owner = ProofOwner::of($this->user);

        $this->container()->make(ProofStore::class)->record($this->user, new Proof(
            kind      : ProofKind::FIRST_FACTOR,
            method    : 'passkey',
            channel   : new Channel(ChannelKind::PASSKEY, $credential),
            reference : null,
            properties: new ObservedProperties(userPresence: true),
            provedAt  : CarbonImmutable::now(),
            binding   : new ProofBinding($owner->type, $owner->key, self::APPLICATION, self::SESSION, Purpose::SIGN_IN),
            generation: 0,
        ));
    }
}
