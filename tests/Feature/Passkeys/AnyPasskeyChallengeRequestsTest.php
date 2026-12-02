<?php

declare(strict_types = 1);

namespace Tests\Feature\Passkeys;

use Carbon\CarbonImmutable;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Support\Facades\Event;
use PHPUnit\Framework\Attributes\CoversClass;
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
use SineMacula\Laravel\Mfa\Exceptions\OperationRefusedException;
use SineMacula\Laravel\Mfa\Models\Factor;
use SineMacula\Laravel\Mfa\Passkeys\PasskeyAssertions;
use SineMacula\Laravel\Mfa\Proofs\Proof;
use SineMacula\Laravel\Mfa\Proofs\ProofBinding;
use SineMacula\Laravel\Mfa\Proofs\ProofOwner;
use SineMacula\Laravel\Mfa\Verification\ChallengeRequests;
use SineMacula\Laravel\Mfa\Verification\Submission;
use Tests\Fixtures\Assurance\RefusingCombinationPolicy;
use Tests\Fixtures\Context\Callers;
use Tests\Fixtures\Context\InvertedActiveState;
use Tests\Fixtures\Identities\TestUser;
use Tests\Fixtures\Passkeys\FakePasskeyGateway;
use Tests\Fixtures\Verification\Concerns\ArrangesVerification;
use Tests\TestCase;

/**
 * Requests allowing every passkey that can take part, admitted as a code send
 * is.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(ChallengeRequests::class)]
#[CoversClass(PasskeyAssertions::class)]
final class AnyPasskeyChallengeRequestsTest extends TestCase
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
        $this->totpFactor($this->user);
        $this->passkeyFactor($this->user);
        $this->passkeyFactor($this->user, self::OTHER);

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
     * With or without a passkey to offer.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAnInactiveIdentityRequestsNothing(): void
    {
        $this->container()->instance(ActiveStateResolver::class, new InvertedActiveState);

        self::assertSame(FailureReason::IDENTITY_INACTIVE, $this->mfa()->requestPasskeyAssertion(Callers::current())->reason);

        $this->passkeyFactor($this->user);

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

        $this->mfa()->verify(Callers::current(), Submission::passkeyAssertion(['credential' => ['id' => self::UNKNOWN]]));

        self::assertSame(FailureReason::LOCKED, $this->mfa()->requestAssertion(Callers::current(), $factor->id)->reason);
        self::assertSame(FailureReason::LOCKED, $this->mfa()->requestPasskeyAssertion(Callers::current())->reason);
        self::assertSame([], $this->gateway->requested);
        self::assertSame(1, $this->addressHits('127.0.0.1'));
    }

    /**
     * A factor removed before the lock was held requests nothing.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAFactorGoneBeforeTheLockIsNotFound(): void
    {
        $factor = $this->passkeyFactor($this->user);
        $states = TableNames::of(TableNames::IDENTITY_STATES);
        $done   = false;

        Event::listen(QueryExecuted::class, static function (QueryExecuted $query) use ($states, $factor, &$done): void {
            if ($done || !str_starts_with(strtolower($query->sql), 'insert') || !str_contains($query->sql, $states)) {
                return;
            }

            $done = true;

            Factor::query()->whereKey($factor->id)->delete();
        });

        self::assertSame(FailureReason::NOT_FOUND, $this->mfa()->requestAssertion(Callers::current(), $factor->id)->reason);
        self::assertTrue($done);
        self::assertSame([], $this->gateway->requested);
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
