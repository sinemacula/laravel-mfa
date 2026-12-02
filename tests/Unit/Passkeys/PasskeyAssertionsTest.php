<?php

declare(strict_types = 1);

namespace Tests\Unit\Passkeys;

use Carbon\CarbonImmutable;
use Illuminate\Database\Connection;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Mfa\Assurance\Channel;
use SineMacula\Laravel\Mfa\Assurance\ObservedProperties;
use SineMacula\Laravel\Mfa\Context\CallerContext;
use SineMacula\Laravel\Mfa\Context\ClientContext;
use SineMacula\Laravel\Mfa\Context\PendingContext;
use SineMacula\Laravel\Mfa\Contracts\CombinationPolicy;
use SineMacula\Laravel\Mfa\Contracts\PendingSessionResolver;
use SineMacula\Laravel\Mfa\Contracts\ProofStore;
use SineMacula\Laravel\Mfa\Contracts\SubjectTypeResolver;
use SineMacula\Laravel\Mfa\Enums\ChannelKind;
use SineMacula\Laravel\Mfa\Enums\FailureReason;
use SineMacula\Laravel\Mfa\Enums\PendingAction;
use SineMacula\Laravel\Mfa\Enums\ProofKind;
use SineMacula\Laravel\Mfa\Enums\Purpose;
use SineMacula\Laravel\Mfa\Exceptions\OperationRefusedException;
use SineMacula\Laravel\Mfa\Facades\Mfa;
use SineMacula\Laravel\Mfa\Models\Factor;
use SineMacula\Laravel\Mfa\Models\PasskeyAssociation;
use SineMacula\Laravel\Mfa\Passkeys\AssertionRequest;
use SineMacula\Laravel\Mfa\Passkeys\PasskeyAssertion;
use SineMacula\Laravel\Mfa\Passkeys\PasskeyAssertions;
use SineMacula\Laravel\Mfa\Passkeys\PasskeyAssociations;
use SineMacula\Laravel\Mfa\Proofs\Proof;
use SineMacula\Laravel\Mfa\Proofs\ProofBinding;
use SineMacula\Laravel\Mfa\Proofs\ProofOwner;
use SineMacula\Laravel\Mfa\Requirements\Requirement;
use SineMacula\Laravel\Mfa\Verification\ChallengeRequests;
use SineMacula\Laravel\Mfa\Verification\Submission;
use Tests\Fixtures\Assurance\RefusingCombinationPolicy;
use Tests\Fixtures\Context\Callers;
use Tests\Fixtures\Context\FixedPendingSessionResolver;
use Tests\Fixtures\Hardening\LockMarkingSqliteGrammar;
use Tests\Fixtures\Identities\NonEloquentIdentity;
use Tests\Fixtures\Identities\TestUser;
use Tests\Fixtures\Passkeys\Concerns\ArrangesPasskeys;
use Tests\Fixtures\Passkeys\FakePasskeyGateway;
use Tests\Fixtures\Requirements\SignInProofs;
use Tests\TestCase;

/**
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(PasskeyAssertions::class)]
#[CoversClass(AssertionRequest::class)]
#[CoversClass(ChallengeRequests::class)]
#[CoversClass(PasskeyAssociations::class)]
final class PasskeyAssertionsTest extends TestCase
{
    use ArrangesPasskeys;

    /** @var \Tests\Fixtures\Passkeys\FakePasskeyGateway */
    private FakePasskeyGateway $gateway;

    /** @var \Tests\Fixtures\Identities\TestUser The person signed in. */
    private TestUser $user;

    /** @var \SineMacula\Laravel\Mfa\Models\Factor The person's passkey factor. */
    private Factor $passkey;

    /**
     * Sign a person in with a passkey factor the gateway lists.
     *
     * @return void
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     */
    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();

        $this->gateway = $this->enablePasskeys(registered: [self::CREDENTIAL, self::OTHER_CREDENTIAL]);
        $this->user    = $this->signedInPerson();
        $this->passkey = $this->confirmedFactor($this->user, 'passkey', self::CREDENTIAL);
    }

    /**
     * @return void
     *
     * @throws \Throwable
     */
    public function testRequestsExactlyTheFactorsCredential(): void
    {
        $request = $this->requests()->requestAssertion(Callers::current(), $this->passkey->id, Purpose::STEP_UP);

        self::assertTrue($request->hasStarted());
        self::assertNull($request->reason);
        self::assertSame([[self::CREDENTIAL]], $this->gateway->requested);
        self::assertSame([self::APPLICATION], $this->gateway->listedFor);
        self::assertSame(self::SESSION, $request->options['session']);
    }

    /**
     * The gateway is never asked for an empty allowlist.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testNoCredentialsRequestNothing(): void
    {
        $owner   = ProofOwner::of($this->user);
        $binding = new ProofBinding($owner->type, $owner->key, self::APPLICATION, self::SESSION, Purpose::STEP_UP);

        try {
            $this->assertions()->request($this->user, $binding, [], ClientContext::unknown());

            self::fail('An empty allowlist must be refused.');
        } catch (OperationRefusedException $exception) {
            self::assertTrue($exception->byPackage);
            self::assertSame(FailureReason::NOT_FOUND, $exception->reason);
        }

        self::assertSame([], $this->gateway->requested);
        $options = $this->assertions()->request($this->user, $binding, [self::CREDENTIAL], ClientContext::unknown());

        self::assertSame([self::CREDENTIAL], $options['allowCredentials']);
    }

    /**
     * A route found before the identity's lock, so read without locking.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testTheAnsweringFactorIsFoundWithoutALock(): void
    {
        $connection = DB::connection();

        self::assertInstanceOf(Connection::class, $connection);

        if ($connection->getDriverName() === 'sqlite') {
            $connection->setQueryGrammar(new LockMarkingSqliteGrammar($connection));
        }

        $statements = [];

        $connection->beforeExecuting(static function (string $query) use (&$statements): void {
            $statements[] = $query;
        });

        self::assertSame($this->passkey->id, $this->assertions()->answeringFactor($this->user, ['credential' => ['id' => self::CREDENTIAL]]));
        self::assertNotSame([], $statements);

        foreach ($statements as $statement) {
            self::assertStringNotContainsStringIgnoringCase('for update', $statement);
        }
    }

    /**
     * The gateway reads the response; a top-level id it does not read names
     * nothing.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testTheGatewayNamesTheAnsweringFactor(): void
    {
        self::assertSame($this->passkey->id, $this->assertions()->answeringFactor($this->user, ['credential' => ['id' => self::CREDENTIAL]]));
        self::assertNull($this->assertions()->answeringFactor($this->user, ['id' => self::CREDENTIAL]));
    }

    /**
     * @return void
     *
     * @throws \Throwable
     */
    public function testACredentialNamedInAnotherFormFindsNoFactor(): void
    {
        self::assertNull($this->assertions()->answeringFactor($this->user, ['credential' => ['id' => self::CREDENTIAL . '=']]));
    }

    /**
     * The caller's own client reaches the gateway, for the request and for the
     * check.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testTheCallersClientReachesTheGateway(): void
    {
        $client = new ClientContext('203.0.113.7', 'Agent/2.0', 'https://app.example.test');
        $caller = CallerContext::forIdentity($this->user, self::APPLICATION, $client);

        $this->requests()->requestAssertion($caller, $this->passkey->id, Purpose::STEP_UP);
        Mfa::verify($caller, Submission::assertion($this->passkey->id, ['id' => self::CREDENTIAL]), Purpose::STEP_UP);

        self::assertCount(2, $this->gateway->clients);
        self::assertSame($client, $this->gateway->clients[0]);
        self::assertSame($client, $this->gateway->clients[1]);
    }

    /**
     * So no ceremony starts with an empty or wider allowlist.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testRefusesACredentialThatIsNotTheFactorsOwn(): void
    {
        $this->gateway->registered = [self::OTHER_CREDENTIAL];

        self::assertSame(FailureReason::NOT_FOUND, $this->requests()->requestAssertion(Callers::current(), $this->passkey->id, Purpose::STEP_UP)->reason);

        $this->gateway->registered = [self::CREDENTIAL];

        PasskeyAssociation::query()->update(['credential_id' => self::OTHER_CREDENTIAL]);

        self::assertSame(FailureReason::NOT_FOUND, $this->requests()->requestAssertion(Callers::current(), $this->passkey->id, Purpose::STEP_UP)->reason);

        PasskeyAssociation::query()->delete();

        self::assertSame(FailureReason::NOT_FOUND, $this->requests()->requestAssertion(Callers::current(), $this->passkey->id, Purpose::STEP_UP)->reason);
        self::assertSame([], $this->gateway->requested);
    }

    /**
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     */
    public function testRefusesAFactorOfAnotherTypeHoldingAnAssociation(): void
    {
        $totp = $this->confirmedFactor($this->user, 'totp', self::OTHER_CREDENTIAL);

        self::assertSame(FailureReason::NOT_FOUND, $this->requests()->requestAssertion(Callers::current(), $totp->id, Purpose::STEP_UP)->reason);
        self::assertSame([], $this->gateway->requested);
    }

    /**
     * @return void
     *
     * @throws \Illuminate\Auth\AuthenticationException
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     */
    public function testRefusesACredentialTheGatewayListsInAnotherForm(): void
    {
        $padded  = self::OTHER_CREDENTIAL . '=';
        $passkey = $this->confirmedFactor($this->user, 'passkey', $padded);

        $this->gateway->registered = [$padded];

        self::assertSame(FailureReason::NOT_FOUND, $this->requests()->requestAssertion(Callers::current(), $passkey->id, Purpose::STEP_UP)->reason);
        self::assertSame([], $this->gateway->requested);
    }

    /**
     * @return void
     *
     * @throws \Throwable
     */
    public function testRefusesTheFirstFactorsPasskey(): void
    {
        $this->enablePasskeys(['first_factor' => ['method' => 'passkey', 'channel' => 'passkey']], [self::CREDENTIAL]);

        self::assertSame(FailureReason::NOT_ACCEPTED, $this->requests()->requestAssertion(Callers::current(), $this->passkey->id, Purpose::STEP_UP)->reason);

        $this->signInWithPasskey(self::CREDENTIAL);

        self::assertSame(FailureReason::NOT_ACCEPTED, $this->requests()->requestAssertion(Callers::current(), $this->passkey->id, Purpose::STEP_UP)->reason);
    }

    /**
     * @return void
     *
     * @throws \Throwable
     */
    public function testRefusesAFactorThatIsNotUsable(): void
    {
        $this->passkey->update(['disabled_at' => CarbonImmutable::now()]);

        self::assertSame(FailureReason::LOCKED, $this->requests()->requestAssertion(Callers::current(), $this->passkey->id, Purpose::STEP_UP)->reason);

        $this->passkey->update(['disabled_at' => null, 'status' => 'pending']);

        self::assertSame(FailureReason::NOT_CONFIRMED, $this->requests()->requestAssertion(Callers::current(), $this->passkey->id, Purpose::STEP_UP)->reason);

        $this->passkey->update(['status' => 'confirmed']);

        config()->set('mfa.applications.web.types', ['totp']);

        self::assertSame(FailureReason::TYPE_NOT_ENABLED, $this->requests()->requestAssertion(Callers::current(), $this->passkey->id, Purpose::STEP_UP)->reason);
    }

    /**
     * @return void
     *
     * @throws \Throwable
     */
    public function testOptionsRefuseAFactorNoLongerUsable(): void
    {
        $binding = $this->bindingOf($this->user, Purpose::STEP_UP);

        config()->set('mfa.applications.web.types', ['totp']);

        $this->assertOptionsRefused(FailureReason::TYPE_NOT_ENABLED, $binding);

        config()->set('mfa.applications.web.types', ['totp', 'passkey']);

        $this->passkey->update(['status' => 'pending']);

        $this->assertOptionsRefused(FailureReason::NOT_CONFIRMED, $binding);
    }

    /**
     * @return void
     *
     * @throws \Throwable
     */
    public function testReturnsWhatAVerifiedAssertionObserved(): void
    {
        $properties               = new ObservedProperties(userPresence: true, userVerification: true);
        $this->gateway->assertion = new PasskeyAssertion(self::CREDENTIAL, $properties, 'challenge-1');

        $binding   = $this->bindingOf($this->user, Purpose::STEP_UP);
        $assertion = $this->assertions()->check($this->user, $this->passkey, $binding, ['id' => self::CREDENTIAL], null, ClientContext::unknown());

        self::assertInstanceOf(PasskeyAssertion::class, $assertion);
        self::assertSame($properties, $assertion->properties);
        self::assertSame('challenge-1', $assertion->challengeId);
        self::assertSame([[self::CREDENTIAL]], $this->gateway->verified);
        self::assertSame([self::APPLICATION], $this->gateway->listedFor);
    }

    /**
     * @return void
     *
     * @throws \Throwable
     */
    public function testAnAssertionOfAnotherCredentialFails(): void
    {
        $binding = $this->bindingOf($this->user, Purpose::STEP_UP);

        $this->gateway->assertion = new PasskeyAssertion(self::OTHER_CREDENTIAL, new ObservedProperties(userPresence: true));

        self::assertSame(
            FailureReason::INVALID_CODE,
            $this->assertions()->check($this->user, $this->passkey, $binding, ['id' => self::OTHER_CREDENTIAL], null, ClientContext::unknown()),
        );

        $this->gateway->assertion = FailureReason::EXPIRED;

        self::assertSame(FailureReason::EXPIRED, $this->assertions()->check($this->user, $this->passkey, $binding, ['id' => self::CREDENTIAL], null, ClientContext::unknown()));
    }

    /**
     * @return void
     *
     * @throws \Throwable
     */
    public function testServesAPendingSessionOnlyWhenItAllowsVerifying(): void
    {
        $this->pending([PendingAction::LIST_FACTORS]);

        $refused = $this->requests()->requestAssertion(Callers::current(), $this->passkey->id, Purpose::SIGN_IN);

        self::assertFalse($refused->hasStarted());
        self::assertSame(FailureReason::ACTION_NOT_ALLOWED, $refused->reason);
        self::assertSame([], $refused->options);

        $this->pending([PendingAction::VERIFY]);

        self::assertSame('pending-1', $this->requests()->requestAssertion(Callers::current(), $this->passkey->id, Purpose::SIGN_IN)->options['session']);
    }

    /**
     * @return void
     *
     * @throws \Throwable
     */
    public function testRefusesAPurposeNotOfACeremony(): void
    {
        self::assertSame(FailureReason::NOT_ACCEPTED, $this->requests()->requestAssertion(Callers::current(), $this->passkey->id, Purpose::ENROLLMENT)->reason);
        self::assertSame([], $this->gateway->requested);
    }

    /**
     * @return void
     *
     * @throws \Throwable
     */
    public function testRefusesWithoutASignIn(): void
    {
        $this->container()->make(ProofStore::class)->forget($this->user, self::APPLICATION);

        self::assertSame(FailureReason::NOT_FOUND, $this->requests()->requestAssertion(Callers::current(), $this->passkey->id, Purpose::STEP_UP)->reason);
    }

    /**
     * @return void
     *
     * @throws \Throwable
     */
    public function testNobodyServedIsNotFound(): void
    {
        $this->container()->instance(PendingSessionResolver::class, new FixedPendingSessionResolver);

        Auth::logout();

        self::assertSame(FailureReason::NOT_FOUND, $this->requests()->requestAssertion(Callers::current(), $this->passkey->id, Purpose::STEP_UP)->reason);
        self::assertSame([], $this->gateway->requested);
    }

    /**
     * @return void
     *
     * @throws \Throwable
     */
    public function testTheGuardsReasonsAreAnswers(): void
    {
        self::assertSame(FailureReason::NOT_FOUND, $this->requests()->requestAssertion(Callers::current(), '01JUNKNOWNFACTOR0000000000', Purpose::STEP_UP)->reason);

        $identity = new NonEloquentIdentity('inactive', active: false);
        $first    = SignInProofs::of($identity)->inSession('pending-1')->password();

        $this->container()->instance(PendingSessionResolver::class, new FixedPendingSessionResolver(
            new PendingContext($identity, self::APPLICATION, 'pending-1', $first, Requirement::none(), [PendingAction::VERIFY], CarbonImmutable::now()->addMinutes(10)),
        ));

        self::assertSame(FailureReason::IDENTITY_INACTIVE, $this->requests()->requestAssertion(Callers::current(), $this->passkey->id, Purpose::SIGN_IN)->reason);
    }

    /**
     * It is the seam's to report, never read as the package deciding.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAGatewaysOwnRefusalPropagates(): void
    {
        $this->gateway->requestRefusal = new OperationRefusedException(FailureReason::NOT_ACCEPTED, 'The gateway refused.');

        $this->assertPropagates($this->gateway->requestRefusal);
    }

    /**
     * @return void
     *
     * @throws \Throwable
     */
    public function testAGatewayFailurePropagates(): void
    {
        $this->gateway->requestRefusal = new \RuntimeException('The gateway is down.');

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('The gateway is down.');

        $this->requests()->requestAssertion(Callers::current(), $this->passkey->id, Purpose::STEP_UP);
    }

    /**
     * @return void
     *
     * @throws \Throwable
     */
    public function testACombinationPolicysOwnRefusalPropagates(): void
    {
        $this->container()->instance(CombinationPolicy::class, new RefusingCombinationPolicy($this->container()->make(CombinationPolicy::class), 1));

        $this->assertPropagates();
    }

    /**
     * @return void
     *
     * @throws \Throwable
     */
    public function testTheSubjectTypeResolverDecidesOrPropagates(): void
    {
        $resolver = \Mockery::mock(SubjectTypeResolver::class);

        $resolver->shouldReceive('isPerson')->once()->andReturnFalse();
        $resolver->shouldReceive('isPerson')->once()->andThrow(new OperationRefusedException(FailureReason::NOT_ACCEPTED, 'The resolver refused.'));

        $this->container()->instance(SubjectTypeResolver::class, $resolver);

        self::assertSame(FailureReason::NOT_FOUND, $this->requests()->requestAssertion(Callers::current(), $this->passkey->id, Purpose::STEP_UP)->reason);

        $this->assertPropagates();

        \Mockery::close();
    }

    /**
     * Refused by the package, for the reason.
     *
     * @param  \SineMacula\Laravel\Mfa\Enums\FailureReason  $reason
     * @param  \SineMacula\Laravel\Mfa\Proofs\ProofBinding  $binding
     * @return void
     *
     * @throws \Throwable
     */
    private function assertOptionsRefused(FailureReason $reason, ProofBinding $binding): void
    {
        try {
            $this->assertions()->options($this->user, $this->passkey, $binding, null, ClientContext::unknown());

            self::fail('The options must be refused.');
        } catch (OperationRefusedException $exception) {
            self::assertTrue($exception->byPackage);
            self::assertSame($reason, $exception->reason);
        }
    }

    /**
     * A seam's refusal reaches the caller unmarked.
     *
     * @param  ?\Throwable  $expected
     * @return void
     *
     * @throws \Throwable
     */
    private function assertPropagates(?\Throwable $expected = null): void
    {
        try {
            $this->requests()->requestAssertion(Callers::current(), $this->passkey->id, Purpose::STEP_UP);

            self::fail('A seam\'s refusal must propagate.');
        } catch (OperationRefusedException $exception) {
            self::assertFalse($exception->byPackage);

            if ($expected !== null) {
                self::assertSame($expected, $exception);
            }
        }
    }

    /**
     * @param  string  $credential
     * @return void
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     */
    private function signInWithPasskey(string $credential): void
    {
        $first = new Proof(
            kind      : ProofKind::FIRST_FACTOR,
            method    : 'passkey',
            channel   : new Channel(ChannelKind::PASSKEY, $credential),
            reference : null,
            properties: new ObservedProperties(userPresence: true),
            provedAt  : CarbonImmutable::now(),
            binding   : $this->bindingOf($this->user, Purpose::SIGN_IN),
            generation: 0,
        );

        $this->container()->make(ProofStore::class)->record($this->user, $first);
    }

    /**
     * Every request carries a pending session of the person's, allowing the
     * actions.
     *
     * @param  list<\SineMacula\Laravel\Mfa\Enums\PendingAction>  $actions
     * @return void
     */
    private function pending(array $actions): void
    {
        $first = SignInProofs::of($this->user)->inSession('pending-1')->password();

        $this->container()->instance(PendingSessionResolver::class, new FixedPendingSessionResolver(
            new PendingContext($this->user, self::APPLICATION, 'pending-1', $first, Requirement::none(), $actions, CarbonImmutable::now()->addMinutes(10)),
        ));
    }

    /**
     * @return \SineMacula\Laravel\Mfa\Verification\ChallengeRequests
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     */
    private function requests(): ChallengeRequests
    {
        return $this->container()->make(ChallengeRequests::class);
    }

    /**
     * @return \SineMacula\Laravel\Mfa\Passkeys\PasskeyAssertions
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     */
    private function assertions(): PasskeyAssertions
    {
        return $this->container()->make(PasskeyAssertions::class);
    }
}
