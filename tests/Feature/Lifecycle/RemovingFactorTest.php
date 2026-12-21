<?php

declare(strict_types = 1);

namespace Tests\Feature\Lifecycle;

use Carbon\CarbonImmutable;
use Illuminate\Session\ArraySessionHandler;
use Illuminate\Session\Store;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use SineMacula\Laravel\Mfa\Assurance\ObservedProperties;
use SineMacula\Laravel\Mfa\Context\PendingContext;
use SineMacula\Laravel\Mfa\Contracts\ActiveStateResolver;
use SineMacula\Laravel\Mfa\Contracts\ActiveTenantResolver;
use SineMacula\Laravel\Mfa\Contracts\FactorChangeGate;
use SineMacula\Laravel\Mfa\Contracts\FreshnessGate;
use SineMacula\Laravel\Mfa\Contracts\IdentityRequirement;
use SineMacula\Laravel\Mfa\Contracts\LastFactorPolicy;
use SineMacula\Laravel\Mfa\Contracts\PendingSessionResolver;
use SineMacula\Laravel\Mfa\Contracts\ProofStore;
use SineMacula\Laravel\Mfa\Contracts\SessionRevoker;
use SineMacula\Laravel\Mfa\Contracts\SessionTransition;
use SineMacula\Laravel\Mfa\Contracts\TenantRequirement;
use SineMacula\Laravel\Mfa\Enums\FactorChange;
use SineMacula\Laravel\Mfa\Enums\FactorChangeMade;
use SineMacula\Laravel\Mfa\Enums\FailureReason;
use SineMacula\Laravel\Mfa\Enums\PendingAction;
use SineMacula\Laravel\Mfa\Enums\ProofKind;
use SineMacula\Laravel\Mfa\Enums\Purpose;
use SineMacula\Laravel\Mfa\Events\FactorRemoved;
use SineMacula\Laravel\Mfa\Exceptions\InvalidModelException;
use SineMacula\Laravel\Mfa\Exceptions\OperationRefusedException;
use SineMacula\Laravel\Mfa\Exceptions\WriteCanceledException;
use SineMacula\Laravel\Mfa\Facades\Mfa;
use SineMacula\Laravel\Mfa\Lifecycle\FactorRemoval;
use SineMacula\Laravel\Mfa\Lifecycle\FactorRemovalResult;
use SineMacula\Laravel\Mfa\Lifecycle\LifecycleService;
use SineMacula\Laravel\Mfa\Lifecycle\RemovalGuard;
use SineMacula\Laravel\Mfa\Lifecycle\RequiredFactorPolicy;
use SineMacula\Laravel\Mfa\MfaManager;
use SineMacula\Laravel\Mfa\Models\Factor;
use SineMacula\Laravel\Mfa\Models\RecoveryCode;
use SineMacula\Laravel\Mfa\Proofs\Proof;
use SineMacula\Laravel\Mfa\Proofs\SessionProofStore;
use SineMacula\Laravel\Mfa\Proofs\VerificationGeneration;
use SineMacula\Laravel\Mfa\Requirements\Requirement;
use SineMacula\Laravel\Mfa\Requirements\RequirementService;
use SineMacula\Laravel\Mfa\Requirements\SessionReevaluation;
use Tests\Fixtures\Context\Callers;
use Tests\Fixtures\Context\FixedPendingSessionResolver;
use Tests\Fixtures\Context\InvertedActiveState;
use Tests\Fixtures\Identities\NonEloquentIdentity;
use Tests\Fixtures\Identities\TestUser;
use Tests\Fixtures\Lifecycle\Concerns\ArrangesLifecycle;
use Tests\Fixtures\Lifecycle\FixedFreshnessGate;
use Tests\Fixtures\Lifecycle\RecordingSessionRevoker;
use Tests\Fixtures\Lifecycle\ScriptedLastFactorPolicy;
use Tests\Fixtures\Requirements\FixedActiveTenant;
use Tests\Fixtures\Requirements\FixedIdentityRequirement;
use Tests\Fixtures\Requirements\ReplacingFactorChangeGate;
use Tests\Fixtures\Requirements\ScriptedFactorChangeGate;
use Tests\Fixtures\Requirements\SignInProofs;
use Tests\Fixtures\Seams\RecordingSessionTransition;
use Tests\TestCase;

/**
 * Removing a factor needs a fresh step-up made with another factor where one
 * remains, and passes the last-factor policy before and under the lock.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(LifecycleService::class)]
#[CoversClass(FactorRemoval::class)]
#[CoversClass(FactorRemovalResult::class)]
#[CoversClass(RemovalGuard::class)]
#[CoversClass(RequirementService::class)]
#[CoversClass(SessionReevaluation::class)]
#[CoversClass(MfaManager::class)]
final class RemovingFactorTest extends TestCase
{
    use ArrangesLifecycle;

    /**
     * @return void
     */
    #[\Override]
    protected function setUp(): void
    {
        parent::setUp();

        $this->arrangeLifecycle();
    }

    /**
     * @return void
     *
     * @throws \Throwable
     */
    public function testNobodyServedIsNotFound(): void
    {
        /** @var \Tests\Fixtures\Identities\TestUser $user */
        $user   = TestUser::query()->create(['email' => 'person@example.test']);
        $factor = $this->confirmedFactor($user);

        self::assertSame(FailureReason::NOT_FOUND, Mfa::removeFactor(Callers::current(), $factor->id)->reason);
        self::assertTrue($this->isStored($factor));
    }

    /**
     * Even one that may list factors; the guard's user is not served in its
     * place.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAPendingSessionIsNotFound(): void
    {
        $user   = $this->signedInPerson();
        $factor = $this->confirmedFactor($user);

        $this->stepUpWith($user, $factor);

        $this->container()->instance(PendingSessionResolver::class, new FixedPendingSessionResolver(
            new PendingContext(
                $user,
                self::APPLICATION,
                'pending-1',
                SignInProofs::of($user)->inSession('pending-1')->password(),
                Requirement::none()->withAdditionalVerification(),
                [PendingAction::LIST_FACTORS, PendingAction::VERIFY],
                CarbonImmutable::now()->addMinutes(10),
            ),
        ));

        self::assertSame(FailureReason::ACTION_NOT_ALLOWED, Mfa::removeFactor(Callers::current(), $factor->id)->reason);
        self::assertTrue($this->isStored($factor));
    }

    /**
     * Before anything else is looked at.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAnInactiveIdentityIsRefused(): void
    {
        $this->actingAs(new NonEloquentIdentity('plain-1', active: false));

        self::assertSame(FailureReason::IDENTITY_INACTIVE, Mfa::removeFactor(Callers::current(), 'missing')->reason);
    }

    /**
     * The resolver, not the identity, decides who is inactive.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAnIdentityTheBoundResolverFindsInactiveIsRefused(): void
    {
        $this->container()->instance(ActiveStateResolver::class, new InvertedActiveState);

        $user   = $this->signedInPerson();
        $factor = $this->confirmedFactor($user);

        $this->stepUpWith($user, $factor);

        self::assertSame(FailureReason::IDENTITY_INACTIVE, Mfa::removeFactor(Callers::current(), $factor->id)->reason);
        self::assertTrue($this->isStored($factor));

        $this->actingAs(new NonEloquentIdentity('plain-1', active: false));

        self::assertSame(FailureReason::NOT_FOUND, Mfa::removeFactor(Callers::current(), 'missing')->reason);
    }

    /**
     * No match, another person's factor and an id of another shape answer
     * alike, fresh or not.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAFactorThatIsNotTheirsIsNotFound(): void
    {
        $user    = $this->signedInPerson();
        $factor  = $this->confirmedFactor($user);
        $another = TestUser::query()->create(['email' => 'another@example.test']);
        $theirs  = $this->confirmedFactor($another);

        $this->stepUpWith($user, $factor);

        foreach (['missing', $theirs->id, ['id' => $theirs->id], strtoupper($factor->id)] as $id) {
            self::assertSame(FailureReason::NOT_FOUND, Mfa::removeFactor(Callers::current(), $id)->reason);
        }

        self::assertTrue($this->isStored($theirs));
        self::assertSame([], $this->reportedNames());
    }

    /**
     * @return void
     *
     * @throws \Throwable
     */
    public function testAFactorOfAnotherApplicationIsNotFound(): void
    {
        $user  = $this->signedInPerson();
        $other = $this->confirmedFactor($user);

        $other->update(['application' => 'other']);

        $this->stepUpWith($user, $this->confirmedFactor($user));

        self::assertSame(FailureReason::NOT_FOUND, Mfa::removeFactor(Callers::current(), $other->id)->reason);
        self::assertTrue($this->isStored($other));
    }

    /**
     * Its enrolment is cancelled or expires instead.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAPendingFactorIsNotConfirmed(): void
    {
        $user = $this->signedInPerson();

        [$pending] = $this->pendingEnrollmentOf($user);

        self::assertSame(FailureReason::NOT_CONFIRMED, Mfa::removeFactor(Callers::current(), $pending->id)->reason);
        self::assertTrue($this->isStored($pending));
    }

    /**
     * @return void
     *
     * @throws \Throwable
     */
    public function testAStaleSessionIsNotFresh(): void
    {
        $user   = $this->signedInPerson();
        $factor = $this->confirmedFactor($user);

        $this->stepUpWith($user, $factor, 86400);

        self::assertSame(FailureReason::NOT_FRESH, Mfa::removeFactor(Callers::current(), $factor->id)->reason);
        self::assertTrue($this->isStored($factor));
    }

    /**
     * The other counts even when disabled or not enabled by this application.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testTheStepUpIsMadeWithAnotherFactorWhereOneRemains(): void
    {
        $user   = $this->signedInPerson();
        $factor = $this->confirmedFactor($user);
        $other  = $this->confirmedFactor($user, 'sms');

        $other->update(['disabled_at' => CarbonImmutable::now()]);

        $this->stepUpWith($user, $factor);

        self::assertSame(FailureReason::NOT_FRESH, Mfa::removeFactor(Callers::current(), $factor->id)->reason);
        self::assertTrue($this->isStored($factor));

        $this->stepUpWith($user, $other);

        self::assertTrue(Mfa::removeFactor(Callers::current(), $factor->id)->wasMade());
    }

    /**
     * Reading it as pending would let the removed factor prove its own removal,
     * so the removal throws.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAnotherFactorWithAnUnknownStatusStopsTheRemoval(): void
    {
        $user   = $this->signedInPerson();
        $factor = $this->confirmedFactor($user);
        $other  = $this->confirmedFactor($user, 'sms');

        Factor::query()->whereKey($other->id)->toBase()->update(['status' => 'CONFIRMED']);

        $this->stepUpWith($user, $factor);

        try {
            Mfa::removeFactor(Callers::current(), $factor->id);

            self::fail('An unknown status must not read as pending.');
        } catch (InvalidModelException $exception) {
            self::assertStringContainsString('[status]', $exception->getMessage());
        }

        self::assertTrue($this->isStored($factor));
        self::assertTrue($this->isStored($other));
    }

    /**
     * A pending factor does not count as another.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testTheOnlyFactorMayBeProvedForItsOwnRemoval(): void
    {
        $user   = $this->signedInPerson();
        $factor = $this->confirmedFactor($user);

        $this->pendingEnrollmentOf($user);
        $this->stepUpWith($user, $factor);

        $result = Mfa::removeFactor(Callers::current(), $factor->id);

        self::assertTrue($result->wasMade());
        self::assertNull($result->reason);
        self::assertSame($factor->id, $result->factor?->id);
        self::assertNull($result->outstanding);
        self::assertFalse($this->isStored($factor));
    }

    /**
     * The package's setting is met by the other factor's older proof, the
     * gate's only by the removed one's.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testTheGatesStricterRequirementIsMetWithoutTheRemovedFactor(): void
    {
        $user   = $this->signedInPerson();
        $factor = $this->confirmedFactor($user);
        $other  = $this->confirmedFactor($user);

        $this->stepUpWith($user, $other, 120);
        $this->stepUpWith($user, $factor);

        $this->container()->instance(FreshnessGate::class, new FixedFreshnessGate(Requirement::none()->withAdditionalVerification(60)));

        self::assertSame(FailureReason::NOT_FRESH, Mfa::removeFactor(Callers::current(), $factor->id)->reason);

        $this->container()->instance(FreshnessGate::class, new FixedFreshnessGate(Requirement::none()->withAdditionalVerification(300)));

        self::assertTrue(Mfa::removeFactor(Callers::current(), $factor->id)->wasMade());
    }

    /**
     * It refuses while another factor remains and has nothing to judge when
     * none does.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAGateWithNoRequirementIsNotFresh(): void
    {
        $user   = $this->signedInPerson();
        $factor = $this->confirmedFactor($user);
        $other  = $this->confirmedFactor($user);

        $this->container()->instance(FreshnessGate::class, new FixedFreshnessGate(null));

        self::assertSame(FailureReason::NOT_FRESH, Mfa::removeFactor(Callers::current(), $factor->id)->reason);

        $other->delete();

        self::assertTrue(Mfa::removeFactor(Callers::current(), $factor->id)->wasMade());
    }

    /**
     * Its proof has no reference, so it counts as made without the removed
     * factor.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testARecoveryCodeProofCountsForAnotherFactor(): void
    {
        $user   = $this->signedInPerson();
        $factor = $this->confirmedFactor($user);

        $this->confirmedFactor($user);

        $this->container()->make(ProofStore::class)->record($user, new Proof(
            kind      : ProofKind::RECOVERY_CODE,
            method    : 'recovery_code',
            channel   : null,
            reference : null,
            properties: ObservedProperties::none(),
            provedAt  : CarbonImmutable::now(),
            binding   : $this->bindingOf($user, Purpose::STEP_UP),
            generation: 0,
        ));

        self::assertTrue(Mfa::removeFactor(Callers::current(), $factor->id)->wasMade());
    }

    /**
     * With no sign-in the store knows of there is nothing to compare under the
     * lock.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testNoSignInIsNotFresh(): void
    {
        /** @var \Tests\Fixtures\Identities\TestUser $user */
        $user   = TestUser::query()->create(['email' => 'person@example.test']);
        $factor = $this->confirmedFactor($user);

        $this->actingAs($user);

        $this->container()->instance(FreshnessGate::class, new FixedFreshnessGate(Requirement::none()->withAdditionalVerification(60)));

        self::assertSame(FailureReason::NOT_FRESH, Mfa::removeFactor(Callers::current(), $factor->id)->reason);
        self::assertTrue($this->isStored($factor));
    }

    /**
     * While the application it is removed from requires one.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testTheLastRequiredFactorIsRefused(): void
    {
        config()->set('mfa.applications.' . self::APPLICATION . '.requirement', 'always');

        $user   = $this->signedInPerson();
        $factor = $this->confirmedFactor($user);

        $this->stepUpWith($user, $factor);

        self::assertSame(FailureReason::LAST_FACTOR, Mfa::removeFactor(Callers::current(), $factor->id)->reason);
        self::assertTrue($this->isStored($factor));
    }

    /**
     * Another application always requiring a factor does not keep it.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAnotherApplicationsRequirementDoesNotKeepTheLastFactor(): void
    {
        config()->set('mfa.applications.other', ['types' => ['totp'], 'requirement' => 'always', 'first_factor' => ['method' => 'password', 'channel' => 'password']]);

        $user   = $this->signedInPerson();
        $factor = $this->confirmedFactor($user);

        $this->stepUpWith($user, $factor);

        self::assertTrue(Mfa::removeFactor(Callers::current(), $factor->id)->wasMade());
        self::assertFalse($this->isStored($factor));
    }

    /**
     * A refusal the second time keeps the factor and gives the same answer.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testThePolicyIsAskedAgainUnderTheLock(): void
    {
        $user   = $this->signedInPerson();
        $factor = $this->confirmedFactor($user);
        $policy = new ScriptedLastFactorPolicy([true, false]);

        $this->stepUpWith($user, $factor);
        $this->container()->instance(LastFactorPolicy::class, $policy);

        self::assertSame(FailureReason::LAST_FACTOR, Mfa::removeFactor(Callers::current(), $factor->id)->reason);
        self::assertSame(2, $policy->asked);
        self::assertTrue($this->isStored($factor));
        self::assertSame([], $this->reportedNames());
    }

    /**
     * @return void
     *
     * @throws \Throwable
     */
    public function testARefusalBeforeTheLockAsksOnce(): void
    {
        $user   = $this->signedInPerson();
        $factor = $this->confirmedFactor($user);
        $policy = new ScriptedLastFactorPolicy([false, true]);

        $this->stepUpWith($user, $factor);
        $this->container()->instance(LastFactorPolicy::class, $policy);

        self::assertSame(FailureReason::LAST_FACTOR, Mfa::removeFactor(Callers::current(), $factor->id)->reason);
        self::assertSame(1, $policy->asked);
    }

    /**
     * The default policy, asked again under the lock, finds this one is the
     * last; the database race is in `LifecycleRaceTest`.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testOfTwoRacingRemovalsOnlyOnePasses(): void
    {
        config()->set('mfa.applications.' . self::APPLICATION . '.requirement', 'always');

        $user   = $this->signedInPerson();
        $first  = $this->confirmedFactor($user);
        $second = $this->confirmedFactor($user);

        $this->stepUpWith($user, $first);

        $default = $this->container()->make(RequiredFactorPolicy::class);

        $this->container()->instance(LastFactorPolicy::class, new ScriptedLastFactorPolicy(
            [$default, $default],
            static function () use ($first): void {
                $first->delete();
            },
        ));

        self::assertSame(FailureReason::LAST_FACTOR, Mfa::removeFactor(Callers::current(), $second->id)->reason);
        self::assertTrue($this->isStored($second));
    }

    /**
     * @return void
     *
     * @throws \Throwable
     */
    public function testAFactorGoneUnderTheLockIsNotFound(): void
    {
        $user   = $this->signedInPerson();
        $factor = $this->confirmedFactor($user);

        $this->stepUpWith($user, $factor);

        $this->container()->instance(LastFactorPolicy::class, new ScriptedLastFactorPolicy(
            [true, true],
            static function () use ($factor): void {
                $factor->delete();
            },
        ));

        self::assertSame(FailureReason::NOT_FOUND, Mfa::removeFactor(Callers::current(), $factor->id)->reason);
        self::assertSame([], $this->reportedNames());
    }

    /**
     * The caller is resolved again under the lock, as verification does.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testASignInThatChangedIsNotFound(): void
    {
        $user   = $this->signedInPerson();
        $factor = $this->confirmedFactor($user);

        $this->stepUpWith($user, $factor);

        $this->container()->instance(LastFactorPolicy::class, new ScriptedLastFactorPolicy(
            [true, true],
            fn () => $this->container()->make(ProofStore::class)->begin($user, self::APPLICATION, 'another-sign-in'),
        ));

        self::assertSame(FailureReason::NOT_FOUND, Mfa::removeFactor(Callers::current(), $factor->id)->reason);
        self::assertTrue($this->isStored($factor));
    }

    /**
     * This session keeps its other proofs, and all of it holds before any
     * listener runs.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testTheOtherSessionsAreRevokedAndTheFactorsProofsForgotten(): void
    {
        $user  = $this->signedInPerson();
        $kept  = $this->confirmedFactor($user);
        $gone  = $this->confirmedFactor($user);
        $other = new SessionProofStore(new Store('other-device', new ArraySessionHandler(10)));

        $other->begin($user, self::APPLICATION, 'other-sign-in');
        $other->record($user, SignInProofs::of($user)->inSession('other-sign-in')->totp());

        $this->stepUpWith($user, $kept);
        $this->stepUpWith($user, $gone);

        $seen = null;

        Event::listen(FactorRemoved::class, function () use ($user, &$seen): void {
            $seen = self::references($this->container()->make(ProofStore::class)->proofs($user, self::APPLICATION, self::SESSION));
        });

        self::assertTrue(Mfa::removeFactor(Callers::current(), $gone->id)->wasMade());
        self::assertSame([], $other->proofs($user, self::APPLICATION, 'other-sign-in'));
        self::assertSame([$kept->id], $seen);
        self::assertSame([$kept->id], self::references($this->container()->make(ProofStore::class)->proofs($user, self::APPLICATION, self::SESSION)));
    }

    /**
     * Asked for the other sessions only, inside the change.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testTheBoundRevokerEndsTheOtherSessions(): void
    {
        $user    = $this->signedInPerson();
        $factor  = $this->confirmedFactor($user);
        $revoker = new RecordingSessionRevoker;

        $this->stepUpWith($user, $factor);
        $this->container()->instance(SessionRevoker::class, $revoker);

        $result = Mfa::removeFactor(Callers::current(), $factor->id);

        self::assertTrue($result->wasMade());
        self::assertNull($result->completion());
        self::assertSame(['others'], $revoker->calls);
        $session = $this->container()->make(ProofStore::class)->currentSession($user, self::APPLICATION);

        self::assertSame([['factor' => $factor->id, 'session' => $session]], $revoker->removals);
    }

    /**
     * Asked once, with the factor and the sign-in; its refusal is the
     * removal's.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testTheBoundFactorChangeGateIsAskedUnderTheLockOnly(): void
    {
        $user   = $this->signedInPerson();
        $factor = $this->confirmedFactor($user);
        $gate   = new ScriptedFactorChangeGate;

        $this->container()->instance(FactorChangeGate::class, $gate);

        self::assertTrue(Mfa::removeFactor(Callers::current(), $factor->id)->wasMade());
        self::assertCount(1, $gate->requests);
        self::assertGreaterThan(0, $gate->levels[0]);
        self::assertSame(FactorChange::REMOVE_FACTOR, $gate->requests[0]->change);
        self::assertSame($factor->id, $gate->requests[0]->factorId);

        $other = $this->confirmedFactor($user);

        $this->container()->instance(FactorChangeGate::class, new ScriptedFactorChangeGate(refusal: new OperationRefusedException(FailureReason::NOT_FRESH, 'The layer says no.')));

        self::assertSame(FailureReason::NOT_FRESH, Mfa::removeFactor(Callers::current(), $other->id)->reason);
        self::assertTrue($this->isStored($other));
    }

    /**
     * The shortfall is reported, not handed to the transition, and the
     * revoker's result reaches the caller.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testARevokerThatJudgesTheSessionItselfIsTheOnlyJudge(): void
    {
        $transition  = new RecordingSessionTransition;
        $requirement = Requirement::none()->withPhishingResistance();
        $completion  = new \stdClass;

        $this->container()->instance(SessionTransition::class, $transition);
        $this->container()->instance(SessionRevoker::class, new RecordingSessionRevoker(judges: true, completion: $completion));
        $this->container()->instance(IdentityRequirement::class, new FixedIdentityRequirement($requirement));

        $user   = $this->signedInPerson();
        $factor = $this->confirmedFactor($user);
        $other  = $this->confirmedFactor($user);

        $this->stepUpWith($user, $other);

        $result = Mfa::removeFactor(Callers::current(), $factor->id);

        self::assertTrue($result->wasMade());
        self::assertSame($completion, $result->completion());
        self::assertSame($requirement->toArray(), $result->outstanding?->toArray());
        self::assertSame([], $transition->changes);
    }

    /**
     * It is not a refusal, even when it throws one. The proofs stay forgotten,
     * failing closed: restoring them could undo a later invalidation.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAFailedRevocationRollsTheRemovalBackAndLeavesTheProofsForgotten(): void
    {
        $user   = $this->signedInPerson();
        $factor = $this->confirmedFactor($user);

        $this->recoveryCodesOf($user);
        $this->stepUpWith($user, $factor);

        $revoker = self::createStub(SessionRevoker::class);
        $revoker->method('factorRemoved')->willThrowException(new OperationRefusedException(FailureReason::NOT_FOUND, 'The sessions could not be ended.'));

        $this->container()->instance(SessionRevoker::class, $revoker);

        try {
            Mfa::removeFactor(Callers::current(), $factor->id);
            self::fail('A failed revocation was expected to propagate.');
        } catch (OperationRefusedException $exception) {
            self::assertSame('The sessions could not be ended.', $exception->getMessage());
        }

        self::assertTrue($this->isStored($factor));
        self::assertSame(10, RecoveryCode::query()->count());
        self::assertSame([], $this->reportedNames());
        self::assertSame([], self::references($this->container()->make(ProofStore::class)->proofs($user, self::APPLICATION, self::SESSION)));
    }

    /**
     * The whole requirement goes to the session transition with what is
     * outstanding.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAShortfallReturnsTheSessionToPending(): void
    {
        $completion  = new \stdClass;
        $transition  = new RecordingSessionTransition($completion);
        $requirement = Requirement::none()->withPhishingResistance();

        $this->container()->instance(SessionTransition::class, $transition);
        $this->container()->instance(IdentityRequirement::class, new FixedIdentityRequirement($requirement));

        $user   = $this->signedInPerson();
        $factor = $this->confirmedFactor($user);
        $other  = $this->confirmedFactor($user);

        $this->stepUpWith($user, $other);

        $result = Mfa::removeFactor(Callers::current(), $factor->id);

        self::assertTrue($result->wasMade());
        self::assertSame($requirement->toArray(), $result->outstanding?->toArray());
        self::assertSame($completion, $result->completion());
        self::assertCount(1, $transition->changes);

        $change = $transition->changes[0];

        self::assertSame(FactorChangeMade::REMOVED, $change->change);
        self::assertSame(self::APPLICATION, $change->application);
        self::assertSame($this->container()->make(ProofStore::class)->currentSession($user, self::APPLICATION), $change->session);
        self::assertSame($factor->id, $change->factor->id);
        self::assertSame($requirement->toArray(), $change->outstanding?->toArray());
    }

    /**
     * @return void
     *
     * @throws \Throwable
     */
    public function testARemovalThatLeavesTheSessionMeetingItGoesToTheTransition(): void
    {
        $transition = new RecordingSessionTransition;

        $this->container()->instance(SessionTransition::class, $transition);

        $user   = $this->signedInPerson();
        $factor = $this->confirmedFactor($user);
        $other  = $this->confirmedFactor($user);

        $this->stepUpWith($user, $other);

        $result = Mfa::removeFactor(Callers::current(), $factor->id);

        self::assertTrue($result->wasMade());
        self::assertNull($result->outstanding);
        self::assertCount(1, $transition->changes);
        self::assertNull($transition->changes[0]->outstanding);
    }

    /**
     * The session is judged on what it still holds, which is nothing, not on
     * what replaced it.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testASignInReplacedAfterItIsCheckedLendsTheRemovalNoProof(): void
    {
        $transition  = new RecordingSessionTransition;
        $requirement = Requirement::none()->withAdditionalVerification();

        $this->container()->instance(SessionTransition::class, $transition);
        $this->container()->instance(IdentityRequirement::class, new FixedIdentityRequirement($requirement));

        $user    = $this->signedInPerson();
        $factor  = $this->confirmedFactor($user);
        $other   = $this->confirmedFactor($user);
        $session = $this->container()->make(ProofStore::class)->currentSession($user, self::APPLICATION);

        $this->stepUpWith($user, $other);

        $this->container()->instance(FactorChangeGate::class, new ReplacingFactorChangeGate(fn () => $this->replaceSignIn($user)));

        $result = Mfa::removeFactor(Callers::current(), $factor->id);

        self::assertTrue($result->wasMade());
        self::assertCount(1, $transition->changes);
        self::assertSame($session, $transition->changes[0]->session);
        self::assertSame($requirement->toArray(), $transition->changes[0]->outstanding?->toArray());
    }

    /**
     * Through the authoritative seam; with no tenant it is not.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testTheActiveTenantsRequirementIsEvaluatedAgain(): void
    {
        $transition = new RecordingSessionTransition;
        $tenants    = $this->createMock(TenantRequirement::class);

        $tenants->expects(self::atLeastOnce())
            ->method('requirementFor')
            ->with(self::anything(), self::APPLICATION, 'tenant-1')
            ->willReturn(Requirement::none()->withPhishingResistance());

        $this->container()->instance(SessionTransition::class, $transition);
        $this->container()->instance(TenantRequirement::class, $tenants);

        $user   = $this->signedInPerson();
        $factor = $this->confirmedFactor($user);
        $other  = $this->confirmedFactor($user);
        $third  = $this->confirmedFactor($user);

        $this->stepUpWith($user, $other);

        self::assertTrue(Mfa::removeFactor(Callers::current(), $factor->id)->wasMade());
        self::assertCount(0, $transition->shortfalls());

        $this->container()->instance(ActiveTenantResolver::class, new FixedActiveTenant('tenant-1'));

        self::assertSame(['phishing_resistance' => ['max_age' => null]], Mfa::removeFactor(Callers::current(), $third->id)->outstanding?->toArray());
        self::assertCount(1, $transition->shortfalls());
    }

    /**
     * Its refusal propagates rather than reading as a refused removal.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testATransitionsRefusalPropagatesAndRollsBack(): void
    {
        $transition = self::createStub(SessionTransition::class);

        $transition->method('factorChanged')->willThrowException(new OperationRefusedException(FailureReason::NOT_FRESH, 'Cannot gate the session.'));

        $this->container()->instance(SessionTransition::class, $transition);
        $this->container()->instance(IdentityRequirement::class, new FixedIdentityRequirement(Requirement::none()->withPhishingResistance()));
        $this->container()->instance(LastFactorPolicy::class, new ScriptedLastFactorPolicy([true, true]));

        $user   = $this->signedInPerson();
        $factor = $this->confirmedFactor($user);

        $this->stepUpWith($user, $factor);

        try {
            Mfa::removeFactor(Callers::current(), $factor->id);
            self::fail('The transition\'s refusal was expected to propagate.');
        } catch (OperationRefusedException $exception) {
            self::assertSame('Cannot gate the session.', $exception->getMessage());
        }

        self::assertTrue($this->isStored($factor));
        self::assertSame([], $this->reportedNames());
    }

    /**
     * Only the removal is reported.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAnotherFactorKeepsTheRecoveryCodes(): void
    {
        $user   = $this->signedInPerson();
        $factor = $this->confirmedFactor($user);
        $other  = $this->confirmedFactor($user);

        $this->recoveryCodesOf($user);
        $this->stepUpWith($user, $other);

        self::assertTrue(Mfa::removeFactor(Callers::current(), $factor->id)->wasMade());
        self::assertSame(10, RecoveryCode::query()->count());
        self::assertSame(['FactorRemoved'], $this->reportedNames());
    }

    /**
     * @return iterable<string, array{array<string, string>}>
     */
    public static function remainingFactors(): iterable
    {
        yield 'disabled at the failure ceiling' => [['disabled_at' => '2027-01-15 08:00:00']];
        yield 'enrolled through another application' => [['application' => 'admin']];
    }

    /**
     * It is still confirmed, so the set stays and only the removal is reported.
     *
     * @param  array<string, string>  $state
     * @return void
     *
     * @throws \Throwable
     */
    #[DataProvider('remainingFactors')]
    public function testADisabledOrOtherApplicationsFactorKeepsTheRecoveryCodes(array $state): void
    {
        $user   = $this->signedInPerson();
        $factor = $this->confirmedFactor($user);
        $other  = $this->confirmedFactor($user);

        $other->update($state);

        $this->recoveryCodesOf($user);
        $this->stepUpWith($user, $other);

        self::assertTrue(Mfa::removeFactor(Callers::current(), $factor->id)->wasMade());
        self::assertTrue($this->isStored($other));
        self::assertSame(10, RecoveryCode::query()->count());
        self::assertSame(['FactorRemoved'], $this->reportedNames());
    }

    /**
     * A pending factor does not count; the removal is reported before the
     * codes' end, with no actor.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testTheLastConfirmedFactorTakesTheRecoveryCodes(): void
    {
        $user   = $this->signedInPerson();
        $factor = $this->confirmedFactor($user);

        $this->pendingEnrollmentOf($user);
        $this->recoveryCodesOf($user);
        $this->stepUpWith($user, $factor);

        self::assertTrue(Mfa::removeFactor(Callers::current(), $factor->id)->wasMade());
        self::assertSame(0, RecoveryCode::query()->count());
        self::assertSame(['FactorRemoved', 'RecoveryCodesRemoved'], $this->reportedNames());
        self::assertInstanceOf(FactorRemoved::class, $this->reported[0]);
        self::assertSame($factor->id, $this->reported[0]->factor->id);
        self::assertSame(self::APPLICATION, $this->reported[0]->context()['application']);
        self::assertNull($this->reported[0]->actor);
    }

    /**
     * @return void
     *
     * @throws \Throwable
     */
    public function testNoSetIsNoRecoveryCodeEvent(): void
    {
        $user   = $this->signedInPerson();
        $factor = $this->confirmedFactor($user);

        $this->stepUpWith($user, $factor);

        self::assertTrue(Mfa::removeFactor(Callers::current(), $factor->id)->wasMade());
        self::assertSame(['FactorRemoved'], $this->reportedNames());
    }

    /**
     * Disabled at the failure ceiling, or of a type no longer enabled, by the
     * application that enrolled it.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAnUnusableFactorMayBeRemoved(): void
    {
        $user     = $this->signedInPerson();
        $disabled = $this->confirmedFactor($user);
        $retired  = $this->confirmedFactor($user, 'sms');
        $proved   = $this->confirmedFactor($user);

        $disabled->update(['disabled_at' => CarbonImmutable::now()]);

        $this->stepUpWith($user, $proved);

        self::assertTrue(Mfa::removeFactor(Callers::current(), $disabled->id)->wasMade());
        self::assertTrue(Mfa::removeFactor(Callers::current(), $retired->id)->wasMade());
    }

    /**
     * Removing it leaves none preferred and reports no change of preference.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testNothingIsPromotedWhenThePreferredFactorGoes(): void
    {
        $user      = $this->signedInPerson();
        $preferred = $this->confirmedFactor($user);
        $other     = $this->confirmedFactor($user);

        $preferred->update(['preferred' => true]);

        $this->stepUpWith($user, $other);

        self::assertTrue(Mfa::removeFactor(Callers::current(), $preferred->id)->wasMade());
        self::assertFalse(Factor::query()->whereKey($other->id)->sole()->isPreferred());
        self::assertSame(['FactorRemoved'], $this->reportedNames());
    }

    /**
     * Nothing is reported until the commit; what committed stays committed.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAListenersRefusalAfterTheCommitPropagates(): void
    {
        $user   = $this->signedInPerson();
        $factor = $this->confirmedFactor($user);

        $this->stepUpWith($user, $factor);

        Event::listen(FactorRemoved::class, static function (): void {
            throw new OperationRefusedException(FailureReason::NOT_FOUND, 'From a listener.');
        });

        try {
            Mfa::removeFactor(Callers::current(), $factor->id);
            self::fail('The listener\'s refusal was expected to propagate.');
        } catch (OperationRefusedException $exception) {
            self::assertSame('From a listener.', $exception->getMessage());
        }

        self::assertFalse($this->isStored($factor));
    }

    /**
     * @return void
     *
     * @throws \Throwable
     */
    public function testAnOuterRollbackReportsNothing(): void
    {
        $user   = $this->signedInPerson();
        $factor = $this->confirmedFactor($user);

        $this->stepUpWith($user, $factor);

        try {
            DB::transaction(static function () use ($factor): void {

                self::assertTrue(Mfa::removeFactor(Callers::current(), $factor->id)->wasMade());

                throw new \RuntimeException('The caller changed its mind.');
            });
        } catch (\RuntimeException $exception) {
            self::assertSame('The caller changed its mind.', $exception->getMessage());
        }

        self::assertTrue($this->isStored($factor));
        self::assertSame([], $this->reportedNames());
    }

    /**
     * It is no refusal.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testACanceledDeletionRollsBack(): void
    {
        $user   = $this->signedInPerson();
        $factor = $this->confirmedFactor($user);

        $this->stepUpWith($user, $factor);

        Factor::deleting(static fn (): bool => false);

        try {
            Mfa::removeFactor(Callers::current(), $factor->id);
            self::fail('A cancelled deletion was expected to throw.');
        } catch (WriteCanceledException $exception) {
            self::assertStringContainsString('cancelled the factor\'s deletion', $exception->getMessage());
        } finally {
            Factor::flushEventListeners();
        }

        self::assertTrue($this->isStored($factor));
        self::assertSame([], $this->reportedNames());
    }

    /**
     * The references of the proofs that are not first factors.
     *
     * @param  list<\SineMacula\Laravel\Mfa\Proofs\Proof>  $proofs
     * @return list<?string>
     */
    private static function references(array $proofs): array
    {
        $additional = array_filter($proofs, static fn (Proof $proof): bool => $proof->kind === ProofKind::ADDITIONAL_FACTOR);

        return array_values(array_map(static fn (Proof $proof): ?string => $proof->reference, $additional));
    }

    /**
     * As signing in again elsewhere would, with a password and an authenticator
     * app.
     *
     * @param  \Tests\Fixtures\Identities\TestUser  $user
     * @return void
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     */
    private function replaceSignIn(TestUser $user): void
    {
        $store  = $this->container()->make(ProofStore::class);
        $signIn = SignInProofs::of($user)->inSession('sign-in-b')->underGeneration(VerificationGeneration::current($user));

        $store->begin($user, self::APPLICATION, 'sign-in-b');
        $store->record($user, $signIn->password(60));
        $store->record($user, $signIn->totp(30));
    }
}
