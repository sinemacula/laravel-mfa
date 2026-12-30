<?php

declare(strict_types = 1);

namespace Tests\Unit\Lifecycle;

use Illuminate\Auth\GenericUser;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Mfa\Context\ClientContext;
use SineMacula\Laravel\Mfa\Contracts\EventContextResolver;
use SineMacula\Laravel\Mfa\Database\TableNames;
use SineMacula\Laravel\Mfa\Events\Actor;
use SineMacula\Laravel\Mfa\Events\EventSubject;
use SineMacula\Laravel\Mfa\Events\IdentityForgotten;
use SineMacula\Laravel\Mfa\Facades\Mfa;
use SineMacula\Laravel\Mfa\Lifecycle\ForgetIdentity;
use SineMacula\Laravel\Mfa\Models\Factor;
use SineMacula\Laravel\Mfa\Models\RecoveryCode;
use SineMacula\Laravel\Mfa\Proofs\ProofOwner;
use SineMacula\Laravel\Mfa\Support\IdentityType;
use SineMacula\Laravel\Mfa\Testing\AuthenticatorApp;
use SineMacula\Laravel\Mfa\Verification\Submission;
use Tests\Fixtures\Context\Callers;
use Tests\Fixtures\Factors\RemappedOwnerFactor;
use Tests\Fixtures\Identities\FactorHoldingRecord;
use Tests\Fixtures\Identities\NonEloquentIdentity;
use Tests\Fixtures\Identities\SecondaryUser;
use Tests\Fixtures\Identities\TestUser;
use Tests\Fixtures\Lifecycle\Concerns\HoldsIdentityRecords;
use Tests\TestCase;

/**
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(ForgetIdentity::class)]
final class ForgetIdentityTest extends TestCase
{
    use HoldsIdentityRecords, RefreshDatabase;

    /**
     * @return void
     *
     * @throws \Throwable
     */
    public function testDeletesEveryRecordOfTheIdentityAndNoOther(): void
    {
        $forgotten = $this->createUser('forgotten@example.test');
        $kept      = $this->createUser('kept@example.test');

        $this->giveRecords($forgotten);
        $this->giveRecords($kept);

        $this->container()->make(ForgetIdentity::class)->forget($forgotten);

        self::assertSame($this->eachTableHolding(0), $this->recordCounts($forgotten));
        self::assertSame($this->eachTableHolding(1), $this->recordCounts($kept));
    }

    /**
     * @return void
     *
     * @throws \Throwable
     */
    public function testDeletingAnIdentityModelForgetsIt(): void
    {
        $user = $this->createUser('deleted@example.test');

        $this->giveRecords($user);

        $user->delete();

        self::assertSame($this->eachTableHolding(0), $this->recordCounts($user));
    }

    /**
     * @return void
     *
     * @throws \Throwable
     */
    public function testDeletingAnIdentityKeepsAnotherModelsRecordsUnderTheSameKey(): void
    {
        $deleted = $this->createUser('deleted@example.test');
        $kept    = SecondaryUser::query()->forceCreate(['id' => $deleted->id, 'email' => 'kept@example.test']);

        config()->set('mfa.applications.web', ['types' => ['totp'], 'first_factor' => ['method' => 'password', 'channel' => 'password']]);

        $this->giveRecords($deleted);
        $this->giveRecords($kept);

        $factor = Factor::query()->create([
            ...AuthenticatorApp::FACTOR,
            'authenticatable_type' => $kept->getMorphClass(),
            'authenticatable_id'   => (string) $kept->id,
            'status'               => 'confirmed',
        ]);

        $before = $this->recordCounts($kept);

        $deleted->delete();

        self::assertSame($this->eachTableHolding(0), $this->recordCounts($deleted));
        self::assertSame($before, $this->recordCounts($kept));

        Auth::login($kept);

        self::assertTrue(Mfa::verify(Callers::current(), Submission::factor($factor->id, AuthenticatorApp::code($factor)))->isVerified());
    }

    /**
     * @return void
     *
     * @throws \Throwable
     */
    public function testDeletingAModelThatIsNotAnIdentityForgetsNothing(): void
    {
        $user = $this->createUser('owner@example.test');

        $this->giveRecords($user);

        $model = new FactorHoldingRecord;

        $model->setAttribute('id', $user->id);
        $model->exists = true;

        $model->delete();

        self::assertSame($this->eachTableHolding(1), $this->recordCounts($user));
    }

    /**
     * @return void
     *
     * @throws \Throwable
     */
    public function testForgetsAnIdentityThatIsNotAModel(): void
    {
        $identity = new NonEloquentIdentity(identifier: 'plain-9');

        $this->giveRecords($identity);

        $this->container()->make(ForgetIdentity::class)->forget($identity);

        self::assertSame($this->eachTableHolding(0), $this->recordCounts($identity));
    }

    /**
     * @return void
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     */
    public function testForgetsTheFactorsByTheModelsOwnerColumns(): void
    {
        $table = TableNames::of(TableNames::FACTORS);

        Schema::table($table, static function (Blueprint $blueprint): void {
            $blueprint->renameColumn('authenticatable_type', 'owner_type');
            $blueprint->renameColumn('authenticatable_id', 'owner_id');
        });

        config()->set('mfa.factor.model', RemappedOwnerFactor::class);

        $forgotten = new NonEloquentIdentity(identifier: 'plain-7');
        $kept      = new NonEloquentIdentity(identifier: 'plain-8');

        foreach ([$forgotten, $kept] as $identity) {
            (new RemappedOwnerFactor)->forceFill([
                'owner_type' => IdentityType::of($identity),
                'owner_id'   => ProofOwner::of($identity)->key,
                'type'       => 'totp',
            ])->save();
        }

        $this->container()->make(ForgetIdentity::class)->forget($forgotten);

        self::assertSame(0, DB::table($table)->where('owner_id', 'plain-7')->count());
        self::assertSame(1, DB::table($table)->where('owner_id', 'plain-8')->count());
    }

    /**
     * @return void
     *
     * @throws \Throwable
     */
    public function testAnIntegerKeyIsMatchedAsAString(): void
    {
        $identity = new NonEloquentIdentity(identifier: 12);

        $this->giveRecords($identity);

        $this->container()->make(ForgetIdentity::class)->forget($identity);

        self::assertSame($this->eachTableHolding(0), $this->recordCounts($identity));
    }

    /**
     * Unconfirmed and unreadable factors and used codes are counted too.
     *
     * @return void
     */
    public function testReportsOnceWhatItDeleted(): void
    {
        $user  = $this->createUser('reported@example.test');
        $owner = $this->ownerOf($user);
        $actor = new Actor('admin', '9');

        foreach (['totp' => 'confirmed', 'sms' => 'pending', 'email' => 'confirmed'] as $type => $status) {
            Factor::query()->create([...$owner, 'type' => $type, 'status' => $status]);
        }

        $unreadable = Factor::query()->create([...$owner, 'type' => 'email', 'status' => 'confirmed']);

        DB::table(TableNames::of(TableNames::FACTORS))->where('id', $unreadable->id)->update(['status' => 'unknown']);

        RecoveryCode::query()->create([...$owner, 'code_hash' => 'unused', 'generation' => 1]);
        RecoveryCode::query()->create([...$owner, 'code_hash' => 'used', 'generation' => 1, 'used_at' => now()]);

        $this->giveRecords($this->createUser('other@example.test'));

        Event::fake([IdentityForgotten::class]);

        $this->container()->make(ForgetIdentity::class)->forget($user, $actor, new ClientContext('192.0.2.7', 'Console'));
        $this->container()->make(ForgetIdentity::class)->forget($user, $actor);

        $event = $this->reported();

        self::assertSame([4, 2, ['email', 'sms', 'totp'], $actor], [$event->factors, $event->recoveryCodes, $event->factorTypes, $event->actor]);
        self::assertSame([$user->getMorphClass(), (string) $user->id, '192.0.2.7', 'Console'], self::subjectOf($event));
    }

    /**
     * @return void
     *
     * @throws \Throwable
     */
    public function testDeletingAnIdentityModelReportsItWithNoActor(): void
    {
        $user = $this->createUser('deleted@example.test');

        $this->giveRecords($user);

        Event::fake([IdentityForgotten::class]);

        $user->delete();

        $event = $this->reported();

        self::assertSame([1, 1, ['totp'], null], [$event->factors, $event->recoveryCodes, $event->factorTypes, $event->actor]);
        self::assertSame([$user->getMorphClass(), (string) $user->id, null, null], self::subjectOf($event));
    }

    /**
     * @return void
     *
     * @throws \Throwable
     */
    public function testReportsAnIdentityThatCannotHoldFactors(): void
    {
        $identity = new GenericUser(['id' => 31]);

        RecoveryCode::query()->create([...$this->ownerOf($identity), 'code_hash' => 'hash', 'generation' => 1]);

        Event::fake([IdentityForgotten::class]);

        $this->container()->make(ForgetIdentity::class)->forget($identity, client: new ClientContext('192.0.2.7', 'Console'));

        $event = $this->reported();

        self::assertSame([0, 1, []], [$event->factors, $event->recoveryCodes, $event->factorTypes]);
        self::assertSame([GenericUser::class, '31', '192.0.2.7', 'Console'], self::subjectOf($event));
    }

    /**
     * @return void
     *
     * @throws \Throwable
     */
    public function testReportsAnIdentityThatCannotHoldFactorsWithNoClient(): void
    {
        $identity = new GenericUser(['id' => 32]);

        RecoveryCode::query()->create([...$this->ownerOf($identity), 'code_hash' => 'hash', 'generation' => 1]);

        Event::fake([IdentityForgotten::class]);

        $this->container()->make(ForgetIdentity::class)->forget($identity);

        self::assertSame([GenericUser::class, '32', null, null], self::subjectOf($this->reported()));
    }

    /**
     * @return void
     *
     * @throws \Throwable
     */
    public function testReportsTheContextTheBoundResolverGives(): void
    {
        $user = $this->createUser('resolved@example.test');

        $this->giveRecords($user);

        $this->container()->instance(EventContextResolver::class, new class implements EventContextResolver {
            /**
             * @param  \SineMacula\Laravel\Mfa\Events\EventSubject  $subject
             * @return array<string, int|string|null>
             */
            #[\Override]
            public function resolve(EventSubject $subject): array
            {
                return ['tenant_id' => 'tenant-1'];
            }
        });

        Event::fake([IdentityForgotten::class]);

        $this->container()->make(ForgetIdentity::class)->forget($user);

        self::assertSame('tenant-1', $this->reported()->context['tenant_id']);
    }

    /**
     * A factor alone is reported; its other records alone are not.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testReportsNothingWithoutAFactorOrARecoveryCode(): void
    {
        $empty    = $this->createUser('empty@example.test');
        $leftover = $this->createUser('leftover@example.test');
        $enrolled = $this->createUser('enrolled@example.test');

        $this->giveRecords($leftover);

        DB::table(TableNames::of(TableNames::FACTORS))->delete();
        DB::table(TableNames::of(TableNames::RECOVERY_CODES))->delete();

        Factor::query()->create([...$this->ownerOf($enrolled), 'type' => 'totp']);

        Event::fake([IdentityForgotten::class]);

        foreach ([$empty, $leftover] as $identity) {
            $this->container()->make(ForgetIdentity::class)->forget($identity);

            self::assertSame($this->eachTableHolding(0), $this->recordCounts($identity));
        }

        Event::assertNotDispatched(IdentityForgotten::class);

        $this->container()->make(ForgetIdentity::class)->forget($enrolled);

        self::assertSame([1, 0], [$this->reported()->factors, $this->reported()->recoveryCodes]);
    }

    /**
     * @return void
     *
     * @throws \Throwable
     */
    public function testReportsNothingWhenTheDeleteRollsBack(): void
    {
        $user = $this->createUser('kept@example.test');

        $this->giveRecords($user);

        Event::fake([IdentityForgotten::class]);

        DB::beginTransaction();

        $user->delete();

        self::assertSame($this->eachTableHolding(0), $this->recordCounts($user));

        DB::rollBack();

        self::assertSame($this->eachTableHolding(1), $this->recordCounts($user));

        Event::assertNotDispatched(IdentityForgotten::class);
    }

    /**
     * @return \SineMacula\Laravel\Mfa\Events\IdentityForgotten
     */
    private function reported(): IdentityForgotten
    {
        $events = Event::dispatched(IdentityForgotten::class)->flatten();

        self::assertCount(1, $events);

        $event = $events->first();

        self::assertInstanceOf(IdentityForgotten::class, $event);

        return $event;
    }

    /**
     * @param  \SineMacula\Laravel\Mfa\Events\IdentityForgotten  $event
     * @return list<int|string|null>
     */
    private static function subjectOf(IdentityForgotten $event): array
    {
        return [$event->context['identity_type'], $event->context['identity_id'], $event->context['ip'], $event->context['user_agent']];
    }

    /**
     * @param  string  $email
     * @return \Tests\Fixtures\Identities\TestUser
     */
    private function createUser(string $email): TestUser
    {
        return TestUser::query()->create(['email' => $email, 'mfa_enabled' => true]);
    }
}
