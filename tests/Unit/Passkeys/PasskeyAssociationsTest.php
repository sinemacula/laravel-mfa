<?php

declare(strict_types = 1);

namespace Tests\Unit\Passkeys;

use Illuminate\Database\Connection;
use Illuminate\Database\DeadlockException;
use Illuminate\Database\QueryException;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\CoversClass;
use SineMacula\Laravel\Mfa\Contracts\Factor;
use SineMacula\Laravel\Mfa\Enums\FailureReason;
use SineMacula\Laravel\Mfa\Exceptions\OperationRefusedException;
use SineMacula\Laravel\Mfa\Exceptions\WriteCanceledException;
use SineMacula\Laravel\Mfa\Models\PasskeyAssociation;
use SineMacula\Laravel\Mfa\Passkeys\CredentialId;
use SineMacula\Laravel\Mfa\Passkeys\PasskeyAssociations;
use SineMacula\Laravel\Mfa\Proofs\ProofOwner;
use Tests\Fixtures\Hardening\LockMarkingSqliteGrammar;
use Tests\TestCase;

/**
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
#[CoversClass(PasskeyAssociations::class)]
final class PasskeyAssociationsTest extends TestCase
{
    /** @var string The owner's type. */
    private const string TYPE = 'App\Models\User';

    /** @var string The owner's key. */
    private const string KEY = '7';

    /** @var string The credential the factor and its association name. */
    private const string CREDENTIAL = 'Y3JlZGVudGlhbC0x';

    /**
     * @return void
     */
    public function testTheFactorsOwnAssociationMatches(): void
    {
        self::assertTrue(PasskeyAssociations::matches($this->factor('factor-1'), $this->owner(), $this->association('factor-1')));
        self::assertTrue(PasskeyAssociations::matches($this->factor(5), $this->owner(), $this->association('5')));
    }

    /**
     * @return void
     */
    public function testAnotherFactorsAssociationDoesNotMatch(): void
    {
        self::assertFalse(PasskeyAssociations::matches($this->factor('factor-1'), $this->owner(), $this->association('factor-2')));
    }

    /**
     * Not even an association whose factor is the empty string the identifier
     * would cast to.
     *
     * @return void
     */
    public function testAFactorWithoutAnIdentifierMatchesNothing(): void
    {
        self::assertFalse(PasskeyAssociations::matches($this->factor(null), $this->owner(), $this->association('')));
    }

    /**
     * @return void
     */
    public function testNoAssociationOrAnotherOwnerOrCredentialMatchesNothing(): void
    {
        self::assertFalse(PasskeyAssociations::matches($this->factor('factor-1'), $this->owner(), null));
        self::assertFalse(PasskeyAssociations::matches($this->factor('factor-1'), new ProofOwner(self::TYPE, '8'), $this->association('factor-1')));
        self::assertFalse(PasskeyAssociations::matches($this->factor('factor-1'), new ProofOwner('App\Models\Admin', self::KEY), $this->association('factor-1')));
        self::assertFalse(PasskeyAssociations::matches($this->factor('factor-1', 'b3RoZXI'), $this->owner(), $this->association('factor-1')));
    }

    /**
     * Read from the stored association; nothing associates a factor without an
     * identifier.
     *
     * @return void
     */
    public function testAStoredAssociationAssociatesItsFactor(): void
    {
        $this->association('factor-1')->save();

        $associations = new PasskeyAssociations;

        self::assertTrue($associations->associatesAny([$this->factor('factor-2'), $this->factor('factor-1')], $this->owner()));
        self::assertFalse($associations->associatesAny([$this->factor('factor-2')], $this->owner()));
        self::assertFalse($associations->associatesAny([$this->factor(null)], $this->owner()));
        self::assertFalse($associations->associatesAny([], $this->owner()));
        self::assertFalse($associations->associatesAny([$this->factor('factor-1')], new ProofOwner(self::TYPE, '8')));
    }

    /**
     * @return void
     */
    public function testAnOwnedCredentialIsOnlyTheOwnersOwn(): void
    {
        $this->association('factor-1')->save();

        $associations = new PasskeyAssociations;

        self::assertSame('factor-1', $associations->ownedCredential(self::CREDENTIAL, $this->owner())?->factor_id);
        self::assertNull($associations->ownedCredential('Y3JlZGVudGlhbC0y', $this->owner()));
        self::assertNull($associations->ownedCredential(self::CREDENTIAL, new ProofOwner(self::TYPE, '8')));
        self::assertNull($associations->ownedCredential(self::CREDENTIAL, new ProofOwner('App\Models\Admin', self::KEY)));

        PasskeyAssociation::query()->where('factor_id', 'factor-1')->toBase()->update(['credential_id_hash' => CredentialId::hash('Y3JlZGVudGlhbC0y')]);

        self::assertNull($associations->ownedCredential('Y3JlZGVudGlhbC0y', $this->owner()));
    }

    /**
     * @return void
     */
    public function testAnOwnedCredentialIsComparedExactly(): void
    {
        $connection = DB::connection();

        if ($connection->getDriverName() !== 'sqlite') {
            self::markTestSkipped('The collation is changed through SQLite\'s own schema.');
        }

        $statement = $connection->scalar('select sql from sqlite_master where type = ? and name = ?', ['table', 'mfa_passkey_associations']);

        self::assertIsString($statement);

        $connection->statement('drop table "mfa_passkey_associations"');
        $connection->statement(preg_replace('/"(authenticatable_type|authenticatable_id)" varchar not null/', '$0 collate nocase', $statement) ?? $statement);

        $association = $this->association('factor-1');

        $association->authenticatable_id = 'owner-a';
        $association->save();

        $associations = new PasskeyAssociations;

        self::assertNull($associations->ownedCredential(self::CREDENTIAL, new ProofOwner(self::TYPE, 'OWNER-A')));
        self::assertNull($associations->ownedCredential(self::CREDENTIAL, new ProofOwner(strtoupper(self::TYPE), 'owner-a')));
        self::assertNotNull($associations->ownedCredential(self::CREDENTIAL, new ProofOwner(self::TYPE, 'owner-a')));
    }

    /**
     * @return void
     *
     * @throws \Throwable
     */
    public function testACredentialAlreadyAssociatedIsRefusedInsideItsOwnSavepoint(): void
    {
        $this->association('factor-1')->save();

        $associations = new PasskeyAssociations;

        DB::transaction(function () use ($associations): void {

            try {
                $associations->associate($this->owner(), 'factor-2', self::CREDENTIAL);

                self::fail('The credential is associated already.');
            } catch (OperationRefusedException $refusal) {
                self::assertSame(FailureReason::CREDENTIAL_ASSOCIATED, $refusal->reason);
            }

            $associations->associate($this->owner(), 'factor-2', 'Y3JlZGVudGlhbC0y');
        });

        self::assertSame(2, PasskeyAssociation::query()->count());
    }

    /**
     * A plain read in a MySQL transaction reads its snapshot and can miss a row
     * committed after it.
     *
     * @return void
     */
    public function testAConflictIsLookedUpAgainWithALockingRead(): void
    {
        $this->association('factor-1')->save();

        $connection = DB::connection();

        self::assertInstanceOf(Connection::class, $connection);

        if ($connection->getDriverName() === 'sqlite') {
            $connection->setQueryGrammar(new LockMarkingSqliteGrammar($connection));
        }

        $statements = [];

        $connection->beforeExecuting(static function (string $query) use (&$statements): void {
            $statements[] = $query;
        });

        try {
            (new PasskeyAssociations)->associate($this->owner(), 'factor-2', self::CREDENTIAL);

            self::fail('The credential is associated already.');
        } catch (OperationRefusedException) {
            self::assertStringContainsStringIgnoringCase('for update', (string) end($statements));
        }
    }

    /**
     * Locked under the owner's lock, and plain for a lookup made before it.
     *
     * @return void
     */
    public function testAnOwnedCredentialIsLockedUnlessAskedUnlocked(): void
    {
        $this->association('factor-1')->save();

        $connection = DB::connection();

        self::assertInstanceOf(Connection::class, $connection);

        if ($connection->getDriverName() === 'sqlite') {
            $connection->setQueryGrammar(new LockMarkingSqliteGrammar($connection));
        }

        $statements = [];

        $connection->beforeExecuting(static function (string $query) use (&$statements): void {
            $statements[] = $query;
        });

        $associations = new PasskeyAssociations;

        self::assertSame('factor-1', $associations->ownedCredential(self::CREDENTIAL, $this->owner())?->factor_id);
        self::assertStringContainsStringIgnoringCase('for update', (string) end($statements));

        self::assertSame('factor-1', $associations->ownedCredential(self::CREDENTIAL, $this->owner(), false)?->factor_id);
        self::assertStringNotContainsStringIgnoringCase('for update', (string) end($statements));
    }

    /**
     * The factor already holds another credential, so the credential itself is
     * found nowhere.
     *
     * @return void
     */
    public function testAnUnrelatedUniqueViolationIsThrown(): void
    {
        $this->association('factor-1')->save();

        $this->expectException(UniqueConstraintViolationException::class);

        (new PasskeyAssociations)->associate($this->owner(), 'factor-1', 'Y3JlZGVudGlhbC0y');
    }

    /**
     * Laravel's nested transaction wrapper copies the query's message.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testADeadlockOnTheInsertLeavesNoCredentialId(): void
    {
        $this->deadlockTheNextInsert(1);

        try {
            DB::transaction(fn (): PasskeyAssociation => (new PasskeyAssociations)->associate($this->owner(), 'factor-1', self::CREDENTIAL));

            self::fail('The deadlock must reach the caller.');
        } catch (DeadlockException $failure) {
            self::assertStringStartsWith('deadlock detected: SQLSTATE[40001]: driver error 1213', $failure->getMessage());
            self::assertInstanceOf(QueryException::class, $failure->getPrevious());
            $this->assertHoldsNoCredential($failure);
        }

        self::assertSame(0, DB::connection()->transactionLevel());
        self::assertSame(0, PasskeyAssociation::query()->count());
    }

    /**
     * Each level hands it on rather than rolling back to a savepoint a MySQL
     * deadlock has discarded.
     *
     * @return void
     *
     * @throws \Throwable
     */
    public function testAMaskedDeadlockIsStillADeadlockToTheTransactionsAroundIt(): void
    {
        $this->deadlockTheNextInsert(1);

        $attempts = 0;

        DB::transaction(function () use (&$attempts): void {

            $attempts++;

            DB::transaction(fn (): PasskeyAssociation => (new PasskeyAssociations)->associate($this->owner(), 'factor-1', self::CREDENTIAL));
        }, 2);

        self::assertSame(2, $attempts);
        self::assertSame(0, DB::connection()->transactionLevel());
        self::assertSame(1, PasskeyAssociation::query()->count());
    }

    /**
     * @return void
     */
    public function testACanceledSaveIsThrown(): void
    {
        PasskeyAssociation::saving(static fn (): false => false);

        $this->expectException(WriteCanceledException::class);

        (new PasskeyAssociations)->associate($this->owner(), 'factor-1', self::CREDENTIAL);
    }

    /**
     * As a driver reporting a deadlock does, quoting what each bound.
     *
     * @param  int  $failures
     * @return void
     */
    private function deadlockTheNextInsert(int $failures): void
    {
        $connection = DB::connection();

        self::assertInstanceOf(Connection::class, $connection);

        $connection->beforeExecuting(static function (string $query, array $bindings, Connection $connection) use (&$failures): void {

            if ($failures === 0 || !str_starts_with($query, 'insert')) {
                return;
            }

            $failures--;

            $quoted = implode(', ', array_filter($bindings, is_string(...)));
            $driver = new \PDOException('SQLSTATE[40001]: Serialization failure: 1213 Deadlock found when trying to get lock (' . $quoted . ')');

            $driver->errorInfo = ['40001', 1213, 'Deadlock found when trying to get lock (' . $quoted . ')'];

            (new \ReflectionProperty(\Exception::class, 'code'))->setValue($driver, '40001');

            throw new QueryException((string) $connection->getName(), $query, $bindings, $driver);
        });
    }

    /**
     * No message, binding or driver text in the chain holds the credential id.
     *
     * @param  \Throwable  $failure
     * @return void
     */
    private function assertHoldsNoCredential(\Throwable $failure): void
    {
        for ($current = $failure; $current !== null; $current = $current->getPrevious()) {

            self::assertStringNotContainsString(self::CREDENTIAL, $current->getMessage());

            if ($current instanceof QueryException) {
                self::assertSame([], $current->getBindings());
            }

            if (!$current instanceof \PDOException) {
                continue;
            }

            self::assertStringNotContainsString(self::CREDENTIAL, serialize($current->errorInfo));
        }
    }

    /**
     * @param  mixed  $identifier
     * @param  string  $credential
     * @return \SineMacula\Laravel\Mfa\Contracts\Factor
     */
    private function factor(mixed $identifier, string $credential = self::CREDENTIAL): Factor
    {
        $factor = \Mockery::mock(Factor::class);

        $factor->shouldReceive('getFactorIdentifier')->andReturn($identifier);
        $factor->shouldReceive('getCredentialReference')->andReturn($credential);

        return $factor;
    }

    /**
     * @return \SineMacula\Laravel\Mfa\Proofs\ProofOwner
     */
    private function owner(): ProofOwner
    {
        return new ProofOwner(self::TYPE, self::KEY);
    }

    /**
     * Unsaved, with the owner's credential.
     *
     * @param  string  $factorId
     * @return \SineMacula\Laravel\Mfa\Models\PasskeyAssociation
     */
    private function association(string $factorId): PasskeyAssociation
    {
        return new PasskeyAssociation([
            'factor_id'            => $factorId,
            'authenticatable_type' => self::TYPE,
            'authenticatable_id'   => self::KEY,
            'credential_id_hash'   => hash('sha256', self::CREDENTIAL),
            'credential_id'        => self::CREDENTIAL,
        ]);
    }
}
