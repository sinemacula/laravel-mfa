<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Mfa\Verification;

use Carbon\CarbonImmutable;
use Illuminate\Contracts\Container\Container;
use SineMacula\Laravel\Mfa\Assurance\Authenticator;
use SineMacula\Laravel\Mfa\Assurance\Evaluation;
use SineMacula\Laravel\Mfa\Context\Caller;
use SineMacula\Laravel\Mfa\Context\PendingContext;
use SineMacula\Laravel\Mfa\Context\SessionFirstFactor;
use SineMacula\Laravel\Mfa\Contracts\PendingCompletion;
use SineMacula\Laravel\Mfa\Contracts\RequirementCheck;
use SineMacula\Laravel\Mfa\Contracts\StepUp;
use SineMacula\Laravel\Mfa\Enums\FailureReason;
use SineMacula\Laravel\Mfa\Enums\ProofKind;
use SineMacula\Laravel\Mfa\Exceptions\OperationRefusedException;
use SineMacula\Laravel\Mfa\Proofs\Proof;
use SineMacula\Laravel\Mfa\Requirements\Requirement;
use SineMacula\Laravel\Mfa\Requirements\RequirementService;

/**
 * Under the identity's lock: accept a new proof after the first factor,
 * evaluate the whole requirement again and hand it to its seam.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final readonly class ProofAcceptance
{
    /**
     * @param  \Illuminate\Contracts\Container\Container  $container
     */
    public function __construct(

        /** Seams are resolved on every call. */
        private Container $container,
    ) {}

    /**
     * Refuse a proof not itself accepted after the first factor, whatever an
     * older proof shows.
     *
     * @param  \SineMacula\Laravel\Mfa\Context\Caller  $caller
     * @param  \SineMacula\Laravel\Mfa\Proofs\Proof  $proof
     * @param  list<string>  $driverAmr
     * @param  string  $type
     * @return \SineMacula\Laravel\Mfa\Verification\VerificationResult
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     * @throws \InvalidArgumentException
     * @throws \SineMacula\Laravel\Mfa\Exceptions\OperationRefusedException
     */
    public function evaluate(Caller $caller, Proof $proof, array $driverAmr, string $type): VerificationResult
    {
        $proofs = $this->proofsBefore($caller, $proof);
        $pair   = $this->afterFirstFactor($proofs, $proof);

        OperationRefusedException::unless(
            $pair !== null && $pair->accepted,
            FailureReason::NOT_ACCEPTED,
            'The proof is not accepted after the session\'s first factor.',
        );

        return $this->verified($caller, $proof, $proofs, $pair, $driverAmr, $type);
    }

    /**
     * An enrolment's proof on an active session steps it up only when it may
     * follow the session's first factor; the proofs to judge the session on.
     *
     * @param  \SineMacula\Laravel\Mfa\Context\Caller  $caller
     * @param  \SineMacula\Laravel\Mfa\Proofs\Proof  $proof
     * @param  list<string>  $driverAmr
     * @param  string  $type
     * @return list<\SineMacula\Laravel\Mfa\Proofs\Proof>
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     * @throws \InvalidArgumentException
     * @throws \SineMacula\Laravel\Mfa\Exceptions\OperationRefusedException
     */
    public function enrolled(Caller $caller, Proof $proof, array $driverAmr, string $type): array
    {
        $proofs = $this->proofsBefore($caller, $proof);
        $pair   = $this->afterFirstFactor($proofs, $proof);

        if ($pair === null || !$pair->accepted) {
            return $proofs;
        }

        $this->handOver($caller, $this->verified($caller, $proof, $proofs, $pair, $driverAmr, $type));

        return [...$proofs, $proof];
    }

    /**
     * As the last write of the transaction, so the seam's refusal rolls back
     * the whole change.
     *
     * @param  \SineMacula\Laravel\Mfa\Context\Caller  $caller
     * @param  \SineMacula\Laravel\Mfa\Verification\VerificationResult  $result
     * @return ?object
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     * @throws \SineMacula\Laravel\Mfa\Exceptions\OperationRefusedException
     */
    public function handOver(Caller $caller, VerificationResult $result): ?object
    {
        return $caller->pending === null
            ? $this->container->make(StepUp::class)->stepUp($caller->context(), $result)
            : $this->container->make(PendingCompletion::class)->complete($caller->context(), $result);
    }

    /**
     * @param  \SineMacula\Laravel\Mfa\Context\Caller  $caller
     * @param  \SineMacula\Laravel\Mfa\Proofs\Proof  $proof
     * @return list<\SineMacula\Laravel\Mfa\Proofs\Proof>
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     * @throws \SineMacula\Laravel\Mfa\Exceptions\UnsupportedIdentifierException
     */
    private function proofsBefore(Caller $caller, Proof $proof): array
    {
        $pending = $caller->pending;
        $binding = $proof->binding;

        return $pending === null
            ? $this->container->make(SessionFirstFactor::class)->proofsOf($caller->identity, $binding->application, $binding->sessionId)
            : [$pending->firstFactor, ...self::counting($pending, $proof->generation)];
    }

    /**
     * The first factor followed by the proof, or `null` with no first factor.
     *
     * @param  list<\SineMacula\Laravel\Mfa\Proofs\Proof>  $proofs
     * @param  \SineMacula\Laravel\Mfa\Proofs\Proof  $proof
     * @return ?\SineMacula\Laravel\Mfa\Assurance\Evaluation
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     */
    private function afterFirstFactor(array $proofs, Proof $proof): ?Evaluation
    {
        $firstFactor = self::firstFactorOf($proofs);

        return $firstFactor === null ? null : $this->container->make(RequirementCheck::class)->check(Requirement::none(), $firstFactor, $proof);
    }

    /**
     * @param  \SineMacula\Laravel\Mfa\Context\Caller  $caller
     * @param  \SineMacula\Laravel\Mfa\Proofs\Proof  $proof
     * @param  list<\SineMacula\Laravel\Mfa\Proofs\Proof>  $proofs
     * @param  \SineMacula\Laravel\Mfa\Assurance\Evaluation  $pair
     * @param  list<string>  $driverAmr
     * @param  string  $type
     * @return \SineMacula\Laravel\Mfa\Verification\VerificationResult
     *
     * @throws \Illuminate\Contracts\Container\BindingResolutionException
     * @throws \InvalidArgumentException
     */
    private function verified(Caller $caller, Proof $proof, array $proofs, Evaluation $pair, array $driverAmr, string $type): VerificationResult
    {
        $requirement = $caller->pending->requirement ?? $this->container->make(RequirementService::class)->requirementFor($caller->identity, $proof->binding->application);
        $evaluation  = $this->container->make(RequirementCheck::class)->check($requirement, ...$proofs, ...[$proof]);

        $amr = array_values(array_unique(array_diff([...Authenticator::of($proof)->amr, ...$driverAmr], ['mfa'])));

        // On the first factor and this proof alone, so no other proof can count
        $refreshes = $pair->multifactorAt?->equalTo($proof->provedAt) ?? false;

        return VerificationResult::verified($proof, $evaluation, $amr, $type, $refreshes);
    }

    /**
     * Proofs of the current generation, made by now.
     *
     * @param  \SineMacula\Laravel\Mfa\Context\PendingContext  $pending
     * @param  int  $generation
     * @return list<\SineMacula\Laravel\Mfa\Proofs\Proof>
     */
    private static function counting(PendingContext $pending, int $generation): array
    {
        $now = CarbonImmutable::now();

        return array_values(array_filter($pending->proofs, static fn (Proof $proof): bool => $proof->generation === $generation && $proof->provedAt->lessThanOrEqualTo($now)));
    }

    /**
     * @param  list<\SineMacula\Laravel\Mfa\Proofs\Proof>  $proofs
     * @return ?\SineMacula\Laravel\Mfa\Proofs\Proof
     */
    private static function firstFactorOf(array $proofs): ?Proof
    {
        foreach ($proofs as $proof) {
            if ($proof->kind === ProofKind::FIRST_FACTOR) {
                return $proof;
            }
        }

        return null;
    }
}
