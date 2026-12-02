<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Mfa\Contracts;

use SineMacula\Laravel\Mfa\Context\ClientContext;
use SineMacula\Laravel\Mfa\Enums\FailureReason;
use SineMacula\Laravel\Mfa\Passkeys\PasskeyAssertion;
use SineMacula\Laravel\Mfa\Proofs\ProofBinding;

/**
 * The WebAuthn side of passkeys as a factor. Verification checks the bound
 * challenge, relying party, origin, signature, credential owner and sign
 * counter (a synced passkey's zero is not refused), and returns what it
 * observed. A request's allowlist is kept with its challenge, so a credential
 * outside it never verifies, whatever list verification is given.
 *
 * @api
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
interface PasskeyGateway
{
    /**
     * When `false`, the passkey type is never offered.
     *
     * @return bool
     */
    public function isAvailable(): bool;

    /**
     * The identity's passkeys usable on the application.
     *
     * @param  \SineMacula\Laravel\Mfa\Contracts\MultiFactorAuthenticatable  $identity
     * @param  string  $application
     * @return list<string>
     */
    public function credentialIds(MultiFactorAuthenticatable $identity, string $application): array;

    /**
     * Assertion request options bound as the binding says and limited to the
     * credentials, which are kept with the challenge.
     *
     * @param  \SineMacula\Laravel\Mfa\Contracts\MultiFactorAuthenticatable  $identity
     * @param  \SineMacula\Laravel\Mfa\Proofs\ProofBinding  $binding
     * @param  list<string>  $credentialIds
     * @param  \SineMacula\Laravel\Mfa\Context\ClientContext  $client
     * @return array<string, mixed>
     */
    public function requestAssertion(MultiFactorAuthenticatable $identity, ProofBinding $binding, #[\SensitiveParameter] array $credentialIds, ClientContext $client): array;

    /**
     * The credential id the response names, as `credentialIds()` lists it, or
     * `null` when it names none: an unverified route to the factor, read
     * without verifying or ending the ceremony.
     *
     * @param  array<string, mixed>  $response
     * @return ?string
     */
    public function credentialIdOf(#[\SensitiveParameter] array $response): ?string;

    /**
     * An assertion from a credential outside both the issued allowlist and
     * `$credentialIds` fails. A failure (`invalid_code`, `expired`, `replayed`)
     * counts as an attempt; a gateway that cannot verify at all throws, which
     * counts nothing.
     *
     * @param  \SineMacula\Laravel\Mfa\Contracts\MultiFactorAuthenticatable  $identity
     * @param  \SineMacula\Laravel\Mfa\Proofs\ProofBinding  $binding
     * @param  list<string>  $credentialIds
     * @param  array<string, mixed>  $response
     * @param  \SineMacula\Laravel\Mfa\Context\ClientContext  $client
     * @return \SineMacula\Laravel\Mfa\Enums\FailureReason|\SineMacula\Laravel\Mfa\Passkeys\PasskeyAssertion
     *
     * @throws \SineMacula\Laravel\Mfa\Exceptions\OperationRefusedException
     */
    public function verifyAssertion(
        MultiFactorAuthenticatable $identity,
        ProofBinding $binding,
        #[\SensitiveParameter] array $credentialIds,
        #[\SensitiveParameter] array $response,
        ClientContext $client,
    ): FailureReason|PasskeyAssertion;
}
