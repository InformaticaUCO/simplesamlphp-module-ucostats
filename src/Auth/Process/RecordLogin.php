<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucostats\Auth\Process;

use SimpleSAML\Auth\ProcessingFilter;
use SimpleSAML\Configuration;
use SimpleSAML\Logger;
use SimpleSAML\Module\multiauth\Auth\Source\MultiAuth;
use SimpleSAML\Session;
use SimpleSAML\Stats;
use Throwable;

/**
 * Authproc filter that emits unified login statistics via SimpleSAML\Stats::log()
 * for SAML2 SPs (authproc.idp) and OIDC clients (authproc.oidc).
 */
class RecordLogin extends ProcessingFilter
{
    public const string EVENT_LOGIN = 'ucostats:login';

    public const string EVENT_FAILURE = 'ucostats:auth_failure';

    public const string REFEDS_MFA_CONTEXT = 'https://refeds.org/profile/mfa';


    private ?string $protocol = null;

    private ?string $multiauthId = null;

    private string $userAttribute = 'uid';

    private ?string $hashSalt = null;

    private bool $trackUniqueUsers = true;

    private bool $resolveRequesterId = true;

    /** @var array<int, string> */
    private array $ignoreSps = [];

    private bool $trackMfa = true;

    private string $mfaSuffix = '+mfa';

    /** @var array<int, string> */
    private array $mfaNativeMethods = ['passkey'];


    /**
     * @param array<string, mixed> $config
     * @param mixed $reserved
     */
    public function __construct(array $config, mixed $reserved)
    {
        parent::__construct($config, $reserved);

        if (isset($config['protocol']) && is_string($config['protocol']) && $config['protocol'] !== '') {
            $this->protocol = $config['protocol'];
        }

        if (isset($config['multiauth_id']) && is_string($config['multiauth_id']) && $config['multiauth_id'] !== '') {
            $this->multiauthId = $config['multiauth_id'];
        }

        if (
            isset($config['user_attribute'])
            && is_string($config['user_attribute'])
            && $config['user_attribute'] !== ''
        ) {
            $this->userAttribute = $config['user_attribute'];
        }

        if (isset($config['hash_salt']) && is_string($config['hash_salt']) && $config['hash_salt'] !== '') {
            $this->hashSalt = $config['hash_salt'];
        }

        if (array_key_exists('track_unique_users', $config)) {
            $this->trackUniqueUsers = (bool) $config['track_unique_users'];
        }

        if (array_key_exists('resolve_requester_id', $config)) {
            $this->resolveRequesterId = (bool) $config['resolve_requester_id'];
        }

        if (isset($config['ignore_sps']) && is_array($config['ignore_sps'])) {
            $this->ignoreSps = array_values(array_filter(
                $config['ignore_sps'],
                static fn(mixed $v): bool => is_string($v) && $v !== '',
            ));
        }

        if (array_key_exists('track_mfa', $config)) {
            $this->trackMfa = (bool) $config['track_mfa'];
        }

        if (isset($config['mfa_suffix']) && is_string($config['mfa_suffix'])) {
            $this->mfaSuffix = $config['mfa_suffix'];
        }

        if (isset($config['mfa_native_methods']) && is_array($config['mfa_native_methods'])) {
            $this->mfaNativeMethods = array_values(array_filter(
                $config['mfa_native_methods'],
                static fn(mixed $v): bool => is_string($v) && $v !== '',
            ));
        }
    }


    /**
     * @param array<string, mixed> &$state
     */
    public function process(array &$state): void
    {
        try {
            [$sp, $fromRequesterId] = $this->resolveSp($state);
            if ($sp === '' || in_array($sp, $this->ignoreSps, true)) {
                return;
            }

            $protocol = $this->protocol ?? (isset($state['Oidc']) ? 'oidc' : 'saml2');

            $event = [
                'protocol' => $protocol,
                'sp' => $sp,
                'sp_name' => $fromRequesterId ? null : $this->resolveSpName($state),
                'auth' => $this->resolveAuthMethod($state),
            ];

            if ($this->trackUniqueUsers) {
                $userHash = $this->resolveUserHash($state);
                if ($userHash !== null) {
                    $event['user_hash'] = $userHash;
                }
            }

            Stats::log(self::EVENT_LOGIN, $event);
        } catch (Throwable $e) {
            Logger::error('ucostats:RecordLogin failed: ' . $e->getMessage());
        }
    }


    /**
     * Resolves the originating SP entityID. Per SAML 2.0 Core §3.4.1.5, the first
     * RequesterID in a proxied AuthnRequest identifies the originating SP.
     *
     * @param array<string, mixed> $state
     * @return array{0: string, 1: bool}
     */
    private function resolveSp(array $state): array
    {
        if (
            $this->resolveRequesterId
            && isset($state['saml:RequesterID'])
            && is_array($state['saml:RequesterID'])
        ) {
            foreach ($state['saml:RequesterID'] as $requesterId) {
                if (is_string($requesterId) && trim($requesterId) !== '') {
                    return [mb_substr(trim($requesterId), 0, 255), true];
                }
            }
        }

        $sp = null;
        if (isset($state['Destination']) && is_array($state['Destination'])) {
            $sp = $state['Destination']['entityid'] ?? null;
        }
        if (
            (!is_string($sp) || $sp === '')
            && isset($state['Oidc'])
            && is_array($state['Oidc'])
            && isset($state['Oidc']['RelyingPartyMetadata'])
            && is_array($state['Oidc']['RelyingPartyMetadata'])
        ) {
            $sp = $state['Oidc']['RelyingPartyMetadata']['id'] ?? null;
        }

        return [is_string($sp) ? mb_substr(trim($sp), 0, 255) : '', false];
    }


    /**
     * @param array<string, mixed> $state
     */
    private function resolveSpName(array $state): ?string
    {
        if (
            isset($state['Oidc'])
            && is_array($state['Oidc'])
            && isset($state['Oidc']['RelyingPartyMetadata'])
            && is_array($state['Oidc']['RelyingPartyMetadata'])
        ) {
            $oidcName = $state['Oidc']['RelyingPartyMetadata']['name'] ?? null;
            if (is_string($oidcName) && trim($oidcName) !== '') {
                return mb_substr(trim($oidcName), 0, 255);
            }
        }

        $destination = $state['Destination'] ?? null;
        if (!is_array($destination)) {
            return null;
        }

        foreach (['name', 'OrganizationDisplayName', 'OrganizationName'] as $field) {
            $value = $destination[$field] ?? null;
            if (is_string($value) && trim($value) !== '') {
                return mb_substr(trim($value), 0, 255);
            }
            if (is_array($value)) {
                foreach (['en', 'es'] as $lang) {
                    if (isset($value[$lang]) && is_string($value[$lang]) && trim($value[$lang]) !== '') {
                        return mb_substr(trim($value[$lang]), 0, 255);
                    }
                }
                foreach ($value as $candidate) {
                    if (is_string($candidate) && trim($candidate) !== '') {
                        return mb_substr(trim($candidate), 0, 255);
                    }
                }
            }
        }

        return null;
    }


    /**
     * Resolves the effective auth source. If multiauth was used, resolves the
     * delegated child source from session automatically (or via explicit multiauth_id).
     *
     * @param array<string, mixed> $state
     */
    protected function resolveAuthMethod(array $state): string
    {
        $authority = null;
        if (
            isset($state['Source'])
            && is_array($state['Source'])
            && is_string($state['Source']['auth'] ?? null)
            && $state['Source']['auth'] !== ''
        ) {
            $authority = $state['Source']['auth'];
        } elseif (isset($state['Authority']) && is_string($state['Authority']) && $state['Authority'] !== '') {
            $authority = $state['Authority'];
        }

        $method = 'unknown';
        $candidateMultiAuthId = $this->multiauthId ?? $authority;

        if ($candidateMultiAuthId !== null && class_exists(MultiAuth::class)) {
            try {
                $session = Session::getSessionFromRequest();
                $selected = $session->getData(MultiAuth::SESSION_SOURCE, $candidateMultiAuthId);
                if (is_string($selected) && $selected !== '') {
                    $method = mb_substr($selected, 0, 64);
                }
            } catch (Throwable) {
                // Fall back to state metadata when session is unavailable (e.g. CLI/tests)
            }
        }

        if ($method === 'unknown' && $authority !== null) {
            $method = mb_substr($authority, 0, 64);
        }

        if (
            $this->trackMfa
            && $this->mfaSuffix !== ''
            && $method !== 'unknown'
            && ($state['saml:AuthnContextClassRef'] ?? null) === self::REFEDS_MFA_CONTEXT
            && !in_array($method, $this->mfaNativeMethods, true)
            && !str_ends_with($method, $this->mfaSuffix)
        ) {
            $method = mb_substr($method . $this->mfaSuffix, 0, 64);
        }

        return $method;
    }


    /**
     * @param array<string, mixed> $state
     */
    private function resolveUserHash(array $state): ?string
    {
        if (
            !isset($state['Attributes'])
            || !is_array($state['Attributes'])
            || !isset($state['Attributes'][$this->userAttribute])
            || !is_array($state['Attributes'][$this->userAttribute])
        ) {
            return null;
        }

        $uid = $state['Attributes'][$this->userAttribute][0] ?? null;
        if (!is_string($uid) || trim($uid) === '') {
            return null;
        }

        $salt = $this->hashSalt;
        if ($salt === null) {
            $salt = Configuration::getInstance()->getOptionalString('secretsalt', 'ucostats');
        }

        return substr(hash_hmac('sha256', strtolower(trim($uid)), $salt), 0, 32);
    }
}
