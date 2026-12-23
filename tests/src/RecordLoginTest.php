<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucostats;

use PHPUnit\Framework\TestCase;
use SimpleSAML\Configuration;
use SimpleSAML\Module\ucostats\Auth\Process\RecordLogin;

final class RecordLoginTest extends TestCase
{
    protected function setUp(): void
    {
        $_SERVER['REQUEST_URI'] = '/simplesaml/';
        Configuration::setPreLoadedConfig(
            Configuration::loadFromArray([
                'baseurlpath' => 'https://localhost/simplesaml/',
                'secretsalt' => 'test-salt',
            ]),
            'config.php',
        );
    }


    protected function tearDown(): void
    {
        Configuration::clearInternalState();
    }


    public function testResolvesStandardRequesterIdAndSourceAuth(): void
    {
        $filter = new class (['protocol' => 'saml2', 'hash_salt' => 'test-salt'], null) extends RecordLogin {
            /**
             * @param array<string, mixed> $state
             */
            public function exposeAuthMethod(array $state): string
            {
                return $this->resolveAuthMethod($state);
            }
        };

        $auth = $filter->exposeAuthMethod([
            'Source' => ['auth' => 'ldap'],
            'Destination' => ['entityid' => 'https://hub.example.org/'],
            'saml:RequesterID' => ['https://sp.example.org/shibboleth', 'https://proxy.example.org/'],
        ]);

        self::assertSame('ldap', $auth);
    }


    public function testFallsBackToAuthorityWhenSourceAuthMissing(): void
    {
        $filter = new class (['protocol' => 'oidc', 'hash_salt' => 'test-salt'], null) extends RecordLogin {
            /**
             * @param array<string, mixed> $state
             */
            public function exposeAuthMethod(array $state): string
            {
                return $this->resolveAuthMethod($state);
            }
        };

        self::assertSame('default-sp', $filter->exposeAuthMethod(['Authority' => 'default-sp']));
        self::assertSame('unknown', $filter->exposeAuthMethod([]));
    }


    public function testAppendsMfaSuffixWhenRefedsMfaPresent(): void
    {
        $filter = new class (['protocol' => 'saml2', 'hash_salt' => 'test-salt'], null) extends RecordLogin {
            /**
             * @param array<string, mixed> $state
             */
            public function exposeAuthMethod(array $state): string
            {
                return $this->resolveAuthMethod($state);
            }
        };

        self::assertSame('ucologin+mfa', $filter->exposeAuthMethod([
            'Source' => ['auth' => 'ucologin'],
            'saml:AuthnContextClassRef' => RecordLogin::REFEDS_MFA_CONTEXT,
        ]));
        self::assertSame('passkey', $filter->exposeAuthMethod([
            'Source' => ['auth' => 'passkey'],
            'saml:AuthnContextClassRef' => RecordLogin::REFEDS_MFA_CONTEXT,
        ]));
        self::assertSame('ucologin', $filter->exposeAuthMethod([
            'Source' => ['auth' => 'ucologin'],
        ]));

        $disabled = new class (
            ['protocol' => 'saml2', 'hash_salt' => 'test-salt', 'track_mfa' => false],
            null,
        ) extends RecordLogin {
            /**
             * @param array<string, mixed> $state
             */
            public function exposeAuthMethod(array $state): string
            {
                return $this->resolveAuthMethod($state);
            }
        };
        self::assertSame('ucologin', $disabled->exposeAuthMethod([
            'Source' => ['auth' => 'ucologin'],
            'saml:AuthnContextClassRef' => RecordLogin::REFEDS_MFA_CONTEXT,
        ]));
    }
}
