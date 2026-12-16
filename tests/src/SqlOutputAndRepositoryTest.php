<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucostats;

use PHPUnit\Framework\TestCase;
use SimpleSAML\Configuration;
use SimpleSAML\Database;
use SimpleSAML\Module\ucostats\Auth\Process\RecordLogin;
use SimpleSAML\Module\ucostats\Repository\StatsRepository;
use SimpleSAML\Module\ucostats\Stats\Output\Sql;

final class SqlOutputAndRepositoryTest extends TestCase
{
    public function testAggregatesLoginsUniqueUsersAndFailures(): void
    {
        $db = Database::getInstance(Configuration::loadFromArray([
            'database.dsn' => 'sqlite::memory:',
            'database.username' => null,
            'database.password' => null,
            'database.persistent' => false,
        ]));

        $output = new Sql(Configuration::loadFromArray([
            'table_prefix' => 'ssp_stats_',
            'auto_migrate' => true,
            'track_unique_users' => true,
        ]), $db);

        $now = time();

        // Same user twice on SAML2 (ldap)
        $output->emit([
            'op' => RecordLogin::EVENT_LOGIN,
            'time' => $now,
            'protocol' => 'saml2',
            'sp' => 'https://app.example.org/shibboleth',
            'sp_name' => 'Example App',
            'auth' => 'ldap',
            'user_hash' => str_repeat('a', 32),
        ]);
        $output->emit([
            'op' => RecordLogin::EVENT_LOGIN,
            'time' => $now,
            'protocol' => 'saml2',
            'sp' => 'https://app.example.org/shibboleth',
            'sp_name' => 'Example App',
            'auth' => 'ldap',
            'user_hash' => str_repeat('a', 32),
        ]);

        // Different user on OIDC (x509)
        $output->emit([
            'op' => RecordLogin::EVENT_LOGIN,
            'time' => $now,
            'protocol' => 'oidc',
            'sp' => '_client123',
            'sp_name' => 'Portal OIDC',
            'auth' => 'x509',
            'user_hash' => str_repeat('b', 32),
        ]);

        // Auth failures
        $output->emit(['op' => RecordLogin::EVENT_FAILURE, 'time' => $now, 'auth' => 'x509', 'reason' => 'no_cert']);
        $output->emit(['op' => RecordLogin::EVENT_FAILURE, 'time' => $now, 'auth' => 'x509', 'reason' => 'no_cert']);

        $repo = new StatsRepository($db, 'ssp_stats_');
        $dashboard = $repo->fetchDashboard(30);

        self::assertTrue($dashboard['ready']);
        self::assertNull($dashboard['error']);
        self::assertSame(['oidc', 'saml2'], $dashboard['available_protocols']);
        self::assertSame(['ldap', 'x509'], $dashboard['available_auth_methods']);
        self::assertSame(3, $dashboard['summary']['total_logins']);
        self::assertSame(2, $dashboard['summary']['unique_users']);
        self::assertSame(2, $dashboard['summary']['active_services']);
        self::assertSame(2, $dashboard['summary']['auth_methods_count']);
        self::assertSame(2, $dashboard['summary']['total_failures']);

        // Filter by protocol + auth method
        $x509Only = $repo->fetchDashboard(30, 'oidc', 'x509');
        self::assertSame(1, $x509Only['summary']['total_logins']);
        self::assertSame(1, $x509Only['summary']['unique_users']);
        self::assertSame(2, $x509Only['summary']['total_failures']);
        self::assertCount(1, $x509Only['top_services']);
        self::assertSame('Portal OIDC', $x509Only['top_services'][0]['sp_name']);
    }

    public function testRepositoryHandlesMissingTablesGracefully(): void
    {
        $db = Database::getInstance(Configuration::loadFromArray([
            'database.dsn' => 'sqlite::memory:',
            'database.username' => null,
            'database.password' => null,
            'database.persistent' => false,
        ]));

        $repo = new StatsRepository($db, 'ssp_stats_empty_');
        $dashboard = $repo->fetchDashboard(30);

        self::assertFalse($dashboard['ready']);
        self::assertNull($dashboard['error']);
        self::assertSame(0, $dashboard['summary']['total_logins']);
    }
}
