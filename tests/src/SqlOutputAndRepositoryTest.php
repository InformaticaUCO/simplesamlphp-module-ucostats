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
        $old = $now - (400 * 86400);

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

        // Historical login (>365 days ago) to verify date filtering and retention purge
        $output->emit([
            'op' => RecordLogin::EVENT_LOGIN,
            'time' => $old,
            'protocol' => 'saml2',
            'sp' => 'https://app.example.org/shibboleth',
            'sp_name' => 'Example App',
            'auth' => 'ldap',
            'user_hash' => str_repeat('c', 32),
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

        // Drill-down by SP + custom date range
        $today = gmdate('Y-m-d', $now);
        $drilldown = $repo->fetchDashboard(30, null, null, 25, 1, $today, $today, '_client123');
        self::assertSame(1, $drilldown['summary']['total_logins']);
        self::assertSame('Portal OIDC', $drilldown['selected_sp_name']);
        self::assertCount(1, $drilldown['top_services']);

        // Search and sort by unique users
        $searched = $repo->fetchDashboard(30, null, null, 25, 1, null, null, null, 'Portal', 'users');
        self::assertCount(1, $searched['top_services']);
        self::assertSame('_client123', $searched['top_services'][0]['sp']);

        // Health check reports ok + tables_ready
        $health = $repo->checkHealth();
        self::assertTrue($health['ok']);
        self::assertTrue($health['tables_ready']);

        // Retention purge deletes old user row while preserving daily aggregate
        $purged = $repo->purgeOldUsers(365);
        self::assertSame(1, $purged);
        $allTime = $repo->fetchDashboard(0);
        self::assertSame(4, $allTime['summary']['total_logins']);
        self::assertSame(2, $allTime['summary']['unique_users']);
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
