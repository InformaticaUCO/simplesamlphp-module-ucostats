<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucostats\Controller;

use PHPUnit\Framework\TestCase;
use SimpleSAML\Configuration;
use SimpleSAML\Database;
use SimpleSAML\Module\admin\Controller\Menu;
use SimpleSAML\Module\ucostats\Auth\Process\RecordLogin;
use SimpleSAML\Module\ucostats\Controller\StatsController;
use SimpleSAML\Module\ucostats\Repository\StatsRepository;
use SimpleSAML\Module\ucostats\Stats\Output\Sql;
use SimpleSAML\Utils;
use Symfony\Component\HttpFoundation\Request;

final class StatsControllerTest extends TestCase
{
    public function testExportCsvReturnsValidFilteredCsv(): void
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
        $output->emit([
            'op' => RecordLogin::EVENT_LOGIN,
            'time' => $now,
            'protocol' => 'saml2',
            'sp' => 'https://moodle.example.org/',
            'sp_name' => 'Moodle',
            'auth' => 'ldap',
            'user_hash' => str_repeat('a', 32),
        ]);
        $output->emit([
            'op' => RecordLogin::EVENT_LOGIN,
            'time' => $now,
            'protocol' => 'oidc',
            'sp' => '_client_portal',
            'sp_name' => 'Portal',
            'auth' => 'x509',
            'user_hash' => str_repeat('b', 32),
        ]);

        $authUtils = $this->createMock(Utils\Auth::class);
        $authUtils->expects(self::once())->method('requireAdmin');

        $config = Configuration::loadFromArray([
            'baseurlpath' => 'http://localhost/simplesaml/',
            'secretsalt' => 'test-salt',
        ]);

        $controller = new StatsController(
            $config,
            $authUtils,
            new Menu(),
            new StatsRepository($db, 'ssp_stats_'),
        );

        $request = Request::create('/stats/export', 'GET', [
            'days' => '30',
            'q' => 'Moodle',
        ]);
        $response = $controller->exportCsv($request);

        self::assertSame(200, $response->getStatusCode());
        $body = (string) $response->getContent();
        self::assertStringContainsString("protocol,sp,sp_name,logins,unique_users\n", $body);
        self::assertStringContainsString('https://moodle.example.org/', $body);
        self::assertStringNotContainsString('_client_portal', $body);
    }
}
