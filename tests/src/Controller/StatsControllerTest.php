<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucostats\Controller;

use Locale;
use PHPUnit\Framework\TestCase;
use SimpleSAML\Configuration;
use SimpleSAML\Database;
use SimpleSAML\Module\admin\Controller\Menu;
use SimpleSAML\Module\ucostats\Auth\Process\RecordLogin;
use SimpleSAML\Module\ucostats\Controller\StatsController;
use SimpleSAML\Module\ucostats\Repository\StatsRepository;
use SimpleSAML\Module\ucostats\Stats\Output\Sql;
use SimpleSAML\Utils;
use SimpleSAML\XHTML\Template;
use Symfony\Component\HttpFoundation\Request;

final class StatsControllerTest extends TestCase
{
    private string $defaultLocale;


    protected function setUp(): void
    {
        $this->defaultLocale = Locale::getDefault();
        Locale::setDefault('en');
    }


    protected function tearDown(): void
    {
        Locale::setDefault($this->defaultLocale);
        Configuration::clearInternalState();
    }


    public function testExportCsvReturnsValidFilteredCsv(): void
    {
        $config = Configuration::loadFromArray([
            'baseurlpath' => 'https://localhost/simplesaml/',
            'secretsalt' => 'test-salt',
        ]);
        Configuration::setPreLoadedConfig($config, 'config.php');

        $db = Database::getInstance(Configuration::loadFromArray([
            'database.dsn' => 'sqlite::memory:',
            'database.username' => null,
            'database.password' => null,
            'database.persistent' => false,
        ]));

        $prefix = 'ssp_stats_ctrl_';
        $output = new Sql(Configuration::loadFromArray([
            'table_prefix' => $prefix,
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

        $controller = new StatsController(
            $config,
            $authUtils,
            new Menu(),
            new StatsRepository($db, $prefix),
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


    public function testIndexRendersTranslatedAdminMenu(): void
    {
        $config = Configuration::loadFromArray([
            'baseurlpath' => 'https://localhost/simplesaml/',
            'secretsalt' => 'test-salt',
            'module.enable' => ['admin' => true, 'ucostats' => true],
            'language.default' => 'es',
            'language.available' => ['en', 'es'],
        ]);
        Configuration::setPreLoadedConfig($config, 'config.php');

        $db = Database::getInstance(Configuration::loadFromArray([
            'database.dsn' => 'sqlite::memory:',
            'database.username' => null,
            'database.password' => null,
            'database.persistent' => false,
        ]));

        $authUtils = $this->createMock(Utils\Auth::class);
        $authUtils->expects(self::once())->method('requireAdmin');
        $authUtils->method('getAdminLogoutURL')->willReturn('https://localhost/simplesaml/module.php/admin/logout');

        $controller = new StatsController(
            $config,
            $authUtils,
            new Menu(),
            new StatsRepository($db, 'ssp_stats_ctrl_es_'),
        );

        $response = $controller->index(Request::create('/stats', 'GET'));

        self::assertInstanceOf(Template::class, $response);
        $html = $response->getContents();
        self::assertStringContainsString('class="pure-g frontpage-menu"', $html);
        self::assertStringContainsString('>Configuración</a>', $html);
        self::assertStringContainsString('>Federación</a>', $html);
    }
}
