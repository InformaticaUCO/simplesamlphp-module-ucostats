<?php

declare(strict_types=1);

use SimpleSAML\Configuration;
use SimpleSAML\Module\ucostats\Repository\StatsRepository;

/**
 * Reports ucostats SQL output and database status on Admin -> Configuration.
 *
 * @param array{info: string[], errors: string[]} &$hookinfo
 */
function ucostats_hook_sanitycheck(array &$hookinfo): void
{
    $config = Configuration::getInstance();
    $sqlConfigured = false;
    foreach ($config->getOptionalArray('statistics.out', []) as $out) {
        if (is_array($out) && ($out['class'] ?? null) === 'ucostats:Sql') {
            $sqlConfigured = true;
            break;
        }
    }

    if (!$sqlConfigured) {
        $hookinfo['info'][] = '[ucostats] SQL statistics output (ucostats:Sql) is not configured in statistics.out';
        return;
    }

    $health = StatsRepository::fromConfig($config)->checkHealth();
    if (!$health['ok']) {
        $hookinfo['errors'][] = sprintf(
            '[ucostats] Statistics database connection failed: %s',
            $health['error'] ?? 'unknown error',
        );
        return;
    }

    if ($health['tables_ready']) {
        $hookinfo['info'][] = '[ucostats] SQL statistics output is active and tables are initialized';
    } else {
        $hookinfo['info'][] = '[ucostats] SQL statistics output is active (tables will be created on first event)';
    }
}
