<?php

declare(strict_types=1);

use SimpleSAML\Configuration;
use SimpleSAML\Logger;
use SimpleSAML\Module\ucostats\Repository\StatsRepository;

/**
 * Purges aged rows from ssp_stats_daily_users according to unique_users_retention_days
 * configured in statistics.out (default: 365 days, cron tag: 'daily').
 *
 * @param array<string, mixed> &$croninfo
 */
function ucostats_hook_cron(array &$croninfo): void
{
    $config = Configuration::getInstance();
    $cronTag = 'daily';
    $retentionDays = 365;

    foreach ($config->getOptionalArray('statistics.out', []) as $out) {
        if (!is_array($out) || ($out['class'] ?? null) !== 'ucostats:Sql') {
            continue;
        }
        if (isset($out['cron_tag']) && is_string($out['cron_tag']) && $out['cron_tag'] !== '') {
            $cronTag = $out['cron_tag'];
        }
        if (isset($out['unique_users_retention_days']) && is_numeric($out['unique_users_retention_days'])) {
            $retentionDays = (int) $out['unique_users_retention_days'];
        }
        break;
    }

    if (($croninfo['tag'] ?? null) !== $cronTag || $retentionDays <= 0) {
        return;
    }

    try {
        $deleted = StatsRepository::fromConfig($config)->purgeOldUsers($retentionDays);
        if (!isset($croninfo['summary']) || !is_array($croninfo['summary'])) {
            $croninfo['summary'] = [];
        }
        $croninfo['summary'][] = sprintf(
            'ucostats: purged %d unique-user rows older than %d days.',
            $deleted,
            $retentionDays,
        );
    } catch (Throwable $e) {
        Logger::error('ucostats: cron retention purge failed: ' . $e->getMessage());
    }
}
