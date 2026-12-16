<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucostats\Repository;

use PDO;
use SimpleSAML\Configuration;
use SimpleSAML\Database;
use Throwable;

/**
 * Read-only query repository (plus retention cleanup) for ucostats.
 * Completely agnostic of specific auth sources or protocols.
 */
final class StatsRepository
{
    private string $tablePrefix;

    private ?Database $db;


    public function __construct(?Database $database = null, string $tablePrefix = 'ssp_stats_')
    {
        $this->db = $database;
        $this->tablePrefix = preg_match('/^[A-Za-z0-9_]+$/', $tablePrefix) ? $tablePrefix : 'ssp_stats_';
    }


    public static function fromConfig(?Configuration $config = null): self
    {
        $cfg = $config ?? Configuration::getInstance();
        $prefix = 'ssp_stats_';

        foreach ($cfg->getOptionalArray('statistics.out', []) as $out) {
            if (is_array($out) && ($out['class'] ?? null) === 'ucostats:Sql') {
                if (isset($out['table_prefix']) && is_string($out['table_prefix'])) {
                    $prefix = $out['table_prefix'];
                }
                break;
            }
        }

        return new self(null, $prefix);
    }


    /**
     * Checks whether the configured database is reachable (used by hook_sanitycheck).
     *
     * @return array{ok: bool, tables_ready: bool, error: ?string}
     */
    public function checkHealth(): array
    {
        try {
            $db = $this->getDatabase();
            $dailyTable = $db->applyPrefix($this->tablePrefix . 'daily');
            return [
                'ok' => true,
                'tables_ready' => $this->tableExists($db, $dailyTable),
                'error' => null,
            ];
        } catch (Throwable $e) {
            return [
                'ok' => false,
                'tables_ready' => false,
                'error' => $e->getMessage(),
            ];
        }
    }


    /**
     * Deletes rows from the daily_users table older than $retentionDays while preserving
     * aggregated login counts in the daily table.
     */
    public function purgeOldUsers(int $retentionDays): int
    {
        if ($retentionDays <= 0) {
            return 0;
        }

        $db = $this->getDatabase();
        $usersTable = $db->applyPrefix($this->tablePrefix . 'daily_users');
        if (!$this->tableExists($db, $usersTable)) {
            return 0;
        }

        $cutoff = gmdate('Y-m-d', time() - ($retentionDays * 86400));
        $deleted = $db->write(
            "DELETE FROM {$usersTable} WHERE day < :cutoff",
            ['cutoff' => $cutoff],
        );

        return is_int($deleted) ? $deleted : 0;
    }


    /**
     * @return array{
     *     ready: bool,
     *     error: ?string,
     *     available_protocols: array<int, string>,
     *     available_auth_methods: array<int, string>,
     *     selected_sp_name: ?string,
     *     summary: array{
     *         total_logins: int,
     *         unique_users: int,
     *         active_services: int,
     *         auth_methods_count: int,
     *         total_failures: int
     *     },
     *     by_auth: array<int, array{auth_method: string, logins: int, unique_users: int, share: float}>,
     *     top_services: array<int, array{
     *         protocol: string,
     *         sp: string,
     *         sp_name: ?string,
     *         logins: int,
     *         unique_users: int
     *     }>,
     *     services_pagination: array{page: int, per_page: int, total: int, total_pages: int, from: int, to: int},
     *     daily_trend: array<int, array{day: string, total_logins: int, saml2_logins: int, oidc_logins: int}>,
     *     daily_pagination: array{page: int, per_page: int, total: int, total_pages: int, from: int, to: int},
     *     failures: array<int, array{auth_method: string, reason: string, failures: int}>
     * }
     */
    public function fetchDashboard(
        int $days,
        ?string $protocol = null,
        ?string $authMethod = null,
        int $perPage = 25,
        int $page = 1,
        ?string $from = null,
        ?string $to = null,
        ?string $sp = null,
        ?string $search = null,
        string $sort = 'logins',
    ): array {
        $emptyPagination = [
            'page' => 1,
            'per_page' => max(1, $perPage),
            'total' => 0,
            'total_pages' => 1,
            'from' => 0,
            'to' => 0,
        ];

        $empty = [
            'ready' => false,
            'error' => null,
            'available_protocols' => [],
            'available_auth_methods' => [],
            'selected_sp_name' => null,
            'summary' => [
                'total_logins' => 0,
                'unique_users' => 0,
                'active_services' => 0,
                'auth_methods_count' => 0,
                'total_failures' => 0,
            ],
            'by_auth' => [],
            'top_services' => [],
            'services_pagination' => $emptyPagination,
            'daily_trend' => [],
            'daily_pagination' => $emptyPagination,
            'failures' => [],
        ];

        try {
            $db = $this->getDatabase();
        } catch (Throwable $e) {
            $empty['error'] = $e->getMessage();
            return $empty;
        }

        $dailyTable = $db->applyPrefix($this->tablePrefix . 'daily');
        $usersTable = $db->applyPrefix($this->tablePrefix . 'daily_users');
        $failuresTable = $db->applyPrefix($this->tablePrefix . 'failures');

        if (!$this->tableExists($db, $dailyTable)) {
            return $empty;
        }

        $since = $from;
        if ($since === null && $to === null && $days > 0) {
            $since = gmdate('Y-m-d', time() - (($days - 1) * 86400));
        }

        $hasUsersTable = $this->tableExists($db, $usersTable);
        $hasFailuresTable = $this->tableExists($db, $failuresTable);

        $availableProtocols = $db->read(
            "SELECT DISTINCT protocol FROM {$dailyTable} ORDER BY protocol ASC",
        )->fetchAll(PDO::FETCH_COLUMN);

        $availableAuthMethods = $db->read(
            "SELECT DISTINCT auth_method FROM {$dailyTable} ORDER BY auth_method ASC",
        )->fetchAll(PDO::FETCH_COLUMN);

        [$whereSql, $params] = $this->buildFilters($since, $to, $protocol, $authMethod, $sp);

        // 1. Summary totals
        $serviceExpr = $db->getDriver() === 'sqlite'
            ? "protocol || ':' || sp"
            : "CONCAT(protocol, ':', sp)";
        $sumRow = $db->read(
            "SELECT
                COALESCE(SUM(logins), 0) AS total_logins,
                COUNT(DISTINCT {$serviceExpr}) AS active_services,
                COUNT(DISTINCT auth_method) AS auth_methods_count,
                COUNT(DISTINCT day) AS active_days,
                MAX(sp_name) AS sample_sp_name
             FROM {$dailyTable} {$whereSql}",
            $params,
        )->fetch(PDO::FETCH_ASSOC);
        $sumRow = is_array($sumRow) ? $sumRow : [];

        $totalLogins = (int) ($sumRow['total_logins'] ?? 0);
        $activeServices = (int) ($sumRow['active_services'] ?? 0);
        $authMethodsCount = (int) ($sumRow['auth_methods_count'] ?? 0);
        $activeDays = (int) ($sumRow['active_days'] ?? 0);
        $selectedSpName = (
            $sp !== null
            && $sp !== ''
            && is_string($sumRow['sample_sp_name'] ?? null)
            && $sumRow['sample_sp_name'] !== ''
        )
            ? $sumRow['sample_sp_name']
            : null;

        $uniqueUsers = 0;
        if ($hasUsersTable) {
            $uRow = $db->read(
                "SELECT COUNT(DISTINCT user_hash) AS cnt FROM {$usersTable} {$whereSql}",
                $params,
            )->fetch(PDO::FETCH_ASSOC);
            $uniqueUsers = is_array($uRow) ? (int) ($uRow['cnt'] ?? 0) : 0;
        }

        // 2. Breakdown by auth method
        $authRows = $db->read(
            "SELECT auth_method, SUM(logins) AS logins
             FROM {$dailyTable} {$whereSql}
             GROUP BY auth_method
             ORDER BY logins DESC",
            $params,
        )->fetchAll(PDO::FETCH_ASSOC);

        $usersByAuth = [];
        if ($hasUsersTable) {
            $uaRows = $db->read(
                "SELECT auth_method, COUNT(DISTINCT user_hash) AS cnt
                 FROM {$usersTable} {$whereSql}
                 GROUP BY auth_method",
                $params,
            )->fetchAll(PDO::FETCH_ASSOC);
            foreach ($uaRows as $row) {
                $usersByAuth[(string) $row['auth_method']] = (int) $row['cnt'];
            }
        }

        $byAuth = [];
        foreach ($authRows as $row) {
            $method = (string) $row['auth_method'];
            $logins = (int) $row['logins'];
            $byAuth[] = [
                'auth_method' => $method,
                'logins' => $logins,
                'unique_users' => $usersByAuth[$method] ?? 0,
                'share' => $totalLogins > 0 ? round(($logins / $totalLogins) * 100, 2) : 0.0,
            ];
        }

        // 3. Services (optional search filter + sort by logins or unique_users + pagination)
        $cleanSearch = ($search !== null && trim($search) !== '') ? trim($search) : null;
        [$svcWhereSql, $svcParams] = $this->buildFilters($since, $to, $protocol, $authMethod, $sp, $cleanSearch, 'd.');

        $matchingServices = $activeServices;
        if ($cleanSearch !== null) {
            $svcCountExpr = $db->getDriver() === 'sqlite'
                ? "d.protocol || ':' || d.sp"
                : "CONCAT(d.protocol, ':', d.sp)";
            $cntRow = $db->read(
                "SELECT COUNT(DISTINCT {$svcCountExpr}) AS cnt FROM {$dailyTable} d {$svcWhereSql}",
                $svcParams,
            )->fetch(PDO::FETCH_ASSOC);
            $matchingServices = is_array($cntRow) ? (int) ($cntRow['cnt'] ?? 0) : 0;
        }

        $servicesPagination = $this->buildPagination($matchingServices, $perPage, $page);
        $servicesOffset = ($servicesPagination['page'] - 1) * $servicesPagination['per_page'];
        $servicesLimitSql = $perPage > 0
            ? sprintf('LIMIT %d OFFSET %d', $servicesPagination['per_page'], $servicesOffset)
            : '';

        $orderBySql = ($sort === 'users' && $hasUsersTable)
            ? 'unique_users DESC, logins DESC'
            : 'logins DESC, unique_users DESC';

        if ($hasUsersTable) {
            [$uWhereSql, $uParams] = $this->buildFilters($since, $to, $protocol, $authMethod, $sp, null, '', 'u_');
            $joinParams = array_merge($svcParams, $uParams);
            $serviceRows = $db->read(
                "SELECT
                    d.protocol,
                    d.sp,
                    MAX(d.sp_name) AS sp_name,
                    SUM(d.logins) AS logins,
                    COALESCE(u.unique_users, 0) AS unique_users
                 FROM {$dailyTable} d
                 LEFT JOIN (
                     SELECT protocol, sp, COUNT(DISTINCT user_hash) AS unique_users
                     FROM {$usersTable} {$uWhereSql}
                     GROUP BY protocol, sp
                 ) u ON u.protocol = d.protocol AND u.sp = d.sp
                 {$svcWhereSql}
                 GROUP BY d.protocol, d.sp, u.unique_users
                 ORDER BY {$orderBySql}
                 {$servicesLimitSql}",
                $joinParams,
            )->fetchAll(PDO::FETCH_ASSOC);
        } else {
            $serviceRows = $db->read(
                "SELECT
                    d.protocol,
                    d.sp,
                    MAX(d.sp_name) AS sp_name,
                    SUM(d.logins) AS logins,
                    0 AS unique_users
                 FROM {$dailyTable} d
                 {$svcWhereSql}
                 GROUP BY d.protocol, d.sp
                 ORDER BY logins DESC
                 {$servicesLimitSql}",
                $svcParams,
            )->fetchAll(PDO::FETCH_ASSOC);
        }

        $topServices = [];
        foreach ($serviceRows as $row) {
            $topServices[] = [
                'protocol' => (string) $row['protocol'],
                'sp' => (string) $row['sp'],
                'sp_name' => isset($row['sp_name']) && is_string($row['sp_name']) && $row['sp_name'] !== ''
                    ? $row['sp_name']
                    : null,
                'logins' => (int) $row['logins'],
                'unique_users' => (int) ($row['unique_users'] ?? 0),
            ];
        }

        // 4. Daily trend (paginated when perPage > 0)
        $dailyPagination = $this->buildPagination($activeDays, $perPage, $page);
        $dailyOffset = ($dailyPagination['page'] - 1) * $dailyPagination['per_page'];
        $dailyLimitSql = $perPage > 0
            ? sprintf('LIMIT %d OFFSET %d', $dailyPagination['per_page'], $dailyOffset)
            : '';

        $trendRows = $db->read(
            "SELECT
                day,
                SUM(logins) AS total_logins,
                SUM(CASE WHEN protocol = 'saml2' THEN logins ELSE 0 END) AS saml2_logins,
                SUM(CASE WHEN protocol = 'oidc' THEN logins ELSE 0 END) AS oidc_logins
             FROM {$dailyTable} {$whereSql}
             GROUP BY day
             ORDER BY day DESC
             {$dailyLimitSql}",
            $params,
        )->fetchAll(PDO::FETCH_ASSOC);

        $dailyTrend = [];
        foreach ($trendRows as $row) {
            $dailyTrend[] = [
                'day' => (string) $row['day'],
                'total_logins' => (int) $row['total_logins'],
                'saml2_logins' => (int) $row['saml2_logins'],
                'oidc_logins' => (int) $row['oidc_logins'],
            ];
        }

        // 5. Auth failures
        $failures = [];
        $totalFailures = 0;
        if ($hasFailuresTable) {
            [$failWhere, $failParams] = $this->buildFilters($since, $to, null, $authMethod, null);
            $failRows = $db->read(
                "SELECT auth_method, reason, SUM(failures) AS failures
                 FROM {$failuresTable} {$failWhere}
                 GROUP BY auth_method, reason
                 ORDER BY failures DESC",
                $failParams,
            )->fetchAll(PDO::FETCH_ASSOC);
            foreach ($failRows as $row) {
                $count = (int) $row['failures'];
                $totalFailures += $count;
                $failures[] = [
                    'auth_method' => (string) $row['auth_method'],
                    'reason' => (string) $row['reason'],
                    'failures' => $count,
                ];
            }
        }

        return [
            'ready' => true,
            'error' => null,
            'available_protocols' => array_map('strval', $availableProtocols),
            'available_auth_methods' => array_map('strval', $availableAuthMethods),
            'selected_sp_name' => $selectedSpName,
            'summary' => [
                'total_logins' => $totalLogins,
                'unique_users' => $uniqueUsers,
                'active_services' => $activeServices,
                'auth_methods_count' => $authMethodsCount,
                'total_failures' => $totalFailures,
            ],
            'by_auth' => $byAuth,
            'top_services' => $topServices,
            'services_pagination' => $servicesPagination,
            'daily_trend' => $dailyTrend,
            'daily_pagination' => $dailyPagination,
            'failures' => $failures,
        ];
    }


    /**
     * @return array{page: int, per_page: int, total: int, total_pages: int, from: int, to: int}
     */
    private function buildPagination(int $total, int $perPage, int $requestedPage): array
    {
        if ($perPage <= 0) {
            return [
                'page' => 1,
                'per_page' => max(1, $total),
                'total' => $total,
                'total_pages' => 1,
                'from' => $total > 0 ? 1 : 0,
                'to' => $total,
            ];
        }

        $safePerPage = max(1, min(1000, $perPage));
        $totalPages = max(1, (int) ceil($total / $safePerPage));
        $safePage = max(1, min($totalPages, $requestedPage));
        $from = $total > 0 ? (($safePage - 1) * $safePerPage) + 1 : 0;
        $to = $total > 0 ? min($total, $safePage * $safePerPage) : 0;

        return [
            'page' => $safePage,
            'per_page' => $safePerPage,
            'total' => $total,
            'total_pages' => $totalPages,
            'from' => $from,
            'to' => $to,
        ];
    }


    private function getDatabase(): Database
    {
        if ($this->db !== null) {
            return $this->db;
        }

        $this->db = Database::getInstance();
        return $this->db;
    }


    private function tableExists(Database $db, string $table): bool
    {
        try {
            $db->read("SELECT 1 FROM {$table} LIMIT 1");
            return true;
        } catch (Throwable) {
            return false;
        }
    }


    /**
     * @return array{0: string, 1: array<string, string>}
     */
    private function buildFilters(
        ?string $since,
        ?string $until,
        ?string $protocol,
        ?string $authMethod,
        ?string $sp,
        ?string $search = null,
        string $colPrefix = '',
        string $paramPrefix = '',
    ): array {
        $clauses = [];
        $params = [];

        if ($since !== null && $since !== '') {
            $key = $paramPrefix . 'since';
            $clauses[] = "{$colPrefix}day >= :{$key}";
            $params[$key] = $since;
        }

        if ($until !== null && $until !== '') {
            $key = $paramPrefix . 'until';
            $clauses[] = "{$colPrefix}day <= :{$key}";
            $params[$key] = $until;
        }

        if ($protocol !== null && $protocol !== '') {
            $key = $paramPrefix . 'protocol';
            $clauses[] = "{$colPrefix}protocol = :{$key}";
            $params[$key] = $protocol;
        }

        if ($authMethod !== null && $authMethod !== '') {
            $key = $paramPrefix . 'auth_method';
            $clauses[] = "{$colPrefix}auth_method = :{$key}";
            $params[$key] = $authMethod;
        }

        if ($sp !== null && $sp !== '') {
            $key = $paramPrefix . 'sp';
            $clauses[] = "{$colPrefix}sp = :{$key}";
            $params[$key] = $sp;
        }

        if ($search !== null && $search !== '') {
            $spKey = $paramPrefix . 'search_sp';
            $nameKey = $paramPrefix . 'search_name';
            $like = '%' . $search . '%';
            $clauses[] = "({$colPrefix}sp LIKE :{$spKey} OR {$colPrefix}sp_name LIKE :{$nameKey})";
            $params[$spKey] = $like;
            $params[$nameKey] = $like;
        }

        $sql = $clauses !== [] ? 'WHERE ' . implode(' AND ', $clauses) : '';
        return [$sql, $params];
    }
}
