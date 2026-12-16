<?php

declare(strict_types=1);

namespace SimpleSAML\Module\ucostats\Stats\Output;

use SimpleSAML\Configuration;
use SimpleSAML\Database;
use SimpleSAML\Logger;
use SimpleSAML\Module\ucostats\Auth\Process\RecordLogin;
use SimpleSAML\Stats\Output;
use Throwable;

/**
 * SimpleSAMLphp Stats\Output that aggregates login and auth failure events
 * into daily SQL tables (MariaDB/MySQL and SQLite).
 */
class Sql extends Output
{
    private string $tablePrefix;

    private bool $autoMigrate;

    private bool $trackUniqueUsers;

    /** @var array<string, mixed>|null */
    private ?array $databaseConfig;

    private ?Database $db = null;

    private bool $schemaEnsured = false;


    public function __construct(Configuration $config, ?Database $database = null)
    {
        parent::__construct($config);

        $prefix = $config->getOptionalString('table_prefix', 'ssp_stats_');
        if (!preg_match('/^[A-Za-z0-9_]+$/', $prefix)) {
            $prefix = 'ssp_stats_';
        }
        $this->tablePrefix = $prefix;
        $this->autoMigrate = $config->getOptionalBoolean('auto_migrate', true);
        $this->trackUniqueUsers = $config->getOptionalBoolean('track_unique_users', true);
        $this->databaseConfig = $config->getOptionalArray('database', null);
        $this->db = $database;
    }


    /**
     * @param array<string, mixed> $data
     */
    public function emit(array $data): void
    {
        $op = $data['op'] ?? null;
        if ($op !== RecordLogin::EVENT_LOGIN && $op !== RecordLogin::EVENT_FAILURE) {
            return;
        }

        try {
            $db = $this->getDatabase();
            if ($this->autoMigrate && !$this->schemaEnsured) {
                $this->ensureSchema($db);
                $this->schemaEnsured = true;
            }

            $timestamp = isset($data['time']) && is_numeric($data['time']) ? (int) $data['time'] : time();
            $day = gmdate('Y-m-d', $timestamp);

            if ($op === RecordLogin::EVENT_LOGIN) {
                $this->recordLogin($db, $day, $data);
            } else {
                $this->recordFailure($db, $day, $data);
            }
        } catch (Throwable $e) {
            Logger::error('ucostats:Sql failed to persist stats event: ' . $e->getMessage());
        }
    }


    private function getDatabase(): Database
    {
        if ($this->db !== null) {
            return $this->db;
        }

        $altConfig = $this->databaseConfig !== null
            ? Configuration::loadFromArray($this->databaseConfig, 'ucostats:Sql database')
            : null;

        $this->db = Database::getInstance($altConfig);
        return $this->db;
    }


    /**
     * @param array<string, mixed> $data
     */
    private function recordLogin(Database $db, string $day, array $data): void
    {
        $protocol = mb_substr(is_string($data['protocol'] ?? null) ? $data['protocol'] : 'unknown', 0, 16);
        $sp = mb_substr(is_string($data['sp'] ?? null) ? $data['sp'] : '', 0, 255);
        if ($sp === '') {
            return;
        }

        $spName = isset($data['sp_name']) && is_string($data['sp_name']) && $data['sp_name'] !== ''
            ? mb_substr($data['sp_name'], 0, 255)
            : null;
        $authMethod = mb_substr(is_string($data['auth'] ?? null) ? $data['auth'] : 'unknown', 0, 64);

        $dailyTable = $db->applyPrefix($this->tablePrefix . 'daily');
        $isSqlite = $db->getDriver() === 'sqlite';

        if ($isSqlite) {
            $db->write(
                "INSERT INTO {$dailyTable} (day, protocol, sp, sp_name, auth_method, logins)
                 VALUES (:day, :protocol, :sp, :sp_name, :auth_method, 1)
                 ON CONFLICT(day, protocol, sp, auth_method) DO UPDATE SET
                   logins = logins + 1,
                   sp_name = COALESCE(excluded.sp_name, {$dailyTable}.sp_name)",
                [
                    'day' => $day,
                    'protocol' => $protocol,
                    'sp' => $sp,
                    'sp_name' => $spName,
                    'auth_method' => $authMethod,
                ],
            );
        } else {
            $db->write(
                "INSERT INTO {$dailyTable} (day, protocol, sp, sp_name, auth_method, logins)
                 VALUES (:day, :protocol, :sp, :sp_name, :auth_method, 1)
                 ON DUPLICATE KEY UPDATE
                   logins = logins + 1,
                   sp_name = COALESCE(VALUES(sp_name), sp_name)",
                [
                    'day' => $day,
                    'protocol' => $protocol,
                    'sp' => $sp,
                    'sp_name' => $spName,
                    'auth_method' => $authMethod,
                ],
            );
        }

        $userHash = $data['user_hash'] ?? null;
        if ($this->trackUniqueUsers && is_string($userHash) && $userHash !== '') {
            $usersTable = $db->applyPrefix($this->tablePrefix . 'daily_users');
            $insertVerb = $isSqlite ? 'INSERT OR IGNORE' : 'INSERT IGNORE';
            $db->write(
                "{$insertVerb} INTO {$usersTable} (day, protocol, sp, auth_method, user_hash)
                 VALUES (:day, :protocol, :sp, :auth_method, :user_hash)",
                [
                    'day' => $day,
                    'protocol' => $protocol,
                    'sp' => $sp,
                    'auth_method' => $authMethod,
                    'user_hash' => mb_substr($userHash, 0, 64),
                ],
            );
        }
    }


    /**
     * @param array<string, mixed> $data
     */
    private function recordFailure(Database $db, string $day, array $data): void
    {
        $authMethod = mb_substr(is_string($data['auth'] ?? null) ? $data['auth'] : 'unknown', 0, 64);
        $reason = mb_substr(is_string($data['reason'] ?? null) ? $data['reason'] : 'unknown', 0, 64);
        $failuresTable = $db->applyPrefix($this->tablePrefix . 'failures');

        if ($db->getDriver() === 'sqlite') {
            $db->write(
                "INSERT INTO {$failuresTable} (day, auth_method, reason, failures)
                 VALUES (:day, :auth_method, :reason, 1)
                 ON CONFLICT(day, auth_method, reason) DO UPDATE SET failures = failures + 1",
                [
                    'day' => $day,
                    'auth_method' => $authMethod,
                    'reason' => $reason,
                ],
            );
        } else {
            $db->write(
                "INSERT INTO {$failuresTable} (day, auth_method, reason, failures)
                 VALUES (:day, :auth_method, :reason, 1)
                 ON DUPLICATE KEY UPDATE failures = failures + 1",
                [
                    'day' => $day,
                    'auth_method' => $authMethod,
                    'reason' => $reason,
                ],
            );
        }
    }


    private function ensureSchema(Database $db): void
    {
        $dailyTable = $db->applyPrefix($this->tablePrefix . 'daily');
        $usersTable = $db->applyPrefix($this->tablePrefix . 'daily_users');
        $failuresTable = $db->applyPrefix($this->tablePrefix . 'failures');

        $isSqlite = $db->getDriver() === 'sqlite';
        $suffix = $isSqlite
            ? ''
            : ' ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 ROW_FORMAT=DYNAMIC';
        $dailyKeys = $isSqlite
            ? ''
            : ",\n                KEY idx_{$this->tablePrefix}daily_sp (sp),"
                . "\n                KEY idx_{$this->tablePrefix}daily_auth (auth_method, day)";
        $usersKeys = $isSqlite
            ? ''
            : ",\n                KEY idx_{$this->tablePrefix}users_auth (auth_method, day)";
        $failuresKeys = $isSqlite
            ? ''
            : ",\n                KEY idx_{$this->tablePrefix}failures_auth (auth_method, day)";

        $db->write(
            "CREATE TABLE IF NOT EXISTS {$dailyTable} (
                day DATE NOT NULL,
                protocol VARCHAR(16) NOT NULL,
                sp VARCHAR(255) NOT NULL,
                sp_name VARCHAR(255) NULL,
                auth_method VARCHAR(64) NOT NULL,
                logins BIGINT UNSIGNED NOT NULL DEFAULT 0,
                PRIMARY KEY (day, protocol, sp, auth_method){$dailyKeys}
            ){$suffix}",
        );

        if ($this->trackUniqueUsers) {
            $db->write(
                "CREATE TABLE IF NOT EXISTS {$usersTable} (
                    day DATE NOT NULL,
                    protocol VARCHAR(16) NOT NULL,
                    sp VARCHAR(255) NOT NULL,
                    auth_method VARCHAR(64) NOT NULL,
                    user_hash CHAR(32) NOT NULL,
                    PRIMARY KEY (day, protocol, sp, auth_method, user_hash){$usersKeys}
                ){$suffix}",
            );
        }

        $db->write(
            "CREATE TABLE IF NOT EXISTS {$failuresTable} (
                day DATE NOT NULL,
                auth_method VARCHAR(64) NOT NULL,
                reason VARCHAR(64) NOT NULL,
                failures BIGINT UNSIGNED NOT NULL DEFAULT 0,
                PRIMARY KEY (day, auth_method, reason){$failuresKeys}
            ){$suffix}",
        );
    }
}
