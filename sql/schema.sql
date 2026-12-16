-- Schema for MariaDB 10.3+ / MySQL 8+ (also auto-created when auto_migrate => true)

CREATE TABLE IF NOT EXISTS ssp_stats_daily (
    day DATE NOT NULL,
    protocol VARCHAR(16) NOT NULL,
    sp VARCHAR(255) NOT NULL,
    sp_name VARCHAR(255) NULL,
    auth_method VARCHAR(64) NOT NULL,
    logins BIGINT UNSIGNED NOT NULL DEFAULT 0,
    PRIMARY KEY (day, protocol, sp, auth_method),
    KEY idx_ssp_stats_daily_sp (sp),
    KEY idx_ssp_stats_daily_auth (auth_method, day)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 ROW_FORMAT=DYNAMIC;

CREATE TABLE IF NOT EXISTS ssp_stats_daily_users (
    day DATE NOT NULL,
    protocol VARCHAR(16) NOT NULL,
    sp VARCHAR(255) NOT NULL,
    auth_method VARCHAR(64) NOT NULL,
    user_hash CHAR(32) NOT NULL,
    PRIMARY KEY (day, protocol, sp, auth_method, user_hash),
    KEY idx_ssp_stats_users_auth (auth_method, day)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 ROW_FORMAT=DYNAMIC;

CREATE TABLE IF NOT EXISTS ssp_stats_failures (
    day DATE NOT NULL,
    auth_method VARCHAR(64) NOT NULL,
    reason VARCHAR(64) NOT NULL,
    failures BIGINT UNSIGNED NOT NULL DEFAULT 0,
    PRIMARY KEY (day, auth_method, reason),
    KEY idx_ssp_stats_failures_auth (auth_method, day)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 ROW_FORMAT=DYNAMIC;
