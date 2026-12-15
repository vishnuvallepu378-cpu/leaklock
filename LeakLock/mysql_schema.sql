-- LeakLock Central Master Database Schema (MySQL 8.0+)
CREATE DATABASE IF NOT EXISTS leaklock_master
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE leaklock_master;

CREATE TABLE IF NOT EXISTS roles (
  id INT AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(40) NOT NULL UNIQUE,
  description VARCHAR(255) NOT NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS branches (
  id INT AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(100) NOT NULL,
  branch_code VARCHAR(40) NOT NULL UNIQUE,
  db_name VARCHAR(80) NOT NULL UNIQUE,
  db_user VARCHAR(80) NOT NULL,
  db_credentials_enc TEXT NULL,
  is_active TINYINT(1) NOT NULL DEFAULT 1,
  status VARCHAR(20) NOT NULL DEFAULT 'Active',
  suspended_until DATETIME NULL,
  status_reason TEXT NULL,
  db_access_enabled TINYINT(1) NOT NULL DEFAULT 1,
  api_credentials_revoked TINYINT(1) NOT NULL DEFAULT 0,
  api_key_version INT NOT NULL DEFAULT 1,
  leakage_threshold DOUBLE NOT NULL DEFAULT 75.0,
  deleted_at DATETIME NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS users (
  id INT AUTO_INCREMENT PRIMARY KEY,
  full_name VARCHAR(120) NOT NULL,
  email VARCHAR(160) NOT NULL UNIQUE,
  password_hash VARCHAR(255) NULL,
  role_id INT NOT NULL,
  branch_id INT NOT NULL,
  auth_provider VARCHAR(30) NOT NULL DEFAULT 'local',
  google_sub VARCHAR(120) NULL UNIQUE,
  is_active TINYINT(1) NOT NULL DEFAULT 1,
  account_status VARCHAR(20) NOT NULL DEFAULT 'Active',
  blocked_by_super_admin TINYINT(1) NOT NULL DEFAULT 0,
  suspended_until DATETIME NULL,
  status_reason TEXT NULL,
  deleted_at DATETIME NULL,
  deleted_by INT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_users_role FOREIGN KEY (role_id) REFERENCES roles(id),
  CONSTRAINT fk_users_branch FOREIGN KEY (branch_id) REFERENCES branches(id)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS user_sessions (
  id INT AUTO_INCREMENT PRIMARY KEY,
  user_id INT NOT NULL,
  jti VARCHAR(64) NOT NULL UNIQUE,
  refresh_token_hash VARCHAR(128) NOT NULL UNIQUE,
  ip_address VARCHAR(64) NOT NULL DEFAULT 'unknown',
  user_agent VARCHAR(255) NOT NULL DEFAULT 'unknown',
  expires_at DATETIME NOT NULL,
  refresh_expires_at DATETIME NOT NULL,
  revoked_at DATETIME NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_session_user FOREIGN KEY (user_id) REFERENCES users(id)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS branch_backups (
  id INT AUTO_INCREMENT PRIMARY KEY,
  branch_id INT NOT NULL,
  branch_code VARCHAR(40) NOT NULL,
  db_name VARCHAR(80) NOT NULL,
  backup_path VARCHAR(255) NOT NULL,
  checksum_sha256 CHAR(64) NOT NULL,
  table_count INT NOT NULL DEFAULT 0,
  row_count INT NOT NULL DEFAULT 0,
  verified TINYINT(1) NOT NULL DEFAULT 1,
  created_by INT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS privacy_budgets (
  id INT AUTO_INCREMENT PRIMARY KEY,
  branch_id INT NOT NULL UNIQUE,
  total_epsilon DOUBLE NOT NULL DEFAULT 5.0,
  used_epsilon DOUBLE NOT NULL DEFAULT 0.0,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  CONSTRAINT fk_budget_branch FOREIGN KEY (branch_id) REFERENCES branches(id)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS branch_datasets (
  id INT AUTO_INCREMENT PRIMARY KEY,
  branch_id INT NOT NULL,
  table_name VARCHAR(64) NOT NULL,
  display_name VARCHAR(120) NOT NULL,
  row_count INT NOT NULL DEFAULT 0,
  columns_json TEXT NOT NULL,
  uploaded_by INT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_branch_table (branch_id, table_name),
  CONSTRAINT fk_dataset_branch FOREIGN KEY (branch_id) REFERENCES branches(id)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS query_logs (
  id INT AUTO_INCREMENT PRIMARY KEY,
  branch_id INT NOT NULL,
  user_id INT NOT NULL,
  dataset_name VARCHAR(64) NOT NULL,
  query_text VARCHAR(512) NOT NULL,
  normalized_signature VARCHAR(255) NOT NULL,
  operation_type VARCHAR(20) NOT NULL,
  target_attribute VARCHAR(64) NOT NULL,
  filter_json TEXT NOT NULL,
  cohort_size INT NOT NULL DEFAULT 0,
  status VARCHAR(20) NOT NULL,
  block_reason TEXT NULL,
  similarity_score DOUBLE NOT NULL DEFAULT 0.0,
  risk_score DOUBLE NOT NULL DEFAULT 0.0,
  epsilon_cost DOUBLE NOT NULL DEFAULT 0.0,
  dp_result_json TEXT NULL,
  execution_ms INT NOT NULL DEFAULT 1,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_qlog_branch FOREIGN KEY (branch_id) REFERENCES branches(id),
  CONSTRAINT fk_qlog_user FOREIGN KEY (user_id) REFERENCES users(id)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS leakage_alerts (
  id INT AUTO_INCREMENT PRIMARY KEY,
  branch_id INT NOT NULL,
  user_id INT NOT NULL,
  query_id INT NULL,
  alert_type VARCHAR(60) NOT NULL,
  severity VARCHAR(20) NOT NULL,
  description TEXT NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_alert_branch FOREIGN KEY (branch_id) REFERENCES branches(id)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS audit_logs (
  id INT AUTO_INCREMENT PRIMARY KEY,
  branch_id INT NULL,
  user_id INT NULL,
  action VARCHAR(80) NOT NULL,
  metadata_enc TEXT NOT NULL,
  prev_hash CHAR(64) NOT NULL,
  current_hash CHAR(64) NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

INSERT IGNORE INTO roles (name, description) VALUES
  ('Super Admin', 'Central administrator managing all branches, databases, and master governance.'),
  ('Branch Admin', 'Branch administrator managing branch datasets, users, and leakage policies.'),
  ('Branch User', 'Authorized branch analyst executing differentially private queries.');
