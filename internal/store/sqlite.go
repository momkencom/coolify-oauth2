package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

type SQLite struct {
	db *sql.DB
}

func OpenSQLite(path string) (*SQLite, error) {
	path = strings.TrimSpace(path)
	if path == "" { return nil, errors.New("SQLite database path is required") }
	if path != ":memory:" {
		dir := filepath.Dir(path)
		if err := os.MkdirAll(dir, 0o700); err != nil { return nil, fmt.Errorf("create database directory: %w", err) }
	}

	dsn := path
	if path != ":memory:" { dsn = "file:" + filepath.ToSlash(path) }
	db, err := sql.Open("sqlite", dsn)
	if err != nil { return nil, fmt.Errorf("open SQLite database: %w", err) }
	// A single connection gives SQLite v1 a simple, bounded write-serialization
	// policy while callers still get context-aware queueing through database/sql.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)

	fail := func(err error) (*SQLite, error) { _ = db.Close(); return nil, err }
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil { return fail(fmt.Errorf("ping SQLite database: %w", err)) }
	for _, pragma := range []string{"PRAGMA busy_timeout = 5000", "PRAGMA foreign_keys = ON"} {
		if _, err := db.ExecContext(ctx, pragma); err != nil { return fail(fmt.Errorf("configure SQLite: %w", err)) }
	}
	if path != ":memory:" {
		if _, err := db.ExecContext(ctx, "PRAGMA journal_mode = WAL"); err != nil { return fail(fmt.Errorf("enable SQLite WAL: %w", err)) }
	}
	const schema = `CREATE TABLE IF NOT EXISTS user_coolify_credentials (
		user_id TEXT PRIMARY KEY NOT NULL CHECK(length(user_id) BETWEEN 1 AND 256),
		token_ciphertext BLOB NOT NULL CHECK(length(token_ciphertext) > 0),
		updated_at INTEGER NOT NULL
	)`
	if _, err := db.ExecContext(ctx, schema); err != nil { return fail(fmt.Errorf("create credential schema: %w", err)) }
	if path != ":memory:" {
		if err := os.Chmod(path, 0o600); err != nil { return fail(fmt.Errorf("secure SQLite database permissions: %w", err)) }
	}
	return &SQLite{db: db}, nil
}

func (s *SQLite) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

func (s *SQLite) SaveCredential(ctx context.Context, userID string, ciphertext []byte) error {
	if strings.TrimSpace(userID) == "" || len(userID) > 256 { return errors.New("valid user ID is required") }
	if len(ciphertext) == 0 { return errors.New("encrypted credential is required") }
	_, err := s.db.ExecContext(ctx, `INSERT INTO user_coolify_credentials(user_id, token_ciphertext, updated_at)
		VALUES(?, ?, ?) ON CONFLICT(user_id) DO UPDATE SET
		token_ciphertext=excluded.token_ciphertext, updated_at=excluded.updated_at`,
		userID, append([]byte(nil), ciphertext...), time.Now().UTC().Unix())
	if err != nil { return fmt.Errorf("save user Coolify credential: %w", err) }
	return nil
}

func (s *SQLite) GetCredential(ctx context.Context, userID string) ([]byte, error) {
	if strings.TrimSpace(userID) == "" { return nil, errors.New("user ID is required") }
	var ciphertext []byte
	err := s.db.QueryRowContext(ctx, "SELECT token_ciphertext FROM user_coolify_credentials WHERE user_id = ?", userID).Scan(&ciphertext)
	if err != nil { return nil, err }
	return append([]byte(nil), ciphertext...), nil
}

func (s *SQLite) DeleteCredential(ctx context.Context, userID string) error {
	if strings.TrimSpace(userID) == "" { return errors.New("user ID is required") }
	if _, err := s.db.ExecContext(ctx, "DELETE FROM user_coolify_credentials WHERE user_id = ?", userID); err != nil {
		return fmt.Errorf("delete user Coolify credential: %w", err)
	}
	return nil
}

func (s *SQLite) Close() error { return s.db.Close() }
