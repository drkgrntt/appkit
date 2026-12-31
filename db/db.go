// Package db opens the Postgres pool and keeps the schema current.
//
// Each app keeps its own migrations and passes them in as a file system with a
// "migrations" directory of goose SQL files, usually an embed.FS:
//
//	//go:embed migrations/*.sql
//	var migrationsFS embed.FS
//
// Versions are recorded in goose's default table, goose_db_version.
package db

import (
	"context"
	"database/sql"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib" // registers the "pgx" driver
	"github.com/pressly/goose/v3"
)

// Config is the connection settings.
type Config struct {
	Host, Port, Database, Username, Password string
}

// ConfigFromEnv reads the DB_* variables.
func ConfigFromEnv() Config {
	return Config{
		Host:     os.Getenv("DB_HOST"),
		Port:     os.Getenv("DB_PORT"),
		Database: os.Getenv("DB_DATABASE"),
		Username: os.Getenv("DB_USERNAME"),
		Password: os.Getenv("DB_PASSWORD"),
	}
}

// DSN builds the connection URL. net/url escapes the credentials, so a password
// containing @ : / ? # survives.
func (c Config) DSN() string {
	u := url.URL{
		Scheme: "postgres",
		User:   url.UserPassword(c.Username, c.Password),
		Host:   net.JoinHostPort(c.Host, c.Port),
		Path:   "/" + c.Database,
		// Postgres runs on the same host; there is no network to encrypt.
		RawQuery: "sslmode=disable",
	}
	return u.String()
}

// Open connects, checks the connection and applies pending migrations.
func Open(ctx context.Context, dsn string, migrations fs.FS) (*sql.DB, error) {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	db.SetMaxOpenConns(10)
	db.SetConnMaxIdleTime(5 * time.Minute)

	if err := migrate(ctx, db, migrations); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// provider is a goose Provider rather than the package-level API, which holds
// global state that parallel tests would race on.
func provider(db *sql.DB, migrations fs.FS) (*goose.Provider, error) {
	dir, err := fs.Sub(migrations, "migrations")
	if err != nil {
		return nil, err
	}
	p, err := goose.NewProvider(goose.DialectPostgres, db, dir)
	if err != nil {
		return nil, fmt.Errorf("load migrations: %w", err)
	}
	return p, nil
}

func migrate(ctx context.Context, db *sql.DB, migrations fs.FS) error {
	p, err := provider(db, migrations)
	if err != nil {
		return err
	}
	if _, err := p.Up(ctx); err != nil {
		return fmt.Errorf("run migrations: %w", err)
	}
	return nil
}

// MigrateTo moves the schema up or down to version. Open already brings it to
// the latest; this is for tests of a migration's data and rollback.
func MigrateTo(ctx context.Context, db *sql.DB, migrations fs.FS, version int64) error {
	p, err := provider(db, migrations)
	if err != nil {
		return err
	}
	current, err := p.GetDBVersion(ctx)
	if err != nil {
		return err
	}
	if version >= current {
		_, err = p.UpTo(ctx, version)
	} else {
		_, err = p.DownTo(ctx, version)
	}
	return err
}
