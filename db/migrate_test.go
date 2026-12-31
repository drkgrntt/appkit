package db_test

import (
	"context"
	"database/sql"
	"fmt"
	"io/fs"
	"slices"
	"testing"
	"testing/fstest"
	"time"

	"github.com/pressly/goose/v3"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/drkgrntt/appkit/db"
)

func file(up, down string) *fstest.MapFile {
	return &fstest.MapFile{Data: []byte("-- +goose Up\n" + up + ";\n-- +goose Down\n" + down + ";\n")}
}

var migrations = fstest.MapFS{
	"migrations/00001_a.sql": file("CREATE TABLE a (id int)", "DROP TABLE a"),
	"migrations/00002_b.sql": file("CREATE TABLE b (id int)", "DROP TABLE b"),
}

func postgres(t *testing.T) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	ctr, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        "postgres:17-alpine",
			ExposedPorts: []string{"5432/tcp"},
			Env:          map[string]string{"POSTGRES_PASSWORD": "test"},
			// The image restarts once during init, hence two occurrences.
			WaitingFor: wait.ForAll(
				wait.ForLog("database system is ready to accept connections").WithOccurrence(2),
				wait.ForListeningPort("5432/tcp"),
			),
		},
		Started: true,
	})
	testcontainers.CleanupContainer(t, ctr)
	if err != nil {
		t.Fatal(err)
	}
	host, err := ctr.Host(ctx)
	if err != nil {
		t.Fatal(err)
	}
	port, err := ctr.MappedPort(ctx, "5432/tcp")
	if err != nil {
		t.Fatal(err)
	}
	return db.Config{Host: host, Port: port.Port(), Database: "postgres", Username: "postgres", Password: "test"}.DSN()
}

// history is every row of goose's table, so any rewrite or rerun shows.
func history(t *testing.T, conn *sql.DB) []string {
	t.Helper()
	rows, err := conn.Query(`SELECT id, version_id, is_applied, tstamp FROM goose_db_version ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id, version int64
		var applied bool
		var at time.Time
		if err := rows.Scan(&id, &version, &applied, &at); err != nil {
			t.Fatal(err)
		}
		out = append(out, fmt.Sprint(id, version, applied, at))
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestMigrations(t *testing.T) {
	ctx := context.Background()
	dsn := postgres(t)

	// A database migrated by goose directly, as before this package.
	old, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	dir, err := fs.Sub(migrations, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	p, err := goose.NewProvider(goose.DialectPostgres, old, dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Up(ctx); err != nil {
		t.Fatal(err)
	}
	before := history(t, old)

	conn, err := db.Open(ctx, dsn, migrations)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if after := history(t, conn); !slices.Equal(before, after) {
		t.Errorf("opening an existing database changed goose_db_version:\n%v\n%v", before, after)
	}

	for _, version := range []int64{1, 0, 2} {
		if err := db.MigrateTo(ctx, conn, migrations, version); err != nil {
			t.Fatalf("to %d: %v", version, err)
		}
		var tables int64
		if err := conn.QueryRow(`SELECT count(*) FROM information_schema.tables WHERE table_name IN ('a', 'b')`).Scan(&tables); err != nil || tables != version {
			t.Errorf("at version %d there are %d tables (%v)", version, tables, err)
		}
	}

	bad := fstest.MapFS{"migrations/00003_bad.sql": file("CREATE TABLE a (id int)", "SELECT 1")}
	if c, err := db.Open(ctx, dsn, bad); err == nil {
		c.Close()
		t.Error("a failing migration was accepted")
	}
}
