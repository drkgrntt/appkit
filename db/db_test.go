package db_test

import (
	"context"
	"net/url"
	"testing"
	"testing/fstest"
	"time"

	"github.com/drkgrntt/appkit/db"
)

func TestDSNKeepsSpecialCharacters(t *testing.T) {
	c := db.Config{Host: "localhost", Port: "5432", Database: "example", Username: "a@b", Password: "p@ss:w/rd?#% x"}
	u, err := url.Parse(c.DSN())
	if err != nil {
		t.Fatal(err)
	}
	pw, _ := u.User.Password()
	if u.User.Username() != c.Username || pw != c.Password || u.Host != "localhost:5432" || u.Path != "/example" {
		t.Fatalf("round trip lost data: %s", u.Redacted())
	}
}

func TestConfigFromEnv(t *testing.T) {
	want := db.Config{Host: "h", Port: "1", Database: "d", Username: "u", Password: "p"}
	for k, v := range map[string]string{"DB_HOST": "h", "DB_PORT": "1", "DB_DATABASE": "d", "DB_USERNAME": "u", "DB_PASSWORD": "p"} {
		t.Setenv(k, v)
	}
	if got := db.ConfigFromEnv(); got != want {
		t.Errorf("got %+v", got)
	}
}

func TestOpenFailsWhenUnreachable(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := db.Open(ctx, db.Config{Host: "127.0.0.1", Port: "1", Database: "x", Username: "x", Password: "x"}.DSN(), fstest.MapFS{})
	if err == nil {
		conn.Close()
		t.Fatal("expected an error")
	}
}
