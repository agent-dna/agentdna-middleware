package test

import (
	"database/sql"
	"testing"

	_ "github.com/lib/pq"
)

// openConn opens a plain connection to dsn for a test's own setup, cleanup
// and checks: db.DB keeps its connection unexported. Closed when the test ends.
func openConn(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	conn, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}
