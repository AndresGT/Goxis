package integration

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/AndresGT/Goxis/security/token"
	_ "github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5/stdlib"
)

type backend struct {
	name, driver, env string
	dialect           token.SQLDialect
	isolations        []string
}

var backends = []backend{
	{"postgres", "pgx", "GOXIS_TEST_POSTGRES_DSN", token.Postgres, []string{"READ COMMITTED", "REPEATABLE READ", "SERIALIZABLE"}},
	{"mysql", "mysql", "GOXIS_TEST_MYSQL_DSN", token.MySQL, []string{"READ COMMITTED", "REPEATABLE READ", "SERIALIZABLE"}},
}

// These tests are destructive to goxis_refresh_tokens: use dedicated databases.
func TestSQLRotation(t *testing.T) {
	for _, b := range backends {
		t.Run(b.name, func(t *testing.T) {
			dsn := os.Getenv(b.env)
			if dsn == "" {
				t.Skip("set " + b.env + " to an isolated database")
			}
			for _, isolation := range b.isolations {
				t.Run(isolation, func(t *testing.T) {
					db := openDB(t, b, dsn, isolation)
					other := openDB(t, b, dsn, isolation)
					s, e := token.NewSQLStore(db, b.dialect)
					must(t, e)
					s2, e := token.NewSQLStore(other, b.dialect)
					must(t, e)
					_, e = db.Exec("DROP TABLE IF EXISTS goxis_refresh_tokens")
					must(t, e)
					schema := s.SchemaSQL()
					if b.dialect == token.MySQL {
						schema += " ENGINE=InnoDB"
					}
					_, e = db.Exec(schema)
					must(t, e)
					t.Run("expiration", func(t *testing.T) {
						reset(t, db)
						expired := record("expired")
						expired.ExpiresAt = time.Now().Add(-time.Minute)
						must(t, s.Store(expired))
						must(t, s.Store(record("live")))
						n, e := s.DeleteExpired()
						must(t, e)
						if n != 1 {
							t.Fatalf("deleted %d records", n)
						}
						assertActive(t, other, 1)
					})
					t.Run("concurrent_reuse", func(t *testing.T) {
						reset(t, db)
						old := record("old")
						must(t, s.Store(old))
						// A third transaction holds the row. Both independent pools must reach a
						// database lock wait before release, reproducing the audited interleaving.
						blocker := openDB(t, b, dsn, isolation)
						tx, e := blocker.Begin()
						must(t, e)
						defer tx.Rollback()
						var lockedID string
						e = tx.QueryRow("SELECT token_id FROM goxis_refresh_tokens WHERE token_id='old' FOR UPDATE").Scan(&lockedID)
						must(t, e)
						type result struct {
							status token.RotationStatus
							err    error
						}
						results := make(chan result, 2)
						for i, store := range []*token.SQLStore{s, s2} {
							go func(i int, store *token.SQLStore) {
								n := old
								n.TokenID = fmt.Sprintf("new-%d", i)
								status, e := store.Rotate("old", n)
								results <- result{status, e}
							}(i, store)
						}
						waitForLocks(t, b)
						must(t, tx.Commit())
						success, reuse, serialization := 0, 0, 0
						for i := 0; i < 2; i++ {
							select {
							case r := <-results:
								if r.err != nil {
									if b.dialect != token.Postgres || isolation == "READ COMMITTED" || !strings.Contains(r.err.Error(), "40001") {
										t.Fatalf("unexpected error: %v", r.err)
									}
									serialization++
									continue
								}
								switch r.status {
								case token.RotationSucceeded:
									success++
								case token.RotationReuseDetected:
									reuse++
								default:
									t.Fatalf("unexpected status=%d", r.status)
								}
							case <-time.After(15 * time.Second):
								t.Fatal("rotation timeout")
							}
						}
						if success != 1 {
							t.Fatalf("successful rotations=%d", success)
						}
						// PostgreSQL snapshot isolation may reject the losing transaction rather
						// than expose the newly consumed row. An explicit retry must detect reuse.
						if serialization == 1 {
							n := old
							n.TokenID = "retry"
							status, e := s2.Rotate("old", n)
							must(t, e)
							if status != token.RotationReuseDetected {
								t.Fatalf("retry status=%d", status)
							}
							reuse++
						}
						if reuse != 1 {
							t.Fatalf("reuse=%d serialization=%d", reuse, serialization)
						}
						assertActive(t, other, 0)
						t.Logf("one success, committed family revocation; serialization errors=%d", serialization)
					})
					t.Run("reuse_commits_before_return", func(t *testing.T) {
						reset(t, db)
						old := record("old")
						must(t, s.Store(old))
						n := old
						n.TokenID = "next"
						status, e := s.Rotate("old", n)
						must(t, e)
						if status != token.RotationSucceeded {
							t.Fatal(status)
						}
						n.TokenID = "unused"
						status, e = s2.Rotate("old", n)
						must(t, e)
						if status != token.RotationReuseDetected {
							t.Fatal(status)
						}
						assertActive(t, db, 0)
						if _, e := db.Exec("ROLLBACK"); e != nil {
							t.Fatal(e)
						}
						assertActive(t, other, 0)
					})
					t.Run("revocation_failures", func(t *testing.T) {
						testRevocationFailures(t, b, db, other, s)
					})
					t.Run("replacement_insert_failure_rolls_back_consumption", func(t *testing.T) {
						reset(t, db)
						old := record("old")
						must(t, s.Store(old))
						collision := old
						collision.TokenID = "collision"
						must(t, s.Store(collision))
						status, e := s.Rotate("old", collision)
						if e == nil || status != token.RotationRejected {
							t.Fatalf("status=%d err=%v", status, e)
						}
						var active, consumed bool
						must(t, other.QueryRow("SELECT active,consumed FROM goxis_refresh_tokens WHERE token_id='old'").Scan(&active, &consumed))
						if !active || consumed {
							t.Fatal("failed insert consumed old token")
						}
					})
				})
			}
		})
	}
}
func openDB(t *testing.T, b backend, dsn, isolation string) *sql.DB {
	t.Helper()
	db, e := sql.Open(b.driver, dsn)
	must(t, e)
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	t.Cleanup(func() { db.Close() })
	must(t, db.Ping())
	q := "SET SESSION CHARACTERISTICS AS TRANSACTION ISOLATION LEVEL " + isolation
	if b.dialect == token.MySQL {
		q = "SET SESSION TRANSACTION ISOLATION LEVEL " + isolation
	}
	_, e = db.Exec(q)
	must(t, e)
	var actual string
	q = "SHOW transaction_isolation"
	if b.dialect == token.MySQL {
		q = "SELECT @@transaction_isolation"
	}
	must(t, db.QueryRow(q).Scan(&actual))
	t.Logf("backend=%s isolation=%s", b.name, actual)
	return db
}
func record(id string) token.RefreshRecord {
	return token.RefreshRecord{TokenID: id, FamilyID: "f", UserID: "u", SessionID: "s", ExpiresAt: time.Now().Add(time.Hour)}
}
func reset(t *testing.T, db *sql.DB) {
	t.Helper()
	_, e := db.Exec("DELETE FROM goxis_refresh_tokens")
	must(t, e)
}
func must(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func assertActive(t *testing.T, db *sql.DB, want int) {
	t.Helper()
	var n int
	must(t, db.QueryRow("SELECT count(*) FROM goxis_refresh_tokens WHERE active=true").Scan(&n))
	if n != want {
		t.Fatalf("active=%d want=%d", n, want)
	}
}
func waitForLocks(t *testing.T, b backend) {
	t.Helper()
	// Observe lock waits through an independent connection.
	observer, e := sql.Open(b.driver, os.Getenv(b.env))
	must(t, e)
	defer observer.Close()
	q := `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND query LIKE '%goxis_refresh_tokens%'`
	if b.dialect == token.MySQL {
		q = `SELECT count(*) FROM information_schema.innodb_trx WHERE trx_state='LOCK WAIT'`
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for {
		var n int
		if e = observer.QueryRowContext(ctx, q).Scan(&n); e != nil {
			t.Fatal(e)
		}
		if n >= 2 {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("two rotations did not enter lock wait")
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// Server-side failures ensure rollback never masquerades as committed reuse.
func testRevocationFailures(t *testing.T, b backend, db, observer *sql.DB, store *token.SQLStore) {
	modes := []string{"update"}
	if b.dialect == token.Postgres {
		modes = append(modes, "commit")
	}
	for _, mode := range modes {
		t.Run(mode, func(t *testing.T) {
			reset(t, db)
			old := record("old")
			must(t, store.Store(old))
			next := old
			next.TokenID = "next"
			status, e := store.Rotate("old", next)
			must(t, e)
			if status != token.RotationSucceeded {
				t.Fatal(status)
			}
			drop := "DROP TRIGGER goxis_test_failure"
			var create string
			if b.dialect == token.Postgres {
				_, e = db.Exec(`CREATE OR REPLACE FUNCTION goxis_test_revoke_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF OLD.token_id='next' AND NEW.active=false THEN RAISE EXCEPTION 'injected revocation failure'; END IF; RETURN NEW; END $$`)
				must(t, e)
				drop += " ON goxis_refresh_tokens"
				create = `CREATE TRIGGER goxis_test_failure BEFORE UPDATE ON goxis_refresh_tokens FOR EACH ROW EXECUTE FUNCTION goxis_test_revoke_failure()`
				if mode == "commit" {
					create = `CREATE CONSTRAINT TRIGGER goxis_test_failure AFTER UPDATE ON goxis_refresh_tokens DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION goxis_test_revoke_failure()`
				}
			} else {
				create = `CREATE TRIGGER goxis_test_failure BEFORE UPDATE ON goxis_refresh_tokens FOR EACH ROW BEGIN IF OLD.token_id='next' AND NEW.active=false THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='injected revocation failure'; END IF; END`
			}
			_, e = db.Exec(create)
			must(t, e)
			dropped := false
			t.Cleanup(func() {
				if !dropped {
					db.Exec(drop)
				}
				if b.dialect == token.Postgres {
					db.Exec("DROP FUNCTION IF EXISTS goxis_test_revoke_failure()")
				}
			})
			replacement := old
			replacement.TokenID = "unused"
			status, e = store.Rotate("old", replacement)
			if e == nil || status != token.RotationRejected {
				t.Fatalf("failed %s reported reuse: status=%d err=%v", mode, status, e)
			}
			assertActive(t, observer, 1) // The failed revocation was rolled back, not claimed.
			_, e = db.Exec(drop)
			must(t, e)
			dropped = true
			status, e = store.Rotate("old", replacement)
			must(t, e)
			if status != token.RotationReuseDetected {
				t.Fatalf("retry status=%d", status)
			}
			assertActive(t, observer, 0) // The successful retry must persist past defer Rollback.
		})
	}
}
