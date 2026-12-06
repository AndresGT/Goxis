package token

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

// A dependency-free transaction probe exercises error paths that real servers
// cannot reliably inject, particularly an ambiguous Commit failure.
type rotationProbe struct {
	fail      string
	events    []string
	committed bool
}

func (p *rotationProbe) Connect(context.Context) (driver.Conn, error) { return &probeConn{p}, nil }
func (p *rotationProbe) Driver() driver.Driver                        { return probeDriver{p} }

type probeDriver struct{ p *rotationProbe }

func (d probeDriver) Open(string) (driver.Conn, error) { return &probeConn{d.p}, nil }

type probeConn struct{ p *rotationProbe }

func (c *probeConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (c *probeConn) Close() error                        { return nil }
func (c *probeConn) Begin() (driver.Tx, error) {
	c.p.events = append(c.p.events, "begin")
	if c.p.fail == "begin" {
		return nil, errors.New("begin failed")
	}
	return &probeTx{c.p}, nil
}
func (c *probeConn) QueryContext(_ context.Context, q string, _ []driver.NamedValue) (driver.Rows, error) {
	c.p.events = append(c.p.events, "select")
	if !strings.HasSuffix(q, "FOR UPDATE") {
		return nil, errors.New("missing row lock")
	}
	if c.p.fail == "select" {
		return nil, errors.New("select failed")
	}
	return &probeRows{missing: c.p.fail == "missing"}, nil
}
func (c *probeConn) ExecContext(_ context.Context, q string, _ []driver.NamedValue) (driver.Result, error) {
	c.p.events = append(c.p.events, "revoke")
	if !strings.Contains(q, "WHERE family_id=") {
		return nil, errors.New("expected family revocation")
	}
	if c.p.fail == "revoke" {
		return nil, errors.New("revoke failed")
	}
	return driver.RowsAffected(2), nil
}

type probeTx struct{ p *rotationProbe }

func (x *probeTx) Commit() error {
	x.p.events = append(x.p.events, "commit")
	if x.p.fail == "commit" {
		return errors.New("commit failed")
	}
	x.p.committed = true
	return nil
}
func (x *probeTx) Rollback() error { x.p.events = append(x.p.events, "rollback"); return nil }

type probeRows struct{ done, missing bool }

func (r *probeRows) Columns() []string {
	return []string{"family_id", "user_id", "session_id", "active", "consumed", "expires_at"}
}
func (r *probeRows) Close() error { return nil }
func (r *probeRows) Next(v []driver.Value) error {
	if r.done || r.missing {
		return io.EOF
	}
	r.done = true
	copy(v, []driver.Value{"f", "u", "s", false, true, time.Now().Add(time.Hour).Unix()})
	return nil
}

func TestSQLReuseOnlyReportedAfterCommit(t *testing.T) {
	for _, dialect := range []SQLDialect{Postgres, MySQL} {
		for _, failure := range []string{"", "begin", "select", "missing", "revoke", "commit"} {
			t.Run(string(dialect)+"/"+failure, func(t *testing.T) {
				p := &rotationProbe{fail: failure}
				db := sql.OpenDB(p)
				defer db.Close()
				store, e := NewSQLStore(db, dialect)
				if e != nil {
					t.Fatal(e)
				}
				status, e := store.Rotate("old", RefreshRecord{TokenID: "new", FamilyID: "f", UserID: "u", SessionID: "s", ExpiresAt: time.Now().Add(time.Hour)})
				if failure == "" {
					if e != nil || status != RotationReuseDetected || !p.committed {
						t.Fatalf("status=%d err=%v committed=%v", status, e, p.committed)
					}
					if strings.Join(p.events, ",") != "begin,select,revoke,commit" {
						t.Fatalf("revocation rolled back: %v", p.events)
					}
				} else {
					if status != RotationRejected || p.committed {
						t.Fatalf("failed transaction reported reuse: %d %v", status, p.events)
					}
					if failure != "missing" && e == nil {
						t.Fatal("failure not propagated")
					}
					if failure == "select" || failure == "missing" || failure == "revoke" {
						if p.events[len(p.events)-1] != "rollback" {
							t.Fatalf("missing rollback: %v", p.events)
						}
					}
				}
			})
		}
	}
}
