package audit

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"
)

func newTestAuditor(t *testing.T) *Auditor {
	t.Helper()
	a, err := NewAuditor(Config{})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestRecordCompletesAndDetachesEvent(t *testing.T) {
	a, ctx := newTestAuditor(t), context.Background()
	event := &Event{Action: ActionInfo{Type: "login"}, Metadata: map[string]any{"k": "v"}}
	if err := a.Record(event); err != nil {
		t.Fatal(err)
	}
	if event.ID == "" || event.Timestamp.IsZero() || len(event.DigitalFingerprint) != 64 {
		t.Fatalf("incomplete event: %+v", event)
	}
	event.Metadata["k"] = "changed"
	stored, err := a.GetByID(ctx, event.ID)
	if err != nil || stored.Metadata["k"] != "v" {
		t.Fatalf("stored event follows caller changes: %+v, %v", stored, err)
	}
	stored.Metadata["k"] = "changed"
	if again, _ := a.GetByID(ctx, event.ID); again.Metadata["k"] != "v" {
		t.Fatal("GetByID exposed internal state")
	}
	if a.Record(nil) == nil {
		t.Fatal("accepted nil event")
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if err := a.Record(&Event{}); !errors.Is(err, ErrClosed) {
		t.Fatalf("record after close: %v", err)
	}
}

func TestRecordNeverReplacesAnEvent(t *testing.T) {
	a, ctx := newTestAuditor(t), context.Background()
	event := &Event{Action: ActionInfo{Type: "first"}}
	if err := a.Record(event); err != nil {
		t.Fatal(err)
	}
	event.Action.Type = "second"
	if err := a.Record(event); !errors.Is(err, ErrDuplicateEvent) {
		t.Fatalf("reused event: %v", err)
	}
	if stored, _ := a.GetByID(ctx, event.ID); stored.Action.Type != "first" {
		t.Fatalf("history was rewritten: %q", stored.Action.Type)
	}
	// A failed batch must not leave part of its events behind.
	err := a.storage.SaveBatch(ctx, []*Event{{ID: "new"}, {ID: event.ID}})
	if n, _ := a.Count(ctx, QueryFilter{}); !errors.Is(err, ErrDuplicateEvent) || n != 1 {
		t.Fatalf("partial batch: %d events, %v", n, err)
	}
	if err := a.storage.SaveBatch(ctx, []*Event{{ID: "x"}, {ID: "x"}}); !errors.Is(err, ErrDuplicateEvent) {
		t.Fatalf("duplicate inside a batch: %v", err)
	}
}

func TestQueryFiltersAndPagination(t *testing.T) {
	a, ctx := newTestAuditor(t), context.Background()
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := range 40 {
		status := "success"
		if i%4 == 0 {
			status = "failure"
		}
		// Groups of ten share a timestamp.
		err := a.Record(&Event{ID: fmt.Sprintf("e%02d", i), Timestamp: base.Add(time.Duration(i/10) * time.Hour),
			Actor: ActorInfo{ID: fmt.Sprintf("u%d", i%2)}, Result: ResultInfo{Status: status}})
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, order := range []string{"asc", "desc"} {
		seen := map[string]bool{}
		for offset := 0; offset < 40; offset += 7 {
			page, err := a.Query(ctx, QueryFilter{SortOrder: order, Offset: offset, Limit: 7})
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range page {
				if seen[e.ID] {
					t.Fatalf("%s: %s appears on two pages", order, e.ID)
				}
				seen[e.ID] = true
			}
		}
		if len(seen) != 40 {
			t.Fatalf("%s: pages returned %d of 40 events", order, len(seen))
		}
	}
	if page, err := a.Query(ctx, QueryFilter{Offset: 5, Limit: math.MaxInt}); err != nil || len(page) != 35 {
		t.Fatalf("large limit: %d, %v", len(page), err)
	}
	for name, tc := range map[string]struct {
		filter QueryFilter
		want   int64
	}{
		"status":        {QueryFilter{Statuses: []string{"failure"}}, 10},
		"actor":         {QueryFilter{ActorIDs: []string{"u1"}, Limit: 1}, 20},
		"actor, status": {QueryFilter{ActorIDs: []string{"u1"}, Statuses: []string{"failure"}}, 0},
		"time range":    {QueryFilter{StartTime: base.Add(time.Hour), EndTime: base.Add(2 * time.Hour)}, 20},
		"search":        {QueryFilter{SearchQuery: "FAILURE"}, 10},
	} {
		if n, err := a.Count(ctx, tc.filter); err != nil || n != tc.want {
			t.Errorf("%s: %d, %v; want %d", name, n, err, tc.want)
		}
	}
	if n, err := a.storage.DeleteOlderThan(ctx, base.Add(time.Hour)); err != nil || n != 10 {
		t.Fatalf("retention: %d, %v", n, err)
	}
}

func TestExportFormats(t *testing.T) {
	a, ctx := newTestAuditor(t), context.Background()
	// Actor and resource identifiers can come from the client.
	if err := a.Record(&Event{ID: "e1", Actor: ActorInfo{ID: `=HYPERLINK("http://x")`}, Resource: ResourceInfo{ID: "a,\"b\"\nc"}, Result: ResultInfo{Status: "ok"}}); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := a.Export(ctx, QueryFilter{}, ExportFormatCSV, &out); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&out).ReadAll()
	if err != nil || len(rows) != 2 || rows[1][0] != "e1" || rows[1][4] != "a,\"b\"\nc" {
		t.Fatalf("CSV: %q, %v", rows, err)
	}
	if !strings.HasPrefix(rows[1][2], "'=") {
		t.Fatalf("CSV cell runs as a formula: %q", rows[1][2])
	}
	for _, format := range []ExportFormat{ExportFormatJSON, ExportFormatNDJSON} {
		out.Reset()
		if err := a.Export(ctx, QueryFilter{}, format, &out); err != nil || !json.Valid(bytes.TrimSpace(out.Bytes())) {
			t.Fatalf("%s: %q, %v", format, out.String(), err)
		}
	}
	if a.Export(ctx, QueryFilter{}, "xml", &out) == nil {
		t.Fatal("accepted unknown format")
	}
}
