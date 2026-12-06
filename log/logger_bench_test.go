package log

import (
	"io"
	"testing"
	"time"
)

func BenchmarkLogger(b *testing.B) {
	for _, format := range []Format{FormatText, FormatJSON} {
		b.Run(format.String(), func(b *testing.B) {
			l := New(WithWriter(io.Discard), WithFormat(format), WithColor(false))
			fields := map[string]any{"request_id": "req-42", "status": 200, "nested": map[string]any{"count": 3}}
			b.Run("message", func(b *testing.B) {
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					l.Info("request completed")
				}
			})
			b.Run("fields", func(b *testing.B) {
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					l.InfoWithFields("request completed", fields)
				}
			})
			b.Run("parallel", func(b *testing.B) {
				b.ReportAllocs()
				b.RunParallel(func(pb *testing.PB) {
					for pb.Next() {
						l.Info("request completed")
					}
				})
			})
			b.Run("access", func(b *testing.B) {
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					l.HTTPRequestWithID("GET", "/items", 200, "127.0.0.1", time.Millisecond, "req-42")
				}
			})
			filtered := New(WithWriter(io.Discard), WithFormat(format), WithColor(false), WithLevel(LevelError))
			b.Run("access_filtered", func(b *testing.B) {
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					filtered.HTTPRequestWithID("GET", "/items", 200, "127.0.0.1", time.Millisecond, "req-42")
				}
			})
		})
	}
}
