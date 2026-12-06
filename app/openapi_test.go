package goxis

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/AndresGT/Goxis/internal/apptest"
)

type openAPINode struct {
	Name string       `json:"name"`
	Next *openAPINode `json:"next,omitempty"`
}

func TestOpenAPIEndpoint(t *testing.T) {
	app := New()
	api := app.Group("/api")
	if err := Post(api, "/:id", func(_ *Context, in openAPINode) (openAPINode, error) { return in, nil }, QueryParameter{Name: "verbose", Kind: "boolean"}); err != nil {
		t.Fatal(err)
	}
	if err := Get(api, "/{key}", func(*Context) (NoContent, error) { return NoContent{}, nil }); err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	apptest.Handler(app.Dispatch, func(w *apptest.Writer) ResponseWriter { return w }).ServeHTTP(recorder, httptest.NewRequest("GET", OpenAPIPath, nil))
	var doc struct {
		OpenAPI string
		Paths   map[string]map[string]struct {
			Parameters []struct {
				Name, In string
				Required bool
			}
			RequestBody map[string]any
			Responses   map[string]map[string]any
		}
		Components struct{ Schemas map[string]any }
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if recorder.Code != 200 || doc.OpenAPI != "3.2.1" || len(doc.Paths) != 1 || len(doc.Components.Schemas) != 2 {
		t.Fatal(recorder.Body.String())
	}
	post := doc.Paths["/api/{id}"]["post"]
	if len(post.Parameters) != 2 || post.Parameters[0].Name != "id" || !post.Parameters[0].Required || post.Parameters[1].In != "query" || post.RequestBody == nil || post.Responses["201"]["content"] == nil || post.Responses["415"] == nil {
		t.Fatal(recorder.Body.String())
	}
	get := doc.Paths["/api/{id}"]["get"]
	if get.RequestBody != nil || get.Responses["204"] == nil || get.Responses["204"]["content"] != nil {
		t.Fatal(recorder.Body.String())
	}
}

func TestOpenAPIPathCanBeReclaimed(t *testing.T) {
	for _, disabled := range []bool{false, true} {
		app := New()
		if disabled {
			app = New(WithoutOpenAPI())
		}
		err := Get(app.Group("/"), OpenAPIPath, func(*Context) (string, error) { return "custom", nil })
		if (err == nil) != disabled {
			t.Fatalf("disabled=%t err=%v", disabled, err)
		}
	}
}
