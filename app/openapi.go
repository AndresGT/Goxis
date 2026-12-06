package goxis

import (
	"encoding"
	"encoding/json"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"time"
)

const OpenAPIPath = "/openapi.json"

// WithoutOpenAPI disables the public document endpoint.
func WithoutOpenAPI() Option { return func(app *App) { app.openAPIDisabled = true } }

// QueryParameter describes a query string read by the handler. It does not bind
// or validate the value. Kind defaults to string.
type QueryParameter struct {
	Name, Kind, Description string
	Required                bool
}

type typedContract struct {
	input, output reflect.Type
	status        int
	query         []QueryParameter
}

func (c *typedContract) validate() error {
	seen := make(map[string]bool)
	for _, p := range c.query {
		switch p.Kind {
		case "", "string", "integer", "number", "boolean":
		default:
			return fmt.Errorf("%w: unsupported query parameter type %q", ErrInvalidRoute, p.Kind)
		}
		if strings.TrimSpace(p.Name) == "" || seen[p.Name] {
			return fmt.Errorf("%w: missing or duplicate query parameter name", ErrInvalidRoute)
		}
		seen[p.Name] = true
	}
	return nil
}

type schema = map[string]any

// OpenAPI returns a fresh snapshot of the registered application routes.
func (app *App) OpenAPI() map[string]any {
	app.mu.RLock()
	routes := append([]routeEntry(nil), app.routes...)
	app.mu.RUnlock()
	paths := map[string]map[string]any{}
	builder := schemaBuilder{map[schemaKey]string{}, map[string]any{}}
	// OpenAPI requires one template per path shape, including across methods.
	shapes := map[string][]string{}
	for _, r := range routes {
		method := strings.ToLower(r.method)
		segments := splitPath(r.path)
		shape := make([]string, len(segments))
		for i, s := range segments {
			if routeParamName(s) != "" {
				shape[i] = "{}"
			} else {
				shape[i] = s
			}
		}
		key := strings.Join(shape, "/")
		canonical, ok := shapes[key]
		if !ok {
			canonical = segments
			shapes[key] = canonical
		}
		parts := append([]string(nil), canonical...)
		params := []schema{}
		seen := map[string]bool{}
		for i, s := range parts {
			if name := routeParamName(s); name != "" {
				parts[i] = "{" + name + "}"
				if !seen[name] {
					params = append(params, schema{"name": name, "in": "path", "required": true, "schema": schema{"type": "string"}})
					seen[name] = true
				}
			}
		}
		path := "/" + strings.Join(parts, "/")
		if paths[path] == nil {
			paths[path] = map[string]any{}
		}
		responses := schema{"default": schema{"description": "Response returned by the handler"}}
		operation := schema{"responses": responses}
		if r.contract != nil {
			c := r.contract
			delete(responses, "default")
			success := schema{"description": "Successful response"}
			if c.output != reflect.TypeFor[NoContent]() && method != "head" {
				success["content"] = jsonContent(builder.build(c.output, false))
			}
			responses[strconv.Itoa(c.status)] = success
			responses["400"] = errorResponse("Invalid input")
			responses["500"] = errorResponse("Internal server error")
			if c.input != reflect.TypeFor[NoInput]() {
				responses["415"] = errorResponse("Unsupported media type")
				operation["requestBody"] = schema{"required": true, "content": jsonContent(schema{"allOf": []schema{builder.build(c.input, true)}, "not": schema{"type": "null"}})}
			}
			for _, p := range c.query {
				kind := p.Kind
				if kind == "" {
					kind = "string"
				}
				param := schema{"name": p.Name, "in": "query", "required": p.Required, "schema": schema{"type": kind}}
				if p.Description != "" {
					param["description"] = p.Description
				}
				params = append(params, param)
			}
		}
		if r.protected {
			responses["401"] = errorResponse("Authentication required")
			responses["403"] = errorResponse("Access denied")
		}
		if r.limiter != nil {
			responses["429"] = errorResponse("Rate limit exceeded")
		}
		if r.queue != nil {
			responses["503"] = errorResponse("Request queue full")
		}
		if len(params) > 0 {
			operation["parameters"] = params
		}
		switch method {
		case "get", "put", "post", "delete", "options", "head", "patch", "trace", "query":
			paths[path][method] = operation
		default:
			extra, _ := paths[path]["additionalOperations"].(map[string]any)
			if extra == nil {
				extra = map[string]any{}
				paths[path]["additionalOperations"] = extra
			}
			extra[r.method] = operation
		}
	}
	return map[string]any{"openapi": "3.2.1", "info": schema{"title": "Goxis API", "version": "1.0.0"}, "paths": paths, "components": schema{"schemas": builder.components}}
}

func jsonContent(s schema) schema { return schema{"application/json": schema{"schema": s}} }
func errorResponse(description string) schema {
	return schema{"description": description, "content": jsonContent(schema{"type": "object", "properties": schema{"error": schema{"type": "string"}}, "required": []string{"error"}})}
}

type schemaKey struct {
	typeOf reflect.Type
	input  bool
}
type schemaBuilder struct {
	names      map[schemaKey]string
	components map[string]any
}

func (b *schemaBuilder) build(t reflect.Type, input bool) schema {
	if t.Kind() == reflect.Pointer {
		seen := map[reflect.Type]bool{}
		for t.Kind() == reflect.Pointer {
			if seen[t] {
				return schema{}
			}
			seen[t] = true
			t = t.Elem()
		}
		return nullable(b.build(t, input))
	}
	if t == reflect.TypeFor[time.Time]() {
		return schema{"type": "string", "format": "date-time"}
	}
	if t == reflect.TypeFor[json.Number]() {
		return schema{"type": "number"}
	}
	if input && implements[json.Unmarshaler](t) || !input && implements[json.Marshaler](t) {
		return schema{}
	}
	if input && implements[encoding.TextUnmarshaler](t) || !input && implements[encoding.TextMarshaler](t) {
		return schema{"type": "string"}
	}
	switch t.Kind() {
	case reflect.Bool:
		return schema{"type": "boolean"}
	case reflect.String:
		return schema{"type": "string"}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return schema{"type": "integer"}
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return schema{"type": "integer", "minimum": 0}
	case reflect.Float32, reflect.Float64:
		return schema{"type": "number"}
	case reflect.Struct, reflect.Map, reflect.Array, reflect.Slice:
		key := schemaKey{t, input}
		name, ok := b.names[key]
		if !ok {
			base := t.Name()
			if base == "" {
				base = "Schema"
			}
			name = base + "_" + strconv.Itoa(len(b.names)+1)
			b.names[key] = name
			b.components[name] = b.composite(t, input)
		}
		ref := schema{"$ref": "#/components/schemas/" + name}
		if t.Kind() == reflect.Map || t.Kind() == reflect.Slice {
			return nullable(ref)
		}
		return ref
	default:
		return schema{}
	}
}

func implements[T any](t reflect.Type) bool {
	iface := reflect.TypeFor[T]()
	return t.Implements(iface) || reflect.PointerTo(t).Implements(iface)
}

func nullable(s schema) schema { return schema{"anyOf": []schema{s, {"type": "null"}}} }

func (b *schemaBuilder) composite(t reflect.Type, input bool) schema {
	switch t.Kind() {
	case reflect.Map:
		return schema{"type": "object", "additionalProperties": b.build(t.Elem(), input)}
	case reflect.Slice:
		if t.Elem().Kind() == reflect.Uint8 && !implements[json.Marshaler](t.Elem()) && !implements[encoding.TextMarshaler](t.Elem()) {
			out := schema{"type": "string", "contentEncoding": "base64"}
			if input {
				return schema{"anyOf": []schema{out, {"type": "array", "items": schema{"type": "integer", "minimum": 0, "maximum": 255}}}}
			}
			return out
		}
		return schema{"type": "array", "items": b.build(t.Elem(), input)}
	case reflect.Array:
		out := schema{"type": "array", "items": b.build(t.Elem(), input)}
		if !input {
			out["minItems"] = t.Len()
			out["maxItems"] = t.Len()
		}
		return out
	}
	properties := schema{}
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		tag := strings.Split(f.Tag.Get("json"), ",")
		if f.Tag.Get("json") == "-" {
			continue
		}
		ft := f.Type
		if ft.Kind() == reflect.Pointer {
			ft = ft.Elem()
		}
		// Promoted fields require encoding/json's field dominance rules. Keep
		// embedded objects open instead of reporting a misleading closed schema.
		if f.Anonymous && tag[0] == "" && ft.Kind() == reflect.Struct {
			continue
		}
		if !f.IsExported() {
			continue
		}
		name := tag[0]
		if name == "" {
			name = f.Name
		}
		if _, duplicate := properties[name]; duplicate {
			properties[name] = schema{}
			continue
		}
		field := b.build(f.Type, input)
		for _, option := range tag[1:] {
			if option == "string" {
				switch ft.Kind() {
				case reflect.Bool, reflect.String, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr, reflect.Float32, reflect.Float64:
					field = schema{"type": "string"}
					if f.Type.Kind() == reflect.Pointer {
						field = nullable(field)
					}
				}
			}
		}
		properties[name] = field
	}
	return schema{"type": "object", "properties": properties}
}
