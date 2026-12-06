package goxis

import (
	"bytes"
	"encoding/json"
	"net/url"
	"reflect"
	"strings"
)

// adminRouteExample uses route metadata directly, including when OpenAPI is disabled.
func adminRouteExample(route routeEntry) string {
	parts := splitPath(route.path)
	for i, part := range parts {
		if routeParamName(part) != "" {
			parts[i] = "example"
		} else {
			parts[i] = url.PathEscape(part)
		}
	}
	target := "http://localhost:8080/" + strings.Join(parts, "/")
	quote := func(value string) string { return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'" }
	options := []string{"curl -X " + quote(route.method)}
	if route.protected {
		options = append(options, "-H "+quote("Authorization: Bearer <TOKEN>"))
	}
	if contract := route.contract; contract != nil {
		query := make(url.Values)
		for _, param := range contract.query {
			value := "example"
			switch param.Kind {
			case "integer", "number":
				value = "1"
			case "boolean":
				value = "true"
			}
			query.Set(param.Name, value)
		}
		if len(query) > 0 {
			target += "?" + query.Encode()
		}
		if contract.input != reflect.TypeFor[NoInput]() {
			var compact bytes.Buffer
			_ = json.Compact(&compact, adminExampleBody(contract))
			options = append(options, "-H "+quote("Content-Type: application/json"), "--data-binary "+quote(compact.String()))
		}
	}
	return strings.Join(append(options, quote(target)), " ")
}

func adminExampleBody(contract *typedContract) json.RawMessage {
	if contract == nil || contract.input == reflect.TypeFor[NoInput]() {
		return nil
	}
	builder := schemaBuilder{map[schemaKey]string{}, map[string]any{}}
	model := builder.build(contract.input, true)
	payload, _ := json.MarshalIndent(adminSample(model, builder.components, 0), "", "  ")
	return payload
}

func adminSample(model schema, components map[string]any, depth int) any {
	if depth >= 8 {
		return nil
	}
	if ref, ok := model["$ref"].(string); ok {
		target, _ := components[strings.TrimPrefix(ref, "#/components/schemas/")].(schema)
		return adminSample(target, components, depth+1)
	}
	if alternatives, ok := model["anyOf"].([]schema); ok && len(alternatives) > 0 {
		return adminSample(alternatives[0], components, depth+1)
	}
	switch model["type"] {
	case "object":
		result := map[string]any{}
		properties, _ := model["properties"].(schema)
		for name, value := range properties {
			if field, ok := value.(schema); ok {
				result[name] = adminSample(field, components, depth+1)
			}
		}
		return result
	case "array":
		return []any{}
	case "string":
		if model["format"] == "date-time" {
			return "2026-01-01T00:00:00Z"
		}
		if model["contentEncoding"] == "base64" {
			return "ZXhhbXBsZQ=="
		}
		return "example"
	case "integer", "number":
		return 1
	case "boolean":
		return true
	default:
		return nil
	}
}
