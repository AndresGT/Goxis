package engine

import (
	"os/exec"
	"strings"
	"testing"
)

// Keep the native transport and its executable independent of the legacy app,
// including transitive imports that would silently bring net/http back.
func TestNativeDependencyBoundary(t *testing.T) {
	cmd := exec.Command("go", "list", "-deps", ".", "../examples/enginedemo", "../app", "../middleware", "../examples/appdemo")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("dependency inspection: %v\n%s", err, output)
	}
	for _, dependency := range strings.Fields(string(output)) {
		if dependency == "net/http" || strings.HasPrefix(dependency, "net/http/") {
			t.Fatalf("native HTTP transport depends on %s", dependency)
		}
	}
}
