package test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/irvanmalik48/realm-api/internal/config"
	"github.com/irvanmalik48/realm-api/internal/openapi"
	"github.com/irvanmalik48/realm-api/internal/router"
	"gopkg.in/yaml.v3"
)

// The API serves its embedded copy of the spec, so it must match the one in the repository root.
func TestOpenAPI_EmbeddedCopyIsCurrent(t *testing.T) {
	root, err := os.ReadFile("../openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(root, openapi.SpecYAML) {
		t.Error("internal/openapi/openapi.yaml differs from openapi.yaml; copy the root file over it")
	}
}

func TestOpenAPI_Endpoints(t *testing.T) {
	cfg := &config.Config{
		Environment: "test",
		Port:        "8080",
		StorageDir:  t.TempDir(),
	}
	app := router.New(cfg, nil)

	// 1. Test /openapi.yaml
	reqYAML := httptest.NewRequest(http.MethodGet, "/openapi.yaml", nil)
	respYAML, err := app.Test(reqYAML, -1)
	if err != nil {
		t.Fatalf("failed to fetch /openapi.yaml: %v", err)
	}
	if respYAML.StatusCode != http.StatusOK {
		t.Errorf("expected status 200 for /openapi.yaml, got %d", respYAML.StatusCode)
	}
	bodyYAML, _ := io.ReadAll(respYAML.Body)
	var yamlMap map[string]interface{}
	if err := yaml.Unmarshal(bodyYAML, &yamlMap); err != nil {
		t.Errorf("failed to parse /openapi.yaml response as YAML: %v", err)
	}
	if v, ok := yamlMap["openapi"].(string); !ok || !strings.HasPrefix(v, "3.2") {
		t.Errorf("expected openapi version 3.2.x, got %v", yamlMap["openapi"])
	}

	// 2. Test /openapi.json
	reqJSON := httptest.NewRequest(http.MethodGet, "/openapi.json", nil)
	respJSON, err := app.Test(reqJSON, -1)
	if err != nil {
		t.Fatalf("failed to fetch /openapi.json: %v", err)
	}
	if respJSON.StatusCode != http.StatusOK {
		t.Errorf("expected status 200 for /openapi.json, got %d", respJSON.StatusCode)
	}
	bodyJSON, _ := io.ReadAll(respJSON.Body)
	var jsonMap map[string]interface{}
	if err := json.Unmarshal(bodyJSON, &jsonMap); err != nil {
		t.Errorf("failed to parse /openapi.json response as JSON: %v", err)
	}
	if v, ok := jsonMap["openapi"].(string); !ok || !strings.HasPrefix(v, "3.2") {
		t.Errorf("expected openapi version 3.2.x, got %v", jsonMap["openapi"])
	}

	// Verify telemetry paths exist in specification
	paths, ok := jsonMap["paths"].(map[string]interface{})
	if !ok {
		t.Fatal("expected paths object in openapi.json")
	}
	if _, found := paths["/telemetry"]; !found {
		t.Errorf("expected /telemetry path in openapi specification")
	}
	if _, found := paths["/v1/telemetry"]; !found {
		t.Errorf("expected /v1/telemetry path in openapi specification")
	}
	for _, pastePath := range []string{"/v1/pastes", "/v1/pastes/{slug}", "/v1/pastes/{slug}/raw"} {
		if _, found := paths[pastePath]; !found {
			t.Errorf("expected %s path in openapi specification", pastePath)
		}
	}

	// Verify telemetry & pastebin schemas exist in components
	components, ok := jsonMap["components"].(map[string]interface{})
	if !ok {
		t.Fatal("expected components object in openapi.json")
	}
	schemas, ok := components["schemas"].(map[string]interface{})
	if !ok {
		t.Fatal("expected schemas object in openapi.json")
	}
	for _, schemaName := range []string{"CPUStats", "DetailedTelemetryResponse", "DBPoolStats", "RuntimeStats", "PasteSummary", "PasteDetail", "CreatePasteRequest", "PastesListResponse"} {
		if _, found := schemas[schemaName]; !found {
			t.Errorf("expected schema %s to be defined in openapi components", schemaName)
		}
	}

	// 3. Test /docs
	reqDocs := httptest.NewRequest(http.MethodGet, "/docs", nil)
	respDocs, err := app.Test(reqDocs, -1)
	if err != nil {
		t.Fatalf("failed to fetch /docs: %v", err)
	}
	if respDocs.StatusCode != http.StatusOK {
		t.Errorf("expected status 200 for /docs, got %d", respDocs.StatusCode)
	}
	bodyDocs, _ := io.ReadAll(respDocs.Body)
	if !strings.Contains(string(bodyDocs), "Realm API Reference") {
		t.Errorf("expected /docs HTML to contain 'Realm API Reference'")
	}

	// 4. Test /v1/openapi.yaml
	reqV1YAML := httptest.NewRequest(http.MethodGet, "/v1/openapi.yaml", nil)
	respV1YAML, _ := app.Test(reqV1YAML, -1)
	if respV1YAML.StatusCode != http.StatusOK {
		t.Errorf("expected status 200 for /v1/openapi.yaml, got %d", respV1YAML.StatusCode)
	}
}
