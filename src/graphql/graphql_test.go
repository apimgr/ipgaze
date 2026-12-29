package graphql

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/ipgaze/src/swagger"
	gql "github.com/graphql-go/graphql"

	i18n "github.com/apimgr/ipgaze/src/common/i18n"
	"github.com/apimgr/ipgaze/src/server/model"
)

// setResolverDeps installs deps for the duration of the test and restores the
// previous (zero-value) deps on cleanup, so tests don't leak state.
func setResolverDeps(t *testing.T, deps Deps) {
	t.Helper()
	orig := resolverDeps
	resolverDeps = deps
	t.Cleanup(func() {
		resolverDeps = orig
	})
}

// fakeLookupIP returns a canned, realistic-looking response for any IP,
// echoing the requested IP back so tests can assert on it.
func fakeLookupIP(ip net.IP) (model.IPLookupResponse, error) {
	eu := true
	return model.IPLookupResponse{
		IP:         ip,
		IPDecimal:  big.NewInt(16909060),
		Country:    "Testland",
		CountryISO: "TL",
		CountryEU:  &eu,
		RegionName: "Test Region",
		RegionCode: "TR",
		MetroCode:  501,
		PostalCode: "12345",
		City:       "Testville",
		Latitude:   12.34,
		Longitude:  56.78,
		Timezone:   "UTC",
		ASN:        "AS64500",
		ASNOrg:     "Test Org",
		Hostname:   "host.example.test",
	}, nil
}

// resetSchema clears the package-level Schema before tests that need a clean slate.
func resetSchema() {
	Schema = gql.Schema{}
}

// ensureSchema initialises the schema if not already done, fataling on error.
func ensureSchema(t *testing.T) {
	t.Helper()
	resetSchema()
	if err := InitSchema(); err != nil {
		t.Fatalf("InitSchema failed: %v", err)
	}
}

// --- InitSchema ---

func TestInitSchema_Succeeds(t *testing.T) {
	resetSchema()
	if err := InitSchema(); err != nil {
		t.Fatalf("InitSchema() returned unexpected error: %v", err)
	}
	if Schema.QueryType() == nil {
		t.Error("Schema.QueryType() is nil after InitSchema()")
	}
}

func TestEmbeddedSchemaMatchesCodeFirstContract(t *testing.T) {
	if err := verifyEmbeddedSchemaSnapshot(); err != nil {
		t.Fatalf("embedded schema does not match the code-first contract: %v", err)
	}
}

func TestInitSchema_Idempotent(t *testing.T) {
	// Calling InitSchema twice should not panic or error
	resetSchema()
	if err := InitSchema(); err != nil {
		t.Fatal(err)
	}
	first := Schema.QueryType().Name()
	if err := InitSchema(); err != nil {
		t.Fatal(err)
	}
	if Schema.QueryType().Name() != first {
		t.Error("schema query type changed between calls")
	}
}

func TestInitSchema_ErrorViaInjection(t *testing.T) {
	// initSchemaFunc is a package-level var that allows injecting a failing implementation
	orig := initSchemaFunc
	t.Cleanup(func() { initSchemaFunc = orig })
	initSchemaFunc = func() error {
		return errors.New("injected test error")
	}
	resetSchema()
	err := InitSchema()
	if err == nil {
		t.Fatal("expected error from injected initSchemaFunc")
	}
}

// --- Schema field existence ---

func TestSchema_HasQueryFields(t *testing.T) {
	ensureSchema(t)
	qt := Schema.QueryType()
	expected := []string{
		"autodiscover", "v1Info", "v1Homepage", "v1Ip", "v1IpLookup", "v1Country", "v1City", "v1Asn",
		"health", "v1Version", "v1About", "v1Help", "v1HelpMcp", "v1Privacy", "v1Dpo", "v1Terms",
		"v1Security", "v1SecurityPolicy", "v1SecurityThanks", "v1Json", "v1CountryIso", "v1Coordinates", "v1AsnOrg", "v1PortCheck",
	}
	for _, name := range expected {
		if _, ok := qt.Fields()[name]; !ok {
			t.Errorf("schema missing expected field: %q", name)
		}
	}
}

func TestSchema_QueryFieldsComeFromRouteAdapters(t *testing.T) {
	ensureSchema(t)
	fields := Schema.QueryType().Fields()
	for _, route := range swagger.APIV1RouteDefinitions() {
		if route.Internal || route.GraphQLField == "" {
			continue
		}
		if _, exists := fields[route.GraphQLField]; !exists {
			t.Errorf("route %q declares GraphQL field %q but schema omits it", route.OperationID, route.GraphQLField)
		}
	}
}

func TestSchema_DescriptionsUseLocalizedCatalogKeys(t *testing.T) {
	routes := swagger.LocalizeRouteDefinitions("fr", swagger.APIRouteDefinitions())
	schema, err := buildSchemaForRoutes("fr", routes)
	if err != nil {
		t.Fatalf("buildSchemaForRoutes() error = %v", err)
	}
	lookup := schema.QueryType().Fields()["v1IpLookup"]
	if want := i18n.Translate("fr", "graphql.query.lookupIP.description"); lookup.Description != want || want == "graphql.query.lookupIP.description" {
		t.Fatalf("lookup description = %q, want localized %q", lookup.Description, want)
	}
	argumentFound := false
	for _, argument := range lookup.Args {
		if argument.PrivateName != "ip" {
			continue
		}
		argumentFound = true
		if want := i18n.Translate("fr", "graphql.args.lookupIP.ip"); argument.Description() != want || want == "graphql.args.lookupIP.ip" {
			t.Fatalf("lookup argument description = %q, want localized %q", argument.Description(), want)
		}
	}
	if !argumentFound {
		t.Fatal("lookup field is missing its ip argument")
	}
	var routeDescription string
	for _, route := range routes {
		if route.GraphQLField == "v1Country" {
			routeDescription = schema.QueryType().Fields()["v1Country"].Description
			if routeDescription != route.Description || route.Description == "" {
				t.Fatalf("route-backed description = %q, localized route description = %q", routeDescription, route.Description)
			}
			break
		}
	}
	if routeDescription == "" {
		t.Fatal("localized route-backed GraphQL field was not found")
	}
}

func TestSchema_GeneratedTypeAndFieldDescriptionsUseEveryLocale(t *testing.T) {
	route := swagger.Route{
		OperationID:  "v1LocalizedShape",
		Method:       http.MethodGet,
		Path:         "/api/v1/localized-shape",
		GraphQLField: "v1LocalizedShape",
		GraphQLSchema: &swagger.Schema{Type: "object", Properties: map[string]swagger.Schema{
			"sample_value": {Type: "string"},
		}},
	}
	for _, locale := range i18n.LocaleRegistry() {
		schema, err := buildSchemaForRoutes(locale.Code, []swagger.Route{route})
		if err != nil {
			t.Fatalf("build schema for %s: %v", locale.Code, err)
		}
		field := schema.QueryType().Fields()["v1LocalizedShape"]
		object, ok := field.Type.(*gql.Object)
		if !ok {
			t.Fatalf("%s generated field type = %T, want *graphql.Object", locale.Code, field.Type)
		}
		if want := i18n.TranslateFormat(locale.Code, "graphql.generated.type_description", "type", object.Name()); object.Description() != want {
			t.Errorf("%s generated type description = %q, want %q", locale.Code, object.Description(), want)
		}
		generatedField := object.Fields()["sampleValue"]
		if want := i18n.TranslateFormat(locale.Code, "graphql.generated.field_description", "field", "sampleValue"); generatedField.Description != want {
			t.Errorf("%s generated field description = %q, want %q", locale.Code, generatedField.Description, want)
		}
	}
}

func TestSchema_AllPublicDescriptionsArePresentForEveryLocale(t *testing.T) {
	const query = `{ __schema { types { kind name description fields(includeDeprecated: true) { name description args { name description } } } } }`
	for _, locale := range i18n.LocaleRegistry() {
		routes := swagger.LocalizeRouteDefinitions(locale.Code, swagger.APIRouteDefinitions())
		schema, err := buildSchemaForRoutes(locale.Code, routes)
		if err != nil {
			t.Fatalf("build schema for %s: %v", locale.Code, err)
		}
		result := gql.Do(gql.Params{Schema: schema, RequestString: query})
		if len(result.Errors) != 0 {
			t.Fatalf("introspect %s schema: %v", locale.Code, result.Errors)
		}
		schemaData := result.Data.(map[string]interface{})["__schema"].(map[string]interface{})
		for _, rawType := range schemaData["types"].([]interface{}) {
			graphqlType := rawType.(map[string]interface{})
			name := graphqlType["name"].(string)
			if strings.HasPrefix(name, "__") || name == "String" || name == "Int" || name == "Float" || name == "Boolean" || name == "ID" {
				continue
			}
			if description, _ := graphqlType["description"].(string); strings.TrimSpace(description) == "" {
				t.Errorf("%s type %s has no description", locale.Code, name)
			}
			fields, _ := graphqlType["fields"].([]interface{})
			for _, rawField := range fields {
				field := rawField.(map[string]interface{})
				fieldName := field["name"].(string)
				if description, _ := field["description"].(string); strings.TrimSpace(description) == "" {
					t.Errorf("%s field %s.%s has no description", locale.Code, name, fieldName)
				}
				for _, rawArgument := range field["args"].([]interface{}) {
					argument := rawArgument.(map[string]interface{})
					if description, _ := argument["description"].(string); strings.TrimSpace(description) == "" {
						t.Errorf("%s argument %s.%s.%s has no description", locale.Code, name, fieldName, argument["name"])
					}
				}
			}
		}
	}
}

func TestGraphQLFieldMappingCoversEveryPublicAPIGET(t *testing.T) {
	expected := map[string]string{
		"autodiscover":            "autodiscover",
		"apiGraphqlGet":           "",
		"apiHealthz":              "health",
		"apiHealthzTxt":           "health",
		"apiSwagger":              "",
		"v1Info":                  "v1Info",
		"v1Homepage":              "v1Homepage",
		"v1Ip":                    "v1Ip",
		"v1IpLookup":              "v1IpLookup",
		"v1Country":               "v1Country",
		"v1City":                  "v1City",
		"v1Asn":                   "v1Asn",
		"v1Version":               "v1Version",
		"v1About":                 "v1About",
		"v1AuthCheck":             "",
		"v1ContactGet":            "",
		"v1Dpo":                   "v1Dpo",
		"v1GraphqlGet":            "",
		"v1Healthz":               "health",
		"v1HealthzTxt":            "health",
		"v1Help":                  "v1Help",
		"v1HelpMcp":               "v1HelpMcp",
		"v1Preferences":           "",
		"v1PreferencesSync":       "",
		"v1PreferencesSyncImport": "",
		"v1TokensList":            "",
		"v1Privacy":               "v1Privacy",
		"v1Security":              "v1Security",
		"v1SecurityPolicy":        "v1SecurityPolicy",
		"v1SecurityThanks":        "v1SecurityThanks",
		"v1Swagger":               "",
		"v1Terms":                 "v1Terms",
		"v1Json":                  "v1Json",
		"v1CountryIso":            "v1CountryIso",
		"v1Coordinates":           "v1Coordinates",
		"v1AsnOrg":                "v1AsnOrg",
		"v1PortCheck":             "v1PortCheck",
		"cliBinaryV1":             "",
	}
	seen := make(map[string]bool, len(expected))
	for _, route := range swagger.APIRouteDefinitions() {
		if route.Method != http.MethodGet {
			continue
		}
		want, exists := expected[route.OperationID]
		if !exists {
			t.Errorf("public API GET %q has no GraphQL mapping decision", route.OperationID)
			continue
		}
		seen[route.OperationID] = true
		if route.GraphQLField != want {
			t.Errorf("%s GraphQL field = %q, want %q", route.OperationID, route.GraphQLField, want)
		}
		if want != "" && want != "health" && want != graphQLFieldForOperationID(route.OperationID) {
			t.Errorf("%s field %q does not follow the operationId mapping rule", route.OperationID, want)
		}
	}
	for operationID := range expected {
		if !seen[operationID] {
			t.Errorf("expected public API GET %q is missing from route definitions", operationID)
		}
	}
}

func graphQLFieldForOperationID(operationID string) string {
	field := operationID
	for _, prefix := range []string{"get", "list", "read", "fetch"} {
		if strings.HasPrefix(field, prefix) && len(field) > len(prefix) {
			field = field[len(prefix):]
			break
		}
	}
	if field == "" {
		return "get"
	}
	runes := []rune(field)
	if runes[0] >= 'A' && runes[0] <= 'Z' {
		runes[0] += 'a' - 'A'
	}
	return string(runes)
}

func TestSchema_UsesActiveRouteRegistrySnapshot(t *testing.T) {
	schema, err := buildSchemaForRoutes("en", []swagger.Route{{GraphQLField: "v1Ip", GraphQLSchema: &swagger.Schema{Type: "string"}}})
	if err != nil {
		t.Fatalf("buildSchemaForRoutes() error = %v", err)
	}
	fields := schema.QueryType().Fields()
	if _, ok := fields["v1Ip"]; !ok {
		t.Fatal("active GraphQL route was omitted from schema")
	}
	if _, ok := fields["health"]; ok {
		t.Fatal("GraphQL field without a route registry entry was included")
	}
}

func TestGenericRouteResolver_UsesTypedPathArgumentAndUnwrapsEnvelope(t *testing.T) {
	route := swagger.Route{
		OperationID:  "v1TestRead",
		Method:       http.MethodGet,
		Path:         "/api/v1/test/{id}",
		GraphQLField: "v1TestRead",
		GraphQLSchema: &swagger.Schema{Type: "object", Required: []string{"result"}, Properties: map[string]swagger.Schema{
			"result":     {Type: "string"},
			"attributes": {Type: "object", AdditionalProperties: &swagger.Schema{Type: "string"}},
		}},
		Parameters: []swagger.Parameter{{Name: "id", In: "path", Required: true, Schema: &swagger.Schema{Type: "string"}}},
		Handler: func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/v1/test/example" {
				t.Errorf("handler path = %q, want /api/v1/test/example", r.URL.Path)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"data":{"result":"typed","attributes":{"z":"last","a":"first"}}}`))
		},
	}
	schema, err := buildSchemaForRoutes("en", []swagger.Route{route})
	if err != nil {
		t.Fatalf("buildSchemaForRoutes() error = %v", err)
	}
	r := httptest.NewRequest(http.MethodPost, "/graphql", nil)
	result := gql.Do(gql.Params{Schema: schema, RequestString: `{ v1TestRead(id: "example") { result attributes { key value } } }`, Context: withRequest(context.Background(), r)})
	if len(result.Errors) != 0 {
		t.Fatalf("query errors = %v", result.Errors)
	}
	data := result.Data.(map[string]interface{})
	response := data["v1TestRead"].(map[string]interface{})
	if response["result"] != "typed" {
		t.Errorf("result = %v, want typed", response["result"])
	}
	entries, ok := response["attributes"].([]interface{})
	if !ok || len(entries) != 2 {
		t.Fatalf("attributes = %v, want two map entries", response["attributes"])
	}
	first := entries[0].(map[string]interface{})
	if first["key"] != "a" || first["value"] != "first" {
		t.Errorf("first map entry = %v, want a=first", first)
	}
}

func TestSchema_IPResponseType_HasRequiredFields(t *testing.T) {
	ensureSchema(t)
	qt := Schema.QueryType()
	lookup, ok := qt.Fields()["v1IpLookup"]
	if !ok {
		t.Fatal("field 'v1IpLookup' not found")
	}
	obj, ok := lookup.Type.(*gql.Object)
	if !ok {
		t.Fatalf("v1IpLookup type is not *gql.Object, got %T", lookup.Type)
	}
	requiredFields := []string{
		"ip", "ipDecimal", "country", "countryIso", "countryEu",
		"regionName", "regionCode", "metroCode", "zipCode", "city",
		"latitude", "longitude", "timezone", "asn", "asnOrg",
		"hostname", "userAgent",
	}
	for _, f := range requiredFields {
		if _, ok := obj.Fields()[f]; !ok {
			t.Errorf("IPResponse missing field: %q", f)
		}
	}
}

func TestSchema_PortResponseType_HasRequiredFields(t *testing.T) {
	ensureSchema(t)
	qt := Schema.QueryType()
	cp, ok := qt.Fields()["v1PortCheck"]
	if !ok {
		t.Fatal("field 'v1PortCheck' not found")
	}
	obj, ok := cp.Type.(*gql.Object)
	if !ok {
		t.Fatalf("v1PortCheck type is not *gql.Object, got %T", cp.Type)
	}
	for _, f := range []string{"ip", "port", "reachable"} {
		if _, ok := obj.Fields()[f]; !ok {
			t.Errorf("PortResponse missing field: %q", f)
		}
	}
}

func TestSchema_HealthResponseType_HasRequiredFields(t *testing.T) {
	ensureSchema(t)
	qt := Schema.QueryType()
	h, ok := qt.Fields()["health"]
	if !ok {
		t.Fatal("field 'health' not found")
	}
	obj, ok := h.Type.(*gql.Object)
	if !ok {
		t.Fatalf("health type is not *gql.Object, got %T", h.Type)
	}
	for _, f := range []string{"status", "version"} {
		if _, ok := obj.Fields()[f]; !ok {
			t.Errorf("HealthResponse missing field: %q", f)
		}
	}
}

func TestSchema_LookupIP_RequiresIPArgument(t *testing.T) {
	ensureSchema(t)
	qt := Schema.QueryType()
	lookup, ok := qt.Fields()["v1IpLookup"]
	if !ok {
		t.Fatal("field 'v1IpLookup' not found")
	}
	ipArg, ok := lookup.Args[0].PrivateName, true
	_ = ipArg
	_ = ok
	// Verify the argument exists — lookup.Args is a slice
	found := false
	for _, arg := range lookup.Args {
		if arg.PrivateName == "ip" {
			found = true
			// Argument should be NonNull(String)
			nn, isNN := arg.Type.(*gql.NonNull)
			if !isNN {
				t.Errorf("v1IpLookup 'ip' arg type = %T, want *gql.NonNull", arg.Type)
			} else if nn.OfType != gql.String {
				t.Errorf("v1IpLookup 'ip' inner type = %v, want String", nn.OfType)
			}
			break
		}
	}
	if !found {
		t.Error("v1IpLookup missing required 'ip' argument")
	}
}

func TestSchema_CheckPort_RequiresPortArgument(t *testing.T) {
	ensureSchema(t)
	qt := Schema.QueryType()
	cp, ok := qt.Fields()["v1PortCheck"]
	if !ok {
		t.Fatal("field 'v1PortCheck' not found")
	}
	found := false
	for _, arg := range cp.Args {
		if arg.PrivateName == "port" {
			found = true
			nn, isNN := arg.Type.(*gql.NonNull)
			if !isNN {
				t.Errorf("v1PortCheck 'port' arg type = %T, want *gql.NonNull", arg.Type)
			} else if nn.OfType != gql.Int {
				t.Errorf("v1PortCheck 'port' argument inner type = %v, want Int", nn.OfType)
			}
			break
		}
	}
	if !found {
		t.Error("v1PortCheck missing required 'port' argument")
	}
}

// --- Resolvers ---

func doQuery(t *testing.T, query string, vars map[string]interface{}) *gql.Result {
	t.Helper()
	ensureSchema(t)
	return gql.Do(gql.Params{
		Schema:         Schema,
		RequestString:  query,
		VariableValues: vars,
	})
}

// doQueryWithRequest is like doQuery but threads r through the resolver
// context, the way handleGraphQLQuery does for real requests — needed by
// resolvers (v1Ip and v1PortCheck) that read the caller's IP off the request.
func doQueryWithRequest(t *testing.T, r *http.Request, query string, vars map[string]interface{}) *gql.Result {
	t.Helper()
	ensureSchema(t)
	return gql.Do(gql.Params{
		Schema:         Schema,
		RequestString:  query,
		VariableValues: vars,
		Context:        withRequest(r.Context(), r),
	})
}

// fakeHealth returns a fully populated health record so tests can assert that
// GraphQL exposes every field REST does.
func fakeHealth() model.HealthResponse {
	return model.HealthResponse{
		Project:         model.ProjectInfo{Name: "IPGaze", Tagline: "See your IP", Description: "IP lookup service"},
		Status:          "healthy",
		PendingRestart:  true,
		RestartReason:   []string{"config changed"},
		DegradedReasons: []string{"server_token_invalid"},
		Version:         "1.2.3",
		GoVersion:       "go1.25.0",
		Build:           model.BuildInfo{Commit: "abc1234", Date: "2026-01-15T10:30:00Z"},
		DBType:          "sqlite",
		DBLocality:      "local",
		Uptime:          "72h13m5s",
		Mode:            "production",
		Timestamp:       time.Date(2026, 1, 15, 10, 30, 0, 0, time.UTC),
		Features: model.FeaturesInfo{
			Tor:   model.TorInfo{Enabled: true, Running: true, Status: "running", Hostname: "abc.onion"},
			I2P:   model.I2PInfo{Enabled: false, Running: false, Status: "disabled", Hostname: "", Provider: "none"},
			GeoIP: "active",
		},
		Checks: model.ChecksInfo{Database: "ok", Cache: "ok", Disk: "ok", Scheduler: "ok", Tor: "ok", I2P: "skipped"},
		Stats:  model.StatsInfo{RequestsTotal: 128401, Requests24h: 4210, ActiveConns: 7},
	}
}

func TestResolveHealth_MirrorsRESTHealthRecord(t *testing.T) {
	setResolverDeps(t, Deps{Health: fakeHealth})
	result := doQuery(t, `{ health {
		project { name tagline description }
		status pendingRestart restartReason degradedReasons version goVersion
		build { commit date }
		dbType dbLocality
		uptime mode timestamp
		features { tor { enabled running status hostname } i2p { enabled running status hostname provider } cache { fallback } geoip }
		checks { name status message }
		stats { name value }
	} }`, nil)
	if len(result.Errors) > 0 {
		t.Fatalf("query errors: %v", result.Errors)
	}
	data, ok := result.Data.(map[string]interface{})
	if !ok {
		t.Fatalf("result.Data is %T, want map", result.Data)
	}
	health, ok := data["health"].(map[string]interface{})
	if !ok {
		t.Fatalf("health is %T, want map", data["health"])
	}
	if health["status"] != "healthy" {
		t.Errorf("health.status = %v, want healthy", health["status"])
	}
	if health["version"] != "1.2.3" {
		t.Errorf("health.version = %v, want 1.2.3", health["version"])
	}
	if health["goVersion"] != "go1.25.0" {
		t.Errorf("health.goVersion = %v, want go1.25.0", health["goVersion"])
	}
	if health["dbType"] != "sqlite" || health["dbLocality"] != "local" {
		t.Errorf("health database fields = %v/%v, want sqlite/local", health["dbType"], health["dbLocality"])
	}
	if health["pendingRestart"] != true {
		t.Errorf("health.pendingRestart = %v, want true", health["pendingRestart"])
	}
	if got := health["degradedReasons"].([]interface{}); len(got) != 1 || got[0] != "server_token_invalid" {
		t.Errorf("health.degradedReasons = %v, want server_token_invalid", health["degradedReasons"])
	}
	if health["timestamp"] != "2026-01-15T10:30:00Z" {
		t.Errorf("health.timestamp = %v, want 2026-01-15T10:30:00Z", health["timestamp"])
	}
	project, ok := health["project"].(map[string]interface{})
	if !ok || project["name"] != "IPGaze" {
		t.Errorf("health.project = %v, want name IPGaze", health["project"])
	}
	features, ok := health["features"].(map[string]interface{})
	if !ok {
		t.Fatalf("health.features is %T, want map", health["features"])
	}
	i2p, ok := features["i2p"].(map[string]interface{})
	if !ok || i2p["provider"] != "none" {
		t.Errorf("health.features.i2p = %v, want provider none", features["i2p"])
	}
	cache, ok := features["cache"].(map[string]interface{})
	if !ok || cache["fallback"] != false {
		t.Errorf("health.features.cache = %v, want fallback false", features["cache"])
	}
	if features["geoip"] != "active" {
		t.Errorf("health.features.geoip = %v, want active", features["geoip"])
	}
	stats, ok := health["stats"].([]interface{})
	if !ok {
		t.Fatalf("health.stats is %T, want entry list", health["stats"])
	}
	foundTotal := false
	for _, raw := range stats {
		entry := raw.(map[string]interface{})
		if entry["name"] == "requests_total" && entry["value"] == int64(128401) {
			foundTotal = true
		}
	}
	if !foundTotal {
		t.Errorf("health.stats = %v, missing requests_total=128401", stats)
	}
}

// TestGraphQLHealthMirrorsRESTFieldCount pins the GraphQL health type to the
// REST model.HealthResponse field set, so adding a REST field without adding
// the GraphQL one is a test failure rather than a silent divergence.
func TestGraphQLHealthMirrorsRESTFieldCount(t *testing.T) {
	ensureSchema(t)
	healthType, ok := Schema.TypeMap()["HealthResponse"].(*gql.Object)
	if !ok {
		t.Fatal("HealthResponse type is missing from the schema")
	}
	restFields := reflect.TypeOf(model.HealthResponse{}).NumField()
	if got := len(healthType.Fields()); got != restFields {
		t.Errorf("GraphQL HealthResponse has %d fields, REST model.HealthResponse has %d", got, restFields)
	}
}

func TestResolveHealth_ErrorsWithoutDeps(t *testing.T) {
	setResolverDeps(t, Deps{})
	result := doQuery(t, `{ health { status } }`, nil)
	if len(result.Errors) == 0 {
		t.Fatal("expected an error when the health dependency is not configured")
	}
}

func TestResolveV1IP_WithDepsAndRequest_ReturnsCallerIP(t *testing.T) {
	setResolverDeps(t, Deps{
		ClientIP: func(r *http.Request, allowOverride bool) (net.IP, error) {
			return net.ParseIP("203.0.113.7"), nil
		},
	})
	r := httptest.NewRequest(http.MethodGet, "/graphql", nil)
	result := doQueryWithRequest(t, r, `{ v1Ip { ip } }`, nil)
	if len(result.Errors) > 0 {
		t.Fatalf("query errors: %v", result.Errors)
	}
	data := result.Data.(map[string]interface{})
	response := data["v1Ip"].(map[string]interface{})
	if response["ip"] != "203.0.113.7" {
		t.Errorf("v1Ip.ip = %v, want 203.0.113.7", response["ip"])
	}
}

func TestResolveV1IP_NoDeps_ReturnsError(t *testing.T) {
	setResolverDeps(t, Deps{})
	r := httptest.NewRequest(http.MethodGet, "/graphql", nil)
	result := doQueryWithRequest(t, r, `{ v1Ip { ip } }`, nil)
	if len(result.Errors) == 0 {
		t.Error("expected error when resolver deps are not configured")
	}
}

func TestResolveV1IP_NoRequestContext_ReturnsError(t *testing.T) {
	setResolverDeps(t, Deps{
		ClientIP: func(r *http.Request, allowOverride bool) (net.IP, error) {
			return net.ParseIP("203.0.113.7"), nil
		},
	})
	result := doQuery(t, `{ v1Ip { ip } }`, nil)
	if len(result.Errors) == 0 {
		t.Error("expected error when no *http.Request is in context")
	}
}

func TestResolveLookupIP_EchosIPAndGeoData(t *testing.T) {
	setResolverDeps(t, Deps{LookupIP: fakeLookupIP})
	result := doQuery(t, `{ v1IpLookup(ip: "1.2.3.4") { ip country city asn } }`, nil)
	if len(result.Errors) > 0 {
		t.Fatalf("query errors: %v", result.Errors)
	}
	data := result.Data.(map[string]interface{})
	ip, ok := data["v1IpLookup"].(map[string]interface{})
	if !ok {
		t.Fatalf("v1IpLookup is %T, want map", data["v1IpLookup"])
	}
	if ip["ip"] != "1.2.3.4" {
		t.Errorf("v1IpLookup.ip = %v, want 1.2.3.4", ip["ip"])
	}
	if ip["country"] != "Testland" {
		t.Errorf("v1IpLookup.country = %v, want Testland", ip["country"])
	}
	if ip["asn"] != "AS64500" {
		t.Errorf("v1IpLookup.asn = %v, want AS64500", ip["asn"])
	}
}

func TestGeoIPContentRestrictionFilterRunsForGraphQLResolvers(t *testing.T) {
	filterCalls := 0
	setResolverDeps(t, Deps{
		ClientIP: func(r *http.Request, allowOverride bool) (net.IP, error) {
			return net.ParseIP("203.0.113.7"), nil
		},
		LookupIP: fakeLookupIP,
		FilterLookup: func(r *http.Request, response model.IPLookupResponse) model.IPLookupResponse {
			if r == nil {
				t.Error("content restriction filter received nil request")
			}
			filterCalls++
			response.Country = ""
			return response
		},
	})
	r := httptest.NewRequest(http.MethodPost, "/graphql", nil)
	for _, query := range []string{
		`{ v1IpLookup(ip: "203.0.113.7") { country } }`,
		`{ v1IpLookup(ip: "1.2.3.4") { country } }`,
	} {
		result := doQueryWithRequest(t, r, query, nil)
		if len(result.Errors) > 0 {
			t.Fatalf("query %s errors: %v", query, result.Errors)
		}
		data := result.Data.(map[string]interface{})
		var value map[string]interface{}
		for _, raw := range data {
			value = raw.(map[string]interface{})
		}
		if value["country"] != "" {
			t.Fatalf("query %s returned restricted country %v", query, value["country"])
		}
	}
	if filterCalls != 2 {
		t.Fatalf("restriction filter calls = %d, want 2", filterCalls)
	}
}

func TestResolveLookupIP_IPv6(t *testing.T) {
	setResolverDeps(t, Deps{LookupIP: fakeLookupIP})
	result := doQuery(t, `{ v1IpLookup(ip: "2001:db8::1") { ip } }`, nil)
	if len(result.Errors) > 0 {
		t.Fatalf("query errors: %v", result.Errors)
	}
	data := result.Data.(map[string]interface{})
	ip := data["v1IpLookup"].(map[string]interface{})
	if ip["ip"] != "2001:db8::1" {
		t.Errorf("v1IpLookup.ip = %v, want 2001:db8::1", ip["ip"])
	}
}

func TestResolveLookupIP_InvalidIPErrors(t *testing.T) {
	setResolverDeps(t, Deps{LookupIP: fakeLookupIP})
	result := doQuery(t, `{ v1IpLookup(ip: "not-an-ip") { ip } }`, nil)
	if len(result.Errors) == 0 {
		t.Error("expected error for an invalid IP address")
	}
}

func TestResolveLookupIP_NoDeps_ReturnsError(t *testing.T) {
	setResolverDeps(t, Deps{})
	result := doQuery(t, `{ v1IpLookup(ip: "1.2.3.4") { ip } }`, nil)
	if len(result.Errors) == 0 {
		t.Error("expected error when resolver deps are not configured")
	}
}

func TestResolveLookupIP_MissingArgErrors(t *testing.T) {
	// Omitting the required 'ip' argument should produce a GraphQL error
	ensureSchema(t)
	result := gql.Do(gql.Params{
		Schema:        Schema,
		RequestString: `{ v1IpLookup { ip } }`,
	})
	if len(result.Errors) == 0 {
		t.Error("expected error when 'ip' argument is missing")
	}
}

// newLocalListener opens a real TCP listener on an ephemeral port so tests
// can exercise a genuinely reachable port without depending on the network.
func newLocalListener(t *testing.T) (net.Listener, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to open local listener: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	port := ln.Addr().(*net.TCPAddr).Port
	return ln, port
}

func TestResolveCheckPort_OpenPort_Reachable(t *testing.T) {
	ln, port := newLocalListener(t)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	setResolverDeps(t, Deps{
		ClientIP: func(r *http.Request, allowOverride bool) (net.IP, error) {
			return net.ParseIP("127.0.0.1"), nil
		},
		CheckPort: func(ip net.IP, p uint64) (bool, error) {
			conn, err := net.Dial("tcp", net.JoinHostPort(ip.String(), fmt.Sprintf("%d", p)))
			if err != nil {
				return false, nil
			}
			_ = conn.Close()
			return true, nil
		},
	})
	r := httptest.NewRequest(http.MethodGet, "/graphql", nil)
	result := doQueryWithRequest(t, r, fmt.Sprintf(`{ v1PortCheck(port: %d) { ip port reachable } }`, port), nil)
	if len(result.Errors) > 0 {
		t.Fatalf("query errors: %v", result.Errors)
	}
	data := result.Data.(map[string]interface{})
	cp := data["v1PortCheck"].(map[string]interface{})
	if cp["reachable"] != true {
		t.Errorf("v1PortCheck.reachable = %v, want true for an open local port", cp["reachable"])
	}
	if cp["ip"] != "127.0.0.1" {
		t.Errorf("v1PortCheck.ip = %v, want 127.0.0.1", cp["ip"])
	}
}

func TestResolveCheckPort_ClosedPort_NotReachable(t *testing.T) {
	// Open and immediately close a listener to get a port that is very
	// likely to refuse new connections for the duration of the test.
	ln, port := newLocalListener(t)
	_ = ln.Close()

	setResolverDeps(t, Deps{
		ClientIP: func(r *http.Request, allowOverride bool) (net.IP, error) {
			return net.ParseIP("127.0.0.1"), nil
		},
		CheckPort: func(ip net.IP, p uint64) (bool, error) {
			conn, err := net.Dial("tcp", net.JoinHostPort(ip.String(), fmt.Sprintf("%d", p)))
			if err != nil {
				return false, nil
			}
			_ = conn.Close()
			return true, nil
		},
	})
	r := httptest.NewRequest(http.MethodGet, "/graphql", nil)
	result := doQueryWithRequest(t, r, fmt.Sprintf(`{ v1PortCheck(port: %d) { ip port reachable } }`, port), nil)
	if len(result.Errors) > 0 {
		t.Fatalf("query errors: %v", result.Errors)
	}
	data := result.Data.(map[string]interface{})
	cp := data["v1PortCheck"].(map[string]interface{})
	if cp["reachable"] != false {
		t.Errorf("v1PortCheck.reachable = %v, want false for a closed local port", cp["reachable"])
	}
}

func TestResolveCheckPort_NoDeps_ReturnsError(t *testing.T) {
	setResolverDeps(t, Deps{})
	r := httptest.NewRequest(http.MethodGet, "/graphql", nil)
	result := doQueryWithRequest(t, r, `{ v1PortCheck(port: 443) { reachable } }`, nil)
	if len(result.Errors) == 0 {
		t.Error("expected error when resolver deps are not configured")
	}
}

func TestResolveCheckPort_NoRequestContext_ReturnsError(t *testing.T) {
	setResolverDeps(t, Deps{
		ClientIP: func(r *http.Request, allowOverride bool) (net.IP, error) {
			return net.ParseIP("127.0.0.1"), nil
		},
		CheckPort: func(ip net.IP, p uint64) (bool, error) { return true, nil },
	})
	result := doQuery(t, `{ v1PortCheck(port: 443) { reachable } }`, nil)
	if len(result.Errors) == 0 {
		t.Error("expected error when no *http.Request is in context")
	}
}

func TestResolveCheckPort_InvalidPortErrors(t *testing.T) {
	setResolverDeps(t, Deps{
		ClientIP: func(r *http.Request, allowOverride bool) (net.IP, error) {
			return net.ParseIP("127.0.0.1"), nil
		},
		CheckPort: func(ip net.IP, p uint64) (bool, error) { return true, nil },
	})
	r := httptest.NewRequest(http.MethodGet, "/graphql", nil)
	result := doQueryWithRequest(t, r, `{ v1PortCheck(port: 0) { reachable } }`, nil)
	if len(result.Errors) == 0 {
		t.Error("expected error for an out-of-range port")
	}
}

func TestResolveCheckPort_MissingPortErrors(t *testing.T) {
	ensureSchema(t)
	result := gql.Do(gql.Params{
		Schema:        Schema,
		RequestString: `{ v1PortCheck { port } }`,
	})
	if len(result.Errors) == 0 {
		t.Error("expected error when 'port' argument is missing")
	}
}

// --- getTheme ---

func TestGetTheme_DefaultDark(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	if got := getTheme(r); got != "dark" {
		t.Errorf("getTheme (no cookie) = %q, want dark", got)
	}
}

func TestGetTheme_LightCookie(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
	if got := getTheme(r); got != "light" {
		t.Errorf("getTheme (light cookie) = %q, want light", got)
	}
}

func TestGetTheme_DarkCookie(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.AddCookie(&http.Cookie{Name: "theme", Value: "dark"})
	if got := getTheme(r); got != "dark" {
		t.Errorf("getTheme (dark cookie) = %q, want dark", got)
	}
}

func TestGetTheme_AutoCookie(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.AddCookie(&http.Cookie{Name: "theme", Value: "auto"})
	if got := getTheme(r); got != "auto" {
		t.Errorf("getTheme (auto cookie) = %q, want auto", got)
	}
}

func TestGetTheme_InvalidCookieDefaultsDark(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.AddCookie(&http.Cookie{Name: "theme", Value: "hacker"})
	if got := getTheme(r); got != "dark" {
		t.Errorf("getTheme (invalid cookie) = %q, want dark", got)
	}
}

// --- getGraphiQLThemeCSS ---

func TestGetGraphiQLThemeCSS_Dark(t *testing.T) {
	css := getGraphiQLThemeCSS("dark")
	if !strings.Contains(css, "html.theme-dark .graphiql-container") || !strings.Contains(css, "--color-base:") {
		t.Error("dark theme CSS should bind GraphiQL roles to the shared palette")
	}
}

func TestGetGraphiQLThemeCSS_Light(t *testing.T) {
	css := getGraphiQLThemeCSS("light")
	if !strings.Contains(css, "html.theme-light .graphiql-container") || !strings.Contains(css, "--color-base:") {
		t.Error("light theme CSS should bind GraphiQL roles to the shared palette")
	}
}

func TestGetGraphiQLThemeCSS_AutoFollowsSystemPreference(t *testing.T) {
	css := getGraphiQLThemeCSS("auto")
	if !strings.Contains(css, "@media (prefers-color-scheme: light)") || !strings.Contains(css, "html.theme-auto .graphiql-container") {
		t.Error("auto theme should provide dark defaults and light system overrides")
	}
}

func TestGetGraphiQLThemeCSS_EmptyString_FallsThroughToDark(t *testing.T) {
	css := getGraphiQLThemeCSS("")
	if !strings.Contains(css, "html.theme-dark .graphiql-container") {
		t.Error("empty theme string should retain the dark palette")
	}
}

// --- Handler ---

func TestHandler_GET_ServesGraphiQL(t *testing.T) {
	resetSchema()
	h := Handler(GraphQLHandlerConfig{Version: "1.0.0", CommitID: "abc123"})
	req := httptest.NewRequest(http.MethodGet, "/graphql", nil)
	rec := httptest.NewRecorder()
	h(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("GET /graphql status = %d, want 200", rec.Code)
	}
	ct := rec.Header().Get("Content-Type")
	if !strings.HasPrefix(ct, "text/html") {
		t.Errorf("Content-Type = %q, want text/html prefix", ct)
	}
	body := rec.Body.String()
	// The HTML includes "GraphQL" in the title and explorer UI.
	if !strings.Contains(body, "GraphQL") {
		t.Error("GraphQL HTML missing 'GraphQL' string")
	}
	if !strings.Contains(body, "<!DOCTYPE html>") {
		t.Error("response missing DOCTYPE")
	}
}

func TestHandler_GET_ExecutesGraphQLQuery(t *testing.T) {
	resetSchema()
	h := Handler(GraphQLHandlerConfig{Health: func() model.HealthResponse { return fakeHealth() }})
	req := httptest.NewRequest(http.MethodGet, "/graphql?query=%7Bhealth%7Bstatus%7D%7D", nil)
	rec := httptest.NewRecorder()
	h(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("GET GraphQL query response = %d %q: %s", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"status": "healthy"`) {
		t.Fatalf("GET GraphQL query omitted health status: %s", rec.Body.String())
	}
}

func TestHandler_GET_HealthUsesRequestLocalizedBranding(t *testing.T) {
	resetSchema()
	h := Handler(GraphQLHandlerConfig{
		HealthForRequest: func(r *http.Request) model.HealthResponse {
			language := "en"
			if strings.HasPrefix(r.Header.Get("Accept-Language"), "fr") {
				language = "fr"
			}
			return model.HealthResponse{Project: model.ProjectInfo{Tagline: language}}
		},
	})
	req := httptest.NewRequest(http.MethodGet, "/graphql?query=%7Bhealth%7Bproject%7Btagline%7D%7D%7D", nil)
	req.Header.Set("Accept-Language", "fr")
	rec := httptest.NewRecorder()
	h(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"tagline": "fr"`) {
		t.Fatalf("localized GraphQL health response = %d %s", rec.Code, rec.Body.String())
	}
}

func TestHandler_API_GETRequiresQueryParameter(t *testing.T) {
	resetSchema()
	h := Handler(GraphQLHandlerConfig{})
	for _, path := range []string{"/api/v1/server/graphql", "/api/graphql"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		h(rec, req)
		if rec.Code != http.StatusUnprocessableEntity {
			t.Errorf("GET %s status = %d, want 422", path, rec.Code)
		}
		if got, want := rec.Header().Get("Content-Type"), "application/graphql-response+json"; got != want {
			t.Errorf("GET %s Content-Type = %q, want %q", path, got, want)
		}
		var response map[string]interface{}
		if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
			t.Fatalf("decode GET %s GraphQL error: %v", path, err)
		}
		if _, exists := response["data"]; exists {
			t.Errorf("GET %s missing-query response must omit data: %#v", path, response)
		}
		graphqlErrors, ok := response["errors"].([]interface{})
		if !ok || len(graphqlErrors) != 1 {
			t.Fatalf("GET %s errors = %#v, want one error", path, response["errors"])
		}
		graphqlError := graphqlErrors[0].(map[string]interface{})
		if graphqlError["message"] != "Missing required query parameter: query" {
			t.Errorf("GET %s error message = %#v", path, graphqlError["message"])
		}
		extensions, ok := graphqlError["extensions"].(map[string]interface{})
		if !ok || extensions["code"] != "VALIDATION_FAILED" || extensions["status"] != float64(http.StatusUnprocessableEntity) {
			t.Errorf("GET %s extensions = %#v, want VALIDATION_FAILED / 422", path, graphqlError["extensions"])
		}
	}
}

func TestHandler_GET_RejectsMutation(t *testing.T) {
	resetSchema()
	h := Handler(GraphQLHandlerConfig{})
	req := httptest.NewRequest(http.MethodGet, "/graphql?query=mutation%20%7B%20noop%20%7D", nil)
	rec := httptest.NewRecorder()
	h(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET GraphQL mutation status = %d, want 405: %s", rec.Code, rec.Body.String())
	}
}

func TestHandler_GET_DoesNotReflectRequestPathIntoGraphiQLHTML(t *testing.T) {
	resetSchema()
	h := Handler(GraphQLHandlerConfig{Version: "v1", CommitID: "test"})
	req := httptest.NewRequest(http.MethodGet, "/%22%20onmouseover=alert(1)/graphql", nil)
	rec := httptest.NewRecorder()
	h(rec, req)

	if strings.Contains(rec.Body.String(), "onmouseover=alert(1)") {
		t.Fatal("GraphiQL HTML reflected untrusted request path")
	}
	if !strings.Contains(rec.Body.String(), `href="/api/v1/server/graphql"`) {
		t.Fatal("GraphiQL HTML is missing the canonical GraphQL endpoint")
	}
}

func TestHandler_GET_RenderUIErrorReturnsInternalServerError(t *testing.T) {
	resetSchema()
	h := Handler(GraphQLHandlerConfig{RenderUI: func(http.ResponseWriter, *http.Request, string) error {
		return errors.New("template render failed")
	}})
	req := httptest.NewRequest(http.MethodGet, "/graphql", nil)
	req.Header.Set("Accept-Language", "fr")
	rec := httptest.NewRecorder()

	h(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusInternalServerError)
	}
	if rec.Body.Len() == 0 {
		t.Fatal("render failure returned an empty response")
	}
	want := i18n.T(i18n.WithLang(req.Context(), i18n.DetectLocale(req)), "errors.server_error")
	if strings.TrimSpace(rec.Body.String()) != want {
		t.Fatalf("render error body = %q, want translated %q", strings.TrimSpace(rec.Body.String()), want)
	}
}

func TestHandler_GET_DarkThemeByDefault(t *testing.T) {
	resetSchema()
	h := Handler(GraphQLHandlerConfig{Version: "v0.1", CommitID: "x"})
	req := httptest.NewRequest(http.MethodGet, "/graphql", nil)
	rec := httptest.NewRecorder()
	h(rec, req)
	body := rec.Body.String()
	if !strings.Contains(body, "/server/docs/graphql/theme.css?theme=dark") || !strings.Contains(body, "graphiql-3.9.0.min.js") {
		t.Error("default dark theme stylesheet is not linked")
	}
}

func TestHandler_GET_LightThemeViaCookie(t *testing.T) {
	resetSchema()
	h := Handler(GraphQLHandlerConfig{Version: "v0.1", CommitID: "x"})
	req := httptest.NewRequest(http.MethodGet, "/graphql", nil)
	req.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
	rec := httptest.NewRecorder()
	h(rec, req)
	body := rec.Body.String()
	if !strings.Contains(body, "/server/docs/graphql/theme.css?theme=light") || !strings.Contains(body, "graphiql-3.9.0.min.js") {
		t.Error("light theme stylesheet is not linked when the light cookie is set")
	}
}

func TestHandler_POST_ExecutesQuery(t *testing.T) {
	resetSchema()
	h := Handler(GraphQLHandlerConfig{Version: "v1", CommitID: "deadbeef", Health: fakeHealth})
	body := `{"query":"{ health { status } }"}`
	req := httptest.NewRequest(http.MethodPost, "/graphql", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("POST /graphql status = %d, want 200", rec.Code)
	}
	ct := rec.Header().Get("Content-Type")
	if !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	var resp map[string]interface{}
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	data, ok := resp["data"].(map[string]interface{})
	if !ok {
		t.Fatalf("response.data is %T", resp["data"])
	}
	health, ok := data["health"].(map[string]interface{})
	if !ok {
		t.Fatalf("response.data.health is %T", data["health"])
	}
	if health["status"] != "healthy" {
		t.Errorf("health.status = %v, want healthy", health["status"])
	}
}

func TestHandler_POST_AuthCheckIsNotExposed(t *testing.T) {
	resetSchema()
	h := Handler(GraphQLHandlerConfig{})
	req := httptest.NewRequest(http.MethodPost, "/graphql", strings.NewReader(`{"query":"{ authCheck }"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h(rec, req)
	if !strings.Contains(rec.Body.String(), "Invalid request format") {
		t.Fatalf("authCheck should be rejected with the canonical GraphQL error: %s", rec.Body.String())
	}
}

func TestHandler_POST_ContactFormIsNotExposed(t *testing.T) {
	resetSchema()
	h := Handler(GraphQLHandlerConfig{})
	req := httptest.NewRequest(http.MethodPost, "/graphql", strings.NewReader(`{"query":"{ contactForm }"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h(rec, req)
	var response struct {
		Errors []struct {
			Message    string                 `json:"message"`
			Extensions map[string]interface{} `json:"extensions"`
		} `json:"errors"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&response); err != nil {
		t.Fatalf("decode GraphQL error response: %v", err)
	}
	if rec.Code != http.StatusOK || len(response.Errors) != 1 {
		t.Fatalf("GraphQL response = %d with %d errors, want 200 with one GraphQL error", rec.Code, len(response.Errors))
	}
	if response.Errors[0].Message != "Invalid request format" {
		t.Fatalf("contactForm error = %q, want the canonical GraphQL error", response.Errors[0].Message)
	}
	if response.Errors[0].Extensions["code"] != "BAD_REQUEST" || response.Errors[0].Extensions["status"] != float64(http.StatusBadRequest) {
		t.Errorf("unknown-field extensions = %#v, want BAD_REQUEST / 400", response.Errors[0].Extensions)
	}
}

func TestHandler_POST_InvalidJSON(t *testing.T) {
	resetSchema()
	h := Handler(GraphQLHandlerConfig{})
	req := httptest.NewRequest(http.MethodPost, "/graphql", strings.NewReader("not json"))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400 for invalid JSON body", rec.Code)
	}
}

func TestHandler_POST_EmptyBody(t *testing.T) {
	resetSchema()
	h := Handler(GraphQLHandlerConfig{})
	req := httptest.NewRequest(http.MethodPost, "/graphql", bytes.NewReader([]byte{}))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h(rec, req)
	// Empty body is invalid JSON — expect 400
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400 for empty body", rec.Code)
	}
}

func TestHandler_PUT_MethodNotAllowed(t *testing.T) {
	resetSchema()
	h := Handler(GraphQLHandlerConfig{})
	req := httptest.NewRequest(http.MethodPut, "/graphql", nil)
	rec := httptest.NewRecorder()
	h(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want 405 for PUT", rec.Code)
	}
}

func TestHandler_DELETE_MethodNotAllowed(t *testing.T) {
	resetSchema()
	h := Handler(GraphQLHandlerConfig{})
	req := httptest.NewRequest(http.MethodDelete, "/graphql", nil)
	rec := httptest.NewRecorder()
	h(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want 405 for DELETE", rec.Code)
	}
}

func TestHandler_SchemaInitFailure_Returns500(t *testing.T) {
	// Inject a failing initSchemaFunc so Handler cannot build the schema
	orig := initSchemaFunc
	t.Cleanup(func() {
		initSchemaFunc = orig
		resetSchema()
	})
	initSchemaFunc = func() error {
		return errors.New("test schema init failure")
	}
	resetSchema()
	h := Handler(GraphQLHandlerConfig{})
	req := httptest.NewRequest(http.MethodGet, "/graphql", nil)
	rec := httptest.NewRecorder()
	h(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want 500 when schema init fails", rec.Code)
	}
}

func TestHandler_POST_WithVariables(t *testing.T) {
	resetSchema()
	h := Handler(GraphQLHandlerConfig{Version: "v1", CommitID: "x", LookupIP: fakeLookupIP})
	body := `{"query":"query LookupIP($ip: String!) { v1IpLookup(ip: $ip) { ip } }","variables":{"ip":"10.0.0.1"}}`
	req := httptest.NewRequest(http.MethodPost, "/graphql", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", rec.Code)
	}
	var resp map[string]interface{}
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decode error: %v", err)
	}
	data, ok := resp["data"].(map[string]interface{})
	if !ok {
		t.Fatalf("data is %T", resp["data"])
	}
	lookup, ok := data["v1IpLookup"].(map[string]interface{})
	if !ok {
		t.Fatalf("v1IpLookup is %T", data["v1IpLookup"])
	}
	if lookup["ip"] != "10.0.0.1" {
		t.Errorf("ip = %v, want 10.0.0.1", lookup["ip"])
	}
}

func TestHandler_POST_UnknownField_ReturnsGraphQLError(t *testing.T) {
	resetSchema()
	h := Handler(GraphQLHandlerConfig{})
	body := `{"query":"{ nonexistentField { foo } }"}`
	req := httptest.NewRequest(http.MethodPost, "/graphql", strings.NewReader(body))
	req.Header.Set("Accept-Language", "fr")
	rec := httptest.NewRecorder()
	h(rec, req)
	// Status is 200 — GraphQL errors are embedded in the response body
	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200 (GraphQL errors in body)", rec.Code)
	}
	var resp map[string]interface{}
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decode error: %v", err)
	}
	if resp["errors"] == nil {
		t.Error("expected 'errors' key in response for unknown field query")
	} else {
		graphqlErrors := resp["errors"].([]interface{})
		if len(graphqlErrors) == 0 {
			t.Fatal("expected at least one GraphQL error")
		}
		firstError := graphqlErrors[0].(map[string]interface{})
		if got, want := firstError["message"], i18n.Translate("fr", "errors.bad_request"); got != want {
			t.Errorf("localized validation message = %v, want %q", got, want)
		}
		extensions := firstError["extensions"].(map[string]interface{})
		if extensions["code"] != "BAD_REQUEST" || extensions["status"] != float64(http.StatusBadRequest) {
			t.Errorf("validation error extensions = %#v, want BAD_REQUEST / 400", extensions)
		}
	}
}

// --- serveGraphiQL HTML content ---

func TestServeGraphiQL_ContainsScriptTags(t *testing.T) {
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/graphql", nil)
	serveGraphiQL(w, r, GraphQLHandlerConfig{Version: "1.2.3", CommitID: "abc"})
	body := w.Body.String()
	if !strings.Contains(body, "<script") {
		t.Error("GraphQL Explorer HTML missing <script> tags")
	}
	// The UI title is "IPGaze GraphQL Explorer".
	if !strings.Contains(body, "GraphQL") {
		t.Error("GraphQL Explorer HTML missing 'GraphQL' string")
	}
}

func TestServeGraphiQLUsesConfiguredAPIVersion(t *testing.T) {
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/graphql", nil)
	serveGraphiQL(w, r, GraphQLHandlerConfig{APIVersion: "v2"})
	if !strings.Contains(w.Body.String(), `data-endpoint="/api/v2/server/graphql"`) {
		t.Fatalf("GraphiQL did not use configured API version: %s", w.Body.String())
	}
}

func TestServeGraphiQL_ContentTypeHTML(t *testing.T) {
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/graphql", nil)
	serveGraphiQL(w, r, GraphQLHandlerConfig{})
	ct := w.Header().Get("Content-Type")
	if !strings.HasPrefix(ct, "text/html") {
		t.Errorf("Content-Type = %q, want text/html prefix", ct)
	}
}

func TestServeGraphiQL_LangAttribute(t *testing.T) {
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/graphql", nil)
	r.Header.Set("Accept-Language", "en")
	serveGraphiQL(w, r, GraphQLHandlerConfig{})
	body := w.Body.String()
	if !strings.Contains(body, `lang="`) {
		t.Error("GraphiQL HTML missing lang attribute on html element")
	}
}
