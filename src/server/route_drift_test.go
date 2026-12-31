package server

import (
	"bufio"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/apimgr/ipgaze/src/config"
	"github.com/apimgr/ipgaze/src/graphql"
	appmode "github.com/apimgr/ipgaze/src/mode"
	"github.com/apimgr/ipgaze/src/server/handler"
	"github.com/apimgr/ipgaze/src/swagger"
	"github.com/go-chi/chi/v5"
)

var (
	markdownCellPath = regexp.MustCompile("`(/[^`]*)`")
	pathParameter    = regexp.MustCompile(`\{[^{}]+\}`)
)

func TestRouteInventoryMatchesRuntimeRouterAndOpenAPI(t *testing.T) {
	template, err := readRouteInventory("../../AI.md", false)
	if err != nil {
		t.Fatal(err)
	}
	templatePages, err := readDocumentedFrontendPagePaths("../../AI.md")
	if err != nil {
		t.Fatal(err)
	}
	project, err := readRouteInventory("../../IDEA.md", true)
	if err != nil {
		t.Fatal(err)
	}
	projectPages, err := readRouteInventorySection("../../IDEA.md", true, "### Page routes")
	if err != nil {
		t.Fatal(err)
	}
	pageSectionExists, err := hasMarkdownHeading("../../IDEA.md", "### Page routes")
	if err != nil {
		t.Fatal(err)
	}
	if !pageSectionExists {
		t.Fatal("IDEA.md has no `### Page routes` section")
	}
	if len(project) == 0 {
		t.Fatal("IDEA.md has no parseable `### API routes` inventory")
	}
	projectAPI, err := readRouteInventorySection("../../IDEA.md", true, "### API routes")
	if err != nil {
		t.Fatal(err)
	}
	projectCompatibility, err := readDocumentedCompatibilityRoutes("../../IDEA.md")
	if err != nil {
		t.Fatal(err)
	}
	for key := range projectPages {
		if projectAPI[key] {
			t.Errorf("IDEA.md route %s appears in both API and page inventories", key)
		}
		_, path, _ := strings.Cut(key, " ")
		if strings.HasPrefix(path, "/api/") || path == "/mcp" {
			t.Errorf("IDEA.md page inventory contains API route %s", key)
		}
	}

	srv := testServer()
	srv.SwaggerHandler = http.NotFound
	srv.SwaggerJSONHandler = http.NotFound
	srv.GraphQLHandler = http.NotFound
	srv.Handler()
	routes := srv.RegisteredAPIRoutes()
	spec := swagger.GenerateSpec(swagger.SwaggerHandlerConfig{RegisteredRoutes: srv.RegisteredAPIRoutes}, "http://localhost", "en")
	actual := make(map[string]bool, len(routes))
	byKey := make(map[string]swagger.Route, len(routes))
	for _, route := range routes {
		key := inventoryRouteKey(route.Method, route.Path)
		actual[key] = true
		byKey[key] = route
		if route.Kind == "page" || route.Kind == "compatibility" || route.Internal || !route.Listed {
			if item, ok := spec.Paths[route.Path]; ok && routeOperation(item, route.Method) != nil {
				t.Errorf("non-API runtime route %s leaked into generated OpenAPI", key)
			}
			continue
		}
		item, ok := spec.Paths[route.Path]
		if !ok || routeOperation(item, route.Method) == nil {
			t.Errorf("runtime route %s is missing from generated OpenAPI", key)
		}
	}
	for _, path := range handler.RegisteredHubPagePaths() {
		key := inventoryRouteKey(http.MethodGet, path)
		route, ok := byKey[key]
		if !ok || route.Kind != "page" {
			t.Errorf("registered PageRegistry entry %s has no GET page route", path)
			continue
		}
		if !srv.router.Match(chi.NewRouteContext(), http.MethodGet, path) {
			t.Errorf("registered PageRegistry entry %s is missing from the mounted router", path)
		}
	}
	for path := range templatePages {
		key := inventoryRouteKey(http.MethodGet, path)
		route, ok := byKey[key]
		if !ok {
			if path == "/healthz" {
				continue
			}
			t.Errorf("template page catalog entry %s has no GET route", path)
			continue
		}
		if route.Kind != "page" {
			t.Errorf("template page catalog entry %s is not classified as a page", path)
		}
		if !srv.router.Match(chi.NewRouteContext(), http.MethodGet, path) {
			t.Errorf("template page catalog entry %s is missing from the mounted router", path)
		}
	}

	for _, inventory := range []struct {
		name   string
		routes map[string]bool
	}{{"AI.md template", template}, {"IDEA.md project", project}} {
		for key := range inventory.routes {
			if method, path, ok := strings.Cut(key, " "); ok && method == "ALL" {
				if !strings.HasSuffix(path, "/*") {
					t.Errorf("%s inventory uses ALL on non-prefix path %s", inventory.name, path)
					continue
				}
				prefix := strings.TrimSuffix(path, "*")
				matched := 0
				for registeredKey, route := range byKey {
					runtimePath := normalizeInventoryPath(route.Path)
					if !strings.HasPrefix(runtimePath, prefix) {
						continue
					}
					matched++
					if !inventory.routes[registeredKey] && (inventory.name != "AI.md template" || !project[registeredKey]) {
						t.Errorf("%s ALL prefix %s has unlisted runtime route %s", inventory.name, path, registeredKey)
					}
				}
				if matched == 0 {
					t.Errorf("%s ALL prefix %s has no registered routes", inventory.name, path)
				}
				continue
			}
			route, mounted := byKey[key]
			if !mounted && optionalTemplateRoute(key, srv, project) {
				continue
			}
			if !mounted {
				t.Errorf("%s inventory route %s is missing from the runtime router", inventory.name, key)
				continue
			}
			path := route.RuntimePath
			if path == "" {
				path = route.Path
			}
			path = strings.Replace(path, "*", "route-check", 1)
			for strings.Contains(path, "{") {
				start := strings.Index(path, "{")
				end := strings.Index(path[start:], "}")
				if end < 0 {
					break
				}
				path = path[:start] + "route-check" + path[start+end+1:]
			}
			if !srv.router.Match(chi.NewRouteContext(), route.Method, path) {
				t.Errorf("%s inventory route %s is missing from the mounted router", inventory.name, key)
			}
			if route.Kind == "page" || route.Kind == "compatibility" || route.Internal || !route.Listed {
				if item, ok := spec.Paths[route.Path]; ok && routeOperation(item, route.Method) != nil {
					t.Errorf("%s non-API inventory route %s appears in OpenAPI", inventory.name, key)
				}
				continue
			}
			method, _, _ := strings.Cut(key, " ")
			item, ok := spec.Paths[route.Path]
			if !ok || routeOperation(item, method) == nil {
				t.Errorf("%s inventory route %s is missing from generated OpenAPI", inventory.name, key)
			}
		}
	}
	for key := range projectCompatibility {
		route, ok := byKey[key]
		if !ok {
			t.Errorf("IDEA.md compatibility route %s is missing from runtime", key)
		} else if route.Kind != "compatibility" {
			t.Errorf("IDEA.md compatibility route %s has runtime class %q", key, route.Kind)
		}
	}
	for key, route := range byKey {
		if route.Kind == "compatibility" && !projectCompatibility[key] {
			t.Errorf("runtime compatibility route %s is not marked compatibility in IDEA.md", key)
		}
	}
	var undocumented []string
	for key := range actual {
		if template[key] || project[key] {
			continue
		}
		if route := byKey[key]; route.Kind == "page" && route.Method == http.MethodGet && templatePages[route.Path] {
			continue
		}
		undocumented = append(undocumented, key)
	}
	sort.Strings(undocumented)
	for _, key := range undocumented {
		t.Errorf("runtime route %s is missing from the AI.md/IDEA.md route inventory", key)
	}
	for key := range projectPages {
		route, mounted := byKey[key]
		if !mounted {
			t.Errorf("IDEA.md page inventory route %s is missing from the runtime router", key)
			continue
		}
		if route.Internal {
			t.Errorf("IDEA.md page inventory route %s is marked internal", key)
		}
		if route.Kind != "page" {
			t.Errorf("IDEA.md page inventory route %s is not classified as a page", key)
		}
		if item, ok := spec.Paths[route.Path]; ok && routeOperation(item, route.Method) != nil {
			t.Errorf("IDEA.md page inventory route %s leaked into generated OpenAPI", key)
		}
	}
}

func TestCommittedAPISnapshotsMatchGenerators(t *testing.T) {
	openAPIFile, err := os.ReadFile("../swagger/openapi.json")
	if err != nil {
		t.Fatalf("read committed OpenAPI snapshot: %v", err)
	}
	generated := swagger.GenerateSpec(swagger.SwaggerHandlerConfig{}, "https://example.com", "en")
	var committed swagger.OpenAPISpec
	if err := json.Unmarshal(openAPIFile, &committed); err != nil {
		t.Fatalf("decode committed OpenAPI snapshot: %v", err)
	}
	if len(committed.Paths) != len(generated.Paths) {
		t.Fatalf("committed OpenAPI has %d paths, generated spec has %d", len(committed.Paths), len(generated.Paths))
	}
	for path, want := range generated.Paths {
		got, ok := committed.Paths[path]
		if !ok {
			t.Errorf("committed OpenAPI is missing generated path %q", path)
			continue
		}
		for _, method := range []string{"GET", "POST", "PUT", "PATCH", "DELETE"} {
			var wantOperation, gotOperation *swagger.Operation
			switch method {
			case "GET":
				wantOperation, gotOperation = want.Get, got.Get
			case "POST":
				wantOperation, gotOperation = want.Post, got.Post
			case "PUT":
				wantOperation, gotOperation = want.Put, got.Put
			case "PATCH":
				wantOperation, gotOperation = want.Patch, got.Patch
			case "DELETE":
				wantOperation, gotOperation = want.Delete, got.Delete
			}
			if (wantOperation == nil) != (gotOperation == nil) {
				t.Errorf("committed OpenAPI %s %s presence differs from generated spec", method, path)
				continue
			}
			if wantOperation != nil && wantOperation.OperationID != gotOperation.OperationID {
				t.Errorf("committed OpenAPI %s %s operationId = %q, generated %q", method, path, gotOperation.OperationID, wantOperation.OperationID)
			}
		}
	}

	committedGraphQL, err := os.ReadFile("../graphql/schema.graphql")
	if err != nil {
		t.Fatalf("read committed GraphQL snapshot: %v", err)
	}
	generatedGraphQL, err := graphql.ExportSchemaSDL("en")
	if err != nil {
		t.Fatalf("generate GraphQL schema snapshot: %v", err)
	}
	if string(committedGraphQL) != generatedGraphQL {
		t.Fatal("committed GraphQL schema snapshot differs from the generated query contract")
	}
}

func TestInternalRoutesStayOutOfPublicDiscoveryAndProtocols(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Metrics.Enabled = true
	srv := testServer()
	srv.SetConfig(cfg)
	srv.GraphQLHandler = graphql.Handler(graphql.GraphQLHandlerConfig{RegisteredRoutes: srv.RegisteredAPIRoutes})
	srv.Handler()
	routes := srv.RegisteredAPIRoutes()
	spec := swagger.GenerateSpec(swagger.SwaggerHandlerConfig{RegisteredRoutes: srv.RegisteredAPIRoutes}, "http://localhost", "en")
	llmRoutes := swagger.LLMRouteDefinitions()
	mcpOperations := srv.registeredMCPOperations(httptest.NewRequest(http.MethodPost, "/api/v1/server/mcp", nil))
	for _, route := range routes {
		if !route.Internal {
			continue
		}
		if item, ok := spec.Paths[route.Path]; ok && routeOperation(item, route.Method) != nil {
			t.Errorf("INTERNAL route %s %s is in OpenAPI", route.Method, route.Path)
		}
		for _, discovered := range llmRoutes {
			if discovered.Path == route.Path {
				t.Errorf("INTERNAL route %s is in llms.txt definitions", route.Path)
			}
		}
		for _, operation := range mcpOperations {
			if operation.path == route.Path {
				t.Errorf("INTERNAL route %s is in MCP tools", route.Path)
			}
		}
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":"{ __schema { queryType { fields { name } } } }"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	srv.activeHandler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("GraphQL introspection status = %d: %s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), "metrics") {
		t.Errorf("INTERNAL metrics route leaked into GraphQL schema: %s", response.Body.String())
	}
}

func readRouteInventory(filename string, idea bool) (routes map[string]bool, retErr error) {
	return readRouteInventorySection(filename, idea, "")
}

func TestMethodlessFrontendPageListDoesNotDeclareRoutes(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "AI-*.md")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString("### /server/ Frontend Routes\n\n| Path | Description |\n|------|-------------|\n| `/server/contact` | Report form |\n"); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	routes, err := readRouteInventory(file.Name(), false)
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) != 0 {
		t.Fatalf("methodless frontend page table declared routes: %#v", routes)
	}
	pages, err := readDocumentedFrontendPagePaths(file.Name())
	if err != nil {
		t.Fatal(err)
	}
	if !pages["/server/contact"] {
		t.Fatalf("frontend page catalog omitted /server/contact: %#v", pages)
	}
}

func readDocumentedFrontendPagePaths(filename string) (map[string]bool, error) {
	file, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	paths := make(map[string]bool)
	inPageList := false
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "##") {
			inPageList = line == "### /server/ Frontend Routes"
			continue
		}
		if !inPageList || !strings.HasPrefix(line, "|") {
			continue
		}
		cells := splitMarkdownRow(line)
		if len(cells) < 2 || isMarkdownSeparator(cells) {
			continue
		}
		pathCell := strings.TrimSpace(cells[0])
		pathsInCell := markdownCellPath.FindAllStringSubmatch(pathCell, -1)
		if len(pathsInCell) == 1 && pathCell == "`"+pathsInCell[0][1]+"`" {
			paths[normalizeInventoryPath(pathsInCell[0][1])] = true
		}
	}
	return paths, scanner.Err()
}

func readDocumentedCompatibilityRoutes(filename string) (map[string]bool, error) {
	file, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	routes := make(map[string]bool)
	inAPIRoutes := false
	methodColumn, pathColumn, classColumn := -1, -1, -1
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "### ") {
			inAPIRoutes = line == "### API routes"
			methodColumn, pathColumn, classColumn = -1, -1, -1
			continue
		}
		if !inAPIRoutes || !strings.HasPrefix(line, "|") {
			methodColumn, pathColumn, classColumn = -1, -1, -1
			continue
		}
		cells := splitMarkdownRow(line)
		if isMarkdownSeparator(cells) {
			continue
		}
		if methodColumn < 0 || pathColumn < 0 || classColumn < 0 {
			methodColumn, pathColumn, classColumn = -1, -1, -1
			for i, cell := range cells {
				switch strings.ToLower(strings.TrimSpace(cell)) {
				case "method", "methods":
					methodColumn = i
				case "path", "endpoint", "route", "api route":
					pathColumn = i
				case "route class":
					classColumn = i
				}
			}
			continue
		}
		if len(cells) <= max(methodColumn, pathColumn, classColumn) || strings.TrimSpace(cells[classColumn]) != "compatibility" {
			continue
		}
		method := strings.Trim(strings.TrimSpace(cells[methodColumn]), "`")
		pathCell := strings.TrimSpace(cells[pathColumn])
		paths := markdownCellPath.FindAllStringSubmatch(pathCell, -1)
		if len(paths) == 1 && pathCell == "`"+paths[0][1]+"`" {
			routes[routeKey(method, normalizeInventoryPath(paths[0][1]))] = true
		}
	}
	return routes, scanner.Err()
}

func hasMarkdownHeading(filename, heading string) (bool, error) {
	file, err := os.Open(filename)
	if err != nil {
		return false, err
	}
	defer func() { _ = file.Close() }()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		if strings.TrimSpace(scanner.Text()) == heading {
			return true, nil
		}
	}
	return false, scanner.Err()
}

func readRouteInventorySection(filename string, idea bool, section string) (routes map[string]bool, retErr error) {
	file, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := file.Close(); retErr == nil {
			retErr = err
		}
	}()

	routes = map[string]bool{}
	var header []string
	pathColumn, methodColumn := -1, -1
	fenced, inIdeaRoutes := false, !idea || section == ""
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "```") || strings.HasPrefix(line, "~~~") {
			fenced = !fenced
			continue
		}
		if fenced {
			continue
		}
		if idea && strings.HasPrefix(line, "### ") {
			inIdeaRoutes = (section == "" && (line == "### API routes" || line == "### Page routes")) || line == section
			continue
		}
		if !inIdeaRoutes {
			continue
		}
		if !strings.HasPrefix(line, "|") {
			header = nil
			pathColumn, methodColumn = -1, -1
			continue
		}
		cells := splitMarkdownRow(line)
		if len(cells) < 2 {
			continue
		}
		if isMarkdownSeparator(cells) {
			continue
		}
		if header == nil {
			header = cells
			for i, cell := range cells {
				name := strings.ToLower(strings.TrimSpace(cell))
				if name == "path" || name == "endpoint" || name == "route" || name == "api route" {
					pathColumn = i
				}
				if name == "method" || name == "methods" {
					methodColumn = i
				}
			}
			if pathColumn < 0 || methodColumn < 0 {
				header = nil
			}
			continue
		}
		if pathColumn >= len(cells) || methodColumn >= len(cells) {
			continue
		}
		addInventoryRow(routes, cells, pathColumn, methodColumn)
	}
	return routes, scanner.Err()
}

func addInventoryRow(routes map[string]bool, cells []string, pathColumn, methodColumn int) {
	if pathColumn >= len(cells) || methodColumn >= len(cells) {
		return
	}
	paths := markdownCellPath.FindAllStringSubmatch(cells[pathColumn], -1)
	pathCell := strings.TrimSpace(cells[pathColumn])
	if len(paths) != 1 || pathCell != "`"+paths[0][1]+"`" {
		return
	}
	path := paths[0][1]
	methodCell := strings.TrimSpace(cells[methodColumn])
	if strings.HasPrefix(methodCell, "`") && strings.HasSuffix(methodCell, "`") {
		methodCell = strings.TrimSuffix(strings.TrimPrefix(methodCell, "`"), "`")
	}
	if methodCell == "ALL" {
		routes[routeKey("ALL", normalizeInventoryPath(path))] = true
		return
	}
	methods := parseMethodList(methodCell)
	for _, method := range methods {
		for _, expandedPath := range expandOptionalRoute(path) {
			expandedPath = normalizeInventoryPath(expandedPath)
			if strings.Contains(expandedPath, "{resource}") || strings.Contains(expandedPath, "{admin_path}") || strings.Contains(expandedPath, "{base}") {
				continue
			}
			routes[routeKey(method, expandedPath)] = true
		}
	}
}

func normalizeInventoryPath(path string) string {
	path = strings.ReplaceAll(path, "{api_version}", "v1")
	path = strings.SplitN(path, "?", 2)[0]
	return pathParameter.ReplaceAllString(path, "{param}")
}

func inventoryRouteKey(method, path string) string {
	return routeKey(method, normalizeInventoryPath(path))
}

func parseMethodList(cell string) []string {
	cell = strings.TrimSpace(cell)
	cell = strings.ReplaceAll(cell, ", ", ",")
	if strings.ContainsAny(cell, " \t`") {
		return nil
	}
	for i, char := range cell {
		if char != '/' && char != ',' {
			continue
		}
		if i == 0 || i == len(cell)-1 || cell[i-1] == '/' || cell[i-1] == ',' {
			return nil
		}
	}
	parts := strings.FieldsFunc(cell, func(r rune) bool { return r == '/' || r == ',' })
	if len(parts) == 0 {
		return nil
	}
	methods := make([]string, 0, len(parts))
	for _, part := range parts {
		switch part {
		case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
			methods = append(methods, part)
		default:
			return nil
		}
	}
	return methods
}

func optionalTemplateRoute(key string, srv *Server, projectRoutes map[string]bool) bool {
	if projectRoutes[key] {
		return false
	}
	_, path, _ := strings.Cut(key, " ")
	if strings.HasPrefix(path, "/debug/") {
		if srv == nil || srv.config == nil || !appmode.IsDebugEnabled() {
			return true
		}
		if strings.HasPrefix(path, "/debug/pprof") {
			return !srv.config.Server.Debug.Pprof
		}
		return !srv.config.Server.Debug.RuntimeEndpoints
	}
	if strings.HasPrefix(path, "/metrics") {
		return srv == nil || !srv.metricsEnabled || !srv.metricsConfig.Root.Enabled
	}
	if strings.Contains(path, "/metrics") {
		return srv == nil || !srv.metricsEnabled
	}
	if path == "/healthz" {
		return srv == nil || !srv.HealthzRootEnabled
	}
	if path == "/.well-known/pgp-key.asc" {
		if srv == nil || srv.SpecialHandler == nil || srv.SpecialHandler.PGPPublicKeyPath == "" {
			return true
		}
		_, err := os.Stat(srv.SpecialHandler.PGPPublicKeyPath)
		return err != nil
	}
	return false
}

func TestParseMethodListUsesOnlySlashAndCommaSeparators(t *testing.T) {
	for _, test := range []struct {
		input string
		want  []string
	}{
		{input: "GET/POST", want: []string{"GET", "POST"}},
		{input: "GET,POST", want: []string{"GET", "POST"}},
		{input: "GET, POST", want: []string{"GET", "POST"}},
		{input: "get"},
		{input: "`GET`"},
		{input: "`GET`/POST"},
		{input: "GET POST"},
		{input: "GET\tPOST"},
		{input: "GET / POST"},
		{input: "GET//POST"},
		{input: "GET,,POST"},
		{input: "GET/"},
	} {
		got := parseMethodList(test.input)
		if len(got) != len(test.want) {
			t.Errorf("parseMethodList(%q) = %v, want %v", test.input, got, test.want)
			continue
		}
		for i := range got {
			if got[i] != test.want[i] {
				t.Errorf("parseMethodList(%q) = %v, want %v", test.input, got, test.want)
				break
			}
		}
	}
}

func TestOptionalTemplateRouteUsesEnabledFeatureConditions(t *testing.T) {
	t.Setenv("DEBUG", "false")
	appmode.FromEnv()
	srv := testServer()
	cfg := config.DefaultConfig()
	srv.SetConfig(cfg)
	srv.HealthzRootEnabled = false
	if !optionalTemplateRoute("GET /healthz", srv, nil) {
		t.Fatal("disabled root health alias was treated as required")
	}
	srv.HealthzRootEnabled = true
	if optionalTemplateRoute("GET /healthz", srv, nil) {
		t.Fatal("enabled root health alias was treated as optional")
	}

	if !optionalTemplateRoute("GET /debug/vars", srv, nil) {
		t.Fatal("disabled debug endpoint was treated as required")
	}
	t.Setenv("DEBUG", "true")
	appmode.FromEnv()
	cfg.Server.Debug.RuntimeEndpoints = true
	srv.SetConfig(cfg)
	if optionalTemplateRoute("GET /debug/vars", srv, nil) {
		t.Fatal("enabled debug endpoint was treated as optional")
	}
	cfg.Server.Debug.Pprof = false
	srv.SetConfig(cfg)
	if !optionalTemplateRoute("GET /debug/pprof", srv, nil) {
		t.Fatal("disabled pprof endpoint was treated as required")
	}

	t.Setenv("DEBUG", "false")
	appmode.FromEnv()
	cfg.Server.Metrics.Enabled = true
	cfg.Server.Metrics.Root.Enabled = true
	srv.SetConfig(cfg)
	srv.SetMetricsConfig(cfg.Server.Metrics)
	if optionalTemplateRoute("GET /api/v1/server/metrics", srv, nil) {
		t.Fatal("enabled versioned metrics endpoint was treated as optional")
	}
	if optionalTemplateRoute("GET /metrics", srv, nil) {
		t.Fatal("enabled root metrics endpoint was treated as optional")
	}
	cfg.Server.Metrics.Root.Enabled = false
	srv.SetMetricsConfig(cfg.Server.Metrics)
	if !optionalTemplateRoute("GET /metrics", srv, nil) {
		t.Fatal("disabled root metrics alias was treated as required")
	}
	if optionalTemplateRoute("GET /api/v1/server/metrics", srv, nil) {
		t.Fatal("enabled versioned metrics endpoint was treated as optional")
	}

	if optionalTemplateRoute("GET /.well-known/unimplemented", srv, nil) {
		t.Fatal("unknown well-known path was treated as an optional route")
	}
	if !optionalTemplateRoute("GET /.well-known/pgp-key.asc", srv, nil) {
		t.Fatal("PGP route without a key was treated as required")
	}
	keyFile, err := os.CreateTemp(t.TempDir(), "pgp-*.asc")
	if err != nil {
		t.Fatal(err)
	}
	if err := keyFile.Close(); err != nil {
		t.Fatal(err)
	}
	srv.SpecialHandler = &handler.SpecialHandler{PGPPublicKeyPath: keyFile.Name()}
	if optionalTemplateRoute("GET /.well-known/pgp-key.asc", srv, nil) {
		t.Fatal("PGP route with an active key was treated as optional")
	}
}

func TestFlagGatedRoutesCarryTheirMountConditions(t *testing.T) {
	t.Setenv("DEBUG", "true")
	appmode.FromEnv()
	cfg := config.DefaultConfig()
	cfg.Server.Debug.RuntimeEndpoints = true
	cfg.Server.Debug.Pprof = true
	cfg.Server.Metrics.Enabled = true
	cfg.Server.Metrics.Root.Enabled = true
	cfg.ThirdParty.Maps.Enabled = true
	cfg.ThirdParty.Maps.Proxy = true
	srv := testServer()
	srv.SetConfig(cfg)
	srv.SetMetricsConfig(cfg.Server.Metrics)
	srv.HealthzRootEnabled = true
	srv.Handler()

	conditions := map[string]string{
		"GET /healthz":                       "healthz.root.enabled",
		"GET /.well-known/pgp-key.asc":       "security report PGP keypair exists",
		"GET /server/maps/tiles/{z}/{x}/{y}": "third_party.maps.enabled && third_party.maps.proxy",
		"GET /api/v1/server/metrics":         "metrics.enabled",
		"GET /metrics":                       "metrics.enabled && metrics.root.enabled",
		"GET /debug/vars":                    "debug flag enabled && server.debug.runtime_endpoints",
		"GET /debug/pprof":                   "debug flag enabled && server.debug.pprof",
	}
	registered := make(map[string]swagger.Route)
	for _, route := range srv.RegisteredAPIRoutes() {
		registered[routeKey(route.Method, route.Path)] = route
	}
	for key, want := range conditions {
		route, ok := registered[key]
		if !ok {
			t.Errorf("conditional route %s was not registered", key)
			continue
		}
		if route.MountedWhen != want {
			t.Errorf("conditional route %s mountedWhen = %q, want %q", key, route.MountedWhen, want)
		}
	}
	spec := swagger.GenerateSpec(swagger.SwaggerHandlerConfig{RegisteredRoutes: srv.RegisteredAPIRoutes}, "https://example.com", "en")
	for _, path := range []string{"/metrics", "/api/metrics", "/api/v1/server/metrics", "/debug/vars", "/server/tor/status"} {
		if _, ok := spec.Paths[path]; ok {
			t.Errorf("INTERNAL route %s leaked into the OpenAPI spec", path)
		}
	}
	for _, path := range []string{"/healthz", "/.well-known/pgp-key.asc", "/server/maps/tiles/{z}/{x}/{y}"} {
		if _, ok := spec.Paths[path]; ok {
			t.Errorf("PAGE route %s leaked into the OpenAPI spec", path)
		}
	}
	for _, route := range srv.RegisteredAPIRoutes() {
		if route.MountedWhen == "" || route.Kind != "api" || route.Internal || !route.Listed {
			continue
		}
		item, ok := spec.Paths[route.Path]
		if !ok {
			t.Errorf("conditional API route %s is missing from the OpenAPI superset", route.Path)
			continue
		}
		operation := routeOperation(item, route.Method)
		if operation == nil || operation.MountedWhen != route.MountedWhen {
			t.Errorf("OpenAPI operation %s %s mount condition = %#v, want %q", route.Method, route.Path, operation, route.MountedWhen)
		}
	}
}

func splitMarkdownRow(line string) []string {
	line = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(line, "|"), "|"))
	return strings.Split(line, "|")
}

func isMarkdownSeparator(cells []string) bool {
	for _, cell := range cells {
		cell = strings.TrimSpace(cell)
		if cell == "" || strings.Trim(cell, ":- ") != "" {
			return false
		}
	}
	return true
}

func expandOptionalRoute(path string) []string {
	open := strings.Index(path, "[")
	if open < 0 {
		return []string{path}
	}
	close := strings.Index(path[open:], "]")
	if close < 0 {
		return []string{path}
	}
	close += open
	without := path[:open] + path[close+1:]
	with := path[:open] + path[open+1:close] + path[close+1:]
	return append(expandOptionalRoute(without), expandOptionalRoute(with)...)
}

func routeKey(method, path string) string {
	return strings.ToUpper(method) + " " + path
}
