package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/apimgr/ipgaze/src/graphql"
	"github.com/apimgr/ipgaze/src/swagger"
)

func main() {
	outDir := flag.String("out", "", "directory for generated API snapshots")
	flag.Parse()
	if *outDir == "" {
		fail("-out is required")
	}
	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		fail("create output directory: %v", err)
	}

	openAPI, err := json.MarshalIndent(swagger.GenerateSpec(swagger.SwaggerHandlerConfig{}, "https://example.com", "en"), "", "  ")
	if err != nil {
		fail("encode OpenAPI snapshot: %v", err)
	}
	openAPI = append(openAPI, '\n')
	if err := os.WriteFile(filepath.Join(*outDir, "openapi.json"), openAPI, 0o644); err != nil {
		fail("write OpenAPI snapshot: %v", err)
	}

	schema, err := graphql.ExportSchemaSDL("en")
	if err != nil {
		fail("generate GraphQL snapshot: %v", err)
	}
	if err := os.WriteFile(filepath.Join(*outDir, "schema.graphql"), []byte(schema), 0o644); err != nil {
		fail("write GraphQL snapshot: %v", err)
	}
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "apigen: "+format+"\n", args...)
	os.Exit(1)
}
