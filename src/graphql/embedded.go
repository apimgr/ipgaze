package graphql

import (
	"embed"
	"fmt"
	"strings"
)

// schemaSnapshotFS embeds the committed schema from its specified location.
//
//go:embed schema.graphql
var schemaSnapshotFS embed.FS

func verifyEmbeddedSchemaSnapshot() error {
	committed, err := schemaSnapshotFS.ReadFile("schema.graphql")
	if err != nil {
		return fmt.Errorf("read embedded GraphQL schema: %w", err)
	}
	generated, err := ExportSchemaSDL("en")
	if err != nil {
		return fmt.Errorf("generate code-first GraphQL schema: %w", err)
	}
	if strings.TrimSpace(string(committed)) != strings.TrimSpace(generated) {
		return fmt.Errorf("embedded GraphQL schema differs from the code-first schema")
	}
	return nil
}
