package swagger

import (
	"embed"
	"encoding/json"
	"fmt"
)

// openAPISnapshotFS embeds the committed snapshot from its specified location.
//
//go:embed openapi.json
var openAPISnapshotFS embed.FS

// ServedSpec derives the request-specific OpenAPI document from the committed
// full-route snapshot and the server's active handler registry.
func ServedSpec(cfg SwaggerHandlerConfig, baseURL, lang string) (*OpenAPISpec, error) {
	data, err := openAPISnapshotFS.ReadFile("openapi.json")
	if err != nil {
		return nil, fmt.Errorf("read embedded OpenAPI snapshot: %w", err)
	}
	var spec OpenAPISpec
	if err := json.Unmarshal(data, &spec); err != nil {
		return nil, fmt.Errorf("decode embedded OpenAPI snapshot: %w", err)
	}

	localized := GenerateSpec(cfg, baseURL, lang)
	return filterEmbeddedSpec(&spec, localized), nil
}

func filterEmbeddedSpec(spec *OpenAPISpec, localized *OpenAPISpec) *OpenAPISpec {
	spec.Info = localized.Info
	spec.Servers = localized.Servers
	activeOperations := make(map[string]struct {
		path string
		op   *Operation
	})
	for path, item := range localized.Paths {
		for _, operation := range operations(item) {
			if operation.op != nil {
				activeOperations[operation.op.OperationID] = struct {
					path string
					op   *Operation
				}{path: path, op: operation.op}
			}
		}
	}
	filtered := make(map[string]PathItem)
	for _, item := range spec.Paths {
		for _, operation := range operations(item) {
			if operation.op == nil {
				continue
			}
			active, ok := activeOperations[operation.op.OperationID]
			if !ok {
				continue
			}
			destination := filtered[active.path]
			filtered[active.path] = setOperation(destination, operation.method, overlayLocalizedOperation(operation.op, active.op))
		}
	}
	spec.Paths = filtered
	return spec
}

func overlayLocalizedOperation(snapshot, localized *Operation) *Operation {
	operation := *snapshot
	operation.Summary = localized.Summary
	operation.Description = localized.Description
	operation.Tags = append([]string(nil), localized.Tags...)
	if snapshot.RequestBody != nil && localized.RequestBody != nil {
		body := *snapshot.RequestBody
		body.Description = localized.RequestBody.Description
		operation.RequestBody = &body
	}
	localizedParameters := make(map[string]string, len(localized.Parameters))
	for _, parameter := range localized.Parameters {
		localizedParameters[parameter.In+"\x00"+parameter.Name] = parameter.Description
	}
	operation.Parameters = append([]Parameter(nil), snapshot.Parameters...)
	for index := range operation.Parameters {
		parameter := &operation.Parameters[index]
		if description, ok := localizedParameters[parameter.In+"\x00"+parameter.Name]; ok {
			parameter.Description = description
		}
	}
	operation.Responses = make(map[string]APIResponse, len(snapshot.Responses))
	for status, response := range snapshot.Responses {
		if localizedResponse, ok := localized.Responses[status]; ok {
			response.Description = localizedResponse.Description
		}
		operation.Responses[status] = response
	}
	return &operation
}

type operationSlot struct {
	method string
	op     *Operation
}

func operations(item PathItem) []operationSlot {
	return []operationSlot{
		{method: "GET", op: item.Get},
		{method: "POST", op: item.Post},
		{method: "PUT", op: item.Put},
		{method: "PATCH", op: item.Patch},
		{method: "DELETE", op: item.Delete},
	}
}

func setOperation(item PathItem, method string, operation *Operation) PathItem {
	switch method {
	case "GET":
		item.Get = operation
	case "POST":
		item.Post = operation
	case "PUT":
		item.Put = operation
	case "PATCH":
		item.Patch = operation
	case "DELETE":
		item.Delete = operation
	}
	return item
}
