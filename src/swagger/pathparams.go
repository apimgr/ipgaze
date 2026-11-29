package swagger

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

var routePlaceholder = regexp.MustCompile(`\{([^{}]+)\}`)

func pathParameterSchema(path string, params []Parameter) (*Schema, []Parameter) {
	want := routePlaceholder.FindAllStringSubmatch(path, -1)
	properties := make(map[string]Schema, len(want))
	required := make([]string, 0, len(want))
	pathParams := make(map[string]Parameter, len(want))
	for _, parameter := range params {
		if parameter.In == "path" {
			pathParams[parameter.Name] = parameter
		}
	}
	for _, match := range want {
		name := match[1]
		parameter, ok := pathParams[name]
		if !ok || !parameter.Required || parameter.Schema == nil {
			panic(fmt.Sprintf("swagger route %s has no required schema for path placeholder %q", path, name))
		}
		properties[name] = *parameter.Schema
		required = append(required, name)
	}
	if len(pathParams) != len(want) {
		panic(fmt.Sprintf("swagger route %s path parameter schemas do not match its placeholders", path))
	}
	sort.Strings(required)
	return &Schema{Type: "object", Properties: properties, Required: required}, params
}

func validatePathParams(path string, value any) {
	schema := schemaForModel(value)
	if schema == nil || schema.Type != "object" {
		panic(fmt.Sprintf("swagger route %s PathParams must be an object schema", path))
	}
	want := routePlaceholder.FindAllStringSubmatch(path, -1)
	if len(want) != len(schema.Properties) || len(want) != len(schema.Required) {
		panic(fmt.Sprintf("swagger route %s PathParams must define every placeholder as required", path))
	}
	for _, match := range want {
		if _, ok := schema.Properties[match[1]]; !ok {
			panic(fmt.Sprintf("swagger route %s PathParams lacks placeholder %q", path, match[1]))
		}
		if !containsString(schema.Required, match[1]) {
			panic(fmt.Sprintf("swagger route %s PathParams placeholder %q is optional", path, match[1]))
		}
	}
}

func routePathParameters(route Route) []Parameter {
	schema := schemaForModel(route.PathParams)
	if schema == nil {
		return nil
	}
	var result []Parameter
	for _, match := range routePlaceholder.FindAllStringSubmatch(route.Path, -1) {
		name := match[1]
		property := schema.Properties[name]
		parameter := Parameter{Name: name, In: "path", Required: true, Schema: &property}
		for _, existing := range route.params {
			if existing.In == "path" && existing.Name == name {
				parameter.Description = existing.Description
				break
			}
		}
		result = append(result, parameter)
	}
	return result
}

// PathParameterNames returns the required named fields declared by a route's
// path parameter schema, in placeholder order.
func PathParameterNames(route Route) []string {
	var names []string
	for _, match := range routePlaceholder.FindAllStringSubmatch(route.Path, -1) {
		names = append(names, match[1])
	}
	return names
}

func routeQueryParameters(route Route) []Parameter {
	var result []Parameter
	for _, parameter := range route.params {
		if parameter.In != "path" {
			result = append(result, parameter)
		}
	}
	return result
}

func containsString(values []string, value string) bool {
	for _, candidate := range values {
		if strings.EqualFold(candidate, value) {
			return true
		}
	}
	return false
}
