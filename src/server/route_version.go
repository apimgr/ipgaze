package server

import "strings"

func isVersionedAPIPath(path string) bool {
	if !strings.HasPrefix(path, "/api/") {
		return false
	}
	versionedPath := strings.TrimPrefix(path, "/api/")
	segment, _, _ := strings.Cut(versionedPath, "/")
	if segment == "" || isUnversionedAPIPath(segment) {
		return false
	}
	return true
}

func isUnversionedAPIPath(segment string) bool {
	switch segment {
	case "autodiscover", "graphql", "healthz", "mcp", "metrics", "swagger":
		return true
	default:
		return false
	}
}

func isVersionedAPISuffix(path, suffix string) bool {
	if !isVersionedAPIPath(path) {
		return false
	}
	apiPath := strings.TrimPrefix(path, "/api/")
	_, routePath, _ := strings.Cut(apiPath, "/")
	return routePath == suffix
}
