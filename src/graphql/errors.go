package graphql

import (
	"net/http"

	"github.com/graphql-go/graphql/gqlerrors"
)

type apiGraphQLError struct {
	err    error
	code   string
	status int
}

func (e apiGraphQLError) Error() string { return e.err.Error() }

func (e apiGraphQLError) Unwrap() error { return e.err }

func (e apiGraphQLError) Extensions() map[string]interface{} {
	return map[string]interface{}{"code": e.code, "status": e.status}
}

func graphQLError(err error, code string, status int) error {
	return apiGraphQLError{err: err, code: code, status: status}
}

func decorateGraphQLErrors(result []gqlerrors.FormattedError) {
	for index := range result {
		formatted := &result[index]
		if formatted.Extensions == nil {
			formatted.Extensions = make(map[string]interface{})
		}
		if formatted.Extensions["code"] != nil && formatted.Extensions["status"] != nil {
			continue
		}
		if original := formatted.OriginalError(); original != nil {
			if extended, ok := original.(gqlerrors.ExtendedError); ok {
				for key, value := range extended.Extensions() {
					formatted.Extensions[key] = value
				}
			}
		}
		if formatted.Extensions["code"] == nil || formatted.Extensions["status"] == nil {
			code, status := "SERVER_ERROR", http.StatusInternalServerError
			if len(formatted.Path) == 0 {
				code, status = "BAD_REQUEST", http.StatusBadRequest
			}
			if formatted.Extensions["code"] == nil {
				formatted.Extensions["code"] = code
			}
			if formatted.Extensions["status"] == nil {
				formatted.Extensions["status"] = status
			}
		}
	}
}
