package graphql

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/apimgr/ipgaze/src/server/model"
)

func TestHandlerGETTrimsGraphQLTextParameters(t *testing.T) {
	resetSchema()
	handler := Handler(GraphQLHandlerConfig{Health: func() model.HealthResponse { return fakeHealth() }})
	query := url.QueryEscape(" query Health { health { status } } ")
	request := httptest.NewRequest(http.MethodGet, "/graphql?query="+query+"&operationName=%20Health%20", nil)
	response := httptest.NewRecorder()
	handler(response, request)

	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"status": "healthy"`) {
		t.Fatalf("trimmed GraphQL query response = %d %s", response.Code, response.Body.String())
	}
}

func TestHandlerPOSTTrimsGraphQLTextParameters(t *testing.T) {
	resetSchema()
	handler := Handler(GraphQLHandlerConfig{Health: func() model.HealthResponse { return fakeHealth() }})
	request := httptest.NewRequest(http.MethodPost, "/graphql", strings.NewReader(`{"query":" query Health { health { status } } ","operationName":" Health "}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler(response, request)

	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"status": "healthy"`) {
		t.Fatalf("trimmed GraphQL POST response = %d %s", response.Code, response.Body.String())
	}
}
