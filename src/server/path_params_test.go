package server

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/apimgr/ipgaze/src/swagger"
	"github.com/go-chi/chi/v5"
)

func TestRoutePathParamsBindToDeclaredFieldNames(t *testing.T) {
	var route swagger.Registry
	route.Add(swagger.Route{
		Method:      http.MethodGet,
		Path:        "/items/{item_id}",
		PathParams:  swagger.Schema{Type: "object", Properties: map[string]swagger.Schema{"item_id": {Type: "string"}}, Required: []string{"item_id"}},
		OperationID: "getItem",
		Handler: func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(routePathParam(r, "item_id")))
		},
	})
	registered := route.Routes()[0]
	router := chi.NewRouter()
	router.Method(registered.Method, registered.Path, bindRoutePathParams(registered, registered.Handler))
	request := httptest.NewRequest(http.MethodGet, "/items/abc-123", nil)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Body.String() != "abc-123" {
		t.Fatalf("bound path param response = %d %q", response.Code, response.Body.String())
	}
}
