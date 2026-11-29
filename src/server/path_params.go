package server

import (
	"context"
	"net/http"

	"github.com/apimgr/ipgaze/src/swagger"
	"github.com/go-chi/chi/v5"
)

type routePathParamsKey struct{}

func bindRoutePathParams(route swagger.Route, next http.Handler) http.Handler {
	names := swagger.PathParameterNames(route)
	if len(names) == 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		values := make(map[string]string, len(names))
		for _, name := range names {
			value := chi.URLParam(r, name)
			if value == "" {
				value = chi.URLParam(r, "*")
			}
			values[name] = value
		}
		r = r.WithContext(context.WithValue(r.Context(), routePathParamsKey{}, values))
		next.ServeHTTP(w, r)
	})
}

func routePathParam(r *http.Request, name string) string {
	if values, ok := r.Context().Value(routePathParamsKey{}).(map[string]string); ok {
		return values[name]
	}
	return chi.URLParam(r, name)
}
