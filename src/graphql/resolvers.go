package graphql

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	gql "github.com/graphql-go/graphql"

	"github.com/apimgr/ipgaze/src/server/model"
	"github.com/apimgr/ipgaze/src/swagger"
	"github.com/apimgr/ipgaze/src/useragent"
)

func resolveRegisteredRoute(p gql.ResolveParams, route swagger.Route) (interface{}, error) {
	if route.Handler == nil {
		return nil, graphQLError(fmt.Errorf("route %s is unavailable", route.OperationID), "SERVER_ERROR", http.StatusInternalServerError)
	}
	request := requestFromContext(p.Context)
	if request == nil {
		return nil, graphQLError(errors.New("GraphQL request context is unavailable"), "SERVER_ERROR", http.StatusInternalServerError)
	}
	path := route.Path
	query := url.Values{}
	for _, parameter := range route.Parameters {
		value, exists := p.Args[graphQLFieldName(parameter.Name)]
		if !exists || value == nil {
			continue
		}
		text := fmt.Sprint(value)
		if parameter.In == "path" {
			path = strings.ReplaceAll(path, "{"+parameter.Name+"}", url.PathEscape(text))
		} else if parameter.In == "query" {
			query.Set(parameter.Name, text)
		}
	}
	if strings.Contains(path, "{") {
		return nil, graphQLError(errors.New("required route argument is missing"), "BAD_REQUEST", http.StatusBadRequest)
	}
	if encoded := query.Encode(); encoded != "" {
		path += "?" + encoded
	}
	routeRequest := request.Clone(request.Context())
	routeRequest.Method = http.MethodGet
	routeRequest.URL, _ = url.Parse(path)
	routeRequest.RequestURI = routeRequest.URL.RequestURI()
	routeRequest.Body = http.NoBody
	routeRequest.ContentLength = 0
	routeRequest.Header.Set("Accept", "application/json, text/plain;q=0.9")
	recorder := httptest.NewRecorder()
	route.Handler(recorder, routeRequest)
	response := recorder.Result()
	defer response.Body.Close()
	body := recorder.Body.Bytes()
	if response.StatusCode >= http.StatusBadRequest {
		code, message := "SERVER_ERROR", http.StatusText(response.StatusCode)
		var errorBody struct {
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		if json.Unmarshal(body, &errorBody) == nil {
			if errorBody.Error != "" {
				code = errorBody.Error
			}
			if errorBody.Message != "" {
				message = errorBody.Message
			}
		}
		return nil, graphQLError(errors.New(message), code, response.StatusCode)
	}
	if strings.HasPrefix(response.Header.Get("Content-Type"), "text/plain") {
		return strings.TrimSuffix(string(body), "\n"), nil
	}
	var value interface{}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	if err := decoder.Decode(&value); err != nil {
		return nil, graphQLError(fmt.Errorf("decode route response: %w", err), "SERVER_ERROR", http.StatusInternalServerError)
	}
	if envelope, ok := value.(map[string]interface{}); ok {
		if data, exists := envelope["data"]; exists {
			value = data
		}
	}
	return normalizeGraphQLMap(value, route.GraphQLSchema), nil
}

func normalizeGraphQLMap(value interface{}, schema *swagger.Schema) interface{} {
	if schema == nil || value == nil {
		return value
	}
	switch schema.Type {
	case "integer":
		number, ok := value.(json.Number)
		if !ok {
			return value
		}
		if schema.Format == "uint64" {
			parsed, err := strconv.ParseUint(string(number), 10, 64)
			if err == nil {
				return parsed
			}
		} else if schema.Format == "int64" {
			parsed, err := number.Int64()
			if err == nil {
				return parsed
			}
		} else {
			parsed, err := number.Int64()
			if err == nil {
				return int(parsed)
			}
		}
		return value
	case "number":
		if number, ok := value.(json.Number); ok {
			parsed, err := number.Float64()
			if err == nil {
				return parsed
			}
		}
		return value
	case "array":
		items, ok := value.([]interface{})
		if !ok || schema.Items == nil {
			return value
		}
		for index, item := range items {
			items[index] = normalizeGraphQLMap(item, schema.Items)
		}
		return items
	case "object":
		if schema.AdditionalProperties != nil {
			mapped, ok := value.(map[string]interface{})
			if !ok {
				return value
			}
			keys := make([]string, 0, len(mapped))
			for key := range mapped {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			entries := make([]interface{}, 0, len(keys))
			for _, key := range keys {
				entries = append(entries, map[string]interface{}{"key": key, "value": normalizeGraphQLMap(mapped[key], schema.AdditionalProperties)})
			}
			return entries
		}
		mapped, ok := value.(map[string]interface{})
		if !ok {
			return value
		}
		normalized := make(map[string]interface{}, len(mapped))
		for key, child := range schema.Properties {
			if current, exists := mapped[key]; exists {
				normalized[graphQLFieldName(key)] = normalizeGraphQLMap(current, &child)
			}
		}
		return normalized
	default:
		return value
	}
}

// requestContextKey is the context key used to carry the originating *http.Request
// through a GraphQL resolve chain (set by handleGraphQLQuery in graphql.go).
type requestContextKey struct{}

// withRequest returns a context carrying r, so resolvers can recover the HTTP
// request that triggered the query (needed for client-IP detection).
func withRequest(ctx context.Context, r *http.Request) context.Context {
	return context.WithValue(ctx, requestContextKey{}, r)
}

// requestFromContext returns the *http.Request stashed by withRequest, or nil.
func requestFromContext(ctx context.Context) *http.Request {
	if ctx == nil {
		return nil
	}
	r, _ := ctx.Value(requestContextKey{}).(*http.Request)
	return r
}

// Deps declares the callbacks GraphQL resolvers need from the running HTTP server
// so they share REST lookup logic and request-specific page definitions. Populated
// by Handler() from GraphQLHandlerConfig; nil fields return resolver errors.
type Deps struct {
	// ClientIP extracts the caller's IP from an incoming HTTP request.
	// allowOverride mirrors REST semantics: true permits the "?ip=" query
	// override; false requires the detected connection IP.
	ClientIP func(r *http.Request, allowOverride bool) (net.IP, error)
	// LookupIP resolves GeoIP/ASN/hostname/threat info for ip; shared with
	// REST /json and /{ip}.
	LookupIP     func(ip net.IP) (model.IPLookupResponse, error)
	FilterLookup func(r *http.Request, response model.IPLookupResponse) model.IPLookupResponse
	// CheckPort attempts a live TCP connection check; shared with REST /api/v1/port/{port}.
	CheckPort func(ip net.IP, port uint64) (bool, error)
	// Health returns the same model.HealthResponse the REST health endpoints
	// render, so the GraphQL health query is functionally equivalent to REST
	// instead of reporting a reduced view of the server's state.
	Health func() model.HealthResponse
	// HealthForRequest resolves locale-sensitive branding and other request data.
	HealthForRequest func(r *http.Request) model.HealthResponse
}

// resolverDeps holds the dependencies wired in by Handler(). It is package-level
// because graphql-go resolver functions have a fixed signature and cannot close
// over per-instance state; Handler() is expected to be called once at startup
// with the live *server.Server callbacks.
var resolverDeps Deps

// ipResponseToMap converts a model.IPLookupResponse into the map shape expected
// by the GraphQL IPResponse type. ua overrides resp.UserAgent when non-nil
// when supplied by a resolver.
func ipResponseToMap(resp model.IPLookupResponse, ua *useragent.UserAgent) map[string]interface{} {
	ipDecimal := "0"
	if resp.IPDecimal != nil {
		ipDecimal = resp.IPDecimal.String()
	}
	countryEU := false
	if resp.CountryEU != nil {
		countryEU = *resp.CountryEU
	}
	m := map[string]interface{}{
		"ip":         resp.IP.String(),
		"ipDecimal":  ipDecimal,
		"country":    resp.Country,
		"countryIso": resp.CountryISO,
		"countryEu":  countryEU,
		"regionName": resp.RegionName,
		"regionCode": resp.RegionCode,
		"metroCode":  int(resp.MetroCode),
		"zipCode":    resp.PostalCode,
		"city":       resp.City,
		"latitude":   resp.Latitude,
		"longitude":  resp.Longitude,
		"timezone":   resp.Timezone,
		"asn":        resp.ASN,
		"asnOrg":     resp.ASNOrg,
		"hostname":   resp.Hostname,
		"isVpn":      boolPtrToInterface(resp.IsVPN),
		"isProxy":    boolPtrToInterface(resp.IsProxy),
		"isTor":      boolPtrToInterface(resp.IsTor),
	}
	if ua != nil {
		m["userAgent"] = userAgentToMap(*ua)
	} else if resp.UserAgent != nil {
		m["userAgent"] = userAgentToMap(*resp.UserAgent)
	}
	return m
}

// userAgentToMap converts a useragent.UserAgent into the map shape expected by
// the GraphQL UserAgent type.
func userAgentToMap(ua useragent.UserAgent) map[string]interface{} {
	return map[string]interface{}{
		"product":  ua.Product,
		"version":  ua.Version,
		"rawValue": ua.RawValue,
	}
}

// boolPtrToInterface returns nil for a nil pointer (so the GraphQL field
// resolves to null) or the dereferenced value otherwise.
func boolPtrToInterface(b *bool) interface{} {
	if b == nil {
		return nil
	}
	return *b
}

func resolveV1IP(p gql.ResolveParams) (interface{}, error) {
	if resolverDeps.ClientIP == nil {
		return nil, graphQLError(errors.New("v1Ip is unavailable: GraphQL server dependencies are not configured"), "SERVER_ERROR", http.StatusInternalServerError)
	}
	r := requestFromContext(p.Context)
	if r == nil {
		return nil, graphQLError(errors.New("v1Ip requires an HTTP request context"), "SERVER_ERROR", http.StatusInternalServerError)
	}
	ip, err := resolverDeps.ClientIP(r, false)
	if err != nil {
		return nil, graphQLError(err, "BAD_REQUEST", http.StatusBadRequest)
	}
	return map[string]interface{}{"ip": ip.String()}, nil
}

// resolveV1IPLookup resolves the v1IpLookup query — GeoIP/ASN/hostname info for an
// explicit IP argument, matching REST /{ip}.
func resolveV1IPLookup(p gql.ResolveParams) (interface{}, error) {
	if resolverDeps.LookupIP == nil {
		return nil, graphQLError(errors.New("v1IpLookup is unavailable: GraphQL server dependencies are not configured"), "SERVER_ERROR", http.StatusInternalServerError)
	}
	ipArg, _ := p.Args["ip"].(string)
	ip := net.ParseIP(ipArg)
	if ip == nil {
		return nil, graphQLError(fmt.Errorf("invalid IP address: %q", ipArg), "BAD_REQUEST", http.StatusBadRequest)
	}
	resp, err := resolverDeps.LookupIP(ip)
	if err != nil {
		return nil, graphQLError(err, "SERVER_ERROR", http.StatusInternalServerError)
	}
	if r := requestFromContext(p.Context); r != nil && resolverDeps.FilterLookup != nil {
		resp = resolverDeps.FilterLookup(r, resp)
	}
	return ipResponseToMap(resp, nil), nil
}

// resolveV1PortCheck resolves the v1PortCheck query — a live TCP reachability check
// against the caller's own IP, matching REST /api/v1/port/{port}.
func resolveV1PortCheck(p gql.ResolveParams) (interface{}, error) {
	if resolverDeps.CheckPort == nil || resolverDeps.ClientIP == nil {
		return nil, graphQLError(errors.New("v1PortCheck is unavailable: GraphQL server dependencies are not configured"), "SERVER_ERROR", http.StatusInternalServerError)
	}
	r := requestFromContext(p.Context)
	if r == nil {
		return nil, graphQLError(errors.New("v1PortCheck requires an HTTP request context"), "SERVER_ERROR", http.StatusInternalServerError)
	}
	port, _ := p.Args["port"].(int)
	if port < 1 || port > 65535 {
		return nil, graphQLError(fmt.Errorf("invalid port: %d", port), "BAD_REQUEST", http.StatusBadRequest)
	}
	ip, err := resolverDeps.ClientIP(r, false)
	if err != nil {
		return nil, graphQLError(err, "BAD_REQUEST", http.StatusBadRequest)
	}
	reachable, err := resolverDeps.CheckPort(ip, uint64(port))
	if err != nil {
		return nil, graphQLError(err, "SERVER_ERROR", http.StatusInternalServerError)
	}
	return map[string]interface{}{
		"ip":        ip.String(),
		"port":      port,
		"reachable": reachable,
	}, nil
}

// resolveHealth resolves the health query from the same model.HealthResponse
// the REST health endpoints render, so both interfaces report identical state.
func resolveHealth(p gql.ResolveParams) (interface{}, error) {
	if resolverDeps.HealthForRequest != nil {
		if request := requestFromContext(p.Context); request != nil {
			return healthResponseToMap(resolverDeps.HealthForRequest(request)), nil
		}
	}
	if resolverDeps.Health == nil {
		return nil, graphQLError(errors.New("health is unavailable: GraphQL server dependencies are not configured"), "SERVER_ERROR", http.StatusInternalServerError)
	}
	return healthResponseToMap(resolverDeps.Health()), nil
}

// healthResponseToMap converts a model.HealthResponse into the map shape
// expected by the GraphQL HealthResponse type. Field names are the camelCase
// GraphQL spellings of the REST JSON keys; values are copied verbatim so the
// two interfaces can never disagree.
func healthResponseToMap(h model.HealthResponse) map[string]interface{} {
	reasons := make([]interface{}, 0, len(h.RestartReason))
	for _, reason := range h.RestartReason {
		reasons = append(reasons, reason)
	}
	degradedReasons := make([]interface{}, 0, len(h.DegradedReasons))
	for _, reason := range h.DegradedReasons {
		degradedReasons = append(degradedReasons, reason)
	}

	var maintenance interface{}
	if h.Maintenance != nil {
		maintenance = map[string]interface{}{
			"reason":  h.Maintenance.Reason,
			"message": h.Maintenance.Message,
			"since":   h.Maintenance.Since,
			"selfHealing": map[string]interface{}{
				"enabled":     h.Maintenance.SelfHealing.Enabled,
				"exhausted":   h.Maintenance.SelfHealing.Exhausted,
				"attempts":    h.Maintenance.SelfHealing.Attempts,
				"lastAttempt": h.Maintenance.SelfHealing.LastAttempt,
				"nextAttempt": h.Maintenance.SelfHealing.NextAttempt,
			},
		}
	}
	checkValues := map[string]string{
		"database":  h.Checks.Database,
		"cache":     h.Checks.Cache,
		"disk":      h.Checks.Disk,
		"scheduler": h.Checks.Scheduler,
	}
	if h.Checks.Tor != "" {
		checkValues["tor"] = h.Checks.Tor
	}
	if h.Checks.I2P != "" {
		checkValues["i2p"] = h.Checks.I2P
	}
	for _, check := range h.Checks.Datasets {
		if check.Key != "" {
			checkValues[check.Key] = check.Status
		}
	}
	checkKeys := make([]string, 0, len(checkValues))
	for key := range checkValues {
		checkKeys = append(checkKeys, key)
	}
	sort.Strings(checkKeys)
	checks := make([]interface{}, 0, len(checkKeys))
	for _, key := range checkKeys {
		checks = append(checks, map[string]interface{}{"name": key, "status": checkValues[key], "message": ""})
	}
	stats := []interface{}{
		map[string]interface{}{"name": "active_connections", "value": int64(h.Stats.ActiveConns)},
		map[string]interface{}{"name": "requests_24h", "value": h.Stats.Requests24h},
		map[string]interface{}{"name": "requests_total", "value": h.Stats.RequestsTotal},
	}
	return map[string]interface{}{
		"project": map[string]interface{}{
			"name":        h.Project.Name,
			"tagline":     h.Project.Tagline,
			"description": h.Project.Description,
		},
		"status":          h.Status,
		"pendingRestart":  h.PendingRestart,
		"restartReason":   reasons,
		"degradedReasons": degradedReasons,
		"maintenance":     maintenance,
		"version":         h.Version,
		"goVersion":       h.GoVersion,
		"dbType":          h.DBType,
		"dbLocality":      h.DBLocality,
		"build": map[string]interface{}{
			"commit": h.Build.Commit,
			"date":   h.Build.Date,
		},
		"uptime":    h.Uptime,
		"mode":      h.Mode,
		"timestamp": h.Timestamp.Format(time.RFC3339),
		"features": map[string]interface{}{
			"tor": map[string]interface{}{
				"enabled":  h.Features.Tor.Enabled,
				"running":  h.Features.Tor.Running,
				"status":   h.Features.Tor.Status,
				"hostname": h.Features.Tor.Hostname,
			},
			"i2p": map[string]interface{}{
				"enabled":  h.Features.I2P.Enabled,
				"running":  h.Features.I2P.Running,
				"status":   h.Features.I2P.Status,
				"hostname": h.Features.I2P.Hostname,
				"provider": h.Features.I2P.Provider,
			},
			"cache": map[string]interface{}{
				"fallback": h.Features.Cache.Fallback,
			},
			"geoip": h.Features.GeoIP,
		},
		"checks": checks,
		"stats":  stats,
	}
}
