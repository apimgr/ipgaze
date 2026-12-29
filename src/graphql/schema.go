package graphql

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"

	i18n "github.com/apimgr/ipgaze/src/common/i18n"
	"github.com/apimgr/ipgaze/src/swagger"
	gql "github.com/graphql-go/graphql"
	"github.com/graphql-go/graphql/language/ast"
)

var Int64 = newInt64Scalar("en")

func newInt64Scalar(lang string) *gql.Scalar {
	return gql.NewScalar(gql.ScalarConfig{
		Name:        "Int64",
		Description: i18n.Translate(lang, "graphql.scalars.int64.description"),
		Serialize: func(value interface{}) interface{} {
			switch typed := value.(type) {
			case int64:
				return typed
			case int:
				return int64(typed)
			case json.Number:
				parsed, err := typed.Int64()
				if err == nil {
					return parsed
				}
			case float64:
				if typed >= float64(-1<<63) && typed < float64(1<<63) {
					return int64(typed)
				}
			}
			return nil
		},
		ParseValue: func(value interface{}) interface{} { return value },
		ParseLiteral: func(valueAST ast.Value) interface{} {
			if number, ok := valueAST.(*ast.IntValue); ok {
				value, err := strconv.ParseInt(number.Value, 10, 64)
				if err == nil {
					return value
				}
			}
			return nil
		},
	})
}

var UInt64 = newUInt64Scalar("en")

func newUInt64Scalar(lang string) *gql.Scalar {
	return gql.NewScalar(gql.ScalarConfig{
		Name:        "UInt64",
		Description: i18n.Translate(lang, "graphql.scalars.uint64.description"),
		Serialize: func(value interface{}) interface{} {
			switch typed := value.(type) {
			case uint64:
				return typed
			case uint:
				return uint64(typed)
			case int:
				if typed >= 0 {
					return uint64(typed)
				}
			case int64:
				if typed >= 0 {
					return uint64(typed)
				}
			case json.Number:
				parsed, err := strconv.ParseUint(string(typed), 10, 64)
				if err == nil {
					return parsed
				}
			case float64:
				if typed >= 0 && typed < float64(^uint64(0)) {
					return uint64(typed)
				}
			}
			return nil
		},
		ParseValue: func(value interface{}) interface{} { return value },
		ParseLiteral: func(valueAST ast.Value) interface{} {
			if number, ok := valueAST.(*ast.IntValue); ok {
				value, err := strconv.ParseUint(number.Value, 10, 64)
				if err == nil {
					return value
				}
			}
			return nil
		},
	})
}

// baseLocale is the locale the package-level Schema is built for. Per-request
// localized schemas are built on demand by schemaForLocale.
const baseLocale = "en"

// initSchemaFunc is used for testing — allows injecting errors
var initSchemaFunc = initSchemaImpl

// schemaMu guards schemaCache.
var schemaMu sync.RWMutex

// schemaCache holds one built schema per locale. graphql-go bakes descriptions
// into the type system at build time, so a localized schema is a separate
// build; caching keeps that cost to once per locale.
var schemaCache = map[string]gql.Schema{}

// InitSchema initializes the GraphQL schema
func InitSchema() error {
	return initSchemaFunc()
}

// initSchemaImpl builds the base-locale schema and publishes it as Schema.
func initSchemaImpl() error {
	s, err := buildSchema(baseLocale)
	if err != nil {
		return err
	}
	Schema = s
	schemaMu.Lock()
	schemaCache[baseLocale] = s
	schemaMu.Unlock()
	return nil
}

// schemaForLocale returns the schema whose descriptions are rendered in lang,
// building and caching it on first use. It falls back to the base-locale
// Schema when the localized build fails, so a query is never dropped over a
// translation problem.
func schemaForLocale(lang string) gql.Schema {
	if lang == "" {
		return Schema
	}

	schemaMu.RLock()
	cached, ok := schemaCache[lang]
	schemaMu.RUnlock()
	if ok {
		return cached
	}

	s, err := buildSchema(lang)
	if err != nil {
		return Schema
	}

	schemaMu.Lock()
	schemaCache[lang] = s
	schemaMu.Unlock()
	return s
}

// buildSchema builds the GraphQL type system and schema per AI.md PART 14,
// with every description resolved for lang. The type system mirrors the REST
// API field for field so both interfaces expose identical functionality.
func buildSchema(lang string) (gql.Schema, error) {
	return buildSchemaForRoutes(lang, swagger.APIRouteDefinitionsForLocale(lang))
}

func buildSchemaForRoutes(lang string, routes []swagger.Route) (gql.Schema, error) {
	int64Type := newInt64Scalar(lang)
	uint64Type := newUInt64Scalar(lang)
	// Define the UserAgent type
	userAgentType := gql.NewObject(gql.ObjectConfig{
		Name:        "UserAgent",
		Description: tr(lang, "graphql.types.UserAgent.description"),
		Fields: gql.Fields{
			"product": &gql.Field{
				Type:        gql.String,
				Description: tr(lang, "graphql.types.UserAgent.fields.product"),
			},
			"version": &gql.Field{
				Type:        gql.String,
				Description: tr(lang, "graphql.types.UserAgent.fields.version"),
			},
			"rawValue": &gql.Field{
				Type:        gql.String,
				Description: tr(lang, "graphql.types.UserAgent.fields.rawValue"),
			},
		},
	})

	// Define the IPResponse type
	ipResponseType := gql.NewObject(gql.ObjectConfig{
		Name:        "IPResponse",
		Description: tr(lang, "graphql.types.IPResponse.description"),
		Fields: gql.Fields{
			"ip": &gql.Field{
				Type:        gql.String,
				Description: tr(lang, "graphql.types.IPResponse.fields.ip"),
			},
			"ipDecimal": &gql.Field{
				Type:        gql.String,
				Description: tr(lang, "graphql.types.IPResponse.fields.ipDecimal"),
			},
			"country": &gql.Field{
				Type:        gql.String,
				Description: tr(lang, "graphql.types.IPResponse.fields.country"),
			},
			"countryIso": &gql.Field{
				Type:        gql.String,
				Description: tr(lang, "graphql.types.IPResponse.fields.countryIso"),
			},
			"countryEu": &gql.Field{
				Type:        gql.Boolean,
				Description: tr(lang, "graphql.types.IPResponse.fields.countryEu"),
			},
			"regionName": &gql.Field{
				Type:        gql.String,
				Description: tr(lang, "graphql.types.IPResponse.fields.regionName"),
			},
			"regionCode": &gql.Field{
				Type:        gql.String,
				Description: tr(lang, "graphql.types.IPResponse.fields.regionCode"),
			},
			"metroCode": &gql.Field{
				Type:        gql.Int,
				Description: tr(lang, "graphql.types.IPResponse.fields.metroCode"),
			},
			"zipCode": &gql.Field{
				Type:        gql.String,
				Description: tr(lang, "graphql.types.IPResponse.fields.zipCode"),
			},
			"city": &gql.Field{
				Type:        gql.String,
				Description: tr(lang, "graphql.types.IPResponse.fields.city"),
			},
			"latitude": &gql.Field{
				Type:        gql.Float,
				Description: tr(lang, "graphql.types.IPResponse.fields.latitude"),
			},
			"longitude": &gql.Field{
				Type:        gql.Float,
				Description: tr(lang, "graphql.types.IPResponse.fields.longitude"),
			},
			"timezone": &gql.Field{
				Type:        gql.String,
				Description: tr(lang, "graphql.types.IPResponse.fields.timezone"),
			},
			"asn": &gql.Field{
				Type:        gql.String,
				Description: tr(lang, "graphql.types.IPResponse.fields.asn"),
			},
			"asnOrg": &gql.Field{
				Type:        gql.String,
				Description: tr(lang, "graphql.types.IPResponse.fields.asnOrg"),
			},
			"hostname": &gql.Field{
				Type:        gql.String,
				Description: tr(lang, "graphql.types.IPResponse.fields.hostname"),
			},
			"userAgent": &gql.Field{
				Type:        userAgentType,
				Description: tr(lang, "graphql.types.IPResponse.fields.userAgent"),
			},
			"isVpn": &gql.Field{
				Type:        gql.Boolean,
				Description: tr(lang, "graphql.types.IPResponse.fields.isVpn"),
			},
			"isProxy": &gql.Field{
				Type:        gql.Boolean,
				Description: tr(lang, "graphql.types.IPResponse.fields.isProxy"),
			},
			"isTor": &gql.Field{
				Type:        gql.Boolean,
				Description: tr(lang, "graphql.types.IPResponse.fields.isTor"),
			},
		},
	})

	// Define the PortResponse type
	ipValueType := gql.NewObject(gql.ObjectConfig{
		Name:        "V1IPResponse",
		Description: tr(lang, "graphql.types.V1IPResponse.description"),
		Fields: gql.Fields{
			"ip": &gql.Field{Type: gql.NewNonNull(gql.String), Description: tr(lang, "graphql.types.V1IPResponse.fields.ip")},
		},
	})

	portResponseType := gql.NewObject(gql.ObjectConfig{
		Name:        "PortResponse",
		Description: tr(lang, "graphql.types.PortResponse.description"),
		Fields: gql.Fields{
			"ip": &gql.Field{
				Type:        gql.String,
				Description: tr(lang, "graphql.types.PortResponse.fields.ip"),
			},
			"port": &gql.Field{
				Type:        uint64Type,
				Description: tr(lang, "graphql.types.PortResponse.fields.port"),
			},
			"reachable": &gql.Field{
				Type:        gql.Boolean,
				Description: tr(lang, "graphql.types.PortResponse.fields.reachable"),
			},
		},
	})

	projectInfoType := gql.NewObject(gql.ObjectConfig{
		Name:        "ProjectInfo",
		Description: tr(lang, "graphql.types.ProjectInfo.description"),
		Fields: gql.Fields{
			"name": &gql.Field{
				Type:        gql.String,
				Description: tr(lang, "graphql.types.ProjectInfo.fields.name"),
			},
			"tagline": &gql.Field{
				Type:        gql.String,
				Description: tr(lang, "graphql.types.ProjectInfo.fields.tagline"),
			},
			"description": &gql.Field{
				Type:        gql.String,
				Description: tr(lang, "graphql.types.ProjectInfo.fields.description"),
			},
		},
	})

	buildInfoType := gql.NewObject(gql.ObjectConfig{
		Name:        "BuildInfo",
		Description: tr(lang, "graphql.types.BuildInfo.description"),
		Fields: gql.Fields{
			"commit": &gql.Field{
				Type:        gql.String,
				Description: tr(lang, "graphql.types.BuildInfo.fields.commit"),
			},
			"date": &gql.Field{
				Type:        gql.String,
				Description: tr(lang, "graphql.types.BuildInfo.fields.date"),
			},
		},
	})

	torInfoType := gql.NewObject(gql.ObjectConfig{
		Name:        "TorInfo",
		Description: tr(lang, "graphql.types.TorInfo.description"),
		Fields: gql.Fields{
			"enabled": &gql.Field{
				Type:        gql.Boolean,
				Description: tr(lang, "graphql.types.TorInfo.fields.enabled"),
			},
			"running": &gql.Field{
				Type:        gql.Boolean,
				Description: tr(lang, "graphql.types.TorInfo.fields.running"),
			},
			"status": &gql.Field{
				Type:        gql.String,
				Description: tr(lang, "graphql.types.TorInfo.fields.status"),
			},
			"hostname": &gql.Field{
				Type:        gql.String,
				Description: tr(lang, "graphql.types.TorInfo.fields.hostname"),
			},
		},
	})

	i2pInfoType := gql.NewObject(gql.ObjectConfig{
		Name:        "I2PInfo",
		Description: tr(lang, "graphql.types.I2PInfo.description"),
		Fields: gql.Fields{
			"enabled": &gql.Field{
				Type:        gql.Boolean,
				Description: tr(lang, "graphql.types.I2PInfo.fields.enabled"),
			},
			"running": &gql.Field{
				Type:        gql.Boolean,
				Description: tr(lang, "graphql.types.I2PInfo.fields.running"),
			},
			"status": &gql.Field{
				Type:        gql.String,
				Description: tr(lang, "graphql.types.I2PInfo.fields.status"),
			},
			"hostname": &gql.Field{
				Type:        gql.String,
				Description: tr(lang, "graphql.types.I2PInfo.fields.hostname"),
			},
			"provider": &gql.Field{
				Type:        gql.String,
				Description: tr(lang, "graphql.types.I2PInfo.fields.provider"),
			},
		},
	})

	featuresInfoType := gql.NewObject(gql.ObjectConfig{
		Name:        "FeaturesInfo",
		Description: tr(lang, "graphql.types.FeaturesInfo.description"),
		Fields: gql.Fields{
			"tor": &gql.Field{
				Type:        torInfoType,
				Description: tr(lang, "graphql.types.FeaturesInfo.fields.tor"),
			},
			"i2p": &gql.Field{
				Type:        i2pInfoType,
				Description: tr(lang, "graphql.types.FeaturesInfo.fields.i2p"),
			},
			"geoip": &gql.Field{
				Type:        gql.String,
				Description: tr(lang, "graphql.types.FeaturesInfo.fields.geoip"),
			},
			"cache": &gql.Field{
				Type: gql.NewObject(gql.ObjectConfig{
					Name:        "CacheInfo",
					Description: generatedGraphQLDescription(lang, "type", "CacheInfo"),
					Fields: gql.Fields{
						"fallback": &gql.Field{Type: gql.Boolean, Description: generatedGraphQLDescription(lang, "field", "fallback")},
					},
				}),
				Description: tr(lang, "graphql.types.FeaturesInfo.fields.cache"),
			},
		},
	})

	checkEntryType := gql.NewObject(gql.ObjectConfig{Name: "HealthCheckEntry", Description: generatedGraphQLDescription(lang, "type", "HealthCheckEntry"), Fields: gql.Fields{
		"name":    &gql.Field{Type: gql.NewNonNull(gql.String), Description: generatedGraphQLDescription(lang, "field", "name")},
		"status":  &gql.Field{Type: gql.NewNonNull(gql.String), Description: generatedGraphQLDescription(lang, "field", "status")},
		"message": &gql.Field{Type: gql.NewNonNull(gql.String), Description: generatedGraphQLDescription(lang, "field", "message")},
	}})
	statEntryType := gql.NewObject(gql.ObjectConfig{Name: "HealthStatEntry", Description: generatedGraphQLDescription(lang, "type", "HealthStatEntry"), Fields: gql.Fields{
		"name":  &gql.Field{Type: gql.NewNonNull(gql.String), Description: generatedGraphQLDescription(lang, "field", "name")},
		"value": &gql.Field{Type: gql.NewNonNull(int64Type), Description: generatedGraphQLDescription(lang, "field", "value")},
	}})

	selfHealingInfoType := gql.NewObject(gql.ObjectConfig{
		Name:        "SelfHealingInfo",
		Description: generatedGraphQLDescription(lang, "type", "SelfHealingInfo"),
		Fields: gql.Fields{
			"enabled":     &gql.Field{Type: gql.Boolean, Description: generatedGraphQLDescription(lang, "field", "enabled")},
			"exhausted":   &gql.Field{Type: gql.Boolean, Description: generatedGraphQLDescription(lang, "field", "exhausted")},
			"attempts":    &gql.Field{Type: gql.Int, Description: generatedGraphQLDescription(lang, "field", "attempts")},
			"lastAttempt": &gql.Field{Type: gql.String, Description: generatedGraphQLDescription(lang, "field", "lastAttempt")},
			"nextAttempt": &gql.Field{Type: gql.String, Description: generatedGraphQLDescription(lang, "field", "nextAttempt")},
		},
	})
	maintenanceInfoType := gql.NewObject(gql.ObjectConfig{
		Name:        "MaintenanceInfo",
		Description: generatedGraphQLDescription(lang, "type", "MaintenanceInfo"),
		Fields: gql.Fields{
			"reason":      &gql.Field{Type: gql.String, Description: generatedGraphQLDescription(lang, "field", "reason")},
			"message":     &gql.Field{Type: gql.String, Description: generatedGraphQLDescription(lang, "field", "message")},
			"since":       &gql.Field{Type: gql.String, Description: generatedGraphQLDescription(lang, "field", "since")},
			"selfHealing": &gql.Field{Type: selfHealingInfoType, Description: generatedGraphQLDescription(lang, "field", "selfHealing")},
		},
	})

	// Define the HealthResponse type — mirrors model.HealthResponse field for
	// field so GraphQL health is functionally equivalent to REST health.
	healthResponseType := gql.NewObject(gql.ObjectConfig{
		Name:        "HealthResponse",
		Description: tr(lang, "graphql.types.HealthResponse.description"),
		Fields: gql.Fields{
			"project": &gql.Field{
				Type:        projectInfoType,
				Description: tr(lang, "graphql.types.HealthResponse.fields.project"),
			},
			"status": &gql.Field{
				Type:        gql.String,
				Description: tr(lang, "graphql.types.HealthResponse.fields.status"),
			},
			"pendingRestart": &gql.Field{
				Type:        gql.Boolean,
				Description: tr(lang, "graphql.types.HealthResponse.fields.pendingRestart"),
			},
			"restartReason": &gql.Field{
				Type:        gql.NewList(gql.String),
				Description: tr(lang, "graphql.types.HealthResponse.fields.restartReason"),
			},
			"degradedReasons": &gql.Field{
				Type:        gql.NewList(gql.String),
				Description: generatedGraphQLDescription(lang, "field", "degradedReasons"),
			},
			"maintenance": &gql.Field{Type: maintenanceInfoType, Description: generatedGraphQLDescription(lang, "field", "maintenance")},
			"version": &gql.Field{
				Type:        gql.String,
				Description: tr(lang, "graphql.types.HealthResponse.fields.version"),
			},
			"goVersion": &gql.Field{
				Type:        gql.String,
				Description: tr(lang, "graphql.types.HealthResponse.fields.goVersion"),
			},
			"dbType": &gql.Field{
				Type:        gql.String,
				Description: generatedGraphQLDescription(lang, "field", "dbType"),
			},
			"dbLocality": &gql.Field{
				Type:        gql.String,
				Description: generatedGraphQLDescription(lang, "field", "dbLocality"),
			},
			"build": &gql.Field{
				Type:        buildInfoType,
				Description: tr(lang, "graphql.types.HealthResponse.fields.build"),
			},
			"uptime": &gql.Field{
				Type:        gql.String,
				Description: tr(lang, "graphql.types.HealthResponse.fields.uptime"),
			},
			"mode": &gql.Field{
				Type:        gql.String,
				Description: tr(lang, "graphql.types.HealthResponse.fields.mode"),
			},
			"timestamp": &gql.Field{
				Type:        gql.String,
				Description: tr(lang, "graphql.types.HealthResponse.fields.timestamp"),
			},
			"features": &gql.Field{
				Type:        featuresInfoType,
				Description: tr(lang, "graphql.types.HealthResponse.fields.features"),
			},
			"checks": &gql.Field{
				Type:        gql.NewNonNull(gql.NewList(gql.NewNonNull(checkEntryType))),
				Description: tr(lang, "graphql.types.HealthResponse.fields.checks"),
			},
			"stats": &gql.Field{
				Type:        gql.NewNonNull(gql.NewList(gql.NewNonNull(statEntryType))),
				Description: tr(lang, "graphql.types.HealthResponse.fields.stats"),
			},
		},
	})

	// Build executable query fields from the route registry so internal routes
	// cannot enter the public GraphQL schema.
	queryFields := make(gql.Fields)
	for _, route := range routes {
		if route.Internal || route.GraphQLField == "" {
			continue
		}
		switch route.GraphQLField {
		case "v1Ip":
			queryFields[route.GraphQLField] = &gql.Field{Type: ipValueType, Description: localizedRouteDescription(lang, "graphql.query.myIP.description", route), Resolve: resolveV1IP}
		case "v1IpLookup":
			queryFields[route.GraphQLField] = &gql.Field{
				Type: ipResponseType, Description: localizedRouteDescription(lang, "graphql.query.lookupIP.description", route),
				Args:    gql.FieldConfigArgument{"ip": &gql.ArgumentConfig{Type: gql.NewNonNull(gql.String), Description: tr(lang, "graphql.args.lookupIP.ip")}},
				Resolve: resolveV1IPLookup,
			}
		case "v1PortCheck":
			queryFields[route.GraphQLField] = &gql.Field{
				Type: portResponseType, Description: localizedRouteDescription(lang, "graphql.query.checkPort.description", route),
				Args:    gql.FieldConfigArgument{"port": &gql.ArgumentConfig{Type: gql.NewNonNull(gql.Int), Description: tr(lang, "graphql.args.checkPort.port")}},
				Resolve: resolveV1PortCheck,
			}
		case "health":
			queryFields[route.GraphQLField] = &gql.Field{Type: healthResponseType, Description: tr(lang, "graphql.query.health.description"), Resolve: resolveHealth}
		default:
			if route.GraphQLSchema == nil {
				continue
			}
			resultType, err := graphQLTypeForSchema(lang, int64Type, uint64Type, route.GraphQLField, "", *route.GraphQLSchema)
			if err != nil {
				return gql.Schema{}, err
			}
			args := gql.FieldConfigArgument{}
			for _, parameter := range route.Parameters {
				if parameter.In != "path" && parameter.In != "query" {
					continue
				}
				if parameter.Schema == nil {
					return gql.Schema{}, fmt.Errorf("GraphQL route %q parameter %q has no schema", route.OperationID, parameter.Name)
				}
				argumentType, err := graphQLTypeForSchema(lang, int64Type, uint64Type, route.GraphQLField+"Argument", parameter.Name, *parameter.Schema)
				if err != nil {
					return gql.Schema{}, err
				}
				if parameter.Required {
					argumentType = gql.NewNonNull(argumentType)
				}
				args[graphQLFieldName(parameter.Name)] = &gql.ArgumentConfig{Type: argumentType, Description: parameter.Description}
			}
			capturedRoute := route
			queryFields[route.GraphQLField] = &gql.Field{
				Type:        resultType,
				Description: localizedRouteDescription(lang, "graphql.query."+route.GraphQLField+".description", route),
				Args:        args,
				Resolve: func(p gql.ResolveParams) (interface{}, error) {
					return resolveRegisteredRoute(p, capturedRoute)
				},
			}
		}
	}

	// Define the root query
	rootQuery := gql.NewObject(gql.ObjectConfig{
		Name:        "Query",
		Description: generatedGraphQLDescription(lang, "type", "Query"),
		Fields:      queryFields,
	})

	return gql.NewSchema(gql.SchemaConfig{
		Query: rootQuery,
	})
}

func localizedRouteDescription(lang, key string, route swagger.Route) string {
	if translated := i18n.Translate(lang, key); translated != "" && translated != key {
		return translated
	}
	if route.Description != "" {
		return route.Description
	}
	return generatedGraphQLDescription(lang, "field", route.GraphQLField)
}

func graphQLTypeForSchema(lang string, int64Type, uint64Type *gql.Scalar, rootName, path string, schema swagger.Schema) (gql.Type, error) {
	switch schema.Type {
	case "string":
		return gql.String, nil
	case "boolean":
		return gql.Boolean, nil
	case "integer":
		switch schema.Format {
		case "int64":
			return int64Type, nil
		case "uint64":
			return uint64Type, nil
		default:
			return gql.Int, nil
		}
	case "number":
		return gql.Float, nil
	case "array":
		if schema.Items == nil {
			return nil, fmt.Errorf("GraphQL schema %q has an array without items", path)
		}
		itemType, err := graphQLTypeForSchema(lang, int64Type, uint64Type, rootName, path+"Item", *schema.Items)
		if err != nil {
			return nil, err
		}
		return gql.NewList(itemType), nil
	case "object":
		if len(schema.Properties) == 0 && schema.AdditionalProperties == nil {
			return nil, fmt.Errorf("GraphQL schema %q is an untyped object", path)
		}
		name := graphQLName(rootName + path)
		if schema.AdditionalProperties != nil {
			valueType, err := graphQLTypeForSchema(lang, int64Type, uint64Type, rootName, path+"Value", *schema.AdditionalProperties)
			if err != nil {
				return nil, err
			}
			entry := gql.NewObject(gql.ObjectConfig{Name: name + "Entry", Description: generatedGraphQLDescription(lang, "type", name+"Entry"), Fields: gql.Fields{
				"key":   &gql.Field{Type: gql.NewNonNull(gql.String), Description: generatedGraphQLDescription(lang, "field", "key")},
				"value": &gql.Field{Type: valueType, Description: generatedGraphQLDescription(lang, "field", "value")},
			}})
			return gql.NewList(entry), nil
		}
		fields := gql.Fields{}
		for key, child := range schema.Properties {
			fieldType, err := graphQLTypeForSchema(lang, int64Type, uint64Type, rootName, path+graphQLName(key), child)
			if err != nil {
				return nil, err
			}
			for _, required := range schema.Required {
				if required == key {
					fieldType = gql.NewNonNull(fieldType)
					break
				}
			}
			fieldName := graphQLFieldName(key)
			fields[fieldName] = &gql.Field{Type: fieldType, Description: generatedGraphQLDescription(lang, "field", fieldName)}
		}
		return gql.NewObject(gql.ObjectConfig{Name: name, Description: generatedGraphQLDescription(lang, "type", name), Fields: fields}), nil
	default:
		return nil, fmt.Errorf("GraphQL schema %q uses unsupported OpenAPI type %q", path, schema.Type)
	}
}

func generatedGraphQLDescription(lang, kind, name string) string {
	key := "graphql.generated." + kind + "_description"
	return i18n.TranslateFormat(lang, key, kind, name)
}

func graphQLFieldName(value string) string {
	name := graphQLName(value)
	if name == "" {
		return value
	}
	first := []rune(name)
	if first[0] >= 'A' && first[0] <= 'Z' {
		first[0] += 'a' - 'A'
	}
	return string(first)
}

func graphQLName(value string) string {
	var result strings.Builder
	upper := true
	for _, character := range value {
		if character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' {
			if upper && character >= 'a' && character <= 'z' {
				character -= 'a' - 'A'
			}
			result.WriteRune(character)
			upper = false
		} else {
			upper = true
		}
	}
	if result.Len() == 0 {
		return "GraphQLValue"
	}
	return result.String()
}
