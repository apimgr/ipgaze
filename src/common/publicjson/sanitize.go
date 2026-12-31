package publicjson

import (
	"bytes"
	"encoding"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

var (
	privateIPPattern      = regexp.MustCompile(`(?i)(10\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}|172\.(1[6-9]|2[0-9]|3[01])\.[0-9]{1,3}\.[0-9]{1,3}|192\.168\.[0-9]{1,3}\.[0-9]{1,3}|127\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}|169\.254\.[0-9]{1,3}\.[0-9]{1,3})`)
	filesystemPathPattern = regexp.MustCompile(`(?i)([A-Z]:[\\/][^\s"'<>]+|/(?:etc|var|home|root|tmp|opt|usr|srv|data|mnt|private|users)/[^\s"'<>]+)`)
	secretQueryKeys       = map[string]struct{}{
		"token": {}, "session": {}, "code": {}, "key": {}, "password": {}, "secret": {},
		"auth": {}, "pwd": {}, "api_key": {}, "apikey": {}, "access_token": {}, "refresh_token": {},
	}
)

// Marshal sanitizes a public response value before encoding its allow-listed JSON fields.
func Marshal(value any, debug bool) ([]byte, error) {
	if _, err := json.Marshal(value); err != nil {
		return nil, err
	}
	sanitized, keep := cleanValue(reflect.ValueOf(value), "", debug)
	if !keep {
		return []byte("null\n"), nil
	}
	return encode(sanitized)
}

// SanitizeDocument applies the public JSON pipeline to an already serialized document.
func SanitizeDocument(document []byte, debug bool) ([]byte, error) {
	decoder := json.NewDecoder(bytes.NewReader(document))
	decoder.UseNumber()
	value, err := decodeOrderedJSON(decoder)
	if err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("multiple JSON values")
		}
		return nil, err
	}
	return encode(cleanJSONValue(value, "", debug))
}

func decodeOrderedJSON(decoder *json.Decoder) (any, error) {
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	delimiter, isDelimiter := token.(json.Delim)
	if !isDelimiter {
		return token, nil
	}
	switch delimiter {
	case '{':
		object := orderedObject{values: make(map[string]any)}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return nil, err
			}
			key, ok := keyToken.(string)
			if !ok {
				return nil, fmt.Errorf("invalid JSON object key")
			}
			value, err := decodeOrderedJSON(decoder)
			if err != nil {
				return nil, err
			}
			object.keys = append(object.keys, key)
			object.values[key] = value
		}
		_, err := decoder.Token()
		return object, err
	case '[':
		values := make([]any, 0)
		for decoder.More() {
			value, err := decodeOrderedJSON(decoder)
			if err != nil {
				return nil, err
			}
			values = append(values, value)
		}
		_, err := decoder.Token()
		return values, err
	default:
		return nil, fmt.Errorf("unexpected JSON delimiter %q", delimiter)
	}
}

func encode(sanitized any) ([]byte, error) {
	encoded, err := json.MarshalIndent(sanitized, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(encoded, '\n'), nil
}

type orderedObject struct {
	keys   []string
	values map[string]any
}

func (object orderedObject) MarshalJSON() ([]byte, error) {
	var output bytes.Buffer
	output.WriteByte('{')
	for index, key := range object.keys {
		if index > 0 {
			output.WriteByte(',')
		}
		encodedKey, err := json.Marshal(key)
		if err != nil {
			return nil, err
		}
		encodedValue, err := json.Marshal(object.values[key])
		if err != nil {
			return nil, err
		}
		output.Write(encodedKey)
		output.WriteByte(':')
		output.Write(encodedValue)
	}
	output.WriteByte('}')
	return output.Bytes(), nil
}

func cleanValue(value reflect.Value, fieldName string, debug bool) (any, bool) {
	if !value.IsValid() {
		return nil, true
	}
	for value.Kind() == reflect.Interface {
		if value.IsNil() {
			return nil, true
		}
		value = value.Elem()
	}
	jsonMarshaler := reflect.TypeOf((*json.Marshaler)(nil)).Elem()
	textMarshaler := reflect.TypeOf((*encoding.TextMarshaler)(nil)).Elem()
	if value.Kind() == reflect.Pointer && !value.IsNil() && value.CanInterface() && (value.Type().Implements(jsonMarshaler) || value.Type().Implements(textMarshaler)) {
		encoded, err := json.Marshal(value.Interface())
		if err != nil {
			return nil, false
		}
		var decoded any
		decoder := json.NewDecoder(bytes.NewReader(encoded))
		decoder.UseNumber()
		if decoder.Decode(&decoded) != nil {
			return nil, false
		}
		return cleanJSONValue(decoded, fieldName, debug), true
	}
	for value.Kind() == reflect.Pointer {
		if value.IsNil() {
			return nil, true
		}
		value = value.Elem()
	}
	if value.CanInterface() && (value.Type().Implements(jsonMarshaler) || value.Type().Implements(textMarshaler)) {
		encoded, err := json.Marshal(value.Interface())
		if err != nil {
			return nil, false
		}
		var decoded any
		decoder := json.NewDecoder(bytes.NewReader(encoded))
		decoder.UseNumber()
		if decoder.Decode(&decoded) != nil {
			return nil, false
		}
		return cleanJSONValue(decoded, fieldName, debug), true
	}
	switch value.Kind() {
	case reflect.String:
		if value.Type() == reflect.TypeOf(json.Number("")) {
			return value.Interface(), true
		}
		return cleanString(value.String(), fieldName), true
	case reflect.Bool:
		return value.Bool(), true
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return value.Int(), true
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return value.Uint(), true
	case reflect.Float32, reflect.Float64:
		return value.Float(), true
	case reflect.Slice, reflect.Array:
		if value.Kind() == reflect.Slice && value.IsNil() {
			return nil, true
		}
		result := make([]any, 0, value.Len())
		for index := 0; index < value.Len(); index++ {
			item, keep := cleanValue(value.Index(index), fieldName, debug)
			if keep {
				result = append(result, item)
			}
		}
		return result, true
	case reflect.Map:
		if value.IsNil() {
			return nil, true
		}
		result := make(map[string]any, value.Len())
		keys := make([]string, 0, value.Len())
		iter := value.MapRange()
		for iter.Next() {
			if iter.Key().Kind() != reflect.String {
				continue
			}
			key := iter.Key().String()
			keys = append(keys, key)
			if secretField(key) && !isOpenAPIPathKey(fieldName, key) && !isSchemaValue(iter.Value()) && !isTokenCountField(key, iter.Value()) {
				result[key] = "xxxxx"
				continue
			}
			item, keep := cleanValue(iter.Value(), key, debug)
			if keep {
				result[key] = item
			}
		}
		return orderedObject{keys: orderedKeys(keys), values: result}, true
	case reflect.Struct:
		result := make(map[string]any)
		keys := make([]string, 0, value.NumField())
		typeOf := value.Type()
		for index := 0; index < value.NumField(); index++ {
			field := typeOf.Field(index)
			if field.PkgPath != "" {
				continue
			}
			tag := field.Tag.Get("json")
			if tag == "" || tag == "-" {
				continue
			}
			parts := strings.Split(tag, ",")
			name := parts[0]
			if name == "" {
				name = field.Name
			}
			if !debug && (field.Tag.Get("dev_only") == "true" || name == "_debug" || name == "_internal_id") {
				continue
			}
			if hasOption(parts[1:], "omitempty") && isEmpty(value.Field(index)) {
				continue
			}
			if field.Tag.Get("private") == "true" || field.Tag.Get("internal") == "true" || field.Tag.Get("sensitive") == "true" || field.Tag.Get("secret") == "true" {
				keys = append(keys, name)
				result[name] = "xxxxx"
				continue
			}
			if secretField(name) && !isSchemaValue(value.Field(index)) && !isTokenCountField(name, value.Field(index)) {
				keys = append(keys, name)
				result[name] = "xxxxx"
				continue
			}
			item, keep := cleanValue(value.Field(index), name, debug)
			if !keep {
				continue
			}
			keys = append(keys, name)
			result[name] = item
		}
		return orderedObject{keys: keys, values: result}, true
	default:
		if value.CanInterface() {
			return fmt.Sprint(value.Interface()), true
		}
		return nil, false
	}
}

func cleanJSONValue(value any, fieldName string, debug bool) any {
	switch current := value.(type) {
	case string:
		return cleanString(current, fieldName)
	case []any:
		for index := range current {
			current[index] = cleanJSONValue(current[index], fieldName, debug)
		}
		return current
	case map[string]any:
		keys := make([]string, 0, len(current))
		for key := range current {
			keys = append(keys, key)
		}
		keys = orderedKeys(keys)
		for key, item := range current {
			if !debug && (key == "_debug" || key == "_internal_id") {
				delete(current, key)
				continue
			}
			if secretField(key) && !isOpenAPIPathKey(fieldName, key) && !isSchemaJSONValue(item) {
				current[key] = "xxxxx"
				continue
			}
			current[key] = cleanJSONValue(item, key, debug)
		}
		kept := keys[:0]
		for _, key := range keys {
			if _, exists := current[key]; exists {
				kept = append(kept, key)
			}
		}
		return orderedObject{keys: kept, values: current}
	case orderedObject:
		for _, key := range current.keys {
			item, exists := current.values[key]
			if !exists {
				continue
			}
			if !debug && (key == "_debug" || key == "_internal_id") {
				delete(current.values, key)
				continue
			}
			if secretField(key) && !isOpenAPIPathKey(fieldName, key) && !isSchemaJSONValue(item) && !isTokenCountJSONField(key, item) {
				current.values[key] = "xxxxx"
				continue
			}
			current.values[key] = cleanJSONValue(item, key, debug)
		}
		keys := current.keys[:0]
		for _, key := range current.keys {
			if _, exists := current.values[key]; exists {
				keys = append(keys, key)
			}
		}
		current.keys = keys
		return current
	default:
		return value
	}
}

func isOpenAPIPathKey(parent, key string) bool {
	return parent == "paths" && strings.HasPrefix(key, "/")
}

func isSchemaValue(value reflect.Value) bool {
	for value.IsValid() && (value.Kind() == reflect.Interface || value.Kind() == reflect.Pointer) {
		if value.IsNil() {
			return false
		}
		value = value.Elem()
	}
	if !value.IsValid() || value.Kind() != reflect.Map || value.Type().Key().Kind() != reflect.String {
		return false
	}
	if value.MapIndex(reflect.ValueOf("$ref")).IsValid() {
		return true
	}
	for _, key := range []string{"properties", "items", "enum", "allOf", "oneOf", "anyOf"} {
		if value.MapIndex(reflect.ValueOf(key)).IsValid() {
			return true
		}
	}
	typeValue := value.MapIndex(reflect.ValueOf("type"))
	for typeValue.IsValid() && (typeValue.Kind() == reflect.Interface || typeValue.Kind() == reflect.Pointer) {
		if typeValue.IsNil() {
			return false
		}
		typeValue = typeValue.Elem()
	}
	return typeValue.IsValid() && typeValue.Kind() == reflect.String
}

func isSchemaJSONValue(value any) bool {
	var object map[string]any
	switch current := value.(type) {
	case map[string]any:
		object = current
	case orderedObject:
		object = current.values
	default:
		return false
	}
	if _, ok := object["$ref"]; ok {
		return true
	}
	for _, key := range []string{"properties", "items", "enum", "allOf", "oneOf", "anyOf"} {
		if _, ok := object[key]; ok {
			return true
		}
	}
	_, ok := object["type"].(string)
	return ok
}

func isTokenCountJSONField(name string, value any) bool {
	if strings.ToLower(name) != "tokens" {
		return false
	}
	switch value.(type) {
	case json.Number, float64, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		return true
	default:
		return false
	}
}

func cleanString(value, fieldName string) string {
	validURL := false
	if isURLField(fieldName) {
		value = redactURLQuery(value)
	}
	parsed, err := url.Parse(value)
	validURL = err == nil && parsed.Scheme != "" && parsed.Host != ""
	if !isPublicIPField(fieldName) {
		value = privateIPPattern.ReplaceAllString(value, "[redacted]")
	}
	if !validURL {
		value = filesystemPathPattern.ReplaceAllString(value, "[redacted]")
	}
	lower := strings.ToLower(fieldName)
	if isURLField(fieldName) && utf8.RuneCountInString(value) > 256 {
		value = string([]rune(value)[:256])
	} else if (strings.Contains(lower, "message") || strings.Contains(lower, "sample")) && utf8.RuneCountInString(value) > 200 {
		value = string([]rune(value)[:200])
	} else if strings.Contains(lower, "stack") && len(value) > 2048 {
		value = value[:2048]
		for !utf8.ValidString(value) {
			value = value[:len(value)-1]
		}
	}
	return value
}

func orderedKeys(keys []string) []string {
	priority := map[string]int{
		"ok": 0, "data": 1, "error": 2, "message": 3, "details": 4, "debug": 5,
		"size": 6, "capacity": 7, "evictions": 8,
	}
	sort.Slice(keys, func(i, j int) bool {
		left, leftKnown := priority[keys[i]]
		right, rightKnown := priority[keys[j]]
		if leftKnown || rightKnown {
			if !leftKnown {
				return false
			}
			if !rightKnown {
				return true
			}
			return left < right
		}
		return keys[i] < keys[j]
	})
	return keys
}

func isPublicIPField(name string) bool {
	switch strings.ToLower(name) {
	case "ip", "ip_address", "client_ip", "client_ip_address":
		return true
	default:
		return false
	}
}

func redactURLQuery(value string) string {
	parsed, err := url.Parse(value)
	if err != nil || parsed.RawQuery == "" {
		return value
	}
	parts := strings.Split(parsed.RawQuery, "&")
	kept := make([]string, 0, len(parts))
	for _, part := range parts {
		key, _, _ := strings.Cut(part, "=")
		decodedKey, decodeErr := url.QueryUnescape(key)
		if decodeErr == nil {
			if _, sensitive := secretQueryKeys[strings.ToLower(decodedKey)]; sensitive {
				continue
			}
		}
		kept = append(kept, part)
	}
	parsed.RawQuery = strings.Join(kept, "&")
	return parsed.String()
}

func secretField(name string) bool {
	lower := strings.ToLower(name)
	switch lower {
	case "owner_token", "linked_token", "form_token", "review_token", "site_key":
		return false
	}
	switch lower {
	case "password", "secret", "token", "api_token", "private_key", "key", "key_material", "session_token", "csrf_token", "access_token", "refresh_token", "auth_token", "api_key", "apikey", "db_token", "private", "internal", "sensitive":
		return true
	default:
		return strings.Contains(lower, "token") || strings.Contains(lower, "password") || strings.Contains(lower, "secret") || strings.HasSuffix(lower, "_key")
	}
}

func isTokenCountField(name string, value reflect.Value) bool {
	if strings.ToLower(name) != "tokens" {
		return false
	}
	for value.IsValid() && (value.Kind() == reflect.Interface || value.Kind() == reflect.Pointer) {
		if value.IsNil() {
			return false
		}
		value = value.Elem()
	}
	switch value.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return true
	default:
		return false
	}
}

func isURLField(name string) bool {
	lower := strings.ToLower(name)
	return lower == "url" || strings.HasSuffix(lower, "_url") || strings.HasSuffix(lower, "url")
}

func hasOption(options []string, target string) bool {
	for _, option := range options {
		if option == target {
			return true
		}
	}
	return false
}

func isEmpty(value reflect.Value) bool {
	switch value.Kind() {
	case reflect.Array, reflect.Map, reflect.Slice, reflect.String:
		return value.Len() == 0
	case reflect.Bool:
		return !value.Bool()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return value.Int() == 0
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return value.Uint() == 0
	case reflect.Float32, reflect.Float64:
		return value.Float() == 0
	case reflect.Interface:
		return value.IsNil() || isEmpty(value.Elem())
	case reflect.Pointer:
		return value.IsNil()
	case reflect.Struct:
		return false
	default:
		return false
	}
}
