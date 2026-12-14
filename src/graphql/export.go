package graphql

import (
	"fmt"
	"sort"
	"strings"

	gql "github.com/graphql-go/graphql"
)

// ExportSchemaSDL returns a deterministic SDL snapshot for the code-first schema.
func ExportSchemaSDL(lang string) (string, error) {
	schema, err := buildSchema(lang)
	if err != nil {
		return "", err
	}
	typeNames := make([]string, 0, len(schema.TypeMap()))
	for name := range schema.TypeMap() {
		if !strings.HasPrefix(name, "__") && !isBuiltinScalar(name) {
			typeNames = append(typeNames, name)
		}
	}
	sort.Strings(typeNames)
	var out strings.Builder
	out.WriteString("schema {\n  query: ")
	out.WriteString(schema.QueryType().Name())
	out.WriteString("\n}\n\n")
	for _, name := range typeNames {
		typeDef := schema.Type(name)
		switch typed := typeDef.(type) {
		case *gql.Object:
			writeDescription(&out, typed.Description())
			fmt.Fprintf(&out, "type %s", typed.Name())
			if interfaces := typed.Interfaces(); len(interfaces) > 0 {
				interfaceNames := make([]string, 0, len(interfaces))
				for _, iface := range interfaces {
					interfaceNames = append(interfaceNames, iface.Name())
				}
				sort.Strings(interfaceNames)
				fmt.Fprintf(&out, " implements %s", strings.Join(interfaceNames, " & "))
			}
			out.WriteString(" {\n")
			fields := typed.Fields()
			fieldNames := make([]string, 0, len(fields))
			for fieldName := range fields {
				fieldNames = append(fieldNames, fieldName)
			}
			sort.Strings(fieldNames)
			for _, fieldName := range fieldNames {
				field := fields[fieldName]
				writeDescription(&out, field.Description)
				fmt.Fprintf(&out, "  %s", field.Name)
				args := append([]*gql.Argument(nil), field.Args...)
				sort.Slice(args, func(i, j int) bool { return args[i].Name() < args[j].Name() })
				if len(args) > 0 {
					out.WriteString("(")
					for i, arg := range args {
						if i > 0 {
							out.WriteString(", ")
						}
						fmt.Fprintf(&out, "%s: %s", arg.Name(), inputTypeString(arg.Type))
					}
					out.WriteString(")")
				}
				fmt.Fprintf(&out, ": %s\n", outputTypeString(field.Type))
			}
			out.WriteString("}\n\n")
		case *gql.InputObject:
			writeDescription(&out, typed.Description())
			fmt.Fprintf(&out, "input %s {\n", typed.Name())
			fields := typed.Fields()
			fieldNames := make([]string, 0, len(fields))
			for fieldName := range fields {
				fieldNames = append(fieldNames, fieldName)
			}
			sort.Strings(fieldNames)
			for _, fieldName := range fieldNames {
				field := fields[fieldName]
				writeDescription(&out, field.Description())
				fmt.Fprintf(&out, "  %s: %s\n", field.Name(), inputTypeString(field.Type))
			}
			out.WriteString("}\n\n")
		case *gql.Enum:
			writeDescription(&out, typed.Description())
			fmt.Fprintf(&out, "enum %s {\n", typed.Name())
			values := append([]*gql.EnumValueDefinition(nil), typed.Values()...)
			sort.Slice(values, func(i, j int) bool { return values[i].Name < values[j].Name })
			for _, value := range values {
				writeDescription(&out, value.Description)
				fmt.Fprintf(&out, "  %s\n", value.Name)
			}
			out.WriteString("}\n\n")
		case *gql.Scalar:
			writeDescription(&out, typed.Description())
			fmt.Fprintf(&out, "scalar %s\n\n", typed.Name())
		case *gql.Interface:
			writeDescription(&out, typed.Description())
			fmt.Fprintf(&out, "interface %s {\n", typed.Name())
			fields := typed.Fields()
			fieldNames := make([]string, 0, len(fields))
			for fieldName := range fields {
				fieldNames = append(fieldNames, fieldName)
			}
			sort.Strings(fieldNames)
			for _, fieldName := range fieldNames {
				field := fields[fieldName]
				fmt.Fprintf(&out, "  %s: %s\n", field.Name, outputTypeString(field.Type))
			}
			out.WriteString("}\n\n")
		case *gql.Union:
			writeDescription(&out, typed.Description())
			typeNames := make([]string, 0, len(typed.Types()))
			for _, member := range typed.Types() {
				typeNames = append(typeNames, member.Name())
			}
			sort.Strings(typeNames)
			fmt.Fprintf(&out, "union %s = %s\n\n", typed.Name(), strings.Join(typeNames, " | "))
		default:
			return "", fmt.Errorf("unsupported GraphQL type %T for %s", typeDef, name)
		}
	}
	return strings.TrimSpace(out.String()) + "\n", nil
}

func writeDescription(out *strings.Builder, description string) {
	if description != "" {
		fmt.Fprintf(out, "\"\"\"%s\"\"\"\n", strings.ReplaceAll(description, `"""`, `\"""`))
	}
}

func outputTypeString(value gql.Output) string {
	return typeString(value)
}

func inputTypeString(value gql.Input) string {
	return typeString(value)
}

func typeString(value gql.Type) string {
	switch typed := value.(type) {
	case *gql.List:
		return "[" + typeString(typed.OfType) + "]"
	case *gql.NonNull:
		return typeString(typed.OfType) + "!"
	default:
		return typed.Name()
	}
}

func isBuiltinScalar(name string) bool {
	switch name {
	case "String", "Int", "Float", "Boolean", "ID":
		return true
	default:
		return false
	}
}
