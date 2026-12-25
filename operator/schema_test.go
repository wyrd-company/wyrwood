// ---
// relationships:
//   verifies: operator-protocol
// ---

package operator

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/wyrd-company/wyrwood/internal/schematest"
)

// operationTypes holds the Go type of each operation's request and response
// body. A nil request type means the operation takes no body.
var operationTypes = map[Operation]struct{ request, response any }{
	OperationWhoami:        {nil, Identity{}},
	OperationPolicyList:    {nil, Policies{}},
	OperationPolicyGet:     {PolicyName{}, Policy{}},
	OperationPolicyPut:     {PolicyPut{}, Policy{}},
	OperationBindingList:   {BindingList{}, Bindings{}},
	OperationBindingGet:    {BindingID{}, Binding{}},
	OperationBind:          {BindRequest{}, Binding{}},
	OperationBindingChange: {BindingChange{}, Binding{}},
	OperationUnbind:        {UnbindRequest{}, UnbindResult{}},
}

// closedVocabularies holds the declared values of each closed Go vocabulary
// that a body carries. A type that is not here is an open string.
func closedVocabularies(t *testing.T) map[reflect.Type][]string {
	t.Helper()
	return map[reflect.Type][]string{
		reflect.TypeFor[Action]():    declaredValues(t, "types.go", "Action"),
		reflect.TypeFor[KeyKind]():   declaredValues(t, "types.go", "KeyKind"),
		reflect.TypeFor[Readiness](): declaredValues(t, "types.go", "Readiness"),
		reflect.TypeFor[Code]():      declaredValues(t, "errors.go", "Code"),
	}
}

// declaredValues returns the string constants of one type in one Go file, so
// that a constant added without its schema value fails a test.
func declaredValues(t *testing.T, file, typeName string) []string {
	t.Helper()
	parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var values []string
	for _, declaration := range parsed.Decls {
		group, ok := declaration.(*ast.GenDecl)
		if !ok || group.Tok != token.CONST {
			continue
		}
		for _, spec := range group.Specs {
			constant := spec.(*ast.ValueSpec)
			if name, ok := constant.Type.(*ast.Ident); !ok || name.Name != typeName {
				continue
			}
			for _, value := range constant.Values {
				text, err := strconv.Unquote(value.(*ast.BasicLit).Value)
				if err != nil {
					t.Fatal(err)
				}
				values = append(values, text)
			}
		}
	}
	if len(values) == 0 {
		t.Fatalf("%s declares no %s constant", file, typeName)
	}
	return values
}

func resolved(schema *jsonschema.Schema) *jsonschema.Schema {
	for schema.Ref != nil {
		schema = schema.Ref
	}
	return schema
}

func enumValues(schema *jsonschema.Schema) []string {
	if schema.Const != nil {
		return []string{(*schema.Const).(string)}
	}
	if schema.Enum == nil {
		return nil
	}
	var values []string
	for _, value := range schema.Enum.Values {
		values = append(values, value.(string))
	}
	return values
}

func sameSet(left, right []string) bool {
	return slices.Equal(slices.Sorted(slices.Values(left)), slices.Sorted(slices.Values(right)))
}

// comparison reports each place where a Go type and a schema disagree.
type comparison struct {
	vocabularies map[reflect.Type][]string
	// optional holds the paths of the fields that Go always encodes and that the
	// schema does not require. Every other field that Go always encodes is
	// required, and no other field is.
	optional []string
	problems []string
}

func (compared *comparison) note(path, problem string) {
	compared.problems = append(compared.problems, path+": "+problem)
}

func (compared *comparison) walk(path string, goType reflect.Type, schema *jsonschema.Schema) {
	for goType.Kind() == reflect.Pointer {
		goType = goType.Elem()
	}
	schema = resolved(schema)
	want := map[reflect.Kind]string{
		reflect.String: "string", reflect.Bool: "boolean", reflect.Int: "integer", reflect.Uint32: "integer",
		reflect.Slice: "array", reflect.Map: "object", reflect.Struct: "object",
	}[goType.Kind()]
	enum := enumValues(schema)
	if types := schema.Types; types != nil && !slices.Equal(types.ToStrings(), []string{want}) || types == nil && (enum == nil || want != "string") {
		compared.note(path, "the Go type "+goType.String()+" encodes as "+want+", and the schema says otherwise")
		return
	}
	if values, closed := compared.vocabularies[goType]; closed && !sameSet(values, enum) {
		compared.note(path, "the Go values "+strings.Join(values, ", ")+" are not the schema's "+strings.Join(enum, ", "))
	}
	switch goType.Kind() {
	case reflect.Slice:
		items, ok := schema.Items2020, schema.Items2020 != nil
		if !ok {
			compared.note(path, "the schema does not say what the array holds")
			return
		}
		compared.walk(path+"[]", goType.Elem(), items)
	case reflect.Map:
		values, ok := schema.AdditionalProperties.(*jsonschema.Schema)
		if !ok {
			compared.note(path, "the schema does not say what the map holds")
			return
		}
		compared.walk(path+"{}", goType.Elem(), values)
	case reflect.Struct:
		compared.fields(path, goType, schema)
	}
}

func (compared *comparison) fields(path string, goType reflect.Type, schema *jsonschema.Schema) {
	if schema.AdditionalProperties != false {
		compared.note(path, "the schema admits unknown fields")
	}
	var names, always []string
	for index := range goType.NumField() {
		field := goType.Field(index)
		name, options, _ := strings.Cut(field.Tag.Get("json"), ",")
		if name == "" {
			compared.note(path+"."+field.Name, "the Go field has no JSON name")
			continue
		}
		names = append(names, name)
		if !strings.Contains(options, "omitempty") && !slices.Contains(compared.optional, path+"."+name) {
			always = append(always, name)
		}
		if property, ok := schema.Properties[name]; ok {
			compared.walk(path+"."+name, field.Type, property)
		}
	}
	if known := slices.Collect(maps.Keys(schema.Properties)); !sameSet(names, known) {
		compared.note(path, "the Go fields "+strings.Join(slices.Sorted(slices.Values(names)), ", ")+" are not the schema's "+strings.Join(slices.Sorted(slices.Values(known)), ", "))
	}
	if !sameSet(always, schema.Required) {
		compared.note(path, "Go always sends "+strings.Join(always, ", ")+", and the schema requires "+strings.Join(schema.Required, ", "))
	}
}

func compareTypes(t *testing.T, goValue any, schema *jsonschema.Schema, optional ...string) []string {
	t.Helper()
	compared := &comparison{vocabularies: closedVocabularies(t), optional: optional}
	compared.walk("body", reflect.TypeOf(goValue), schema)
	return compared.problems
}

// compareLine reports where the fields of a line's Go type and a line's
// definition disagree. absent names the Go fields that this line never has, and
// the definition requires every field that it has. The types of body and error
// are compared on their own.
func compareLine(goValue any, line *jsonschema.Schema, absent ...string) []string {
	compared := &comparison{}
	var names []string
	goType := reflect.TypeOf(goValue)
	for index := range goType.NumField() {
		name, _, _ := strings.Cut(goType.Field(index).Tag.Get("json"), ",")
		if !slices.Contains(absent, name) {
			names = append(names, name)
		}
	}
	if known := slices.Collect(maps.Keys(line.Properties)); !sameSet(names, known) || !sameSet(names, line.Required) {
		compared.note("line", fmt.Sprintf("the Go fields are %v, the schema's are %v, and it requires %v", names, known, line.Required))
	}
	if line.AdditionalProperties != false {
		compared.note("line", "the schema admits unknown fields")
	}
	if version, ok := line.Properties["version"]; !ok || version.Const == nil || fmt.Sprint(*version.Const) != strconv.Itoa(ProtocolVersion) {
		compared.note("line.version", "the schema does not hold the protocol version")
	}
	return compared.problems
}

func TestEveryOperationIsInTheSchema(t *testing.T) {
	operations := declaredValues(t, "types.go", "Operation")
	defined := []string{}
	definitions := schematest.Load(t, schematest.OperatorMessage)["$defs"].(map[string]any)
	for name := range definitions {
		if operation, ok := strings.CutSuffix(name, "-request"); ok {
			defined = append(defined, operation)
		}
	}
	covered := []string{}
	for operation := range operationTypes {
		covered = append(covered, string(operation))
	}
	if !sameSet(operations, defined) || !sameSet(operations, covered) {
		t.Fatalf("operations: Go declares %v, the schema defines %v, this test covers %v", operations, defined, covered)
	}
	// The unions hold every operation, and the response union also holds the error.
	requests := schematest.CompileDefinition(t, schematest.OperatorMessage, "request").OneOf
	responses := schematest.CompileDefinition(t, schematest.OperatorMessage, "response").AnyOf
	if len(requests) != len(operations) || len(responses) != len(operations)+1 {
		t.Fatalf("the schema's unions hold %d requests and %d responses for %d operations", len(requests), len(responses), len(operations))
	}
}

func TestGoTypesMatchTheSchema(t *testing.T) {
	for operation, types := range operationTypes {
		t.Run(string(operation), func(t *testing.T) {
			request := schematest.CompileDefinition(t, schematest.OperatorMessage, string(operation)+"-request")
			if got := enumValues(resolved(request.Properties["operation"])); !slices.Equal(got, []string{string(operation)}) {
				t.Errorf("the request names the operation %v", got)
			}
			var absent []string
			if types.request == nil {
				absent = []string{"body"}
			}
			for _, problem := range compareLine(Request{}, request, absent...) {
				t.Fatalf("request %s", problem)
			}
			if types.request != nil {
				// A request can leave its settings out, and Go always sends them.
				for _, problem := range compareTypes(t, types.request, request.Properties["body"], "body.settings") {
					t.Errorf("request %s", problem)
				}
			}
			response := schematest.CompileDefinition(t, schematest.OperatorMessage, string(operation)+"-response")
			for _, problem := range compareLine(Response{}, response, "error") {
				t.Fatalf("response %s", problem)
			}
			for _, problem := range compareTypes(t, types.response, response.Properties["body"]) {
				t.Errorf("response %s", problem)
			}
		})
	}
	failure := schematest.CompileDefinition(t, schematest.OperatorMessage, "error-response")
	for _, problem := range compareLine(Response{}, failure, "body") {
		t.Fatalf("error response %s", problem)
	}
	for _, problem := range compareTypes(t, Error{}, failure.Properties["error"]) {
		t.Errorf("error response %s", problem)
	}
}

// The vocabularies that the public types hold as open strings are closed in the
// schema, and come from the controller.
func TestControllerVocabulariesAreInTheSchema(t *testing.T) {
	for _, vocabulary := range []struct {
		file, typeName, definition, property string
		// extra holds the values that only the wire has.
		extra []string
	}{
		{"internal/policy/part.go", "Part", "error", "part", nil},
		{"internal/policy/policy.go", "Enforcement", "settings", "enforcement", nil},
		{"internal/policy/policy.go", "Enforcement", "request-settings", "enforcement", []string{""}},
		{"internal/controller/readiness.go", "Readiness", "binding-status", "readiness", nil},
		{"internal/controller/readiness.go", "NotReadyReason", "binding-status", "reasons", nil},
	} {
		schema := resolved(schematest.CompileDefinition(t, schematest.OperatorMessage, vocabulary.definition).Properties[vocabulary.property])
		if schema.Items2020 != nil {
			schema = resolved(schema.Items2020)
		}
		declared := declaredValues(t, filepath.Join(schematest.Root(), filepath.FromSlash(vocabulary.file)), vocabulary.typeName)
		declared = append(declared, vocabulary.extra...)
		if got := enumValues(schema); !sameSet(got, declared) {
			t.Errorf("%s of %s: the schema holds %v, and %s declares %v", vocabulary.property, vocabulary.definition, got, vocabulary.file, declared)
		}
	}
}

// The comparison finds each kind of disagreement, so that it cannot pass by
// finding nothing.
func TestTheComparisonFindsADisagreement(t *testing.T) {
	type badKey struct {
		Kind  KeyKind `json:"kind"`
		Value int     `json:"value"`
	}
	type extraField struct {
		Policies []Policy `json:"policies"`
		Extra    string   `json:"extra,omitempty"`
	}
	type missingField struct {
		Code Code `json:"code"`
		Part Code `json:"part,omitempty"`
	}
	type optionalField struct {
		Policies []Policy `json:"policies,omitempty"`
	}
	type requiredField struct {
		Agent string `json:"agent"`
	}
	type tracedLine struct {
		Version int             `json:"version"`
		Body    json.RawMessage `json:"body,omitempty"`
		Trace   string          `json:"trace,omitempty"`
	}
	for name, check := range map[string]struct {
		value      any
		definition string
	}{
		"another type":      {badKey{}, "key"},
		"an extra field":    {extraField{}, "policies"},
		"a missing field":   {missingField{}, "error"},
		"an optional field": {optionalField{}, "policies"},
		"a required field":  {requiredField{}, "binding-list-request/properties/body"},
	} {
		if len(compareTypes(t, check.value, schematest.CompileDefinition(t, schematest.OperatorMessage, check.definition))) == 0 {
			t.Errorf("%s: no disagreement found", name)
		}
	}
	line := schematest.CompileDefinition(t, schematest.OperatorMessage, "whoami-response")
	if len(compareLine(tracedLine{}, line)) == 0 || len(compareLine(Response{}, line)) == 0 {
		t.Error("a line with a field that the schema lacks: no disagreement found")
	}
}
