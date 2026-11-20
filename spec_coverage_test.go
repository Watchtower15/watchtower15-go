package watchtower15

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// The coverage test of §3.4: run when WT15_SDK_SPEC_DIR and WT15_SDK_IR are set (the recipe sets them) and skipped in the public repository, where neither exists. It
// proves every operation of the pinned spec is a method, its Go name read from the lock's operations group and found by reflection, the lock names no operation the spec
// lacks, the ingest operations map to the publishers, every IR enum is open, every fixture answer decodes with no field lost and SpecVersion is the spec's info.version.

type irOp struct {
	ID       string `json:"id"`
	Document string `json:"document"`
	Paged    bool   `json:"paged"`
}

type irEnumValue struct {
	Value any `json:"value"`
}

type irEnum struct {
	Name     string        `json:"name"`
	Document string        `json:"document"`
	Open     bool          `json:"open"`
	Values   []irEnumValue `json:"values"`
}

type irProperty struct {
	Name string `json:"name"`
}

type irModel struct {
	Name       string       `json:"name"`
	Document   string       `json:"document"`
	Properties []irProperty `json:"properties"`
}

type irFile struct {
	Operations []irOp    `json:"operations"`
	Enums      []irEnum  `json:"enums"`
	Models     []irModel `json:"models"`
}

// ingestPublishers maps each ingest operation to the publisher that serves it; a new ingest operation is missing from it, which fails the test.
var ingestPublishers = map[string]string{
	"metricSources.ingest":      "Ingest.Metrics.Push",
	"metricSources.metricsList": "Ingest.Metrics.List",
	"logSources.ingest":         "Ingest.Logs.Push",
}

type coverageInput struct {
	ops         []irOp
	models      []irModel
	enums       []irEnum
	lock        map[string]string
	table       map[string]operationSpec
	client      any
	publishers  map[string]string
	fixtures    string
	specVersion string
	pinned      string
}

// methodOf finds a method by the lock's name: "Client.Me", or "<Area>.<Method>" on the field of that area.
func methodOf(client any, name string) (reflect.Value, bool) {
	area, method, ok := strings.Cut(name, ".")
	if !ok {
		return reflect.Value{}, false
	}
	cv := reflect.ValueOf(client)
	if area == "Client" {
		m := cv.MethodByName(method)
		return m, m.IsValid()
	}
	field := cv.Elem().FieldByName(area)
	if !field.IsValid() {
		return reflect.Value{}, false
	}
	m := field.MethodByName(method)
	return m, m.IsValid()
}

// answerType is the Go type a fixture's data decodes into: a model, a page's item list, or any other type itself.
func answerType(m reflect.Value) reflect.Type {
	out := m.Type().Out(0)
	for out.Kind() == reflect.Pointer {
		out = out.Elem()
	}
	if out.Kind() == reflect.Struct {
		if f, ok := out.FieldByName("Data"); ok && f.Type.Kind() == reflect.Slice && (strings.HasPrefix(out.Name(), "Page[") || strings.HasPrefix(out.Name(), "MetaPage[")) {
			return f.Type
		}
	}
	return out
}

// lostFields lists the keys of a JSON value that the Go type has no field for, by path.
func lostFields(raw json.RawMessage, t reflect.Type, path string) []string {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return nil
	}
	var lost []string
	switch t.Kind() {
	case reflect.Struct:
		if raw[0] != '{' {
			return nil
		}
		fields := map[string]reflect.Type{}
		for i := 0; i < t.NumField(); i++ {
			name := strings.Split(t.Field(i).Tag.Get("json"), ",")[0]
			if name != "" && name != "-" {
				fields[name] = t.Field(i).Type
			}
		}
		if len(fields) == 0 {
			return nil
		}
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(raw, &obj); err != nil {
			return nil
		}
		keys := make([]string, 0, len(obj))
		for k := range obj {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			ft, ok := fields[k]
			if !ok {
				lost = append(lost, path+"."+k)
				continue
			}
			lost = append(lost, lostFields(obj[k], ft, path+"."+k)...)
		}
	case reflect.Slice:
		if raw[0] != '[' {
			return nil
		}
		var arr []json.RawMessage
		if err := json.Unmarshal(raw, &arr); err != nil {
			return nil
		}
		for i, e := range arr {
			lost = append(lost, lostFields(e, t.Elem(), fmt.Sprintf("%s[%d]", path, i))...)
		}
	case reflect.Map:
		if raw[0] != '{' {
			return nil
		}
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(raw, &obj); err != nil {
			return nil
		}
		for k, v := range obj {
			lost = append(lost, lostFields(v, t.Elem(), path+"."+k)...)
		}
	}
	return lost
}

func booleanLike(values []irEnumValue) bool {
	if len(values) == 0 {
		return false
	}
	for _, v := range values {
		switch fmt.Sprint(v.Value) {
		case "true", "false", "1", "0":
		default:
			return false
		}
	}
	return true
}

// coverageProblems is the whole check as data in, problems out: an empty result means every claim holds.
func coverageProblems(in coverageInput) []string {
	var problems []string
	inIR := map[string]bool{}
	for _, o := range in.ops {
		inIR[o.ID] = true
		if o.Document == "ingest" {
			if _, ok := in.publishers[o.ID]; !ok {
				problems = append(problems, "the ingest operation "+o.ID+" is not mapped to a publisher")
			}
			continue
		}
		if _, ok := in.table[o.ID]; !ok {
			problems = append(problems, "the operation "+o.ID+" is not in the operation table")
		}
		name, ok := in.lock[o.ID]
		if !ok {
			problems = append(problems, "the lock holds no name for the operation "+o.ID)
			continue
		}
		m, found := methodOf(in.client, name)
		if !found {
			problems = append(problems, "the operation "+o.ID+" has no method "+name)
			continue
		}
		if o.Paged {
			if all, ok := methodOf(in.client, name+"All"); !ok || !all.IsValid() {
				problems = append(problems, "the paged operation "+o.ID+" has no method "+name+"All")
			}
		}
		if in.fixtures != "" {
			files, _ := filepath.Glob(filepath.Join(in.fixtures, o.ID, "*.json"))
			for _, f := range files {
				b, err := os.ReadFile(f)
				if err != nil {
					problems = append(problems, "the fixture "+f+" cannot be read")
					continue
				}
				var env struct {
					Data json.RawMessage `json:"data"`
				}
				if err := json.Unmarshal(b, &env); err != nil {
					problems = append(problems, "the fixture "+f+" is not JSON")
					continue
				}
				typ := answerType(m)
				val := reflect.New(typ)
				if err := json.Unmarshal(env.Data, val.Interface()); err != nil {
					problems = append(problems, "the fixture "+f+" does not decode into "+typ.String()+": "+err.Error())
					continue
				}
				for _, l := range lostFields(env.Data, typ, "") {
					problems = append(problems, "the fixture "+f+" has the field "+l+", which "+typ.String()+" lacks")
				}
			}
		}
	}
	for id := range in.lock {
		if !inIR[id] && !strings.HasPrefix(id, "test.") {
			problems = append(problems, "the lock names the operation "+id+", which the spec lacks")
		}
	}
	for _, e := range in.enums {
		if e.Document == "v1" && !e.Open && !booleanLike(e.Values) {
			problems = append(problems, "the enum "+e.Name+" is not open")
		}
	}
	if in.specVersion != in.pinned {
		problems = append(problems, "SpecVersion "+in.specVersion+" is not the spec's info.version "+in.pinned)
	}
	problems = append(problems, ingestProblems(in)...)
	sort.Strings(problems)
	return problems
}

// wireNames lists the json names of a struct's fields, nested structs and slices of them included, by path from the model's own level.
func wireNames(t reflect.Type) map[string]bool {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice {
		t = t.Elem()
	}
	names := map[string]bool{}
	if t.Kind() != reflect.Struct {
		return names
	}
	for i := 0; i < t.NumField(); i++ {
		name := strings.Split(t.Field(i).Tag.Get("json"), ",")[0]
		if name != "" && name != "-" {
			names[name] = true
		}
	}
	return names
}

// ingestProblems holds the hand-written ingest types to the IR's models by wire name, and the publishers to the three ingest operations: a property the spec adds fails.
func ingestProblems(in coverageInput) []string {
	var problems []string
	props := map[string][]string{}
	for _, m := range in.models {
		if m.Document == "ingest" {
			for _, p := range m.Properties {
				props[m.Name] = append(props[m.Name], p.Name)
			}
		}
	}
	direct := map[string]reflect.Type{
		"MetricPoint":                         reflect.TypeFor[MetricPoint](),
		"LogLine":                             reflect.TypeFor[LogLine](),
		"MetricSourcesMetricsList":            reflect.TypeFor[MetricSourceListing](),
		"MetricSourcesMetricsListLimits":      reflect.TypeFor[MetricSourceLimits](),
		"MetricSourcesMetricsListMetricsItem": reflect.TypeFor[SourceMetric](),
	}
	for model, typ := range direct {
		have := wireNames(typ)
		if _, ok := props[model]; !ok {
			problems = append(problems, "the IR has no ingest model "+model)
			continue
		}
		for _, p := range props[model] {
			if !have[p] {
				problems = append(problems, typ.Name()+" lacks the property "+p+" of the IR's "+model)
			}
		}
	}
	// IngestResult folds the answers of the chunks, so its fields are mapped by name, and every property must be in the map
	fold := map[string]string{"accepted": "Accepted", "batch_id": "BatchIDs", "points": "Count", "lines": "Count", "rejected": "Rejected"}
	rt := reflect.TypeFor[IngestResult]()
	for _, model := range []string{"MetricSourcesIngest", "LogSourcesIngest"} {
		for _, p := range props[model] {
			field, ok := fold[p]
			if !ok {
				problems = append(problems, "IngestResult has no field for the property "+p+" of the IR's "+model)
			} else if _, has := rt.FieldByName(field); !has {
				problems = append(problems, "IngestResult lacks the field "+field+" for the property "+p)
			}
		}
	}
	reasons := map[string]bool{}
	for _, r := range rejectionReasons {
		reasons[string(r)] = true
	}
	for _, p := range props["MetricSourcesIngestRejected"] {
		if !reasons[p] {
			problems = append(problems, "rejectionReasons lacks "+p+" of the IR's MetricSourcesIngestRejected")
		}
	}
	// the three ingest operations are served by the publishers, found by reflection
	for id, name := range in.publishers {
		area, method, _ := strings.Cut(name, ".")
		holder := reflect.ValueOf(in.client).Elem().FieldByName(area)
		if !holder.IsValid() {
			problems = append(problems, "the ingest operation "+id+" has no publisher group "+area)
			continue
		}
		group, sub, _ := strings.Cut(method, ".")
		pub := holder.Elem().FieldByName(group)
		if !pub.IsValid() || !pub.MethodByName(sub).IsValid() {
			problems = append(problems, "the ingest operation "+id+" has no publisher method "+name)
		}
	}
	return problems
}

func loadCoverage(t *testing.T) coverageInput {
	t.Helper()
	specDir, irPath := os.Getenv("WT15_SDK_SPEC_DIR"), os.Getenv("WT15_SDK_IR")
	if specDir == "" || irPath == "" {
		t.Skip("WT15_SDK_SPEC_DIR and WT15_SDK_IR are not set: the coverage test runs in the monorepo only")
	}
	var ir irFile
	b, err := os.ReadFile(irPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &ir); err != nil {
		t.Fatal(err)
	}
	lockBytes, err := os.ReadFile("gen_names.lock.json")
	if err != nil {
		t.Fatal(err)
	}
	var lock struct {
		Operations map[string]string `json:"operations"`
	}
	if err := json.Unmarshal(lockBytes, &lock); err != nil {
		t.Fatal(err)
	}
	specBytes, err := os.ReadFile(filepath.Join(specDir, "openapi-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Info struct {
			Version string `json:"version"`
		} `json:"info"`
	}
	if err := json.Unmarshal(specBytes, &spec); err != nil {
		t.Fatal(err)
	}
	table := map[string]operationSpec{}
	for id, row := range operationTable {
		if !strings.HasPrefix(id, "test.") {
			table[id] = row
		}
	}
	client, err := NewClient()
	if err != nil {
		t.Fatal(err)
	}
	return coverageInput{ops: ir.Operations, models: ir.Models, enums: ir.Enums, lock: lock.Operations, table: table, client: client, publishers: ingestPublishers, fixtures: "fixtures/v1",
		specVersion: SpecVersion, pinned: spec.Info.Version}
}

// TestSpecCoverage is the check on the real spec, IR, lock and fixtures.
func TestSpecCoverage(t *testing.T) {
	in := loadCoverage(t)
	if problems := coverageProblems(in); len(problems) > 0 {
		t.Fatalf("%d coverage problem(s):\n%s", len(problems), strings.Join(problems, "\n"))
	}
	files, _ := filepath.Glob("fixtures/v1/*/*.json")
	if len(files) < 100 {
		t.Fatalf("only %d fixtures", len(files))
	}
}

// G10: the check fails, naming each, with an operation removed from the table, an ingest operation unmapped and a fixture with a field the model lacks.
func TestG10CoverageFails(t *testing.T) {
	in := loadCoverage(t)
	if problems := coverageProblems(in); len(problems) != 0 {
		t.Fatalf("the real data is not clean: %v", problems)
	}
	table := map[string]operationSpec{}
	for k, v := range in.table {
		table[k] = v
	}
	delete(table, "public.servers.view")
	broken := in
	broken.table = table
	if p := coverageProblems(broken); len(p) != 1 || !strings.Contains(p[0], "public.servers.view") {
		t.Fatalf("a removed operation: %v", p)
	}
	broken = in
	broken.ops = append(append([]irOp(nil), in.ops...), irOp{ID: "metricSources.newThing", Document: "ingest"})
	if p := coverageProblems(broken); len(p) != 1 || !strings.Contains(p[0], "metricSources.newThing") {
		t.Fatalf("an unmapped ingest operation: %v", p)
	}
	broken = in
	broken.publishers = map[string]string{"metricSources.ingest": "Ingest.Metrics.Push"}
	if p := coverageProblems(broken); len(p) != 2 {
		t.Fatalf("two ingest operations unmapped: %v", p)
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "public.domains.view"), 0o750); err != nil {
		t.Fatal(err)
	}
	fixture := `{"data":{"active":true,"surprise":{"deep":1},"checks":{"nope":true}}}`
	if err := os.WriteFile(filepath.Join(dir, "public.domains.view", "extra.json"), []byte(fixture), 0o600); err != nil {
		t.Fatal(err)
	}
	broken = in
	broken.fixtures = dir
	p := coverageProblems(broken)
	var hits []string
	for _, line := range p {
		if strings.Contains(line, "public.domains.view/extra.json") {
			hits = append(hits, line)
		}
	}
	if len(hits) != 2 || !strings.Contains(strings.Join(hits, "\n"), ".surprise") || !strings.Contains(strings.Join(hits, "\n"), ".checks.nope") {
		t.Fatalf("a fixture with fields the model lacks: %v", hits)
	}
	broken = in
	broken.lock = map[string]string{"public.gone.view": "Gone.View"}
	for k, v := range in.lock {
		broken.lock[k] = v
	}
	if p := coverageProblems(broken); len(p) != 1 || !strings.Contains(p[0], "public.gone.view") {
		t.Fatalf("a lock name the spec lacks: %v", p)
	}
	broken = in
	broken.models = append([]irModel(nil), in.models...)
	for i, m := range broken.models {
		if m.Name == "MetricPoint" && m.Document == "ingest" {
			broken.models[i].Properties = append(append([]irProperty(nil), m.Properties...), irProperty{Name: "brand_new"})
		}
	}
	if p := coverageProblems(broken); len(p) != 1 || !strings.Contains(p[0], "brand_new") {
		t.Fatalf("a property the spec adds to MetricPoint: %v", p)
	}
	broken = in
	broken.pinned = "9.9.9"
	if p := coverageProblems(broken); len(p) != 1 || !strings.Contains(p[0], "SpecVersion") {
		t.Fatalf("a different spec version: %v", p)
	}
}
