//go:build wt15integration

// The live suite V1 to V14 (Plan WT15-SDK-00015 §3.6): the Go SDK against the stack's /v1 and ingest, as user-1 in demo-org. It runs only through
// `make sdk-integration-tests LANG=go`, which mints the credentials this reads from the environment and revokes them afterwards. It reads every URL from its
// environment and names no private host or path; TLS is verified against the CA that SSL_CERT_FILE names.
package watchtower15_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	watchtower15 "github.com/watchtower15/watchtower15-go"
	"github.com/watchtower15/watchtower15-go/option"
	"github.com/watchtower15/watchtower15-go/wt15slog"
)

const zeroUUID = "00000000-0000-4000-8000-000000000000"

// lists is PHP's LISTS map (tests/integration/LiveSuiteTest.php:32-43): a path parameter, and the area whose first row it takes.
var lists = map[string]string{
	"server_uuid":         "servers",
	"domain_uuid":         "domains",
	"service_uuid":        "services",
	"incident_uuid":       "incidents",
	"custom_metric_uuid":  "customMetrics",
	"database_uuid":       "databases",
	"server_profile_uuid": "serverProfiles",
	"metric_source_uuid":  "metricSources",
	"log_source_uuid":     "logSources",
	"tag_group_uuid":      "tagGroups",
}

func env(t testing.TB, name string) string {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		t.Fatalf("%s is not set: this suite runs only through make sdk-integration-tests LANG=go.", name)
	}
	return v
}

func run() string {
	if v := os.Getenv("WT15_IT_RUN"); v != "" {
		return v
	}
	return "local"
}

// recorder is a RoundTripper that keeps the last answer's body, so V2 reads the envelope the SDK decoded.
type recorder struct {
	next http.RoundTripper
	mu   sync.Mutex
	last []byte
}

func (r *recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	res, err := r.next.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	body, err := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	r.last = body
	r.mu.Unlock()
	res.Body = io.NopCloser(bytes.NewReader(body))
	return res, nil
}

func (r *recorder) body() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.last
}

// httpClient is a client whose transport trusts the CA SSL_CERT_FILE names (Go reads it for the system pool) and which follows no redirect.
func httpClient(rt http.RoundTripper) *http.Client {
	return &http.Client{Transport: rt, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func newClient(t testing.TB, opts ...option.RequestOption) *watchtower15.Client {
	t.Helper()
	env(t, "WT15_API_KEY")
	c, err := watchtower15.NewClient(append([]option.RequestOption{option.WithEnvironment()}, opts...)...)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c
}

func ctx(t testing.TB) context.Context {
	t.Helper()
	c, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	t.Cleanup(cancel)
	return c
}

// busy is the busy helper (WT15-GEN-00082's D-OFT7 rule): a push that creates a key takes the organisation row FOR UPDATE NOWAIT, and while another
// transaction holds it the key is refused metric_create_busy at once, by design. It pushes again under the same caller key while Rejected holds that reason, at
// most 30 pushes 2 s apart in real time, and writes one line to standard error when it had to.
func busy(t testing.TB, name string, push func() (*watchtower15.IngestResult, error)) *watchtower15.IngestResult {
	t.Helper()
	var last *watchtower15.IngestResult
	for n := 1; n <= 30; n++ {
		var err error
		last, err = push()
		if err != nil {
			t.Fatalf("%s: push %d: %v", name, n, err)
		}
		if last.Rejected["metric_create_busy"] == 0 {
			if n > 1 {
				fmt.Fprintf(os.Stderr, "%s: metric_create_busy on %d push(es), sent again\n", name, n-1)
			}
			return last
		}
		time.Sleep(2 * time.Second)
	}
	t.Fatalf("%s: metric_create_busy on 30 pushes; the last Rejected %v", name, last.Rejected)
	return nil
}

// until runs attempt up to 15 times, 2 s apart, until ok holds, and returns the last result.
func until[T any](attempt func() T, ok func(T) bool) T {
	last := attempt()
	for i := 1; i < 15 && !ok(last); i++ {
		time.Sleep(2 * time.Second)
		last = attempt()
	}
	return last
}

var (
	firstMu sync.Mutex
	first   = map[string]string{}
)

// areaField is the field of client.APIServices that holds the area, read from the lock's services group (area name → service type).
func areaField(lock lockFile, area string) string {
	for typ, name := range lock.Services {
		if name == area {
			return strings.TrimSuffix(typ, "Service")
		}
	}
	return ""
}

// call calls a method of a service by reflection with ctx, the path parameters, and one params value filled from query (wire name → JSON value); it returns the
// method's results and the error.
func call(c context.Context, service reflect.Value, method string, ids []string, query map[string]any) ([]reflect.Value, error) {
	m := service.MethodByName(method)
	if !m.IsValid() {
		return nil, fmt.Errorf("%T has no method %s", service.Interface(), method)
	}
	mt := m.Type()
	args := []reflect.Value{reflect.ValueOf(c)}
	for i, id := range ids {
		args = append(args, reflect.ValueOf(id).Convert(mt.In(1+i)))
	}
	if idx := 1 + len(ids); idx < mt.NumIn() && !(mt.IsVariadic() && idx == mt.NumIn()-1) {
		pt := mt.In(idx)
		holder := reflect.New(pt)
		target := holder.Elem()
		if pt.Kind() == reflect.Ptr {
			target = reflect.New(pt.Elem())
			holder.Elem().Set(target)
			target = target.Elem()
		}
		if err := fillQuery(target, query); err != nil {
			return nil, err
		}
		args = append(args, holder.Elem())
	}
	out := m.Call(args)
	if len(out) == 0 {
		return nil, nil
	}
	last := out[len(out)-1]
	var err error
	if !last.IsNil() {
		err = last.Interface().(error)
	}
	return out[:len(out)-1], err
}

// fillQuery sets each params field tagged query:"<name>" from the JSON value given, the Opt types reading it through their UnmarshalJSON.
func fillQuery(target reflect.Value, query map[string]any) error {
	t := target.Type()
	for name, value := range query {
		found := false
		for i := 0; i < t.NumField(); i++ {
			if t.Field(i).Tag.Get("query") != name {
				continue
			}
			b, err := json.Marshal(value)
			if err != nil {
				return err
			}
			if err := json.Unmarshal(b, target.Field(i).Addr().Interface()); err != nil {
				return fmt.Errorf("query %s: %w", name, err)
			}
			found = true
		}
		if !found {
			return fmt.Errorf("%s has no query field %s", t.Name(), name)
		}
	}
	return nil
}

// firstUUID is the uuid of the first row of an area's list, "" when it is empty.
func firstUUID(t testing.TB, c *watchtower15.Client, lock lockFile, area string) string {
	t.Helper()
	firstMu.Lock()
	defer firstMu.Unlock()
	if v, ok := first[area]; ok {
		return v
	}
	field := areaField(lock, area)
	if field == "" {
		t.Fatalf("the lock's services group has no area %s", area)
	}
	out, err := call(ctx(t), reflect.ValueOf(c.APIServices).FieldByName(field), "List", nil, map[string]any{"limit": 1})
	if err != nil {
		t.Fatalf("%s list: %v", area, err)
	}
	page := out[0].Elem()
	data := page.FieldByName("Data")
	id := ""
	if data.Len() > 0 {
		id = data.Index(0).FieldByName("UUID").String()
	}
	first[area] = id
	return id
}

type lockFile struct {
	Operations map[string]string `json:"operations"`
	Services   map[string]string `json:"services"`
}

func readLock(t testing.TB) lockFile {
	t.Helper()
	b, err := os.ReadFile("gen_names.lock.json")
	if err != nil {
		t.Fatalf("gen_names.lock.json cannot be read: %v", err)
	}
	var l lockFile
	if err := json.Unmarshal(b, &l); err != nil {
		t.Fatalf("gen_names.lock.json: %v", err)
	}
	return l
}

type irType struct {
	Kind string `json:"kind"`
	Enum string `json:"enum"`
}

type irFile struct {
	Enums []struct {
		Name   string `json:"name"`
		Values []struct {
			Value string `json:"value"`
		} `json:"values"`
	} `json:"enums"`
	Operations []struct {
		ID         string `json:"id"`
		Document   string `json:"document"`
		Method     string `json:"method"`
		Path       string `json:"path"`
		Paged      bool   `json:"paged"`
		PathParams []struct {
			Name string `json:"name"`
			Type irType `json:"type"`
		} `json:"path_params"`
		QueryParams []struct {
			Name     string `json:"name"`
			Required bool   `json:"required"`
			Type     irType `json:"type"`
		} `json:"query_params"`
	} `json:"operations"`
}

func readIR(t testing.TB) irFile {
	t.Helper()
	file := os.Getenv("WT15_IT_IR")
	if file == "" {
		t.Fatal("WT15_IT_IR is not set: V2 reads the IR from the file the recipe names there.")
	}
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("WT15_IT_IR (%s) cannot be read: V2 needs the IR.", file)
	}
	var ir irFile
	if err := json.Unmarshal(b, &ir); err != nil {
		t.Fatalf("WT15_IT_IR (%s): %v", file, err)
	}
	return ir
}

func stripWindow(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, e := range x {
			if k != "window" {
				out[k] = stripWindow(e)
			}
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = stripWindow(e)
		}
		return out
	}
	return v
}

// holds reports where the decoded value first differs from the envelope's: every key and value of the envelope must be in it. With shapeOnly only the keys and the
// kinds of the leaves are held (an answer that moves between two calls).
func holds(env, got any, path string, shapeOnly bool) string {
	switch e := env.(type) {
	case nil:
		if got == nil {
			return ""
		}
		return ""
	case map[string]any:
		g, ok := got.(map[string]any)
		if !ok {
			return fmt.Sprintf("%s: the envelope has an object, decoded %T", path, got)
		}
		keys := make([]string, 0, len(e))
		for k := range e {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			gv, has := g[k]
			if !has {
				if e[k] == nil {
					continue
				}
				return fmt.Sprintf("%s/%s: missing in decoded", path, k)
			}
			if d := holds(e[k], gv, path+"/"+k, shapeOnly); d != "" {
				return d
			}
		}
		return ""
	case []any:
		g, ok := got.([]any)
		if !ok {
			return fmt.Sprintf("%s: the envelope has an array, decoded %T", path, got)
		}
		if len(g) != len(e) {
			return fmt.Sprintf("%s: %d rows in the envelope, %d decoded", path, len(e), len(g))
		}
		for i := range e {
			if d := holds(e[i], g[i], fmt.Sprintf("%s[%d]", path, i), shapeOnly); d != "" {
				return d
			}
		}
		return ""
	case string:
		g, ok := got.(string)
		if !ok {
			return fmt.Sprintf("%s: envelope %q, decoded %T", path, e, got)
		}
		if shapeOnly || g == e {
			return ""
		}
		a, errA := time.Parse(time.RFC3339Nano, e)
		b, errB := time.Parse(time.RFC3339Nano, g)
		if errA == nil && errB == nil && a.Equal(b) {
			return ""
		}
		return fmt.Sprintf("%s: envelope %q, decoded %q", path, e, g)
	case float64:
		g, ok := got.(float64)
		if !ok {
			return fmt.Sprintf("%s: envelope %v, decoded %T", path, e, got)
		}
		if shapeOnly || g == e {
			return ""
		}
		return fmt.Sprintf("%s: envelope %v, decoded %v", path, e, g)
	case bool:
		g, ok := got.(bool)
		if !ok {
			return fmt.Sprintf("%s: envelope %v, decoded %T", path, e, got)
		}
		if shapeOnly || g == e {
			return ""
		}
		return fmt.Sprintf("%s: envelope %v, decoded %v", path, e, g)
	}
	return ""
}

func asJSON(t testing.TB, v any) any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	return out
}

func TestLiveV1MeAnswersDemoOrgAndTheKeysScopes(t *testing.T) {
	c := newClient(t)
	me, err := c.Me(ctx(t))
	if err != nil {
		t.Fatalf("Me: %v", err)
	}
	if me.Organisation.UUID != env(t, "WT15_IT_ORGANISATION_UUID") || len(me.Key.Scopes) == 0 {
		t.Fatalf("Me answered organisation %q with %d scopes", me.Organisation.UUID, len(me.Key.Scopes))
	}
}

func TestLiveV2EveryGetOperationAnswersWhatTheServerSent(t *testing.T) {
	ir, lock := readIR(t), readLock(t)
	rec := &recorder{next: http.DefaultTransport}
	c := newClient(t, option.WithHTTPClient(httpClient(rec)))
	domain := firstUUID(t, c, lock, "domains")
	enums := map[string][]string{}
	for _, e := range ir.Enums {
		for _, v := range e.Values {
			enums[e.Name] = append(enums[e.Name], v.Value)
		}
	}
	firstEnum := func(name string) (string, bool) {
		if v := enums[name]; len(v) > 0 {
			return v[0], true
		}
		return "", false
	}
	services := reflect.ValueOf(c.APIServices)
	expected, checked := 0, 0
	for _, op := range ir.Operations {
		if op.Document != "v1" || op.Method != "GET" {
			continue
		}
		expected++
		zero := false
		ids := make([]string, 0, len(op.PathParams))
		for _, p := range op.PathParams {
			value := ""
			switch {
			case p.Name == "scan_uuid":
				if domain != "" {
					out, err := call(ctx(t), services.FieldByName("Domains"), "Scans", []string{domain}, map[string]any{"type": "dns", "limit": 1})
					if err != nil {
						t.Fatalf("Domains.Scans: %v", err)
					}
					if data := out[0].Elem().FieldByName("Data"); data.Len() > 0 {
						value = data.Index(0).FieldByName("UUID").String()
					}
				}
			case lists[p.Name] != "":
				value = firstUUID(t, c, lock, lists[p.Name])
			case p.Type.Kind == "enum":
				value, _ = firstEnum(p.Type.Enum)
			}
			if value == "" {
				value, zero = zeroUUID, true
			}
			ids = append(ids, value)
		}
		query := map[string]any{}
		// A paged operation takes `limit` only when the spec gives it one (GET /alarm-rules is paged and has none).
		if op.Paged {
			for _, q := range op.QueryParams {
				if q.Name == "limit" {
					query["limit"] = 1
				}
			}
		}
		for _, q := range op.QueryParams {
			if !q.Required {
				continue
			}
			switch q.Name {
			case "entity_type":
				query["entity_type"] = "server"
			case "entity_uuid":
				server := firstUUID(t, c, lock, "servers")
				if server == "" {
					server, zero = zeroUUID, true
				}
				query["entity_uuid"] = server
			case "uuid", "at":
				if op.ID != "public.logs.context" && op.ID != "public.logs.view" {
					t.Fatalf("%s: the required parameter %s has no rule", op.ID, q.Name)
				}
				// A log entry's neighbours: no entry is known here, so the zero uuid is asked and the answer is the API's 422 of a missing one.
				if q.Name == "uuid" {
					query["uuid"] = zeroUUID
				} else {
					query["at"] = "2026-01-01T00:00:00Z"
				}
				zero = true
			default:
				v, ok := "", false
				if q.Type.Kind == "enum" {
					v, ok = firstEnum(q.Type.Enum)
				}
				if !ok {
					t.Fatalf("%s: the required parameter %s has no rule", op.ID, q.Name)
				}
				query[q.Name] = v
			}
		}
		path := op.Path
		for i, p := range op.PathParams {
			path = strings.ReplaceAll(path, "{"+p.Name+"}", url.PathEscape(ids[i]))
		}
		var result any
		var err error
		if op.ID == "public.me.view" {
			result, err = c.Me(ctx(t))
		} else {
			name, ok := lock.Operations[op.ID]
			if !ok {
				t.Fatalf("%s: the lock's operations group does not hold it", op.ID)
			}
			area, action, _ := strings.Cut(name, ".")
			field := services.FieldByName(area)
			if !field.IsValid() {
				t.Fatalf("%s: client.APIServices has no field %s", op.ID, area)
			}
			var out []reflect.Value
			out, err = call(ctx(t), field, action, ids, query)
			if err == nil {
				result = out[0].Interface()
			}
		}
		if zero {
			want := watchtower15.ErrNotFound
			if op.ID == "public.logs.context" || op.ID == "public.logs.view" {
				want = watchtower15.ErrInvalidRequest // a missing log line is the API's 422 on `uuid`
			}
			if !errors.Is(err, want) {
				t.Fatalf("%s with the zero uuid: want %v, got %v", op.ID, want, err)
			}
			checked++
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", op.ID, err)
		}
		var envelope struct {
			Data json.RawMessage `json:"data"`
			Meta json.RawMessage `json:"meta"`
		}
		if err := json.Unmarshal(rec.body(), &envelope); err != nil {
			t.Fatalf("%s: the recorded answer is not an envelope: %v", op.ID, err)
		}
		var sent, meta any
		_ = json.Unmarshal(envelope.Data, &sent)
		_ = json.Unmarshal(envelope.Meta, &meta)
		// The same answer once more, through Request, to tell a stable answer from one that moves between calls.
		again, err := c.Request(ctx(t), "GET", op.Path, merge(pathValues(op.PathParams, ids), query))
		if err != nil {
			t.Fatalf("%s through Request: %v", op.ID, err)
		}
		var sentAgain any
		_ = json.Unmarshal(again.Data, &sentAgain)
		shapeOnly := !reflect.DeepEqual(stripWindow(sent), stripWindow(sentAgain))
		rv := reflect.ValueOf(result)
		if rv.Kind() == reflect.Ptr {
			rv = rv.Elem()
		}
		var decoded any
		if rv.Kind() == reflect.Struct && rv.FieldByName("Data").IsValid() && rv.FieldByName("NextCursor").IsValid() {
			decoded = asJSON(t, rv.FieldByName("Data").Interface())
			if m := rv.FieldByName("Meta"); m.IsValid() && meta != nil {
				if d := holds(stripWindow(meta), stripWindow(asJSON(t, m.Interface())), "meta", shapeOnly); d != "" {
					t.Fatalf("%s %s", op.ID, d)
				}
			}
		} else {
			decoded = asJSON(t, result)
		}
		if d := holds(stripWindow(sent), stripWindow(decoded), "", shapeOnly); d != "" {
			t.Fatalf("%s %s (shape only: %v)", op.ID, d, shapeOnly)
		}
		checked++
	}
	if checked != expected || expected < 50 {
		t.Fatalf("checked %d GET operations, the IR's v1 holds %d", checked, expected)
	}
}

func pathValues(params []struct {
	Name string `json:"name"`
	Type irType `json:"type"`
}, ids []string) map[string]any {
	out := map[string]any{}
	for i, p := range params {
		out[p.Name] = ids[i]
	}
	return out
}

func merge(a, b map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}

func serverUUIDs(t testing.TB, c *watchtower15.Client, via string) []string {
	t.Helper()
	var out []string
	if via == "paging" {
		for s, err := range c.Servers.ListAll(ctx(t), &watchtower15.ServersListParams{Limit: watchtower15.Int(2)}) {
			if err != nil {
				t.Fatalf("Servers.ListAll: %v", err)
			}
			out = append(out, s.UUID)
			if len(out) == 5 {
				break
			}
		}
		return out
	}
	page, err := c.Servers.List(ctx(t), &watchtower15.ServersListParams{Limit: watchtower15.Int(5)})
	if err != nil {
		t.Fatalf("Servers.List: %v", err)
	}
	for _, s := range page.Data {
		out = append(out, s.UUID)
	}
	return out
}

func checkV3(t testing.TB, c *watchtower15.Client) {
	t.Helper()
	paged, one := serverUUIDs(t, c, "paging"), serverUUIDs(t, c, "page")
	if len(paged) == 0 || len(one) < len(paged) || !reflect.DeepEqual(paged, one[:len(paged)]) {
		t.Fatalf("ListAll at limit 2 read %v, one page of five %v", paged, one)
	}
}

func TestLiveV3IteratingReadsTheSameFirstFiveServersAsOnePageOfFive(t *testing.T) {
	checkV3(t, newClient(t))
}

func TestLiveV4TheAPIsRefusalsAreTheTypedErrors(t *testing.T) {
	c := newClient(t)
	narrow := newClient(t, option.WithAPIKey(env(t, "WT15_IT_NARROW_API_KEY")))
	if _, err := c.Servers.View(ctx(t), "1b9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed", &watchtower15.ServersViewParams{}); !errors.Is(err, watchtower15.ErrNotFound) {
		t.Fatalf("an unknown uuid: want ErrNotFound, got %v", err)
	}
	if _, err := c.Servers.List(ctx(t), &watchtower15.ServersListParams{Cursor: watchtower15.String("not-a-cursor")}); !errors.Is(err, watchtower15.ErrInvalidRequest) {
		t.Fatalf("a bad cursor: want ErrInvalidRequest, got %v", err)
	}
	if _, err := narrow.Domains.List(ctx(t), &watchtower15.DomainsListParams{}); !errors.Is(err, watchtower15.ErrPermission) {
		t.Fatalf("a narrow key on another area: want ErrPermission, got %v", err)
	}
}

func TestLiveV5ATagGroupAndATagAreCreatedKeyedRepeatedUpdatedAndDeleted(t *testing.T) {
	c := newClient(t)
	name := "sdk-it-go-" + run()
	key := "sdk-it-go-" + run()
	var info watchtower15.ResponseInfo
	group, err := c.TagGroups.Create(ctx(t), watchtower15.TagGroupsCreateParams{Name: name}, option.WithIdempotencyKey(key+"-group"))
	if err != nil {
		t.Fatalf("TagGroups.Create: %v", err)
	}
	tag, err := c.Tags.Create(ctx(t), watchtower15.TagsCreateParams{Name: name, TagGroupUUID: group.UUID}, option.WithIdempotencyKey(key+"-tag"))
	if err != nil {
		t.Fatalf("Tags.Create: %v", err)
	}
	again, err := c.Tags.Create(ctx(t), watchtower15.TagsCreateParams{Name: name, TagGroupUUID: group.UUID}, option.WithIdempotencyKey(key+"-tag"), option.WithResponseInto(&info))
	if err != nil || !info.Replayed || again.UUID != tag.UUID {
		t.Fatalf("the repeated create: err %v, replayed %v, uuid %q want %q", err, info.Replayed, again.UUID, tag.UUID)
	}
	if _, err := c.Tags.Update(ctx(t), tag.UUID, watchtower15.TagsUpdateParams{Name: name + "-b"}); err != nil {
		t.Fatalf("Tags.Update: %v", err)
	}
	if _, err := c.TagGroups.Update(ctx(t), group.UUID, watchtower15.TagGroupsUpdateParams{Name: name + "-b"}); err != nil {
		t.Fatalf("TagGroups.Update: %v", err)
	}
	if err := c.Tags.Delete(ctx(t), tag.UUID, &watchtower15.TagsDeleteParams{}); err != nil {
		t.Fatalf("Tags.Delete: %v", err)
	}
	if err := c.TagGroups.Delete(ctx(t), group.UUID, &watchtower15.TagGroupsDeleteParams{}); err != nil {
		t.Fatalf("TagGroups.Delete: %v", err)
	}
}

func TestLiveV6AnInformationScanIsKeyedRepeatedRefusedWithAFreshKeyAndWaitedFor(t *testing.T) {
	c := newClient(t)
	var scan *watchtower15.DomainsRunScan
	uuid, cooling := "", 0
	for d, err := range c.Domains.ListAll(ctx(t), &watchtower15.DomainsListParams{}) {
		if err != nil {
			t.Fatalf("Domains.ListAll: %v", err)
		}
		uuid = d.UUID
		s, err := c.Domains.RunScan(ctx(t), uuid, watchtower15.ScanType("information"), &watchtower15.DomainsRunScanParams{}, option.WithIdempotencyKey(fmt.Sprintf("sdk-it-go-%s-%s", run(), uuid)))
		if errors.Is(err, watchtower15.ErrRateLimited) {
			cooling++
			continue
		}
		if err != nil {
			t.Fatalf("Domains.RunScan: %v", err)
		}
		scan = s
		break
	}
	if scan == nil {
		t.Fatalf("every domain is cooling from an earlier run (%d): wait ten minutes or re-seed", cooling)
	}
	var info watchtower15.ResponseInfo
	again, err := c.Domains.RunScan(ctx(t), uuid, watchtower15.ScanType("information"), &watchtower15.DomainsRunScanParams{}, option.WithIdempotencyKey(fmt.Sprintf("sdk-it-go-%s-%s", run(), uuid)), option.WithResponseInto(&info))
	if err != nil || !info.Replayed || again.ScanUUID != scan.ScanUUID {
		t.Fatalf("the repeat with the key: err %v, replayed %v, scan %q want %q", err, info.Replayed, again.ScanUUID, scan.ScanUUID)
	}
	_, err = c.Domains.RunScan(ctx(t), uuid, watchtower15.ScanType("information"), &watchtower15.DomainsRunScanParams{}, option.WithIdempotencyKey(fmt.Sprintf("sdk-it-go-%s-%s-fresh", run(), uuid)))
	var apiErr *watchtower15.Error
	if !errors.Is(err, watchtower15.ErrRateLimited) || !errors.As(err, &apiErr) || apiErr.RetryAfter < time.Second || apiErr.RetryAfter > 600*time.Second {
		t.Fatalf("a fresh key: want ErrRateLimited with RetryAfter 1 to 600 s, got %v", err)
	}
	done, err := c.Scans.WaitUntilFinished(ctx(t), scan.ScanUUID, &watchtower15.WaitOptions{Timeout: watchtower15.Some(180 * time.Second)})
	if err != nil {
		t.Fatalf("WaitUntilFinished: %v", err)
	}
	if done.Status == "queued" || done.Status == "running" {
		t.Fatalf("the scan did not finish: %s", done.Status)
	}
}

func TestLiveV7RequestAnswersWhatTheGeneratedMethodDoes(t *testing.T) {
	lock := readLock(t)
	c := newClient(t)
	server := firstUUID(t, c, lock, "servers")
	if server == "" {
		t.Fatal("the stack has no server")
	}
	envelope, err := c.Request(ctx(t), "GET", "/servers/{server_uuid}/ports", map[string]any{"server_uuid": server})
	if err != nil {
		t.Fatalf("Request: %v", err)
	}
	generated, err := c.Servers.Ports(ctx(t), server, &watchtower15.ServersPortsParams{})
	if err != nil {
		t.Fatalf("Servers.Ports: %v", err)
	}
	var sent any
	_ = json.Unmarshal(envelope.Data, &sent)
	if d := holds(sent, asJSON(t, generated.Data), "", false); d != "" {
		t.Fatalf("Request and Servers.Ports differ: %s", d)
	}
}

func checkSkipped(t testing.TB, r *watchtower15.IngestResult, sent int, withBatch bool) {
	t.Helper()
	if r.Accepted || r.Count != 0 || r.Sent != sent || r.Rejected["metric_awaiting_approval"] != int64(sent) || r.RejectedTotal() != int64(sent) {
		t.Fatalf("want Accepted false, Count 0, Sent %d, %d awaiting approval; got %+v", sent, sent, r)
	}
	if withBatch && len(r.BatchIDs) == 0 {
		t.Fatal("the first push has no BatchIDs")
	}
}

func listedMetrics(t testing.TB, c *watchtower15.Client) map[string]string {
	t.Helper()
	l, err := c.Ingest.Metrics.List(ctx(t))
	if err != nil {
		t.Fatalf("Ingest.Metrics.List: %v", err)
	}
	out := map[string]string{}
	for _, m := range l.Metrics {
		out[m.Key] = m.Status
	}
	return out
}

func TestLiveV8MetricsArePushedTwiceWithOneKeyAndListed(t *testing.T) {
	c := newClient(t)
	key := "sdk-it-go-metrics-" + run()
	points := []watchtower15.MetricPoint{
		{Metric: "sdk.it.go.push", MetricType: watchtower15.MetricTypeCount, Value: 3},
		{Metric: "sdk.it.go.level", MetricType: watchtower15.MetricTypeLevel, Value: 812},
	}
	push := func() (*watchtower15.IngestResult, error) {
		return c.Ingest.Metrics.Push(ctx(t), points, option.WithIdempotencyKey(key))
	}
	first := busy(t, "V8", push)
	second, err := push()
	if err != nil {
		t.Fatalf("the second push: %v", err)
	}
	checkSkipped(t, first, 2, true)
	checkSkipped(t, second, 2, false)
	listed := listedMetrics(t, c)
	for _, name := range []string{"sdk.it.go.push", "sdk.it.go.level"} {
		if listed[name] == "" {
			t.Fatalf("the listing does not hold %s with a status: %v", name, listed)
		}
	}
}

func searchLogs(t testing.TB, c *watchtower15.Client, search string) []string {
	t.Helper()
	page, err := c.Logs.Search(ctx(t), &watchtower15.LogsSearchParams{
		SourceUUIDs: watchtower15.Some([]string{env(t, "WT15_IT_LOG_SOURCE_UUID")}),
		Streams:     watchtower15.Some([]string{"sdk-it-go"}),
		Search:      watchtower15.String(search),
		Period:      watchtower15.String("1h"),
	})
	if err != nil {
		t.Fatalf("Logs.Search: %v", err)
	}
	var out []string
	for _, m := range page.Data {
		out = append(out, m.Message)
	}
	return out
}

func count(messages []string, word string) int {
	n := 0
	for _, m := range messages {
		if strings.Contains(m, word) {
			n++
		}
	}
	return n
}

func TestLiveV9LogsArePushedUnderOneKeyTwiceAndFoundOnceEach(t *testing.T) {
	c := newClient(t)
	key := "sdk-it-go-logs-" + run()
	lines := []watchtower15.LogLine{
		{Message: "sdk-it-go " + run() + " first", LogLevel: watchtower15.LogLevelInfo, StreamName: "sdk-it-go"},
		{Message: "sdk-it-go " + run() + " second", LogLevel: watchtower15.LogLevelInfo, StreamName: "sdk-it-go"},
	}
	first, err := c.Ingest.Logs.Push(ctx(t), lines, option.WithIdempotencyKey(key))
	if err != nil {
		t.Fatalf("the first push: %v", err)
	}
	second, err := c.Ingest.Logs.Push(ctx(t), lines, option.WithIdempotencyKey(key))
	if err != nil {
		t.Fatalf("the second push: %v", err)
	}
	if !first.Accepted || first.Count != 2 || !reflect.DeepEqual(second.BatchIDs, first.BatchIDs) {
		t.Fatalf("first %+v, second %+v", first, second)
	}
	found := until(func() []string { return searchLogs(t, c, run()) }, func(m []string) bool { return len(m) >= 2 })
	if count(found, "first") != 1 || count(found, "second") != 1 {
		t.Fatalf("found %v: want each line once", found)
	}
}

func TestLiveV10AnIngestTokenInTheAPIKeySlotIsRefusedBeforeAnyRequest(t *testing.T) {
	_, err := watchtower15.NewClient(option.WithAPIKey(env(t, "WT15_METRICS_TOKEN")))
	var cfg *watchtower15.ConfigError
	if !errors.As(err, &cfg) {
		t.Fatalf("want a *ConfigError, got %v", err)
	}
}

func TestLiveV11AnAggregatorOnTheMetricsTokenFlushesAFinalReportAndTheMetricIsListed(t *testing.T) {
	c := newClient(t)
	busy(t, "V11", func() (*watchtower15.IngestResult, error) {
		return c.Ingest.Metrics.Push(ctx(t), []watchtower15.MetricPoint{
			{Metric: "sdk.it.go.agg", MetricType: watchtower15.MetricTypeCount, Value: 1},
			{Metric: "sdk.it.go.heartbeat", MetricType: watchtower15.MetricTypeCount, Value: 1},
		}, option.WithIdempotencyKey("sdk-it-go-register-"+run()))
	})
	a := watchtower15.NewAggregator(c, watchtower15.AggregatorOptions{
		AllowList:   map[string]watchtower15.MetricType{"sdk.it.go.agg": watchtower15.MetricTypeCount, "sdk.it.go.heartbeat": watchtower15.MetricTypeCount},
		Heartbeat:   "sdk.it.go.heartbeat",
		ManualFlush: true,
	})
	a.Increment("sdk.it.go.agg", 2)
	report := a.Close(ctx(t))
	if report.Status != "flushed" || report.BucketsSent < 1 || report.StopReason != "" {
		t.Fatalf("the final report: %+v", report)
	}
	for reason := range report.Rejected {
		if reason != "metric_awaiting_approval" && report.Rejected[reason] > 0 {
			t.Fatalf("rejected for another reason: %v", report.Rejected)
		}
	}
	if listedMetrics(t, c)["sdk.it.go.agg"] == "" {
		t.Fatal("the listing does not hold sdk.it.go.agg")
	}
}

func TestLiveV12ALogHandlerShipsALineThatLogSearchThenFinds(t *testing.T) {
	c := newClient(t)
	h := wt15slog.NewHandler(c, &wt15slog.Options{Stream: "sdk-it-go", ManualFlush: true})
	slog.New(h).Info("sdk-it-go " + run() + " from the handler")
	report := h.Flush(ctx(t))
	if report.LinesSent != 1 || len(report.NotSent) != 0 {
		t.Fatalf("the flush report: %+v", report)
	}
	found := until(func() []string { return searchLogs(t, c, run()+" from the handler") }, func(m []string) bool { return count(m, "from the handler") > 0 })
	if count(found, "from the handler") == 0 {
		t.Fatalf("log search found %v", found)
	}
}

func TestLiveV13AnInjectedHTTPClientAnswersV1AndV3AndPushesAPoint(t *testing.T) {
	c := newClient(t, option.WithHTTPClient(httpClient(http.DefaultTransport.(*http.Transport).Clone())))
	me, err := c.Me(ctx(t))
	if err != nil || me.Organisation.UUID != env(t, "WT15_IT_ORGANISATION_UUID") || len(me.Key.Scopes) == 0 {
		t.Fatalf("Me through the injected client: %v", err)
	}
	checkV3(t, c)
	key := "sdk-it-go-injected-" + run()
	points := []watchtower15.MetricPoint{{Metric: "sdk.it.go.push", MetricType: watchtower15.MetricTypeCount, Value: 1}}
	push := func() (*watchtower15.IngestResult, error) {
		return c.Ingest.Metrics.Push(ctx(t), points, option.WithIdempotencyKey(key))
	}
	first := busy(t, "V13", push)
	second, err := push()
	if err != nil {
		t.Fatalf("the second push: %v", err)
	}
	checkSkipped(t, first, 1, true)
	checkSkipped(t, second, 1, false)
}

func TestLiveV14TheUserAgentNamesWatchtower15Go(t *testing.T) {
	c := newClient(t)
	if !strings.HasPrefix(c.UserAgent(), "watchtower15-go/") {
		t.Fatalf("the User-Agent is %q", c.UserAgent())
	}
	var info watchtower15.ResponseInfo
	if _, err := c.Me(ctx(t), option.WithResponseInto(&info)); err != nil || info.StatusCode != http.StatusOK {
		t.Fatalf("Me: status %d, %v", info.StatusCode, err)
	}
}
