package watchtower15

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/watchtower15/watchtower15-go/v2/option"
)

// The shapes the pinned spec may lack, written as the emitter writes them (E2, E3): test-only, every name unexported so none can meet a generated one. The rows
// the init adds to the operation table carry ids no /v1 operation can take (test.<area>.<action>).

type testWriteParamsStorage struct {
	CeilingGib Opt[int64] `json:"ceiling_gib,omitzero"`
}

// testWriteParams is the shape of a PUT whose body requires a boolean and a list.
type testWriteParams struct {
	Active   bool                        `json:"active"`
	Storage  Opt[testWriteParamsStorage] `json:"storage,omitzero"`
	TagUUIDs []string                    `json:"tag_uuids"`
}

// MarshalJSON writes a nil required list as [], as a generated request type does.
func (p testWriteParams) MarshalJSON() ([]byte, error) {
	type plain testWriteParams
	q := plain(p)
	if q.TagUUIDs == nil {
		q.TagUUIDs = []string{}
	}
	return json.Marshal(q)
}

// testCreateParams is a body whose every field is optional.
type testCreateParams struct {
	Name Opt[string] `json:"name,omitzero"`
}

// testQueryParams holds an Opt of each kind of query value, an Instant among them.
type testQueryParams struct {
	Since Opt[Instant]  `query:"since" json:"-"`
	Tags  Opt[[]string] `query:"tags" json:"-"`
	Name  Opt[string]   `query:"name" json:"-"`
	Count Opt[int64]    `query:"count" json:"-"`
	Flag  Opt[bool]     `query:"flag" json:"-"`
	Ratio Opt[float64]  `query:"ratio" json:"-"`
}

type testThing struct {
	ID  string `json:"id"`
	raw json.RawMessage
}

// RawJSON returns the answer's bytes.
func (m testThing) RawJSON() json.RawMessage { return m.raw }

// UnmarshalJSON reads the answer and keeps its bytes.
func (m *testThing) UnmarshalJSON(b []byte) error {
	type plain testThing
	if err := json.Unmarshal(b, (*plain)(m)); err != nil {
		return err
	}
	m.raw = append(json.RawMessage(nil), b...)
	return nil
}

type testNoParams struct{}

// testService is a service whose methods are one return through the runner's helpers, as a generated method is.
type testService struct {
	r *runner
}

func (s *testService) Create(ctx context.Context, params *testCreateParams, opts ...option.RequestOption) (*testThing, error) {
	return call[*testThing](ctx, s.r, "test.things.create", nil, params, opts)
}

func (s *testService) Replace(ctx context.Context, uuid string, params testWriteParams, opts ...option.RequestOption) (*testThing, error) {
	return call[*testThing](ctx, s.r, "test.things.replace", []string{uuid}, params, opts)
}

func (s *testService) Delete(ctx context.Context, uuid string, params *testNoParams, opts ...option.RequestOption) error {
	return callEmpty(ctx, s.r, "test.things.delete", []string{uuid}, params, opts)
}

func (s *testService) View(ctx context.Context, uuid string, params *testNoParams, opts ...option.RequestOption) (*testThing, error) {
	return call[*testThing](ctx, s.r, "test.things.view", []string{uuid}, params, opts)
}

func (s *testService) Search(ctx context.Context, params *testQueryParams, opts ...option.RequestOption) (*testThing, error) {
	return call[*testThing](ctx, s.r, "test.things.search", nil, params, opts)
}

func init() {
	operationTable["test.things.create"] = operationSpec{method: "POST", path: "/things", bodyFields: []string{"name"}, hasBody: true, retryPolicy: "idempotent_write", status: 201, shape: "data", idempotent: true}
	operationTable["test.things.replace"] = operationSpec{method: "PUT", path: "/things/{thing_uuid}", pathParams: []string{"thing_uuid"}, bodyFields: []string{"active", "storage", "tag_uuids"}, hasBody: true, retryPolicy: "connect_only", status: 200, shape: "data"}
	operationTable["test.things.delete"] = operationSpec{method: "DELETE", path: "/things/{thing_uuid}", pathParams: []string{"thing_uuid"}, retryPolicy: "connect_only", status: 204, shape: "empty"}
	operationTable["test.things.view"] = operationSpec{method: "GET", path: "/things/{thing_uuid}", pathParams: []string{"thing_uuid"}, retryPolicy: "read", status: 200, shape: "data"}
	operationTable["test.things.search"] = operationSpec{method: "GET", path: "/things", queryParams: []string{"since", "tags", "name", "count", "flag", "ratio"}, retryPolicy: "read", status: 200, shape: "data"}
}

// The unions: testFinding is chosen by its kind const, testTestResult by its members' required properties.

type testFindingPosture struct {
	Kind  string `json:"kind"`
	Check string `json:"check"`
}

type testFindingVulnerability struct {
	Kind string `json:"kind"`
	CVE  string `json:"cve"`
}

type testFinding struct {
	v0      *testFindingPosture
	v1      *testFindingVulnerability
	variant string
	raw     json.RawMessage
}

func (u testFinding) RawJSON() json.RawMessage { return u.raw }

func (u testFinding) Variant() string { return u.variant }

func (u testFinding) AsTestFindingPosture() (*testFindingPosture, bool) { return u.v0, u.v0 != nil }

func (u testFinding) AsTestFindingVulnerability() (*testFindingVulnerability, bool) {
	return u.v1, u.v1 != nil
}

func (u *testFinding) UnmarshalJSON(b []byte) error {
	var object map[string]json.RawMessage
	if err := json.Unmarshal(b, &object); err != nil {
		return fmt.Errorf("testFinding: not an object: %w", err)
	}
	if object == nil {
		return fmt.Errorf("testFinding: not an object")
	}
	*u = testFinding{raw: append(json.RawMessage(nil), b...)}
	var tag string
	if v, ok := object["kind"]; ok {
		_ = json.Unmarshal(v, &tag)
	}
	switch tag {
	case "posture":
		var m testFindingPosture
		if err := json.Unmarshal(b, &m); err != nil {
			return err
		}
		u.v0 = &m
		u.variant = "testFindingPosture"
	case "vulnerability":
		var m testFindingVulnerability
		if err := json.Unmarshal(b, &m); err != nil {
			return err
		}
		u.v1 = &m
		u.variant = "testFindingVulnerability"
	}
	return nil
}

type testTestResultFirst struct {
	Status string `json:"status"`
}

type testTestResultSecond struct {
	Status string   `json:"status"`
	Steps  []string `json:"steps"`
}

type testTestResult struct {
	v0      *testTestResultFirst
	v1      *testTestResultSecond
	variant string
	raw     json.RawMessage
}

func (u testTestResult) RawJSON() json.RawMessage { return u.raw }

func (u testTestResult) Variant() string { return u.variant }

func (u testTestResult) AsTestTestResultFirst() (*testTestResultFirst, bool) {
	return u.v0, u.v0 != nil
}

func (u testTestResult) AsTestTestResultSecond() (*testTestResultSecond, bool) {
	return u.v1, u.v1 != nil
}

func (u *testTestResult) UnmarshalJSON(b []byte) error {
	var object map[string]json.RawMessage
	if err := json.Unmarshal(b, &object); err != nil {
		return fmt.Errorf("testTestResult: not an object: %w", err)
	}
	if object == nil {
		return fmt.Errorf("testTestResult: not an object")
	}
	*u = testTestResult{raw: append(json.RawMessage(nil), b...)}
	switch {
	case unionHas(object, "status"):
		var m testTestResultFirst
		if err := json.Unmarshal(b, &m); err != nil {
			return err
		}
		u.v0 = &m
		u.variant = "testTestResultFirst"
	case unionHas(object, "status", "steps"):
		var m testTestResultSecond
		if err := json.Unmarshal(b, &m); err != nil {
			return err
		}
		u.v1 = &m
		u.variant = "testTestResultSecond"
	}
	return nil
}

func (s *testService) Findings(ctx context.Context, params *testNoParams, opts ...option.RequestOption) ([]testFinding, error) {
	return call[[]testFinding](ctx, s.r, "test.things.findings", nil, params, opts)
}

func (s *testService) Result(ctx context.Context, params *testNoParams, opts ...option.RequestOption) (*testTestResult, error) {
	return call[*testTestResult](ctx, s.r, "test.things.result", nil, params, opts)
}

func init() {
	operationTable["test.things.findings"] = operationSpec{method: "GET", path: "/things/findings", retryPolicy: "read", status: 200, shape: "data"}
	operationTable["test.things.result"] = operationSpec{method: "GET", path: "/things/result", retryPolicy: "read", status: 200, shape: "data"}
}
