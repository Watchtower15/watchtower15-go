// Command published-smoke is the published smoke (Plan WT15-SDK-00015 D26, §3.6): it runs in a module of its own, against the SDK the recipe put there (fetched from the
// proxy, or the checkout by a directory replacement).
//
// Offline: NewClient with no credential, every /v1 area of the IR a field of client.APIServices (me the method Me, Scans.WaitUntilFinished a method), Request with no key
// answering a *ConfigError that names WT15_API_KEY. Only when WT15_API_KEY is set (the recipe passes the key from an env file by name): a read-only walk of the default API
// URL, statuses and counts only. The IR is read from the file WT15_SMOKE_IR names and the Go names from the lock WT15_SMOKE_LOCK names, since the package's operation table
// is unexported. Nothing here names a private host or path.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"time"

	watchtower15 "github.com/watchtower15/watchtower15-go/v2"
	"github.com/watchtower15/watchtower15-go/v2/option"
)

func ok(format string, a ...any) { fmt.Printf("ok   "+format+"\n", a...) }

func fail(format string, a ...any) {
	fmt.Printf("FAIL "+format+"\n", a...)
	os.Exit(1)
}

type irFile struct {
	Operations []struct {
		ID          string     `json:"id"`
		Document    string     `json:"document"`
		Method      string     `json:"method"`
		Paged       bool       `json:"paged"`
		PathParams  []struct{} `json:"path_params"`
		QueryParams []struct {
			Required bool `json:"required"`
		} `json:"query_params"`
	} `json:"operations"`
}

func readJSON(variable string, into any) {
	path := os.Getenv(variable)
	if path == "" {
		fail("%s is not set: the smoke reads it from the file the recipe names there", variable)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		fail("%s (%s) cannot be read: the smoke needs it", variable, path)
	}
	if err := json.Unmarshal(b, into); err != nil {
		fail("%s (%s): %v", variable, path, err)
	}
}

func main() {
	var ir irFile
	var lock struct {
		Operations map[string]string `json:"operations"`
	}
	readJSON("WT15_SMOKE_IR", &ir)
	readJSON("WT15_SMOKE_LOCK", &lock)
	key, hasKey := os.LookupEnv("WT15_API_KEY")
	os.Unsetenv("WT15_API_KEY")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	client, err := watchtower15.NewClient()
	if err != nil {
		fail("NewClient() with no credential: %v", err)
	}
	ok("NewClient() builds")
	services := reflect.ValueOf(client.APIServices)
	areas, total := map[string]int{}, 0
	for _, op := range ir.Operations {
		if op.Document != "v1" {
			continue
		}
		if op.ID == "public.me.view" {
			if !reflect.ValueOf(client).MethodByName("Me").IsValid() {
				fail("Client has no method Me")
			}
			areas["me"]++
			total++
			continue
		}
		name, found := lock.Operations[op.ID]
		if !found {
			fail("%s: the lock does not hold it", op.ID)
		}
		area, action, _ := strings.Cut(name, ".")
		field := services.FieldByName(area)
		if !field.IsValid() || field.IsNil() || !field.MethodByName(action).IsValid() {
			fail("client.APIServices lacks %s", name)
		}
		areas[area]++
		total++
	}
	ok("%d operations in %d areas", total, len(areas))
	if !reflect.ValueOf(client.Scans).MethodByName("WaitUntilFinished").IsValid() {
		fail("Scans.WaitUntilFinished is not a method")
	}
	ok("Scans.WaitUntilFinished is a method")

	_, err = client.Request(ctx, "GET", "/me", nil)
	var cfg *watchtower15.ConfigError
	if !errors.As(err, &cfg) || !(cfg.Variable == "WT15_API_KEY" || strings.Contains(err.Error(), "WT15_API_KEY")) {
		fail("Request with no key did not refuse with a *ConfigError naming WT15_API_KEY: %v", err)
	}
	ok("Request with no key answers a *ConfigError naming WT15_API_KEY")
	fmt.Println("smoke: offline checks passed")
	if !hasKey || key == "" {
		fmt.Println("smoke: passed")
		return
	}

	live, err := watchtower15.NewClient(option.WithAPIKey(key))
	if err != nil {
		fail("NewClient with the key: %v", err)
	}
	var info watchtower15.ResponseInfo
	if _, err := live.Me(ctx, option.WithResponseInto(&info)); err != nil {
		fail("Me: %v", err)
	}
	ok("Me: HTTP %d", info.StatusCode)
	liveServices := reflect.ValueOf(live.APIServices)
	count := 0
	for _, op := range ir.Operations {
		if op.Document != "v1" || op.Method != "GET" || !op.Paged || len(op.PathParams) > 0 {
			continue
		}
		required := false
		for _, q := range op.QueryParams {
			required = required || q.Required
		}
		if required {
			continue
		}
		area, action, _ := strings.Cut(lock.Operations[op.ID], ".")
		rows, err := list(ctx, liveServices.FieldByName(area), action)
		if err != nil {
			fail("%s: %v", op.ID, err)
		}
		ok("%s: %d row(s)", op.ID, rows)
		count++
	}
	ok("%d list operations read at limit 1", count)
	seen := 0
	for _, err := range live.Servers.ListAll(ctx, &watchtower15.ServersListParams{Limit: watchtower15.Int(1)}) {
		if err != nil {
			fail("Servers.ListAll: %v", err)
		}
		seen++
		if seen == 3 {
			break
		}
	}
	ok("iterating Servers.ListAll at limit 1 gave %d item(s)", seen)
	envelope, err := live.Request(ctx, "GET", "/me", nil)
	if err != nil || len(envelope.Data) == 0 {
		fail("Request GET /me: %v", err)
	}
	ok("Request GET /me: data present")
	fmt.Println("smoke: passed")
}

// list calls a service's list method at limit 1 by reflection and returns the number of rows it answered.
func list(ctx context.Context, service reflect.Value, method string) (int, error) {
	m := service.MethodByName(method)
	pt := m.Type().In(1)
	params := reflect.New(pt.Elem())
	f, found := params.Elem().Type().FieldByNameFunc(func(n string) bool { return n == "Limit" })
	if !found {
		return 0, fmt.Errorf("%s has no Limit", pt.Elem().Name())
	}
	if err := json.Unmarshal([]byte("1"), params.Elem().FieldByIndex(f.Index).Addr().Interface()); err != nil {
		return 0, err
	}
	out := m.Call([]reflect.Value{reflect.ValueOf(ctx), params})
	if e := out[len(out)-1]; !e.IsNil() {
		return 0, e.Interface().(error)
	}
	return out[0].Elem().FieldByName("Data").Len(), nil
}
