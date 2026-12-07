// Command watchtower15 checks a WatchTower15 SDK configuration from the command line:
//
//	go run github.com/watchtower15/watchtower15-go/v2/cmd/watchtower15@latest test [--reachability] [--json]
//	go run github.com/watchtower15/watchtower15-go/v2/cmd/watchtower15@latest version
//
// It reads only the process environment (WT15_API_KEY, WT15_METRICS_TOKEN, WT15_LOGS_TOKEN, WT15_API_URL, WT15_INGEST_URL), never an application's .env file, so export the
// variables first. The exit status is 0 when every check passed, 1 when one failed and 2 when the configuration or the command line is wrong.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	watchtower15 "github.com/watchtower15/watchtower15-go/v2"
	"github.com/watchtower15/watchtower15-go/v2/option"
)

func main() {
	os.Exit(run(os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

// credentialVars are the three credential variables, in the order they are checked, with the option that takes each.
var credentialVars = []struct {
	name string
	opt  func(string) option.RequestOption
}{
	{"WT15_API_KEY", option.WithAPIKey},
	{"WT15_METRICS_TOKEN", option.WithMetricsToken},
	{"WT15_LOGS_TOKEN", option.WithLogsToken},
}

// run is main with its inputs given, so a test can drive it: the arguments after the command name, the environment, the two streams and extra client options.
func run(args []string, getenv func(string) string, stdout, stderr io.Writer, extra ...option.RequestOption) int {
	out := func(line string) { _, _ = fmt.Fprintln(stdout, line) }
	errOut := func(line string) { _, _ = fmt.Fprintln(stderr, line) }
	command := "help"
	if len(args) > 0 {
		command = args[0]
	}
	switch command {
	case "version", "--version":
		c, err := watchtower15.NewClient()
		if err != nil {
			errOut(err.Error())
			return 2
		}
		out(c.UserAgent())
		return 0
	case "test":
	default:
		errOut("Usage: watchtower15 test [--reachability] [--json]\n       watchtower15 version")
		if command == "help" || command == "--help" {
			return 0
		}
		return 2
	}
	var reachability, asJSON bool
	for _, flag := range args[1:] {
		switch flag {
		case "--reachability":
			reachability = true
		case "--json":
			asJSON = true
		default:
			errOut("Unknown option " + flag)
			return 2
		}
	}
	var opts []option.RequestOption
	opts = append(opts, extra...)
	if reachability {
		if v := strings.TrimSpace(getenv("WT15_API_URL")); v != "" {
			opts = append(opts, option.WithAPIURL(v))
		}
		if v := strings.TrimSpace(getenv("WT15_INGEST_URL")); v != "" {
			opts = append(opts, option.WithIngestURL(v))
		}
		client, err := watchtower15.NewClient(opts...)
		if err != nil {
			errOut("A URL variable is malformed: " + err.Error())
			return 2
		}
		return report(client, watchtower15.CheckOptions{Reachability: true}, asJSON, out, errOut)
	}
	configured := 0
	for _, cv := range credentialVars {
		value := strings.TrimSpace(getenv(cv.name))
		if value == "" {
			continue
		}
		if _, err := watchtower15.NewClient(cv.opt(value)); err != nil {
			errOut(fmt.Sprintf("%s is malformed: %s.", cv.name, strings.TrimPrefix(err.Error(), "watchtower15: ")))
			return 2
		}
		configured++
		opts = append(opts, cv.opt(value))
	}
	if configured == 0 {
		errOut("Nothing is configured. Set WT15_API_KEY, WT15_METRICS_TOKEN or WT15_LOGS_TOKEN. This command reads only the process environment, never an application's .env file, so export the variables first.")
		return 2
	}
	for name, o := range map[string]func(string) option.RequestOption{"WT15_API_URL": option.WithAPIURL, "WT15_INGEST_URL": option.WithIngestURL} {
		if v := strings.TrimSpace(getenv(name)); v != "" {
			opts = append(opts, o(v))
		}
	}
	client, err := watchtower15.NewClient(opts...)
	if err != nil {
		errOut(err.Error())
		return 2
	}
	return report(client, watchtower15.CheckOptions{}, asJSON, out, errOut)
}

func report(client *watchtower15.Client, o watchtower15.CheckOptions, asJSON bool, out, errOut func(string)) int {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	rep, err := client.Check(ctx, o)
	if err != nil {
		errOut(err.Error())
		return 2
	}
	if asJSON {
		b, _ := json.Marshal(rep)
		out(string(b))
	} else {
		for _, ck := range rep.Checks {
			mark := "FAIL"
			switch ck.Status {
			case "ok":
				mark = "ok  "
			case "not_checked_remotely":
				mark = "note"
			}
			out(fmt.Sprintf("[%s] %s: %s", mark, ck.Label, ck.Text))
		}
		if rep.OK {
			out("All checks passed.")
		} else {
			out("A check failed.")
		}
	}
	if rep.OK {
		return 0
	}
	return 1
}
