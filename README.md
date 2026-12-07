# watchtower15-go

The WatchTower15 SDK for Go: the public REST API, custom-metric and log ingest, an aggregator, and an `slog` handler. One concurrency-safe client, the standard library only.

```sh
go get github.com/watchtower15/watchtower15-go/v2@v2.0.0
```

The module path is **lowercase**, as Go's module proxy requires; GitHub shows the repository as `Watchtower15`. Go 1.26 or later.

## Quick start

```go
package main

import (
	"context"
	"fmt"
	"log"

	watchtower15 "github.com/watchtower15/watchtower15-go/v2"
	"github.com/watchtower15/watchtower15-go/v2/option"
)

func main() {
	client, err := watchtower15.NewClient(option.WithEnvironment()) // or option.WithAPIKey("wt15ak_...")
	if err != nil {
		log.Fatal(err)
	}
	me, err := client.Me(context.Background())
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(me.Organisation.UUID)
}
```

Metrics and logs:

```go
import (
	"log/slog"

	"github.com/watchtower15/watchtower15-go/v2/wt15slog"
)

metrics := watchtower15.NewAggregator(client, watchtower15.AggregatorOptions{
	AllowList: map[string]watchtower15.MetricType{"checkout_total": watchtower15.MetricTypeCount},
})
defer metrics.Close(ctx)
metrics.Increment("checkout_total", 1)

logs := wt15slog.NewHandler(client, nil)
defer logs.Close(ctx)
slog.SetDefault(slog.New(logs))
```

## The three credentials

| Credential | Option | Variable | Used for |
|---|---|---|---|
| API key | `option.WithAPIKey` | `WT15_API_KEY` | the REST API |
| Metrics token | `option.WithMetricsToken` | `WT15_METRICS_TOKEN` | custom-metric ingest |
| Logs token | `option.WithLogsToken` | `WT15_LOGS_TOKEN` | log ingest |

`option.WithEnvironment()` reads them, and `WT15_API_URL` and `WT15_INGEST_URL` for the two hosts. Each credential is checked locally for its shape, and one given as the wrong kind is refused before any request. A host with the WatchTower15 agent installed is better served by the agent's file tail than by the log handler.

## Guides

<https://developer.watchtower15.com/sdks/go/>: [configuration](https://developer.watchtower15.com/sdks/go/configuration/), [the REST API](https://developer.watchtower15.com/sdks/go/api/), [custom metrics](https://developer.watchtower15.com/sdks/go/metrics/), [logs](https://developer.watchtower15.com/sdks/go/logs/), [net/http services](https://developer.watchtower15.com/sdks/go/net-http/) and [testing your integration](https://developer.watchtower15.com/sdks/go/testing/).

**Read-only split: pull requests are not accepted.** This repository is split from a private monorepo on each published release; a change made here would be overwritten. Report a problem by email to contact@watchtower15.com.

## Support policy

- **Go.** The two Go releases the Go project supports (1.26 and 1.27 today). A new release joins the tested cells by its general availability (1.28: February 2027). Raising the floor is a minor release, announced one release ahead.
- **Versions.** Semantic Versioning, independent of the API's `v1`. A new API operation is a minor release; a change to the SDK's own exported names or types is a major one, with a new module path (`/v2`); a generated name never changes within a major version.
- **Tested.** As `make sdk-tests LANG=go` runs them:

  | Cell | Go | Steps |
  |---|---|---|
  | core | 1.26 (the floor) | `go mod tidy -diff`, `gofmt`, `go vet`, `go test -race`, the conformance suite |
  | core | 1.27 | the same, then `golangci-lint`, `govulncheck` and `apidiff` |

- **Security fixes** ship in the newest minor as a patch release at once, with `retract` for the affected versions; `govulncheck` is clean at each release. Report a vulnerability to the address in `SECURITY.md`.

## What becomes public

This folder's whole history: its commit subjects and their authors, in the public repository `watchtower15/watchtower15-go`.
