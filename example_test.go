package watchtower15_test

import (
	"context"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"time"

	"github.com/watchtower15/watchtower15-go/v2"
	"github.com/watchtower15/watchtower15-go/v2/option"
	"github.com/watchtower15/watchtower15-go/v2/wt15slog"
)

// The examples are the documentation's snippets, compiled by go vet and never run (they have no Output comment): they would need the network.

func ExampleNewClient() {
	client, err := watchtower15.NewClient(option.WithEnvironment(), option.WithAppInfo("acme-billing/2.1"))
	if err != nil {
		// a *watchtower15.ConfigError, such as: this is a metric source token (wt15ms_…a91f): pass it as option.WithMetricsToken (WT15_METRICS_TOKEN), not option.WithLogsToken
		log.Fatal(err)
	}
	_ = client
}

func ExampleServersService_ListAll() {
	ctx := context.Background()
	client, err := watchtower15.NewClient(option.WithEnvironment())
	if err != nil {
		log.Fatal(err)
	}
	// One page, or every item: the iterator waits out the rate limit.
	for srv, err := range client.Servers.ListAll(ctx, &watchtower15.ServersListParams{Limit: watchtower15.Int(100)}) {
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(srv.Name, srv.HealthStatus == "critical")
		if srv.AgentLastSeenAt != nil { // nullable, so a pointer
			fmt.Println("  last seen", srv.AgentLastSeenAt.Time)
		}
	}
}

func ExampleError() {
	ctx := context.Background()
	client, err := watchtower15.NewClient(option.WithEnvironment())
	if err != nil {
		log.Fatal(err)
	}
	_, err = client.Servers.View(ctx, "0b0a5fd0-0000-4000-8000-000000000000", nil)
	if apiErr, ok := errors.AsType[*watchtower15.Error](err); ok && errors.Is(err, watchtower15.ErrNotFound) {
		log.Printf("no such server (request %s)", apiErr.RequestID)
	}
}

func ExampleNewAggregator() {
	client, err := watchtower15.NewClient(option.WithEnvironment())
	if err != nil {
		log.Fatal(err)
	}
	// Never blocks and never panics; Close sends the open minute too.
	agg := watchtower15.NewAggregator(client, watchtower15.AggregatorOptions{Heartbeat: "app.heartbeat"})
	defer agg.Close(context.Background())
	agg.Increment("orders.shipped", 1)
	agg.Gauge("queue.depth", 812)
}

func ExampleNewHandler() {
	client, err := watchtower15.NewClient(option.WithEnvironment())
	if err != nil {
		log.Fatal(err)
	}
	// Logs through log/slog.
	h := wt15slog.NewHandler(client, &wt15slog.Options{Level: slog.LevelInfo, Stream: "checkout"})
	defer h.Close(context.Background())
	slog.SetDefault(slog.New(h))
	slog.Info("order shipped", "order", 1042)
}

// serve is the net/http services recipe: metrics and logs for a service, flushed in the right order at shutdown. On the context's end the server stops taking
// requests and finishes the ones in flight (Shutdown); only then are the log handler and the aggregator closed, in that order, so what the last requests logged and
// counted is sent.
func serve(ctx context.Context, client *watchtower15.Client, ln net.Listener, handler func(http.ResponseWriter, *http.Request, *slog.Logger, *watchtower15.Aggregator)) error {
	logs := wt15slog.NewHandler(client, &wt15slog.Options{Stream: "web"})
	logger := slog.New(logs)
	agg := watchtower15.NewAggregator(client, watchtower15.AggregatorOptions{Heartbeat: "app.heartbeat"})

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			agg.Increment("http.requests", 1)
			handler(w, r, logger, agg)
		}),
		ReadHeaderTimeout: 5 * time.Second,
	}
	failed := make(chan error, 1)
	go func() { failed <- srv.Serve(ln) }()

	select {
	case err := <-failed:
		// The server stopped by itself: still flush what was collected.
		flushCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		logs.Close(flushCtx)
		agg.Close(flushCtx)
		return err
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := srv.Shutdown(shutdownCtx) // finishes the requests in flight
	logs.Close(shutdownCtx)          // the handler first
	agg.Close(shutdownCtx)           // then the aggregator
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func Example_netHTTPService() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	client, err := watchtower15.NewClient(option.WithEnvironment())
	if err != nil {
		log.Fatal(err)
	}
	ln, err := net.Listen("tcp", ":8080")
	if err != nil {
		log.Fatal(err)
	}
	err = serve(ctx, client, ln, func(w http.ResponseWriter, r *http.Request, logger *slog.Logger, agg *watchtower15.Aggregator) {
		logger.Info("request", "path", r.URL.Path)
		agg.Gauge("queue.depth", 3)
		_, _ = w.Write([]byte("ok"))
	})
	if err != nil {
		log.Fatal(err)
	}
}
