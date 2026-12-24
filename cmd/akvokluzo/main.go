// Command akvokluzo syncs the rules of a firewall, keeps their history,
// ties the firewall's syslog lines (and optionally NetFlow) to the rules
// and answers what-if questions. It serves its web UI and API on one port.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"syscall"
	"time"

	"github.com/akvarelo/akvokluzo/internal/firewall"
	"github.com/akvarelo/akvokluzo/internal/firewall/meraki"
	"github.com/akvarelo/akvokluzo/web"
	"github.com/akvarelo/webkit"
)

// version is set at build time via -ldflags.
var version = "0.1.0-dev"

func main() {
	if err := run(); err != nil {
		slog.Error("aborted", "error", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		listen  = flag.String("listen", ":8091", "HTTP listen address")
		db      = flag.String("db", "akvokluzo.db", "SQLite database: settings incl. API key, rule history")
		ch      = flag.String("clickhouse", "clickhouse:8123", "ClickHouse HTTP host:port")
		flows   = flag.String("flows", "", "flow table in ClickHouse (Akvorado's layout), for NetFlow replay; empty: syslog only")
		every   = flag.Duration("sync", 15*time.Minute, "rule sync interval")
		vector  = flag.String("vector-config", "", "write the Vector configuration of the syslog pipeline to this file on start")
		printV  = flag.Bool("print-vector-config", false, "print the Vector configuration and exit")
		names   = flag.String("names", "", "base URL of an Akvarelo instance to take device names from; empty: off")
		logout  = flag.String("logout", "", "logout URL of the login proxy in front (e.g. /auth/logout), shown as a button in the header")
		home    = flag.String("home", "", "URL of a launcher with all tools (e.g. the appliance's /), shown as an apps icon in the header")
		webDir  = flag.String("web", "", "serve the frontend from this directory (development)")
		showVer = flag.Bool("version", false, "print the version and exit")
	)
	flag.Parse()
	if *showVer {
		fmt.Println("akvokluzo", version)
		return nil
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	slog.SetDefault(log)

	plugin := meraki.New()
	vcfg := plugin.VectorConfig("http://" + *ch)
	if *printV {
		fmt.Print(vcfg)
		return nil
	}
	if *vector != "" {
		if err := writeIfChanged(*vector, []byte(vcfg)); err != nil {
			return fmt.Errorf("vector config: %w", err)
		}
	}
	if *flows != "" && !regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.]*$`).MatchString(*flows) {
		return fmt.Errorf("-flows %q: not a table name", *flows)
	}

	store, err := firewall.OpenStore(*db)
	if err != nil {
		return err
	}
	defer store.Close()
	svc := firewall.NewService(store, firewall.NewCH(*ch, *flows), plugin, log)

	assets := web.FS()
	if *webDir != "" {
		assets = webkit.With(os.DirFS(*webDir))
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go svc.Run(ctx, *every)

	srv := &http.Server{Addr: *listen, Handler: routes(svc, assets, *names, *home, *logout, log), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		srv.Shutdown(shut)
	}()
	log.Info("akvokluzo running", "address", *listen, "version", version, "netflow", *flows != "")
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func routes(svc *firewall.Service, assets fs.FS, names, home, logout string, log *slog.Logger) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]string{"version": version, "home": home, "logout": logout})
	})
	mux.HandleFunc("GET /api/names", namesHandler(names, log))
	mux.Handle("/api/", svc.Handler())
	files := http.FileServerFS(assets)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache") // a new version shows on the next load
		files.ServeHTTP(w, r)
	})
	return mux
}

// writeIfChanged writes data atomically unless the file already holds it.
func writeIfChanged(path string, data []byte) error {
	if old, err := os.ReadFile(path); err == nil && string(old) == string(data) {
		return nil
	}
	tmp := path + ".new"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
