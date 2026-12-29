// The public log: Tessera with files for storage. Every new checkpoint needs
// co-signatures from three of the five rival auditors before it is published.
package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"unionvote/internal/wire"

	"github.com/transparency-dev/tessera"
	"github.com/transparency-dev/tessera/storage/posix"
	"golang.org/x/mod/sumdb/note"
)

func main() {
	wire.HealthFlag()
	ctx := context.Background()
	dir := wire.Env("DATA", "/data")
	skey, vkey := keys(filepath.Join(dir, "key"))
	signer := wire.Must(note.NewSigner(skey))

	mux := http.NewServeMux()
	mux.HandleFunc("GET /info", wire.Serve(func(context.Context, struct{}) (map[string]string, error) {
		return map[string]string{"origin": wire.Origin, "key": vkey}, nil
	}))
	// Auditors ask for this key before they will co-sign, so answer at once and
	// open the log when they are up.
	var add http.Handler
	ready := make(chan struct{})
	mux.HandleFunc("POST /add", wire.Private(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-ready
		add.ServeHTTP(w, r)
	})))
	tree := filepath.Join(dir, "tree")
	files := http.FileServer(http.Dir(tree))
	mux.HandleFunc("GET /checkpoint", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		files.ServeHTTP(w, r)
	})
	mux.Handle("GET /tile/", files)

	go func() {
		var group []tessera.Witness
		for _, a := range strings.Split(os.Getenv("AUDITORS"), ",") {
			info := wire.Retry(a, func() (wire.AuditorInfo, error) { return wire.Get[wire.AuditorInfo](ctx, a+"/info") })
			group = append(group, wire.Must(tessera.NewWitness(info.Witness, wire.Must(url.Parse(a)))))
		}
		opts := tessera.NewAppendOptions().
			WithCheckpointSigner(signer).
			WithBatching(64, 50*time.Millisecond).
			WithCheckpointInterval(time.Second).
			WithWitnesses(tessera.NewWitnessGroup(wire.Quorum, group[0], group[1], group[2], group[3], group[4]), &tessera.WitnessOptions{Timeout: 5 * time.Second})
		driver := wire.Must(posix.New(ctx, posix.Config{Path: tree}))
		app, _, reader, err := tessera.NewAppender(ctx, driver, opts)
		if err != nil {
			log.Fatal(err)
		}
		wait := tessera.NewPublicationAwaiter(ctx, reader.ReadCheckpoint, 100*time.Millisecond)
		add = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 60000))
			if err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			c, stop := context.WithTimeout(r.Context(), time.Minute)
			defer stop()
			i, _, err := wait.Await(c, app.Add(c, tessera.NewEntry(b)))
			if err != nil {
				http.Error(w, "not on a co-signed record: "+err.Error(), 503)
				return
			}
			fmt.Fprint(w, i.Index)
		})
		close(ready)
		log.Print("the log is open")
	}()
	wire.Listen(mux)
}

// keys loads the log's signing key or makes one on the first start.
func keys(path string) (skey, vkey string) {
	if b, err := os.ReadFile(path); err == nil {
		s, v, _ := strings.Cut(strings.TrimSpace(string(b)), "\n")
		return s, v
	}
	skey, vkey, err := note.GenerateKey(nil, wire.Origin)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(skey+"\n"+vkey+"\n"), 0o600); err != nil {
		log.Fatal(err)
	}
	return
}
