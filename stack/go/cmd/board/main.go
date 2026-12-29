// The ballot box. It keeps every body the log names in PostgreSQL, checks that
// three auditors signed a ballot, and puts it on the log. It can refuse service,
// but it can't change or drop what was recorded without everyone seeing it.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"strconv"
	"sync"

	"unionvote/internal/group"
	"unionvote/internal/wire"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const schema = `
create table if not exists blobs (sha text primary key, body bytea not null);
create table if not exists entries (idx bigint primary key, type text not null, q text not null, blob text not null references blobs, raw text not null, at timestamptz not null default now());
create index if not exists entries_type on entries (type, idx);
create table if not exists ballots (id text primary key, q text not null, idx bigint);
create table if not exists draws (q text, line text, by int, sig text not null, primary key (q, line, by));`

type board struct {
	db  *pgxpool.Pool
	log string
	mu  sync.Mutex
	cfg *wire.Config
}

func main() {
	wire.HealthFlag()
	ctx := context.Background()
	b := &board{log: os.Getenv("LOG")}
	b.db = wire.Must(pgxpool.New(ctx, os.Getenv("DATABASE_URL")))
	wire.Retry("database", func() (struct{}, error) { _, err := b.db.Exec(ctx, schema); return struct{}{}, err })
	mux := http.NewServeMux()
	mux.HandleFunc("GET /state", wire.Serve(b.state))
	mux.HandleFunc("GET /blobs/{sha}", b.blob)
	mux.HandleFunc("GET /latest/{type}", b.latest)
	mux.HandleFunc("GET /entries", wire.Serve(b.entries))
	mux.HandleFunc("GET /record", b.record)
	mux.HandleFunc("POST /entries", wire.Private(wire.Serve(b.append)))
	mux.HandleFunc("POST /draws", wire.Serve(b.draw))
	mux.HandleFunc("POST /ballots", wire.Serve(b.ballot))
	wire.Listen(mux)
}

// add stores a body, puts its hash on the log and waits for the co-signatures.
func (b *board) add(ctx context.Context, typ, q string, body []byte) (int64, error) {
	sha := wire.Sha(body)
	if _, err := b.db.Exec(ctx, "insert into blobs values ($1,$2) on conflict do nothing", sha, body); err != nil {
		return 0, err
	}
	raw, err := json.Marshal(wire.Entry{Type: typ, Q: q, Blob: sha})
	if err != nil {
		return 0, err
	}
	out, err := wire.Do(ctx, "POST", b.log+"/add", raw)
	if err != nil {
		return 0, err
	}
	i, err := strconv.ParseInt(string(out), 10, 64)
	if err != nil {
		return 0, err
	}
	_, err = b.db.Exec(ctx, "insert into entries (idx, type, q, blob, raw) values ($1,$2,$3,$4,$5)", i, typ, q, sha, string(raw))
	return i, err
}

func (b *board) append(ctx context.Context, r struct {
	Type string          `json:"type"`
	Q    string          `json:"q"`
	Body json.RawMessage `json:"body"`
}) (int64, error) {
	if r.Type == "ballot" || r.Type == "draw" {
		return 0, wire.Refuse("ballots and draws need auditors' signatures")
	}
	return b.add(ctx, r.Type, r.Q, r.Body)
}

func (b *board) config(ctx context.Context) (*wire.Config, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.cfg != nil {
		return b.cfg, nil
	}
	body, err := b.newest(ctx, "config")
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	c := new(wire.Config)
	if err := json.Unmarshal(body, c); err != nil {
		return nil, err
	}
	b.cfg = c
	return c, nil
}
func (b *board) newest(ctx context.Context, typ string) (body []byte, err error) {
	err = b.db.QueryRow(ctx, "select body from entries join blobs on sha = blob where type = $1 order by idx desc limit 1", typ).Scan(&body)
	return
}

type state struct {
	Phase   string         `json:"phase"`
	Day     int            `json:"day"`
	Config  *wire.Config   `json:"config"`
	Commits []string       `json:"testCommits"`
	Counts  map[string]int `json:"counts"`
}

func (b *board) state(ctx context.Context, _ struct{}) (*state, error) {
	cfg, err := b.config(ctx)
	if err != nil {
		return nil, err
	}
	s := &state{Phase: "setup", Config: cfg, Counts: map[string]int{}}
	rows, err := b.db.Query(ctx, "select type, count(*) from entries group by type")
	if err != nil {
		return nil, err
	}
	var t string
	var n int
	if _, err := pgx.ForEachRow(rows, []any{&t, &n}, func() error { s.Counts[t] = n; return nil }); err != nil {
		return nil, err
	}
	s.Day = s.Counts["day"]
	switch {
	case s.Counts["result"] > 0:
		s.Phase = "counted"
	case s.Counts["close"] > 0:
		s.Phase = "closed"
	case s.Counts["open"] > 0:
		s.Phase = "open"
	}
	if s.Counts["tests"] > 0 {
		body, err := b.newest(ctx, "tests")
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(body, &s.Commits); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (b *board) blob(w http.ResponseWriter, r *http.Request) {
	var body []byte
	err := b.db.QueryRow(r.Context(), "select body from blobs where sha = $1", r.PathValue("sha")).Scan(&body)
	reply(w, body, err)
}
func (b *board) latest(w http.ResponseWriter, r *http.Request) {
	body, err := b.newest(r.Context(), r.PathValue("type"))
	reply(w, body, err)
}
func reply(w http.ResponseWriter, body []byte, err error) {
	if errors.Is(err, pgx.ErrNoRows) {
		http.Error(w, "no such thing on the record", 404)
	} else if err != nil {
		http.Error(w, err.Error(), 500)
	} else {
		w.Header().Set("Content-Type", "application/json")
		w.Write(body)
	}
}

type row struct {
	Index int64  `json:"index"`
	Type  string `json:"type"`
	Q     string `json:"q"`
	Blob  string `json:"blob"`
}

func (b *board) entries(ctx context.Context, _ struct{}) ([]row, error) {
	rows, err := b.db.Query(ctx, "select idx, type, q, blob from entries order by idx")
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[row])
}

// record gives everything a checker needs, in one file that works offline. A
// party that follows the count asks only for what is new to it.
func (b *board) record(w http.ResponseWriter, r *http.Request) {
	from, _ := strconv.Atoi(r.URL.Query().Get("from"))
	rec, err := b.export(r.Context(), max(from, 0))
	if err != nil {
		http.Error(w, err.Error(), 503)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(rec)
}
func (b *board) export(ctx context.Context, from int) (*wire.Record, error) {
	raw, err := wire.Do(ctx, "GET", b.log+"/checkpoint", nil)
	if err != nil {
		return nil, err
	}
	rec := &wire.Record{Checkpoint: string(raw), From: from, Entries: []string{}, Blobs: map[string]string{}}
	cp, err := wire.ParseCheckpoint(rec.Checkpoint)
	if err != nil {
		return nil, err
	}
	// Entries written in the last moment are not co-signed yet, so stop at the checkpoint.
	rows, err := b.db.Query(ctx, "select raw, blob, body from entries join blobs on sha = blob where idx >= $1 and idx < $2 order by idx", from, cp.Size)
	if err != nil {
		return nil, err
	}
	var line, sha string
	var body []byte
	_, err = pgx.ForEachRow(rows, []any{&line, &sha, &body}, func() error {
		rec.Entries = append(rec.Entries, line)
		rec.Blobs[sha] = string(body)
		return nil
	})
	if err == nil && uint64(from+len(rec.Entries)) != cp.Size {
		err = errors.New("the ballot box is behind the log, try again")
	}
	return rec, err
}

// draw collects the auditors' signatures and records the draw at the third.
func (b *board) draw(ctx context.Context, r struct {
	Q    string   `json:"q"`
	Line string   `json:"line"`
	Sig  wire.Sig `json:"sig"`
}) (string, error) {
	cfg, err := b.config(ctx)
	if err != nil || cfg == nil {
		return "", errors.Join(err, wire.Refuse("no election"))
	}
	if r.Sig.By < 1 || r.Sig.By > len(cfg.Auditors) || !wire.VerifySig(cfg.Auditors[r.Sig.By-1].Sign, r.Sig.Sig, "draw", cfg.Election, r.Q+"\n"+r.Line) {
		return "", wire.Refuse("false signature")
	}
	tx, err := b.db.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, "select pg_advisory_xact_lock(hashtext($1))", r.Line); err != nil {
		return "", err
	}
	tag, err := tx.Exec(ctx, "insert into draws values ($1,$2,$3,$4) on conflict do nothing", r.Q, r.Line, r.Sig.By, r.Sig.Sig)
	if err != nil {
		return "", err
	}
	rows, err := tx.Query(ctx, "select by, sig from draws where q = $1 and line = $2 order by by", r.Q, r.Line)
	if err != nil {
		return "", err
	}
	sigs, err := pgx.CollectRows(rows, pgx.RowToStructByPos[wire.Sig])
	if err != nil {
		return "", err
	}
	if tag.RowsAffected() == 1 && len(sigs) == wire.Quorum {
		body, err := json.Marshal(wire.Draw{Line: r.Line, Sigs: sigs})
		if err != nil {
			return "", err
		}
		if _, err := b.add(ctx, "draw", r.Q, body); err != nil {
			return "", err
		}
	}
	return "ok", tx.Commit(ctx)
}

func (b *board) ballot(ctx context.Context, r struct {
	Q      string      `json:"q"`
	Ballot wire.Ballot `json:"ballot"`
}) (map[string]any, error) {
	s, err := b.state(ctx, struct{}{})
	if err != nil {
		return nil, err
	}
	if s.Phase != "open" {
		return nil, wire.Refuse("the vote is not open")
	}
	if !r.Ballot.Ct.OK(wire.Slots) || !group.Member(r.Ballot.Ct.Flat()...) {
		return nil, wire.Refuse("malformed ballot")
	}
	id := wire.BallotID(r.Q, r.Ballot.Ct)
	if err := s.Config.CheckQuorum(r.Ballot.Sigs, "ballot", r.Q+"\n"+id); err != nil {
		return nil, wire.Refuse("%v", err)
	}
	tx, err := b.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	var had *int64
	tag, err := tx.Exec(ctx, "insert into ballots (id, q) values ($1,$2) on conflict do nothing", id, r.Q)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		if err := tx.QueryRow(ctx, "select idx from ballots where id = $1", id).Scan(&had); err != nil {
			return nil, err
		}
		return map[string]any{"id": id, "index": had}, nil
	}
	body, err := json.Marshal(r.Ballot)
	if err != nil {
		return nil, err
	}
	i, err := b.add(ctx, "ballot", r.Q, body)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, "update ballots set idx = $2 where id = $1", id, i); err != nil {
		return nil, err
	}
	log.Printf("ballot %.8s recorded at %d", id, i)
	return map[string]any{"id": id, "index": i}, tx.Commit(ctx)
}
