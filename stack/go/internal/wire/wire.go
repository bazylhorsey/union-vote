// Package wire holds what the parties send each other and write on the record.
package wire

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"os"
	"strings"
	"time"

	"unionvote/internal/group"
	"unionvote/internal/mpc"

	fnote "github.com/transparency-dev/formats/note"
	"golang.org/x/mod/sumdb/note"
)

const (
	Origin   = "union-vote.example/record"
	Auditors = mpc.Players
	Quorum   = mpc.Quorum
	// What each ballot seals, in this order.
	Token, Signature, Choice, Line = 0, 1, 2, 3
	Slots                          = 4
)

type Question struct {
	ID      string   `json:"id"`
	Text    string   `json:"text"`
	Options []string `json:"options"`
}
type Auditor struct {
	Name    string `json:"name"`
	Sign    string `json:"sign"`    // Ed25519 key for draws, ballots and test votes
	Box     string `json:"box"`     // X25519 key for private messages
	Witness string `json:"witness"` // key that co-signs the log
}

// Config is the first entry on the record. Everything else is checked against it.
type Config struct {
	Election   string     `json:"election"`
	Seed       string     `json:"seed"`
	P          *group.N   `json:"p"`
	Questions  []Question `json:"questions"`
	Members    int        `json:"members"`
	Tests      int        `json:"tests"`
	Lines      int        `json:"lines"`
	Days       int        `json:"days"`
	Holders    int        `json:"holders"`
	HolderQ    int        `json:"holderQuorum"`
	Mixers     int        `json:"mixers"`
	Roll       string     `json:"roll"`
	Log        string     `json:"log"`
	Auditors   []Auditor  `json:"auditors"`
	HolderKeys []string   `json:"holderKeys"`
	MixerKeys  []string   `json:"mixerKeys"`
}

func (c *Config) Question(id string) *Question {
	for i := range c.Questions {
		if c.Questions[i].ID == id {
			return &c.Questions[i]
		}
	}
	return nil
}

type Sig struct {
	By  int    `json:"by"`
	Sig string `json:"sig"`
}

func message(kind, election, payload string) []byte {
	return []byte("uv2/" + kind + "\n" + election + "\n" + payload)
}
func Sign(k ed25519.PrivateKey, kind, election, payload string) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(k, message(kind, election, payload)))
}
func VerifySig(pub, sig, kind, election, payload string) bool {
	p, e1 := base64.StdEncoding.DecodeString(pub)
	s, e2 := base64.StdEncoding.DecodeString(sig)
	return e1 == nil && e2 == nil && len(p) == ed25519.PublicKeySize && ed25519.Verify(p, message(kind, election, payload), s)
}

// CheckQuorum wants valid signatures from at least three different auditors.
func (c *Config) CheckQuorum(sigs []Sig, kind, payload string) error {
	seen := map[int]bool{}
	for _, s := range sigs {
		if s.By < 1 || s.By > len(c.Auditors) || !VerifySig(c.Auditors[s.By-1].Sign, s.Sig, kind, c.Election, payload) {
			return fmt.Errorf("%s: a signature is false", kind)
		}
		seen[s.By] = true
	}
	if len(seen) < Quorum {
		return fmt.Errorf("%s: only %d auditors signed", kind, len(seen))
	}
	return nil
}

// Entry is one line of the public log. The body it names is kept by the board.
type Entry struct {
	Type string `json:"type"`
	Q    string `json:"q,omitempty"`
	Blob string `json:"blob"`
}
type Record struct {
	Checkpoint string            `json:"checkpoint"`
	From       int               `json:"from"`
	Entries    []string          `json:"entries"`
	Blobs      map[string]string `json:"blobs"`
}

type Draw struct {
	Line string `json:"line"`
	Sigs []Sig  `json:"sigs"`
}
type Ballot struct {
	Ct   group.Ct `json:"ct"`
	Sigs []Sig    `json:"sigs"`
}

// BallotID names a sealed ballot.
func BallotID(q string, ct group.Ct) string {
	return hex.EncodeToString(group.Hash("uv2/ballot", q, ct.Flat()))
}

type AuditorInfo struct {
	Auditor
	Index int `json:"index"`
}
type AuditorKeys struct {
	Ready bool                `json:"ready"`
	Error string              `json:"error,omitempty"`
	Token map[string]*group.N `json:"token"`
	Codes []mpc.Deal          `json:"codes"`
	Sigs  map[string]string   `json:"sigs"` // one for each question, and "codes"
}

// Door is what a phone shows the auditors, and only them, with a ballot.
type Door struct {
	Q         string       `json:"q"`
	Ct        group.Ct     `json:"ct"`
	Token     *group.N     `json:"token"`
	Signature string       `json:"signature"` // of the token, base64
	Card      string       `json:"card"`
	Line      int          `json:"line"`
	P         *group.N     `json:"p"`   // choice ^ line secret
	CtK       []*group.N   `json:"ctK"` // sealed choice ^ line secret
	Opening   *group.Proof `json:"opening"`
	Card1     *group.Proof `json:"cardProof"`
	Card2     *group.Proof `json:"codeProof"`
	Knows     *group.Proof `json:"tokenProof"`
}

func Aux(election, q, card string, line int, id string, p *group.N) []string {
	return []string{"uv2/door", election, q, card, fmt.Sprint(line), id, p.Text(16)}
}

// CodeBase is the point an auditor raises to its share to make a code.
func CodeBase(q, card string, line int, p *group.N) *group.N {
	return group.W(group.HashToGroup("uv2/code", q, card, fmt.Sprint(line), &p.Int))
}

// AllowHash hides which choice a value belongs to in the auditors' card table.
func AllowHash(q, card string, line int, p *group.N) string {
	return hex.EncodeToString(group.Hash("uv2/allow", q, card, fmt.Sprint(line), &p.Int))
}
func TokenMessage(q string, t *group.N) []byte { return group.Hash("uv2/token", q, &t.Int) }

type CardLine struct {
	Card  string   `json:"card"`
	Q     string   `json:"q"`
	Line  int      `json:"line"`
	K     *group.N `json:"k"`
	Allow []string `json:"allow"`
}

type TestVote struct {
	Index  int          `json:"index"`
	Commit string       `json:"commit"`
	Card   string       `json:"card"`
	Nonce  string       `json:"nonce"`
	Votes  []TestBallot `json:"votes"`
}

// TestBallot says which ballot a test voter cast and why it had to carry the
// choice it did: the record's root at a size before the ballot decides.
type TestBallot struct {
	Q      string `json:"q"`
	Ballot string `json:"ballot"`
	Size   int    `json:"size"`
	Choice int    `json:"choice"`
}

func TestCommit(card, nonce string) string {
	return hex.EncodeToString(group.Hash("uv2/test", card, nonce))
}
func TestChoice(root []byte, index int, q string, options int) int {
	h := group.Hash("uv2/test-choice", root, fmt.Sprint(index), q)
	return int(uint32(h[0])<<16|uint32(h[1])<<8|uint32(h[2])) % options
}

// ------------------------------------------------------------ checkpoints

type Checkpoint struct {
	Size uint64
	Root []byte
}

// OpenCheckpoint checks the log's signature and at least three auditors'.
func OpenCheckpoint(raw []byte, logKey string, witnesses []string) (*Checkpoint, error) {
	lv, err := note.NewVerifier(logKey)
	if err != nil {
		return nil, err
	}
	vs := []note.Verifier{lv}
	for _, w := range witnesses {
		v, err := fnote.NewVerifierForCosignatureV1(w)
		if err != nil {
			return nil, err
		}
		vs = append(vs, v)
	}
	n, err := note.Open(raw, note.VerifierList(vs...))
	if err != nil {
		return nil, err
	}
	byLog, by := false, map[string]bool{}
	for _, s := range n.Sigs {
		if s.Name == lv.Name() && s.Hash == lv.KeyHash() {
			byLog = true
		} else {
			by[s.Name] = true
		}
	}
	if !byLog || len(by) < Quorum {
		return nil, fmt.Errorf("checkpoint has %d auditor signatures", len(by))
	}
	return ParseCheckpoint(n.Text)
}
func ParseCheckpoint(text string) (*Checkpoint, error) {
	l := strings.Split(text, "\n")
	if len(l) < 3 || l[0] != Origin {
		return nil, errors.New("not a checkpoint of this record")
	}
	c := &Checkpoint{}
	if _, err := fmt.Sscanf(l[1], "%d", &c.Size); err != nil || fmt.Sprint(c.Size) != l[1] {
		return nil, errors.New("bad size")
	}
	var err error
	c.Root, err = base64.StdEncoding.DecodeString(l[2])
	if err == nil && len(c.Root) != 32 {
		err = errors.New("bad root")
	}
	return c, err
}

// ------------------------------------------------------------------- HTTP

func Env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
func Must[T any](v T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return v
}

// Retry waits for another service to come up.
func Retry[T any](what string, f func() (T, error)) T {
	for i := 0; ; i++ {
		v, err := f()
		if err == nil {
			return v
		}
		if i == 120 {
			log.Fatalf("%s: %v", what, err)
		}
		time.Sleep(time.Second)
	}
}

type Failure struct {
	Code int
	Msg  string
}

func (f Failure) Error() string { return f.Msg }
func Refuse(format string, a ...any) error {
	return Failure{http.StatusForbidden, fmt.Sprintf(format, a...)}
}

// Serve wraps a handler that takes one JSON value and gives one back.
func Serve[A, B any](f func(context.Context, A) (B, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var a A
		if r.Method == http.MethodPost {
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<20)).Decode(&a); err != nil {
				http.Error(w, "bad request: "+err.Error(), http.StatusBadRequest)
				return
			}
		}
		b, err := f(r.Context(), a)
		if err != nil {
			code := http.StatusInternalServerError
			var fail Failure
			if errors.As(err, &fail) {
				code = fail.Code
			}
			log.Printf("%s: %v", r.URL.Path, err)
			http.Error(w, err.Error(), code)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(b)
	}
}

var serviceKey = os.Getenv("SERVICE_KEY")

// Private keeps an endpoint for the services that share SERVICE_KEY.
func Private(h http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if serviceKey == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Service-Key")), []byte(serviceKey)) != 1 {
			http.Error(w, "not allowed", http.StatusForbidden)
			return
		}
		h.ServeHTTP(w, r)
	}
}

var client = &http.Client{Timeout: 5 * time.Minute}

func Do(ctx context.Context, method, url string, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Service-Key", serviceKey)
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, err
	}
	if res.StatusCode != 200 {
		return nil, fmt.Errorf("%s: %s: %s", url, res.Status, strings.TrimSpace(string(b)))
	}
	return b, nil
}
func Get[T any](ctx context.Context, url string) (v T, err error) {
	b, err := Do(ctx, "GET", url, nil)
	if err == nil {
		err = json.Unmarshal(b, &v)
	}
	return
}
func Post[T any](ctx context.Context, url string, in any) (v T, err error) {
	j, err := json.Marshal(in)
	if err != nil {
		return
	}
	b, err := Do(ctx, "POST", url, j)
	if err == nil {
		err = json.Unmarshal(b, &v)
	}
	return
}
func Sha(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// Listen serves mux with a health check until the process is stopped.
func Listen(mux *http.ServeMux) {
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") })
	addr := ":" + Env("PORT", "8080")
	log.Printf("listening on %s", addr)
	s := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(s.ListenAndServe())
}

// HealthFlag lets a container without a shell check itself.
func HealthFlag() {
	if len(os.Args) > 1 && os.Args[1] == "health" {
		res, err := http.Get("http://127.0.0.1:" + Env("PORT", "8080") + "/health")
		if err != nil || res.StatusCode != 200 {
			os.Exit(1)
		}
		os.Exit(0)
	}
}

// HolderKeys is what the twelve key-holders publish: for each of the four sealed
// slots and the tag key, one deal from every holder.
type HolderKeys struct {
	Slots [][]mpc.Deal `json:"slots"`
}

const TagKey = Slots // index of the key that makes tags
func SlotLabel(i int) string {
	if i == TagKey {
		return "tag"
	}
	return fmt.Sprint("vote/", i)
}

// Public checks every deal and returns the joint public keys.
func (h *HolderKeys) Public(holders, quorum int) ([]*group.N, error) {
	if len(h.Slots) != Slots+1 {
		return nil, errors.New("wrong number of keys")
	}
	var out []*group.N
	for i, ds := range h.Slots {
		if err := mpc.CheckDeals(ds, holders, quorum, SlotLabel(i)); err != nil {
			return nil, err
		}
		pk := &ds[0].Commit[0].Int
		for _, d := range ds[1:] {
			pk = group.Mul(pk, &d.Commit[0].Int)
		}
		out = append(out, group.W(pk))
	}
	return out, nil
}

// DealsHash names the auditors' code key in what they sign.
func DealsHash(ds []mpc.Deal) string {
	var all []*big.Int
	for _, c := range mpc.Commits(ds) {
		all = append(all, c...)
	}
	return hex.EncodeToString(group.Hash("uv2/codes", all))
}

// TableHash names the card table. The auditors compare it through their signatures.
func TableHash(ls []CardLine) string {
	h := sha256.New()
	for _, l := range ls {
		fmt.Fprintf(h, "%s|%s|%d|%s|%s\n", l.Card, l.Q, l.Line, l.K.Text(16), strings.Join(l.Allow, ","))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// QuestionResult is what the record gives for one question.
type QuestionResult struct {
	Votes      []int `json:"votes"`
	Spoiled    int   `json:"spoiled"`
	Repeats    int   `json:"repeats"`
	Refused    int   `json:"refused"`
	Draws      int   `json:"draws"`
	Tests      int   `json:"tests"`
	WrongTests int   `json:"wrongTests"`
	Margin     int   `json:"margin"`
	PaperRerun bool  `json:"paperRerun"`
}
