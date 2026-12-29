// One of five rival auditors. It checks IDs and signs blinded tokens, checks
// ballots at the door, makes its part of each code and co-signs the public log.
// It has its own PostgreSQL database and trusts no other party.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/smtp"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"unionvote/internal/group"
	"unionvote/internal/mpc"
	"unionvote/internal/wire"

	"github.com/cloudflare/circl/blindsign/blindrsa"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	fnote "github.com/transparency-dev/formats/note"
	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
	"github.com/transparency-dev/tessera/client"
	"golang.org/x/crypto/nacl/box"
	"golang.org/x/mod/sumdb/note"
)

const schema = `
create table if not exists kv (k text primary key, v bytea not null);
create table if not exists draws (q text, member text, blinded bytea not null, line text not null, at timestamptz not null default now(), primary key (q, member));
create table if not exists cards (card text, q text, line int, k text not null, allow jsonb not null, primary key (card, q, line));
create table if not exists votes (q text, card text, line int, ballot text not null unique, token text not null, p text not null, at timestamptz not null default now(), primary key (q, card, line));
create table if not exists tests (idx int primary key, card text not null unique, nonce text not null, votes jsonb not null default '[]');
create table if not exists witness (one int primary key check (one = 1), size bigint not null, root bytea not null);`

type member struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Email string `json:"email"`
	Key   string `json:"key"`
}

type auditor struct {
	index  int
	db     *pgxpool.Pool
	sign   ed25519.PrivateKey
	boxPub *[32]byte
	boxKey *[32]byte
	cosign *fnote.Signer
	info   wire.AuditorInfo
	board  string
	logURL string
	logKey string
	roll   map[string]member

	mu     sync.Mutex
	peers  []wire.AuditorInfo
	urls   []string
	keyErr error
	busy   bool
	token  map[string]*mpc.TokenKey
	code   *mpc.CodeKey
	mail   map[string]chan []byte
	cfg    *wire.Config
	pk     []*big.Int
	phase  string
	phased time.Time
}

func main() {
	wire.HealthFlag()
	ctx := context.Background()
	a := &auditor{
		index: wire.Must(strconv.Atoi(os.Getenv("AUDITOR"))),
		board: os.Getenv("BOARD"), logURL: os.Getenv("LOG"),
		urls: strings.Split(os.Getenv("AUDITORS"), ","),
		mail: map[string]chan []byte{}, token: map[string]*mpc.TokenKey{},
	}
	a.db = wire.Must(pgxpool.New(ctx, os.Getenv("DATABASE_URL")))
	wire.Retry("database", func() (struct{}, error) { _, err := a.db.Exec(ctx, schema); return struct{}{}, err })
	a.loadKeys(ctx)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /info", wire.Serve(func(context.Context, struct{}) (wire.AuditorInfo, error) { return a.info, nil }))
	mux.HandleFunc("GET /keys", wire.Serve(a.getKeys))
	mux.HandleFunc("POST /keys", wire.Private(wire.Serve(a.makeKeys)))
	mux.HandleFunc("POST /peer", wire.Serve(a.peer))
	mux.HandleFunc("POST /cards", wire.Private(wire.Serve(a.takeCards)))
	mux.HandleFunc("POST /print", wire.Private(wire.Serve(a.print)))
	mux.HandleFunc("POST /draw", wire.Serve(a.draw))
	mux.HandleFunc("POST /door", wire.Serve(a.door))
	mux.HandleFunc("POST /code", wire.Serve(a.makeCode))
	mux.HandleFunc("POST /test/commit", wire.Private(wire.Serve(a.testCommit)))
	mux.HandleFunc("POST /test/record", wire.Private(wire.Serve(a.testRecord)))
	mux.HandleFunc("POST /test/reveal", wire.Private(wire.Serve(a.testReveal)))
	mux.HandleFunc("POST /test/sign", wire.Private(wire.Serve(a.testSign)))
	mux.HandleFunc("GET /reconcile", wire.Private(wire.Serve(a.reconcile)))
	mux.HandleFunc("POST /add-checkpoint", a.addCheckpoint)
	go func() {
		k := wire.Retry("log", func() (map[string]string, error) { return wire.Get[map[string]string](ctx, a.logURL+"/info") })
		// The first key seen is the one this auditor will co-sign for ever after.
		if old := a.get(ctx, "log"); old != nil && string(old) != k["key"] {
			log.Fatal("the log's key changed")
		}
		a.put(ctx, "log", []byte(k["key"]))
		a.mu.Lock()
		a.logKey = k["key"]
		a.mu.Unlock()
	}()
	wire.Listen(mux)
}

// ------------------------------------------------------------------- keys

func (a *auditor) get(ctx context.Context, k string) []byte {
	var v []byte
	err := a.db.QueryRow(ctx, "select v from kv where k = $1", k).Scan(&v)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		log.Fatal(err)
	}
	return v
}
func (a *auditor) put(ctx context.Context, k string, v []byte) {
	if _, err := a.db.Exec(ctx, "insert into kv values ($1, $2) on conflict (k) do update set v = excluded.v", k, v); err != nil {
		log.Fatal(err)
	}
}
func (a *auditor) secret(ctx context.Context, k string) []byte {
	if v := a.get(ctx, k); v != nil {
		return v
	}
	v := make([]byte, 32)
	rand.Read(v)
	a.put(ctx, k, v)
	return v
}

type savedToken struct{ N, Share []byte }

func (a *auditor) loadKeys(ctx context.Context) {
	b64 := base64.StdEncoding.EncodeToString
	a.sign = ed25519.NewKeyFromSeed(a.secret(ctx, "sign"))
	a.boxPub, a.boxKey = boxKeys(a.secret(ctx, "box"))
	name := fmt.Sprintf("auditor-%d.union-vote.example", a.index)
	seed := a.secret(ctx, "witness")
	a.cosign = wire.Must(fnote.NewSignerForCosignatureV1("PRIVATE+KEY+" + name + "+00000000+" + b64(append([]byte{1}, seed...))))
	pub := append([]byte{4}, ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)...)
	id := sha256.Sum256(append([]byte(name+"\n"), pub...))
	a.info = wire.AuditorInfo{Index: a.index, Auditor: wire.Auditor{
		Name: wire.Env("NAME", name), Sign: b64(a.sign.Public().(ed25519.PublicKey)), Box: b64(a.boxPub[:]),
		Witness: fmt.Sprintf("%s+%x+%s", name, id[:4], b64(pub)),
	}}
	if b := a.get(ctx, "keys"); b != nil {
		var s struct {
			Token map[string]savedToken
			Share *group.N
			Deals []mpc.Deal
		}
		if err := json.Unmarshal(b, &s); err != nil {
			log.Fatal(err)
		}
		a.code = &mpc.CodeKey{Share: &s.Share.Int, Deals: s.Deals}
		for q, t := range s.Token {
			a.token[q] = wire.Must(mpc.LoadTokenKey(t.N, t.Share))
		}
	}
}
func boxKeys(seed []byte) (*[32]byte, *[32]byte) {
	pub, key, err := box.GenerateKey(strings.NewReader(string(seed)))
	if err != nil {
		log.Fatal(err)
	}
	return pub, key
}
func (a *auditor) save(ctx context.Context) error {
	tok := map[string]savedToken{}
	for q, k := range a.token {
		s, err := k.Share.MarshalBinary()
		if err != nil {
			return err
		}
		tok[q] = savedToken{k.Pub.N.Bytes(), s}
	}
	b, err := json.Marshal(map[string]any{"Token": tok, "Share": group.W(a.code.Share), "Deals": a.code.Deals})
	if err == nil {
		a.put(ctx, "keys", b)
	}
	return err
}

// getKeys shows the public keys, signed once this auditor knows the election.
func (a *auditor) getKeys(ctx context.Context, _ struct{}) (wire.AuditorKeys, error) {
	cfg, _, err := a.state(ctx)
	if err != nil {
		return wire.AuditorKeys{}, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	k := wire.AuditorKeys{Ready: a.code != nil && !a.busy, Token: map[string]*group.N{}, Sigs: map[string]string{}}
	if a.keyErr != nil {
		k.Error = a.keyErr.Error()
	}
	if k.Ready && cfg != nil {
		k.Codes = a.code.Deals
		k.Sigs["codes"] = wire.Sign(a.sign, "codes", cfg.Election, wire.DealsHash(k.Codes))
		for q, t := range a.token {
			k.Token[q] = group.W(t.Pub.N)
			k.Sigs[q] = wire.Sign(a.sign, "token-key", cfg.Election, q+"\n"+t.Pub.N.Text(16))
		}
	}
	return k, nil
}

// makeKeys starts the joint key generation. One token key for each question,
// because a blind signer can't see which question a token is for.
func (a *auditor) makeKeys(_ context.Context, qs []string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.busy || a.code != nil {
		return "already", nil
	}
	a.busy = true
	go func() {
		ctx := context.Background()
		var peers []wire.AuditorInfo
		for _, u := range a.urls {
			peers = append(peers, wire.Retry(u, func() (wire.AuditorInfo, error) { return wire.Get[wire.AuditorInfo](ctx, u+"/info") }))
		}
		a.mu.Lock()
		a.peers = peers
		a.mu.Unlock()
		token, err := map[string]*mpc.TokenKey{}, error(nil)
		for _, q := range qs {
			start := time.Now()
			if token[q], err = mpc.NewTokenKey(&net{a, "token/" + q}); err != nil {
				break
			}
			log.Printf("token key for %s made with the others in %v", q, time.Since(start).Round(time.Second))
		}
		var code *mpc.CodeKey
		if err == nil {
			code, err = mpc.NewCodeKey(&net{a, "codes"}, "codes")
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		a.busy, a.keyErr = false, err
		if err == nil {
			a.token, a.code = token, code
			a.keyErr = a.save(ctx)
		}
		if a.keyErr != nil {
			log.Print("key generation: ", a.keyErr)
		}
	}()
	return "started", nil
}

// net carries the key generation: every message is sealed for one auditor and
// authenticated by the sender's key.
type net struct {
	a       *auditor
	session string
}
type parcel struct {
	Round string `json:"round"`
	From  int    `json:"from"`
	Nonce []byte `json:"nonce"`
	Data  []byte `json:"data"`
}

func (n *net) Me() int { return n.a.index - 1 }
func (n *net) N() int  { return len(n.a.urls) }
func (a *auditor) boxOf(from int, round string) chan []byte {
	a.mu.Lock()
	defer a.mu.Unlock()
	k := fmt.Sprintf("%d %s", from, round)
	if a.mail[k] == nil {
		a.mail[k] = make(chan []byte, 1)
	}
	return a.mail[k]
}
func key32(s string) *[32]byte {
	b, _ := base64.StdEncoding.DecodeString(s)
	var k [32]byte
	copy(k[:], b)
	return &k
}
func (n *net) Exchange(round string, out [][]byte) ([][]byte, error) {
	a := n.a
	round = n.session + "/" + round
	errs := make([]error, len(out))
	var wg sync.WaitGroup
	for j := range out {
		if j == n.Me() {
			continue
		}
		wg.Go(func() {
			p := parcel{Round: round, From: a.index, Nonce: make([]byte, 24)}
			rand.Read(p.Nonce)
			// The round is inside too, so a message can't be used in another place.
			p.Data = box.Seal(nil, append([]byte(round+"\n"), out[j]...), (*[24]byte)(p.Nonce), key32(a.peers[j].Box), a.boxKey)
			for try := 0; try < 20; try++ {
				if _, errs[j] = wire.Post[string](context.Background(), a.urls[j]+"/peer", p); errs[j] == nil {
					return
				}
				time.Sleep(500 * time.Millisecond)
			}
		})
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	in := make([][]byte, len(out))
	in[n.Me()] = out[n.Me()]
	for j := range in {
		if j == n.Me() {
			continue
		}
		select {
		case in[j] = <-a.boxOf(j+1, round):
		case <-time.After(3 * time.Minute):
			return nil, fmt.Errorf("auditor %d went silent in %s", j+1, round)
		}
		a.mu.Lock()
		delete(a.mail, fmt.Sprintf("%d %s", j+1, round))
		a.mu.Unlock()
	}
	return in, nil
}
func (a *auditor) peer(_ context.Context, p parcel) (string, error) {
	a.mu.Lock()
	ready, busy := len(a.peers) == len(a.urls), a.busy
	a.mu.Unlock()
	if !ready || !busy || p.From < 1 || p.From > len(a.urls) || p.From == a.index || len(p.Nonce) != 24 {
		return "", wire.Refuse("not expecting a message from auditor %d", p.From)
	}
	b, ok := box.Open(nil, p.Data, (*[24]byte)(p.Nonce), key32(a.peers[p.From-1].Box), a.boxKey)
	if !ok || !strings.HasPrefix(string(b), p.Round+"\n") {
		return "", wire.Refuse("a message is not from auditor %d", p.From)
	}
	select {
	case a.boxOf(p.From, p.Round) <- b[len(p.Round)+1:]:
	default: // a repeat after a lost answer
	}
	return "ok", nil
}

// ------------------------------------------------------- what phase is it

func (a *auditor) state(ctx context.Context) (*wire.Config, string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cfg == nil || time.Since(a.phased) > time.Second {
		s, err := wire.Get[struct {
			Phase  string       `json:"phase"`
			Config *wire.Config `json:"config"`
		}](ctx, a.board+"/state")
		if err != nil {
			return nil, "", err
		}
		if s.Config == nil {
			return nil, "setup", nil
		}
		if a.cfg == nil {
			if a.index > len(s.Config.Auditors) || s.Config.Auditors[a.index-1] != a.info.Auditor {
				return nil, "", errors.New("the record names other keys for this auditor")
			}
			raw, err := os.ReadFile(wire.Env("ROLL", "/public/roll.json"))
			if err != nil {
				return nil, "", err
			}
			if wire.Sha(raw) != s.Config.Roll {
				return nil, "", errors.New("the roll is not the one on the record")
			}
			var ms []member
			if err := json.Unmarshal(raw, &ms); err != nil {
				return nil, "", err
			}
			a.roll = map[string]member{}
			for _, m := range ms {
				a.roll[m.ID] = m
			}
			a.cfg = s.Config
		}
		a.phase, a.phased = s.Phase, time.Now()
	}
	return a.cfg, a.phase, nil
}
func (a *auditor) during(ctx context.Context, want string) (*wire.Config, error) {
	c, p, err := a.state(ctx)
	if err == nil && p != want {
		err = wire.Refuse("not now: the vote is in phase %q", p)
	}
	return c, err
}

// ------------------------------------------------------------------ cards

func (a *auditor) takeCards(ctx context.Context, ls []wire.CardLine) (string, error) {
	cfg, err := a.during(ctx, "setup")
	if err != nil {
		return "", err
	}
	if cfg == nil {
		return "", wire.Refuse("no election yet")
	}
	tx, err := a.db.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, "delete from cards"); err != nil {
		return "", err
	}
	for _, l := range ls {
		if l.K == nil || !group.Member(&l.K.Int) || !slices.IsSorted(l.Allow) {
			return "", wire.Refuse("bad card line")
		}
		if _, err := tx.Exec(ctx, "insert into cards values ($1,$2,$3,$4,$5)", l.Card, l.Q, l.Line, l.K.Text(16), l.Allow); err != nil {
			return "", err
		}
	}
	return wire.Sign(a.sign, "cards", cfg.Election, wire.TableHash(ls)), tx.Commit(ctx)
}

type raised struct {
	Out   []*group.N   `json:"out"`
	Proof *group.Proof `json:"proof"`
}

// raise applies this auditor's share of the code key, with proof.
func (a *auditor) raise(xs []*group.N) (*raised, error) {
	in := group.Us(xs)
	if a.code == nil || len(in) == 0 || !group.Member(in...) {
		return nil, wire.Refuse("bad request")
	}
	out := make([]*big.Int, len(in))
	group.Par(len(in), func(i int) { out[i] = group.Exp(in[i], a.code.Share) })
	pub := group.Exp(group.G, a.code.Share)
	pr := group.Prove(append([]*big.Int{group.G}, in...), a.code.Share, append([]*big.Int{pub}, out...), []string{"uv2/code", strconv.Itoa(a.index)})
	return &raised{group.Ws(out), pr}, nil
}

// print helps the print office make the codes, before the vote opens only.
func (a *auditor) print(ctx context.Context, xs []*group.N) (*raised, error) {
	if _, err := a.during(ctx, "setup"); err != nil {
		return nil, err
	}
	return a.raise(xs)
}

// ----------------------------------------------------------------- tokens

type drawReq struct {
	Q       string `json:"q"`
	Member  string `json:"member"`
	Blinded string `json:"blinded"`
	Nonce   string `json:"nonce"`
	Sig     string `json:"sig"`
}

func (a *auditor) draw(ctx context.Context, r drawReq) (map[string]string, error) {
	cfg, err := a.during(ctx, "open")
	if err != nil {
		return nil, err
	}
	m, ok := a.roll[r.Member]
	if !ok || cfg.Question(r.Q) == nil {
		return nil, wire.Refuse("not on the roll")
	}
	if !wire.VerifySig(m.Key, r.Sig, "id", cfg.Election, strings.Join([]string{r.Q, r.Member, r.Blinded, r.Nonce}, "\n")) {
		return nil, wire.Refuse("the ID signature is false")
	}
	blinded, err := base64.StdEncoding.DecodeString(r.Blinded)
	if err != nil || len(r.Nonce) != 64 {
		return nil, wire.Refuse("bad request")
	}
	part, err := a.token[r.Q].Sign(blinded)
	if err != nil {
		return nil, wire.Refuse("%v", err)
	}
	// One token a person. The same request again gets the same answer, so a lost
	// reply costs nobody their vote.
	line := hex.EncodeToString(group.Hash("uv2/draw", r.Q, r.Member, r.Nonce))
	if _, err := a.db.Exec(ctx, "insert into draws (q, member, blinded, line) values ($1,$2,$3,$4) on conflict do nothing", r.Q, r.Member, blinded, line); err != nil {
		return nil, err
	}
	var had []byte
	if err := a.db.QueryRow(ctx, "select blinded, line from draws where q = $1 and member = $2", r.Q, r.Member).Scan(&had, &line); err != nil {
		return nil, err
	}
	a.alert(m, cfg.Question(r.Q), string(had) == string(blinded))
	if string(had) != string(blinded) {
		return nil, wire.Refuse("this ID already drew a token for this question")
	}
	// The draw goes on the record before the signature goes out, so there can't be
	// more tokens than draws.
	if _, err := wire.Post[any](ctx, a.board+"/draws", map[string]any{
		"q": r.Q, "line": line, "sig": wire.Sig{By: a.index, Sig: wire.Sign(a.sign, "draw", cfg.Election, r.Q+"\n"+line)},
	}); err != nil {
		return nil, err
	}
	return map[string]string{"part": base64.StdEncoding.EncodeToString(part)}, nil
}

// alert emails the person every time their ID is used. Each auditor sends its
// own, so none of them can keep it quiet.
func (a *auditor) alert(m member, q *wire.Question, ok bool) {
	host := os.Getenv("SMTP")
	if host == "" {
		return
	}
	what := "Your ID was used to draw a voting token."
	if !ok {
		what = "Someone tried to use your ID to draw a second voting token. It was refused."
	}
	msg := fmt.Sprintf("From: alerts@auditor-%d.example\r\nTo: %s\r\nSubject: Your ID was used\r\n\r\n%s\r\n\r\nQuestion: %s\r\nIf this wasn't you, call the union office.\r\n\r\nSent by %s\r\n",
		a.index, m.Email, what, q.Text, a.info.Name)
	go func() {
		if err := smtp.SendMail(host, nil, fmt.Sprintf("alerts@auditor-%d.example", a.index), []string{m.Email}, []byte(msg)); err != nil {
			log.Print("alert: ", err)
		}
	}()
}

// --------------------------------------------------------------- the door

func (a *auditor) door(ctx context.Context, d wire.Door) (map[string]string, error) {
	cfg, err := a.during(ctx, "open")
	if err != nil {
		return nil, err
	}
	pk, err := a.voteKey(ctx)
	if err != nil {
		return nil, err
	}
	if cfg.Question(d.Q) == nil || !d.Ct.OK(wire.Slots) || d.Token == nil || d.P == nil || len(d.CtK) != 2 {
		return nil, wire.Refuse("malformed ballot")
	}
	sig, err := base64.StdEncoding.DecodeString(d.Signature)
	if err != nil {
		return nil, wire.Refuse("malformed ballot")
	}
	v, err := blindrsa.NewVerifier(blindrsa.SHA384PSSDeterministic, a.token[d.Q].Pub)
	if err != nil {
		return nil, err
	}
	if !group.Member(&d.Token.Int) || v.Verify(wire.TokenMessage(d.Q, d.Token), sig) != nil {
		return nil, wire.Refuse("the token is not signed")
	}
	var kHex string
	var allow []string
	err = a.db.QueryRow(ctx, "select k, allow from cards where card = $1 and q = $2 and line = $3", d.Card, d.Q, d.Line).Scan(&kHex, &allow)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, wire.Refuse("no such card line")
	} else if err != nil {
		return nil, err
	}
	k, _ := new(big.Int).SetString(kHex, 16)
	id := wire.BallotID(d.Q, d.Ct)
	aux := wire.Aux(cfg.Election, d.Q, d.Card, d.Line, id, d.P)
	phi, gamma, g := group.Us(d.Ct.Phis), &d.Ct.Gamma.Int, group.G
	s := new(big.Int).SetBytes(sig)
	// The phone opens the token, its signature and the line number, not the choice.
	opened := group.Verify([]*big.Int{g, pk[wire.Token], pk[wire.Signature], pk[wire.Line]},
		[]*big.Int{gamma, group.Div(phi[wire.Token], &d.Token.Int), group.Div(phi[wire.Signature], group.Mul(s, s)),
			group.Div(phi[wire.Line], group.Exp(g, big.NewInt(int64(d.Line))))}, d.Opening, aux)
	// Whoever sent this holds the paper card: K = g^k, and P is the sealed choice
	// raised to k.
	ck := group.Us(d.CtK)
	holds := group.Verify([]*big.Int{g, gamma, phi[wire.Choice]}, []*big.Int{k, ck[0], ck[1]}, d.Card1, aux)
	right := group.Member(&d.P.Int) && group.Verify([]*big.Int{g, pk[wire.Choice]}, []*big.Int{ck[0], group.Div(ck[1], &d.P.Int)}, d.Card2, aux)
	owns := group.Verify([]*big.Int{g}, []*big.Int{&d.Token.Int}, d.Knows, aux)
	switch {
	case !opened:
		return nil, wire.Refuse("the ballot does not hold this token")
	case !holds:
		return nil, wire.Refuse("wrong cast key: this needs the next unused line of the paper card")
	case !right:
		return nil, wire.Refuse("the code request does not match the ballot")
	case !owns:
		return nil, wire.Refuse("this phone does not own the token")
	case !slices.Contains(allow, wire.AllowHash(d.Q, d.Card, d.Line, d.P)):
		return nil, wire.Refuse("not one of the choices")
	}

	tx, err := a.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, "select pg_advisory_xact_lock(hashtext($1))", d.Q); err != nil {
		return nil, err
	}
	var old string
	err = tx.QueryRow(ctx, "select ballot from votes where q = $1 and card = $2 and line = $3", d.Q, d.Card, d.Line).Scan(&old)
	if err == nil && old != id {
		return nil, wire.Refuse("this card line was used")
	}
	if errors.Is(err, pgx.ErrNoRows) {
		var last, clash int
		if err := tx.QueryRow(ctx, `select coalesce(max(line) filter (where card = $2), 0),
			count(*) filter (where (card = $2) <> (token = $3)) from votes where q = $1`, d.Q, d.Card, d.Token.Text(16)).Scan(&last, &clash); err != nil {
			return nil, err
		}
		if clash > 0 {
			return nil, wire.Refuse("this token belongs with another card")
		}
		if d.Line <= last {
			return nil, wire.Refuse("a later card line was used already")
		}
		if _, err := tx.Exec(ctx, "insert into votes (q, card, line, ballot, token, p) values ($1,$2,$3,$4,$5,$6)", d.Q, d.Card, d.Line, id, d.Token.Text(16), d.P.Text(16)); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return map[string]string{"sig": wire.Sign(a.sign, "ballot", cfg.Election, d.Q+"\n"+id)}, nil
}

func (a *auditor) voteKey(ctx context.Context) ([]*big.Int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pk != nil {
		return a.pk, nil
	}
	h, err := wire.Get[wire.HolderKeys](ctx, a.board+"/latest/holder-keys")
	if err != nil {
		return nil, err
	}
	keys, err := h.Public(a.cfg.Holders, a.cfg.HolderQ)
	if err != nil {
		return nil, err
	}
	pk := group.Us(keys[:wire.Slots])
	a.pk = pk
	return pk, nil
}

type codeReq struct {
	Q      string `json:"q"`
	Card   string `json:"card"`
	Line   int    `json:"line"`
	Ballot string `json:"ballot"`
	Index  uint64 `json:"index"`
}

// makeCode gives this auditor's part of a code, but only for a ballot that is on
// a co-signed record. A right code therefore means the vote was recorded.
func (a *auditor) makeCode(ctx context.Context, r codeReq) (*raised, error) {
	cfg, err := a.during(ctx, "open")
	if err != nil {
		return nil, err
	}
	var p string
	err = a.db.QueryRow(ctx, "select p from votes where q = $1 and card = $2 and line = $3 and ballot = $4", r.Q, r.Card, r.Line, r.Ballot).Scan(&p)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, wire.Refuse("this auditor has not seen that ballot")
	} else if err != nil {
		return nil, err
	}
	if err := a.recorded(ctx, cfg, r); err != nil {
		return nil, err
	}
	pn := new(group.N)
	pn.SetString(p, 16)
	return a.raise([]*group.N{wire.CodeBase(r.Q, r.Card, r.Line, pn)})
}
func (a *auditor) recorded(ctx context.Context, cfg *wire.Config, r codeReq) error {
	f, err := client.NewHTTPFetcher(wire.Must(url.Parse(a.logURL)), nil)
	if err != nil {
		return err
	}
	raw, err := f.ReadCheckpoint(ctx)
	if err != nil {
		return err
	}
	var ws []string
	for _, x := range cfg.Auditors {
		ws = append(ws, x.Witness)
	}
	cp, err := wire.OpenCheckpoint(raw, cfg.Log, ws)
	if err != nil {
		return err
	}
	if r.Index >= cp.Size {
		return wire.Refuse("not on the co-signed record yet")
	}
	b, err := client.GetEntryBundle(ctx, f.ReadEntryBundle, r.Index/256, cp.Size)
	if err != nil {
		return err
	}
	if int(r.Index%256) >= len(b.Entries) {
		return errors.New("short bundle")
	}
	line := b.Entries[r.Index%256]
	pb, err := client.NewProofBuilder(ctx, cp.Size, f.ReadTile)
	if err != nil {
		return err
	}
	inc, err := pb.InclusionProof(ctx, r.Index)
	if err != nil {
		return err
	}
	if err := proof.VerifyInclusion(rfc6962.DefaultHasher, r.Index, cp.Size, rfc6962.DefaultHasher.HashLeaf(line), inc, cp.Root); err != nil {
		return err
	}
	var e wire.Entry
	if err := json.Unmarshal(line, &e); err != nil || e.Type != "ballot" || e.Q != r.Q {
		return wire.Refuse("that entry is not a ballot")
	}
	body, err := wire.Do(ctx, "GET", a.board+"/blobs/"+e.Blob, nil)
	if err != nil {
		return err
	}
	var bal wire.Ballot
	if wire.Sha(body) != e.Blob || json.Unmarshal(body, &bal) != nil || !bal.Ct.OK(wire.Slots) || wire.BallotID(r.Q, bal.Ct) != r.Ballot {
		return wire.Refuse("the record holds a different ballot")
	}
	return nil
}

// -------------------------------------------------------------- test votes

func (a *auditor) testCommit(ctx context.Context, r struct {
	Index int    `json:"index"`
	Card  string `json:"card"`
}) (string, error) {
	if _, err := a.during(ctx, "setup"); err != nil {
		return "", err
	}
	b := make([]byte, 32)
	rand.Read(b)
	n := hex.EncodeToString(b)
	_, err := a.db.Exec(ctx, "insert into tests (idx, card, nonce) values ($1,$2,$3)", r.Index, r.Card, n)
	return wire.TestCommit(r.Card, n), err
}
func (a *auditor) testRecord(ctx context.Context, r struct {
	Index int             `json:"index"`
	Vote  wire.TestBallot `json:"vote"`
}) (string, error) {
	if _, err := a.during(ctx, "open"); err != nil {
		return "", err
	}
	_, err := a.db.Exec(ctx, "update tests set votes = votes || $2::jsonb where idx = $1", r.Index, []wire.TestBallot{r.Vote})
	return "ok", err
}
func (a *auditor) testReveal(ctx context.Context, _ struct{}) ([]wire.TestVote, error) {
	if _, err := a.during(ctx, "closed"); err != nil {
		return nil, err
	}
	rows, err := a.db.Query(ctx, "select idx, card, nonce, votes from tests order by idx")
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (t wire.TestVote, err error) {
		err = r.Scan(&t.Index, &t.Card, &t.Nonce, &t.Votes)
		t.Commit = wire.TestCommit(t.Card, t.Nonce)
		return
	})
}

// testSign confirms that every ballot about to be opened came from a card that
// was set aside for tests, so no real vote is opened as a "test".
func (a *auditor) testSign(ctx context.Context, payload string) (string, error) {
	cfg, err := a.during(ctx, "closed")
	if err != nil {
		return "", err
	}
	var ts []wire.TestVote
	if err := json.Unmarshal([]byte(payload), &ts); err != nil {
		return "", wire.Refuse("bad list")
	}
	st, err := wire.Get[struct {
		Commits []string `json:"testCommits"`
	}](ctx, a.board+"/state")
	if err != nil {
		return "", err
	}
	for _, t := range ts {
		if t.Index < 0 || t.Index >= len(st.Commits) || wire.TestCommit(t.Card, t.Nonce) != st.Commits[t.Index] {
			return "", wire.Refuse("card %s was not set aside for tests", t.Card)
		}
		for _, v := range t.Votes {
			var card string
			err := a.db.QueryRow(ctx, "select card from votes where q = $1 and ballot = $2", v.Q, v.Ballot).Scan(&card)
			if errors.Is(err, pgx.ErrNoRows) {
				return "", wire.Refuse("this auditor did not see ballot %.8s", v.Ballot)
			} else if err != nil {
				return "", err
			}
			if card != t.Card {
				return "", wire.Refuse("ballot %.8s came from another card", v.Ballot)
			}
		}
	}
	return wire.Sign(a.sign, "tests", cfg.Election, payload), nil
}

// reconcile compares totals only: how many people drew, how many tokens voted.
func (a *auditor) reconcile(ctx context.Context, _ struct{}) (map[string][2]int, error) {
	out := map[string][2]int{}
	rows, err := a.db.Query(ctx, `select q, (select count(*) from draws d where d.q = t.q), (select count(distinct token) from votes v where v.q = t.q)
		from (select q from draws union select q from votes) t`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var q string
		var n [2]int
		if err := rows.Scan(&q, &n[0], &n[1]); err != nil {
			return nil, err
		}
		out[q] = n
	}
	return out, rows.Err()
}

// ------------------------------------------------------ co-signing the log

// addCheckpoint follows C2SP tlog-witness: sign a new size only with proof that
// everything signed before is still there.
func (a *auditor) addCheckpoint(w http.ResponseWriter, r *http.Request) {
	fail := func(code int, msg string) { http.Error(w, msg, code) }
	a.mu.Lock()
	logKey := a.logKey
	a.mu.Unlock()
	if logKey == "" {
		fail(404, "log not known yet")
		return
	}
	buf, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<16))
	if err != nil {
		fail(400, "bad request")
		return
	}
	head, raw, ok := strings.Cut(string(buf), "\n\n")
	lines := strings.Split(head, "\n")
	var old uint64
	if !ok || !strings.HasPrefix(lines[0], "old ") {
		fail(400, "bad request")
		return
	}
	if _, err := fmt.Sscanf(lines[0], "old %d", &old); err != nil {
		fail(400, "bad request")
		return
	}
	var pf [][]byte
	for _, l := range lines[1:] {
		b, err := base64.StdEncoding.DecodeString(l)
		if err != nil {
			fail(400, "bad proof")
			return
		}
		pf = append(pf, b)
	}
	n, err := note.Open([]byte(raw), note.VerifierList(wire.Must(note.NewVerifier(logKey))))
	if err != nil {
		fail(403, "not signed by the log")
		return
	}
	cp, err := wire.ParseCheckpoint(n.Text)
	if err != nil || old > cp.Size {
		fail(400, "bad checkpoint")
		return
	}
	ctx := r.Context()
	tx, err := a.db.Begin(ctx)
	if err != nil {
		fail(500, err.Error())
		return
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, "select pg_advisory_xact_lock(1)"); err != nil {
		fail(500, err.Error())
		return
	}
	var size uint64
	var root []byte
	if err := tx.QueryRow(ctx, "select size, root from witness").Scan(&size, &root); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		fail(500, err.Error())
		return
	}
	if old != size {
		w.Header().Set("Content-Type", "text/x.tlog.size")
		w.WriteHeader(409)
		fmt.Fprintf(w, "%d\n", size)
		return
	}
	if size > 0 {
		if size == cp.Size && string(root) != string(cp.Root) {
			fail(409, "two versions of the record")
			return
		}
		if err := proof.VerifyConsistency(rfc6962.DefaultHasher, size, cp.Size, pf, root, cp.Root); err != nil {
			log.Print("REFUSED to co-sign: ", err)
			fail(422, "an old entry changed")
			return
		}
	}
	signed, err := note.Sign(&note.Note{Text: n.Text}, a.cosign)
	if err != nil {
		fail(500, err.Error())
		return
	}
	if _, err := tx.Exec(ctx, "insert into witness values (1,$1,$2) on conflict (one) do update set size = excluded.size, root = excluded.root", cp.Size, cp.Root); err == nil {
		err = tx.Commit(ctx)
	}
	if err != nil {
		fail(500, err.Error())
		return
	}
	_, sigs, _ := strings.Cut(string(signed), "\n\n")
	fmt.Fprint(w, sigs)
}
