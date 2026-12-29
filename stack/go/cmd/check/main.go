// The second checker. It shares no code with the Java one: another language,
// another library for the numbers, another reading of the same rules. It needs
// only the public record.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"reflect"
	"slices"
	"sort"
	"strings"

	"unionvote/internal/group"
	"unionvote/internal/mpc"
	"unionvote/internal/wire"

	"crypto/rsa"
	"github.com/cloudflare/circl/blindsign/blindrsa"
	"github.com/transparency-dev/merkle/rfc6962"
)

type ballot struct {
	id string
	at int
	ct group.Ct
}
type testBallot struct {
	ct     group.Ct
	choice int
}
type question struct {
	id      string
	options int
	key     *rsa.PublicKey
	ballots []ballot
	next    string
	slots   []int // which sealed values each row still has
	rows    []group.Ct
	tests   []testBallot
	tags    [2][]*big.Int
	res     wire.QuestionResult
}

type checker struct {
	cfg     *wire.Config
	phase   string
	opened  int
	days    int
	leaves  [][]byte
	keys    []*big.Int
	deals   [][][]*big.Int // for each key, what every holder published
	shares  map[[2]int]*big.Int
	commits []string
	qs      map[string]*question
	result  bool
}

func ok(format string, a ...any) { fmt.Printf("ok   "+format+"\n", a...) }

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: check <record.json or address of the ballot box>")
		os.Exit(2)
	}
	c := newChecker()
	if err := c.run(os.Args[1]); err != nil {
		fmt.Println("FAIL", err)
		os.Exit(1)
	}
}

func (c *checker) run(from string) (err error) {
	defer func() { // a malformed record must fail, not crash
		if r := recover(); r != nil {
			err = fmt.Errorf("malformed record: %v", r)
		}
	}()
	var raw []byte
	if strings.HasPrefix(from, "http") {
		raw, err = wire.Do(context.Background(), "GET", from+"/record", nil)
	} else {
		raw, err = os.ReadFile(from)
	}
	if err != nil {
		return err
	}
	var rec wire.Record
	if err := json.Unmarshal(raw, &rec); err != nil {
		return err
	}
	if rec.From != 0 || len(rec.Entries) == 0 {
		return errors.New("this is not a whole record")
	}
	if err := c.signed(&rec); err != nil {
		return err
	}
	if err := c.replay(&rec); err != nil {
		return err
	}
	if !c.result {
		return errors.New("the vote is not counted yet")
	}
	out, _ := json.Marshal(map[string]any{"result": c.compute()})
	fmt.Println(string(out))
	return nil
}

// signed checks that three auditors co-signed exactly these entries.
func (c *checker) signed(rec *wire.Record) error {
	var first wire.Entry
	var cfg wire.Config
	if err := json.Unmarshal([]byte(rec.Entries[0]), &first); err != nil {
		return err
	}
	if err := json.Unmarshal([]byte(rec.Blobs[first.Blob]), &cfg); err != nil {
		return err
	}
	var ws []string
	for _, a := range cfg.Auditors {
		ws = append(ws, a.Witness)
	}
	cp, err := wire.OpenCheckpoint([]byte(rec.Checkpoint), cfg.Log, ws)
	if err != nil {
		return err
	}
	for _, line := range rec.Entries {
		c.leaves = append(c.leaves, rfc6962.DefaultHasher.HashLeaf([]byte(line)))
	}
	if cp.Size != uint64(len(c.leaves)) || string(cp.Root) != string(root(c.leaves)) {
		return errors.New("the record does not match its checkpoint")
	}
	ok("%d entries, co-signed by three auditors", cp.Size)
	return nil
}

// replay follows the rules from the first entry to the last.
func (c *checker) replay(rec *wire.Record) error {
	for i, line := range rec.Entries {
		var e wire.Entry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return err
		}
		body, have := rec.Blobs[e.Blob]
		if !have || wire.Sha([]byte(body)) != e.Blob {
			return fmt.Errorf("entry %d (%s): a body does not match its hash", i, e.Type)
		}
		if (i == 0) != (e.Type == "config") {
			return errors.New("the setup must be the first entry, and only that")
		}
		if err := c.entry(i, e, []byte(body)); err != nil {
			return fmt.Errorf("entry %d (%s): %w", i, e.Type, err)
		}
	}
	return nil
}

func root(l [][]byte) []byte {
	switch len(l) {
	case 0:
		return rfc6962.DefaultHasher.EmptyRoot()
	case 1:
		return l[0]
	}
	k := 1
	for 2*k < len(l) {
		k *= 2
	}
	return rfc6962.DefaultHasher.HashChildren(root(l[:k]), root(l[k:]))
}

func read[T any](b []byte) T {
	var v T
	if err := json.Unmarshal(b, &v); err != nil {
		panic(err)
	}
	return v
}

func (c *checker) entry(i int, e wire.Entry, b []byte) error {
	late, shut := errors.New("too late"), errors.New("the vote is not open")
	var q *question
	switch e.Type {
	case "draw", "ballot", "mix", "open-part":
		if q = c.qs[e.Q]; q == nil {
			return errors.New("unknown question")
		}
	}
	switch e.Type {
	case "config":
		cfg := read[wire.Config](b)
		c.cfg = &cfg
		if cfg.Seed != group.Seed || cfg.P == nil || cfg.P.Cmp(group.P) != 0 {
			return errors.New("wrong group")
		}
		if len(cfg.Auditors) != wire.Auditors || len(cfg.HolderKeys) != cfg.Holders || len(cfg.MixerKeys) != cfg.Mixers || 2*cfg.HolderQ <= cfg.Holders {
			return errors.New("wrong number of parties")
		}
	case "token-keys":
		if c.phase != "setup" || len(c.qs) > 0 {
			return late
		}
		return c.tokenKeys(b)
	case "holder-keys":
		if c.phase != "setup" || c.keys != nil {
			return late
		}
		h := read[wire.HolderKeys](b)
		keys, err := h.Public(c.cfg.Holders, c.cfg.HolderQ)
		if err != nil {
			return err
		}
		c.keys = group.Us(keys)
		for _, s := range h.Slots {
			c.deals = append(c.deals, mpc.Commits(s))
		}
		ok("the vote key came from all %d key-holders, and any %d can use it", c.cfg.Holders, c.cfg.HolderQ)
	case "cards":
		if c.phase != "setup" {
			return late
		}
		t := read[struct {
			Table string     `json:"table"`
			Sigs  []wire.Sig `json:"sigs"`
		}](b)
		return c.cfg.CheckQuorum(t.Sigs, "cards", t.Table)
	case "tests":
		if c.phase != "setup" || len(c.commits) > 0 {
			return late
		}
		c.commits = read[[]string](b)
		if len(c.commits) != c.cfg.Tests {
			return errors.New("wrong number of test cards")
		}
	case "open":
		if c.phase != "setup" || c.keys == nil || len(c.qs) == 0 || len(c.commits) != c.cfg.Tests {
			return errors.New("not ready to open")
		}
		c.phase, c.opened = "open", i
	case "day":
		if c.phase != "open" {
			return shut
		}
		c.days++
	case "draw":
		if c.phase != "open" {
			return shut
		}
		d := read[wire.Draw](b)
		if q.res.Draws++; q.res.Draws > c.cfg.Members {
			return errors.New("more tokens than people on the roll")
		}
		return c.cfg.CheckQuorum(d.Sigs, "draw", q.id+"\n"+d.Line)
	case "ballot":
		if c.phase != "open" {
			return shut
		}
		x := read[wire.Ballot](b)
		if !x.Ct.OK(wire.Slots) || !group.Member(x.Ct.Flat()...) {
			return errors.New("malformed ballot")
		}
		id := wire.BallotID(q.id, x.Ct)
		if slices.ContainsFunc(q.ballots, func(o ballot) bool { return o.id == id }) {
			return errors.New("the same ballot twice")
		}
		q.ballots = append(q.ballots, ballot{id, i, x.Ct})
		return c.cfg.CheckQuorum(x.Sigs, "ballot", q.id+"\n"+id)
	case "close":
		if c.phase != "open" || c.days != c.cfg.Days {
			return errors.New("the vote can't close yet")
		}
		c.phase = "closed"
		for _, q := range c.sorted() {
			ok("%s: %d ballots and %d token draws, each signed by three auditors", q.id, len(q.ballots), q.res.Draws)
		}
	case "reveal":
		if c.phase != "closed" {
			return errors.New("the vote is still open")
		}
		return c.reveal(b)
	case "mix":
		return c.mix(q, b)
	case "open-part":
		return c.open(q, b)
	case "result":
		if c.result {
			return errors.New("announced twice")
		}
		for _, q := range c.qs {
			if q.next != "done" {
				return errors.New(q.id + " is not counted yet")
			}
		}
		mine, _ := json.Marshal(c.compute())
		if !reflect.DeepEqual(read[any](mine), read[any](b)) {
			return fmt.Errorf("the announced result is not what the record gives: %s", mine)
		}
		c.result = true
		ok("the announced result is right")
	default:
		return errors.New("unknown entry")
	}
	return nil
}

func (c *checker) sorted() []*question {
	var out []*question
	for _, q := range c.qs {
		out = append(out, q)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].id < out[j].id })
	return out
}

func (c *checker) tokenKeys(b []byte) error {
	t := read[struct {
		Token map[string]struct {
			N    *group.N   `json:"n"`
			Sigs []wire.Sig `json:"sigs"`
		} `json:"token"`
		Codes struct {
			Deals []mpc.Deal `json:"deals"`
			Sigs  []wire.Sig `json:"sigs"`
		} `json:"codes"`
	}](b)
	for _, q := range c.cfg.Questions {
		k := t.Token[q.ID]
		if k.N == nil || k.N.BitLen() != 2048 {
			return errors.New("a token key has the wrong size")
		}
		if err := c.cfg.CheckQuorum(k.Sigs, "token-key", q.ID+"\n"+k.N.Text(16)); err != nil {
			return err
		}
		c.qs[q.ID] = &question{id: q.ID, options: len(q.Options), key: &rsa.PublicKey{N: &k.N.Int, E: 65537}, next: "reveal"}
	}
	if err := mpc.CheckDeals(t.Codes.Deals, wire.Auditors, wire.Quorum, "codes"); err != nil {
		return err
	}
	ok("the auditors vouch for the token keys and the code key")
	return c.cfg.CheckQuorum(t.Codes.Sigs, "codes", wire.DealsHash(t.Codes.Deals))
}

func (c *checker) reveal(b []byte) error {
	r := read[struct {
		Payload string     `json:"payload"`
		Sigs    []wire.Sig `json:"sigs"`
	}](b)
	if err := c.cfg.CheckQuorum(r.Sigs, "tests", r.Payload); err != nil {
		return err
	}
	seen, cards := map[string]bool{}, map[int]bool{}
	for _, t := range read[[]wire.TestVote]([]byte(r.Payload)) {
		if t.Index < 0 || t.Index >= len(c.commits) || cards[t.Index] || wire.TestCommit(t.Card, t.Nonce) != c.commits[t.Index] {
			return errors.New("a test card was not set aside before the vote")
		}
		cards[t.Index] = true
		for _, v := range t.Votes {
			q := c.qs[v.Q]
			if q == nil || q.next != "reveal" {
				return errors.New("a test vote for no question")
			}
			k := slices.IndexFunc(q.ballots, func(x ballot) bool { return x.id == v.Ballot })
			if k < 0 || seen[v.Ballot] {
				return errors.New("a test ballot is not on the record")
			}
			seen[v.Ballot] = true
			if v.Size <= c.opened || v.Size > q.ballots[k].at {
				return errors.New("a test choice was not fixed before its ballot")
			}
			if wire.TestChoice(root(c.leaves[:v.Size]), t.Index, q.id, q.options) != v.Choice {
				return errors.New("a test vote carried a choice the record did not pick")
			}
			q.tests = append(q.tests, testBallot{q.ballots[k].ct, v.Choice})
		}
	}
	if len(cards) != len(c.commits) {
		return fmt.Errorf("only %d of %d test cards were revealed", len(cards), len(c.commits))
	}
	for _, q := range c.sorted() {
		if q.next != "reveal" {
			return errors.New("revealed twice")
		}
		for _, x := range q.ballots {
			if !seen[x.id] {
				q.rows = append(q.rows, x.ct)
			}
		}
		q.res.Tests = len(q.tests)
		q.slots = []int{wire.Token, wire.Signature, wire.Choice, wire.Line}
		q.next = "mix/1/1"
		if len(q.tests) > 0 {
			q.next = "tests"
		}
		if err := q.enough(); err != nil {
			return err
		}
	}
	ok("the test votes came from cards set aside before the vote")
	return nil
}
func (q *question) enough() error {
	if len(q.rows) < 2 {
		return errors.New("too few votes to hide who cast them")
	}
	return nil
}

func (c *checker) mix(q *question, b []byte) error {
	m := read[struct {
		Step  string              `json:"step"`
		Rows  []group.Ct          `json:"rows"`
		Proof *group.ShuffleProof `json:"proof"`
		Sig   string              `json:"sig"`
	}](b)
	var round, mixer int
	if _, err := fmt.Sscanf(m.Step, "mix/%d/%d", &round, &mixer); err != nil || m.Step != q.next {
		return errors.New("not the next step")
	}
	for _, r := range m.Rows {
		if !r.OK(len(q.slots)) {
			return errors.New("malformed row")
		}
	}
	h := group.Hash("uv2/mix", q.id, m.Step, group.Rows(m.Rows))
	if !wire.VerifySig(c.cfg.MixerKeys[mixer-1], m.Sig, "mix", c.cfg.Election, fmt.Sprintf("%x", h)) {
		return fmt.Errorf("not signed by mixer %d", mixer)
	}
	var pk []*big.Int
	for _, s := range q.slots {
		pk = append(pk, c.keys[s])
	}
	if err := group.CheckShuffle(q.rows, m.Rows, pk, m.Proof); err != nil {
		return fmt.Errorf("the shuffle is false: %w", err)
	}
	q.rows = m.Rows
	if mixer < c.cfg.Mixers {
		q.next = fmt.Sprintf("mix/%d/%d", round, mixer+1)
		return nil
	}
	q.next = map[int]string{1: "tag", 2: "tokens", 3: "choices"}[round]
	ok("%s: shuffle %d by %d mixers is honest", q.id, round, c.cfg.Mixers)
	return nil
}

func (q *question) column(slot int) []*big.Int {
	k := slices.Index(q.slots, slot)
	out := make([]*big.Int, len(q.rows))
	for i, r := range q.rows {
		out[i] = &r.Phis[k].Int
	}
	return out
}
func (q *question) gammas() []*big.Int {
	out := make([]*big.Int, len(q.rows))
	for i, r := range q.rows {
		out[i] = &r.Gamma.Int
	}
	return out
}

type job struct {
	key   int
	bases []*big.Int
}

func (q *question) jobs() []job {
	switch q.next {
	case "tests":
		j := job{key: wire.Choice}
		for _, t := range q.tests {
			j.bases = append(j.bases, &t.ct.Gamma.Int)
		}
		return []job{j}
	case "tag":
		return []job{{wire.TagKey, append(q.gammas(), q.column(wire.Token)...)}}
	case "tag-open":
		return []job{{wire.Token, q.tags[0]}, {wire.Line, q.gammas()}}
	case "tokens":
		return []job{{wire.Token, q.gammas()}, {wire.Signature, q.gammas()}}
	case "choices":
		return []job{{wire.Choice, q.gammas()}}
	}
	return nil
}

func (c *checker) share(key, holder int) *big.Int {
	k := [2]int{key, holder}
	if c.shares[k] == nil {
		c.shares[k] = group.ShareKey(c.deals[key], holder)
	}
	return c.shares[k]
}

func (c *checker) open(q *question, b []byte) error {
	o := read[struct {
		Step  string `json:"step"`
		Parts []struct {
			Holder int `json:"holder"`
			Jobs   []struct {
				Out   []*group.N   `json:"out"`
				Proof *group.Proof `json:"proof"`
			} `json:"jobs"`
		} `json:"parts"`
	}](b)
	jobs := q.jobs()
	if o.Step != q.next || jobs == nil {
		return errors.New("not the next step")
	}
	var ids []int
	for _, p := range o.Parts {
		if p.Holder < 1 || p.Holder > c.cfg.Holders || slices.Contains(ids, p.Holder) || len(p.Jobs) != len(jobs) {
			return errors.New("malformed part")
		}
		ids = append(ids, p.Holder)
	}
	if len(ids) != c.cfg.HolderQ {
		return errors.New("wrong number of key-holders")
	}
	w := group.Lagrange(ids)
	joined := make([][]*big.Int, len(jobs))
	for k, j := range jobs {
		for _, p := range o.Parts {
			aux := []string{"uv2/open", c.cfg.Election, q.id, q.next, wire.SlotLabel(j.key), fmt.Sprint(p.Holder)}
			if len(p.Jobs[k].Out) != len(j.bases) || !group.Verify(append([]*big.Int{group.G}, j.bases...),
				append([]*big.Int{c.share(j.key, p.Holder)}, group.Us(p.Jobs[k].Out)...), p.Jobs[k].Proof, aux) {
				return fmt.Errorf("key-holder %d gave a false part", p.Holder)
			}
		}
		joined[k] = make([]*big.Int, len(j.bases))
		group.Par(len(j.bases), func(i int) {
			x := big.NewInt(1)
			for a, p := range o.Parts {
				x = group.Mul(x, group.Exp(&p.Jobs[k].Out[i].Int, w[a]))
			}
			joined[k][i] = x
		})
	}
	n := len(q.rows)
	switch q.next {
	case "tests":
		primes := group.ChoicePrimes(q.options)
		for i, t := range q.tests {
			if group.Div(&t.ct.Phis[wire.Choice].Int, joined[0][i]).Cmp(primes[t.choice]) != 0 {
				q.res.WrongTests++
			}
		}
		ok("%s: %d of %d test votes were altered", q.id, q.res.WrongTests, len(q.tests))
		q.next = "mix/1/1"
	case "tag":
		q.tags = [2][]*big.Int{joined[0][:n], joined[0][n:]}
		q.next = "tag-open"
	case "tag-open":
		return c.dropRepeats(q, joined)
	case "tokens":
		return c.checkTokens(q, joined)
	case "choices":
		q.res.Votes = make([]int, q.options)
		primes := group.ChoicePrimes(q.options)
		for i, x := range q.column(wire.Choice) {
			m := group.Div(x, joined[0][i])
			if k := slices.IndexFunc(primes, func(p *big.Int) bool { return p.Cmp(m) == 0 }); k >= 0 {
				q.res.Votes[k]++
			} else {
				q.res.Spoiled++
			}
		}
		q.next = "done"
		ok("%s: the choices add up to %v", q.id, q.res.Votes)
	}
	return nil
}

func (q *question) keep(rows []int, slots ...int) {
	var out []group.Ct
	for _, i := range rows {
		r := group.Ct{Gamma: q.rows[i].Gamma}
		for _, s := range slots {
			r.Phis = append(r.Phis, q.rows[i].Phis[slices.Index(q.slots, s)])
		}
		out = append(out, r)
	}
	q.rows, q.slots = out, slots
}

// dropRepeats groups ballots by tag. Equal tags hide the same token, and the
// ballot from the highest card line counts.
func (c *checker) dropRepeats(q *question, joined [][]*big.Int) error {
	lines := map[string]int{}
	for l := 1; l <= c.cfg.Lines; l++ {
		lines[group.Exp(group.G, big.NewInt(int64(l))).String()] = l
	}
	best, line := map[string]int{}, make([]int, len(q.rows))
	for i, x := range q.column(wire.Line) {
		if line[i] = lines[group.Div(x, joined[1][i]).String()]; line[i] == 0 {
			return errors.New("a ballot has no card line")
		}
		tag := group.Div(q.tags[1][i], joined[0][i]).String()
		old, had := best[tag]
		if had && line[old] == line[i] {
			return errors.New("one card line voted twice")
		}
		if !had || line[old] < line[i] {
			best[tag] = i
		}
	}
	var rows []int
	for _, i := range best {
		rows = append(rows, i)
	}
	sort.Ints(rows)
	q.res.Repeats = len(q.rows) - len(rows)
	q.keep(rows, wire.Token, wire.Signature, wire.Choice)
	q.next = "mix/2/1"
	ok("%s: %d earlier votes were replaced by a re-vote", q.id, q.res.Repeats)
	return q.enough()
}

func (c *checker) checkTokens(q *question, joined [][]*big.Int) error {
	v, err := blindrsa.NewVerifier(blindrsa.SHA384PSSDeterministic, q.key)
	if err != nil {
		return err
	}
	seen, good := map[string]bool{}, []int(nil)
	ts, ss := q.column(wire.Token), q.column(wire.Signature)
	for i := range q.rows {
		t := group.Div(ts[i], joined[0][i])
		s := group.DecodeSquare(group.Div(ss[i], joined[1][i]))
		if s.BitLen() > 2048 || seen[t.String()] || v.Verify(wire.TokenMessage(q.id, group.W(t)), s.FillBytes(make([]byte, 256))) != nil {
			continue
		}
		seen[t.String()] = true
		good = append(good, i)
	}
	q.res.Refused = len(q.rows) - len(good)
	if len(good) > q.res.Draws {
		return errors.New("more tokens voted than were drawn")
	}
	q.keep(good, wire.Choice)
	q.next = "mix/3/1"
	ok("%s: %d votes carry a signed token, %d don't", q.id, len(good), q.res.Refused)
	return q.enough()
}

func (c *checker) compute() map[string]wire.QuestionResult {
	out := map[string]wire.QuestionResult{}
	for id, q := range c.qs {
		r, top, counted := q.res, slices.Clone(q.res.Votes), 0
		sort.Sort(sort.Reverse(sort.IntSlice(top)))
		for _, v := range top {
			counted += v
		}
		if r.Margin = top[0]; len(top) > 1 {
			r.Margin -= top[1]
		}
		// The share of altered test votes, applied to all votes. Each one altered
		// takes a vote from one side and gives it to another, so it counts double.
		r.PaperRerun = r.WrongTests > 0 && 2*counted*r.WrongTests >= r.Margin*r.Tests
		out[id] = r
	}
	return out
}

func newChecker() *checker {
	return &checker{phase: "setup", qs: map[string]*question{}, shares: map[[2]int]*big.Int{}}
}
