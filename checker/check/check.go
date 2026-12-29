package check

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strconv"
	"strings"

	fnote "github.com/transparency-dev/formats/note"
	"github.com/transparency-dev/merkle/compact"
	"github.com/transparency-dev/merkle/rfc6962"
	"golang.org/x/mod/sumdb/note"
)

const (
	tokenCols = 10 // the token, and its signature in nine pieces
	cols      = tokenCols + 1
	orderBits = 16
)

// Check is one line of the report. OK is nil when it was not reached.
type Check struct {
	ID     string `json:"id"`
	OK     *bool  `json:"ok"`
	Detail string `json:"detail"`
}

var ids = []string{"record", "keys", "draws", "ballots", "tests", "shuffles", "repeats", "tokens", "count", "rule"}

type policy struct {
	Origin    string   `json:"origin"`
	Log       string   `json:"log"`
	Witnesses []string `json:"witnesses"`
	Quorum    int      `json:"quorum"`
}
type record struct {
	Policy     policy   `json:"policy"`
	Checkpoint string   `json:"checkpoint"`
	Entries    []string `json:"entries"`
}
type approval struct {
	A int    `json:"a"`
	S string `json:"s"`
}
type setup struct {
	Eid      string   `json:"eid"`
	Choices  []string `json:"choices"`
	Days     int      `json:"days"`
	Holders  []string `json:"holders"`
	Mixers   []string `json:"mixers"`
	Auditors []struct{ Name, Key string }
	Need     int `json:"need"`
	MaxTests int `json:"max_tests"`
	Roll     []string
	Cards    []struct{ ID, C string }
	Lines    int
	RsaN     string    `json:"rsa_n"`
	CodeKey  keyRecord `json:"code_key"`
	VoteKey  keyRecord `json:"vote_key"`
	TagKey   keyRecord `json:"tag_key"`
}
type cardLine struct {
	Key   string
	Codes []string
}
type dropped struct {
	I, Later int
	Bits, P  string
	Dec      []partial
}

var errEarly = errors.New("early")

type run struct {
	now    string
	passed map[string]string
}

func (r *run) pass(id, f string, a ...any) { r.passed[id] = fmt.Sprintf(f, a...) }

// Verify checks a whole public record.
func Verify(data []byte) (out []Check) {
	r := &run{now: ids[0], passed: map[string]string{}}
	err := func() (err error) {
		defer func() {
			if x := recover(); x != nil {
				err = fmt.Errorf("the record is malformed: %v", x)
			}
		}()
		return r.verify(data)
	}()
	yes, no := true, false
	for _, id := range ids {
		d, ok := r.passed[id]
		switch {
		case ok:
			out = append(out, Check{id, &yes, d})
		case err != nil && err != errEarly && id == r.now:
			out = append(out, Check{id, &no, err.Error()})
		case err != nil && err != errEarly:
			out = append(out, Check{id, nil, "Not reached."})
		default:
			out = append(out, Check{id, nil, "Not yet: the count has not happened."})
		}
	}
	return out
}

type entry struct {
	kind string
	raw  []byte
}

func (e entry) into(v any) error {
	if json.Unmarshal(e.raw, v) != nil {
		return fmt.Errorf("a %s entry can't be read", e.kind)
	}
	return nil
}

func (r *run) verify(data []byte) error {
	var rec record
	if err := json.Unmarshal(data, &rec); err != nil {
		return errors.New("this is not a public record")
	}

	// record. Signatures and tree come from Go's own note package and the
	// Tessera team's libraries.
	size, root, by, err := openCheckpoint(rec.Checkpoint, rec.Policy)
	if err != nil {
		return err
	}
	if size != len(rec.Entries) {
		return fmt.Errorf("the checkpoint covers %d entries, the file has %d", size, len(rec.Entries))
	}
	tree := (&compact.RangeFactory{Hash: rfc6962.DefaultHasher.HashChildren}).NewEmptyRange(0)
	var roots [][]byte
	for _, e := range rec.Entries {
		if err := tree.Append(rfc6962.DefaultHasher.HashLeaf([]byte(e)), nil); err != nil {
			return err
		}
		h, err := tree.GetRootHash(nil)
		if err != nil {
			return err
		}
		roots = append(roots, h)
	}
	if size == 0 || !bytes.Equal(roots[size-1], root) {
		return errors.New("an entry was changed after it was signed")
	}
	if by < rec.Policy.Quorum {
		return fmt.Errorf("%d witnesses signed, %d needed", by, rec.Policy.Quorum)
	}
	r.pass("record", "%d entries match a checkpoint signed by %d of %d witnesses.", size, by, len(rec.Policy.Witnesses))

	r.now = "keys"
	var es []entry
	for i, e := range rec.Entries {
		var k struct{ T string }
		if json.Unmarshal([]byte(e), &k) != nil || k.T == "" {
			return fmt.Errorf("entry %d can't be read", i)
		}
		es = append(es, entry{k.T, []byte(e)})
	}
	at := 0
	peek := func() string {
		if at < len(es) {
			return es[at].kind
		}
		return ""
	}
	// next reads the entry that must come now.
	next := func(kind string, v any) error {
		if at >= len(es) {
			return errEarly
		}
		if es[at].kind != kind {
			return fmt.Errorf("entry %d is %q, expected %q", at, es[at].kind, kind)
		}
		at++
		return es[at-1].into(v)
	}

	var s setup
	if err := next("setup", &s); err != nil {
		return err
	}
	vote, err := s.VoteKey.check("vote", s.Eid)
	if err != nil {
		return err
	}
	tag, err := s.TagKey.check("tag", s.Eid)
	if err != nil {
		return err
	}
	code, err := s.CodeKey.check("code", s.Eid)
	if err != nil {
		return err
	}
	if len(vote.shares) != len(s.Holders) || len(tag.shares) != len(s.Holders) || tag.t != vote.t ||
		len(code.shares) != len(s.Auditors) || code.t != s.Need || 2*s.Need <= len(s.Auditors) || len(s.Choices) < 2 {
		return errors.New("the setup is not sound")
	}
	nb, err := unb64(s.RsaN)
	if err != nil {
		return err
	}
	tokenKey := &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: 65537}
	if tokenKey.N.BitLen() != 2048 {
		return errors.New("the token key has the wrong size")
	}
	eid := []byte(s.Eid)
	var choices []point
	for m := range s.Choices {
		choices = append(choices, hashPoint("ddv1/vote", eid, u32(m)))
	}
	var drill struct{ Shares []partial }
	if err := next("drill", &drill); err != nil {
		return err
	}
	dummy := mulG(hashScalar("ddv1/drill", eid))
	drilled := map[int]bool{}
	for _, p := range drill.Shares {
		if p.I < 1 || p.I > len(s.Holders) {
			return errors.New("unknown key-holder in the drill")
		}
		if _, err := checkShare(s.Eid+"/drill", vote.shares[p.I-1], []point{dummy}, p); err != nil {
			return err
		}
		drilled[p.I] = true
	}
	if len(drilled) != len(s.Holders) {
		return errors.New("a key-holder skipped the drill")
	}
	var open struct{ Day int }
	if err := next("open", &open); err != nil || open.Day != 1 {
		return errors.New("voting was not opened")
	}
	r.pass("keys", "%d key-holders made the key together, and all of them opened a dummy vote.", len(s.Holders))

	r.now = "draws"
	type test struct {
		by      int
		card, c string
		opened  bool
	}
	type ballot struct {
		row  row
		test bool
	}
	tests, ballots, order := map[int]*test{}, map[int]*ballot{}, []int{}
	drew, hashes := map[string]bool{}, map[string]bool{}
	var badBallot error
	day := 1
voting:
	for ; at < len(es); at++ {
		var e struct {
			Day          int
			Who, Card, C string
			Ct, P        string
			By           int
			Ok           []approval
		}
		switch es[at].kind {
		case "draw", "testdraw", "ballot", "report", "outage":
			if err := es[at].into(&e); err != nil {
				return err
			}
		default:
			break voting
		}
		if e.Day < day || e.Day > s.Days {
			return errors.New("the days are out of order")
		}
		day = e.Day
		switch es[at].kind {
		case "draw":
			if !slices.Contains(s.Roll, e.Who) {
				return fmt.Errorf("entry %d: this person is not on the roll", at)
			}
			if drew[e.Who] {
				return fmt.Errorf("entry %d: this person drew twice", at)
			}
			drew[e.Who] = true
			if err := s.approved(hash512("ddv1/ok-draw", eid, []byte(e.Who)), e.Ok); err != nil {
				return err
			}
		case "testdraw":
			if err := s.approved(hash512("ddv1/ok-test", eid, u32(e.By), []byte(e.Card), []byte(e.C)), e.Ok); err != nil {
				return err
			}
			tests[at] = &test{by: e.By, card: e.Card, c: e.C}
		case "ballot":
			rw, h, err := checkBallot(s.Eid, vote.pk, choices, e.Ct, e.P)
			if err == nil {
				err = s.approved(hash512("ddv1/ok-ballot", eid, h), e.Ok)
			}
			if err == nil && hashes[string(h)] {
				err = errors.New("the same ballot is listed twice")
			}
			if err != nil && badBallot == nil {
				badBallot = fmt.Errorf("entry %d: %w", at, err)
			}
			hashes[string(h)] = true
			ballots[at] = &ballot{row: rw}
			order = append(order, at)
		}
	}
	if len(tests) > s.MaxTests {
		return errors.New("too many test votes")
	}
	r.pass("draws", "%d members drew one token each, out of %d on the roll. Auditors drew %d for test votes.", len(drew), len(s.Roll), len(tests))
	r.now = "ballots"
	if badBallot != nil {
		return badBallot
	}
	r.pass("ballots", "%d sealed ballots are well formed and were accepted by enough auditors.", len(ballots))

	r.now = "tests"
	var cl struct{ Ballots int }
	if err := next("close", &cl); err != nil {
		return err
	}
	if cl.Ballots != len(ballots) {
		return errors.New("the closing entry has the wrong number of ballots")
	}
	failed, opened := 0, 0
	for peek() == "testopen" {
		var o struct {
			Draw, Ballot, Want, Got int
			Token, Nonce, Salt      string
			Card                    []cardLine
			Dec                     []partial
		}
		if err := next("testopen", &o); err != nil {
			return err
		}
		t, b := tests[o.Draw], ballots[o.Ballot]
		if t == nil || b == nil || t.opened || b.test || o.Ballot < o.Draw {
			return errors.New("an opened test has no draw or no ballot of its own")
		}
		t.opened, b.test = true, true
		tok, e1 := unb64(o.Token)
		nonce, e2 := unb64(o.Nonce)
		salt, e3 := unb64(o.Salt)
		if err := errors.Join(e1, e2, e3); err != nil {
			return err
		}
		if b64(hash512("ddv1/test-token", eid, tok, nonce)[:32]) != t.c {
			return errors.New("a test token does not match its sealed line")
		}
		parts := [][]byte{eid, salt, []byte(t.card)}
		for _, l := range o.Card {
			parts = append(parts, []byte(l.Key))
			for _, c := range l.Codes {
				parts = append(parts, []byte(c))
			}
		}
		seal := b64(hash512("ddv1/card", parts...)[:32])
		if !slices.ContainsFunc(s.Cards, func(c struct{ ID, C string }) bool { return c.ID == t.card && c.C == seal }) {
			return errors.New("a test card does not match its sealed line")
		}
		m, err := vote.decrypt(fmt.Sprintf("%s/test/%d", s.Eid, o.Ballot), []ct{b.row[0], b.row[tokenCols]}, o.Dec)
		if err != nil {
			return err
		}
		if !bytes.Equal(m[0].Bytes(), tok) {
			return errors.New("that ballot is not the test vote it is said to be")
		}
		if o.Got < 0 || o.Got >= len(choices) || !same(m[1], choices[o.Got]) {
			return errors.New("a test vote was opened wrongly")
		}
		h := hash512("ddv1/lottery", eid, roots[o.Draw])
		if int(binary.BigEndian.Uint64(h)%uint64(len(choices))) != o.Want {
			return errors.New("a test vote was not cast as drawn")
		}
		opened++
		if o.Want != o.Got {
			failed++
		}
	}
	if at >= len(es) {
		return errEarly
	}
	if opened != len(tests) {
		return errors.New("a test vote was never opened")
	}
	if failed == 0 {
		r.pass("tests", "All %d test votes were stored exactly as cast.", opened)
	} else {
		r.pass("tests", "%d of %d test votes were stored as a different choice. That is proof of tampering.", failed, opened)
	}

	var table []row
	for _, i := range order {
		if !ballots[i].test {
			place := ct{zero(), mulG(num(uint64(len(table) + 1)))}
			table = append(table, append(slices.Clone(ballots[i].row), place))
		}
	}
	voted := len(table)
	mixes := func(stage int) error {
		r.now = "shuffles"
		width := 1
		if len(table) > 0 {
			width = len(table[0])
		}
		for m := range s.Mixers {
			var x struct {
				Stage, By int
				Out       string
				P         shuffleProof
			}
			if err := next("mix", &x); err != nil {
				return err
			}
			if x.Stage != stage || x.By != m {
				return errors.New("the shuffles are out of order")
			}
			after, err := rows(x.Out, width)
			if err != nil {
				return err
			}
			if err := checkShuffle(fmt.Sprintf("%s/mix/%d/%d", s.Eid, stage, m), s.Eid, vote.pk, table, after, x.P); err != nil {
				return fmt.Errorf("shuffle %d by %s: %w", stage, s.Mixers[m], err)
			}
			table = after
		}
		return nil
	}

	if err := mixes(1); err != nil {
		return err
	}
	r.now = "repeats"
	var tg struct {
		Raise, Dec []partial
		Tags       string
	}
	if err := next("tags", &tg); err != nil {
		return err
	}
	var ab []point
	for _, rw := range table {
		ab = append(ab, rw[0].a, rw[0].b)
	}
	up, err := tag.combine(s.Eid+"/tag", ab, tg.Raise)
	if err != nil {
		return err
	}
	var raised []ct
	for i := 0; i < len(up); i += 2 {
		raised = append(raised, ct{up[i], up[i+1]})
	}
	tags, err := vote.decrypt(s.Eid+"/tags", raised, tg.Dec)
	if err != nil {
		return err
	}
	if b64(pointBytes(tags...)) != tg.Tags {
		return errors.New("the token tags are wrong")
	}
	var rp struct {
		Keep []int
		Drop []dropped
	}
	if err := next("repeats", &rp); err != nil {
		return err
	}
	fate := make([]int, len(table)) // 1 kept, 2 dropped
	tagSeen := map[string]bool{}
	for _, i := range rp.Keep {
		if i < 0 || i >= len(table) || fate[i] != 0 {
			return errors.New("a ballot is neither kept nor dropped")
		}
		fate[i] = 1
		k := string(tags[i].Bytes())
		if tagSeen[k] {
			return errors.New("two votes with the same token were kept")
		}
		tagSeen[k] = true
	}
	for _, d := range rp.Drop {
		if d.I < 0 || d.I >= len(table) || fate[d.I] != 0 {
			return errors.New("a ballot is neither kept nor dropped")
		}
		fate[d.I] = 2
		if d.Later < 0 || d.Later >= len(table) || fate[d.Later] != 1 || !same(tags[d.I], tags[d.Later]) {
			return errors.New("a vote was dropped without a newer one")
		}
		if err := checkNewer(s.Eid, vote, table[d.Later][cols], table[d.I][cols], d); err != nil {
			return err
		}
	}
	if slices.Contains(fate, 0) {
		return errors.New("a ballot is neither kept nor dropped")
	}
	var kept []row
	for _, i := range rp.Keep {
		kept = append(kept, table[i][:cols])
	}
	table = kept

	if err := mixes(2); err != nil {
		return err
	}
	r.now = "tokens"
	var tk struct {
		Dec          []partial
		Points, Sigs string
		Valid        []bool
	}
	if err := next("tokens", &tk); err != nil {
		return err
	}
	var cts []ct
	for _, rw := range table {
		cts = append(cts, rw[:tokenCols]...)
	}
	plain, err := vote.decrypt(s.Eid+"/tokens", cts, tk.Dec)
	if err != nil {
		return err
	}
	if len(tk.Valid) != len(table) {
		return errors.New("the opened tokens are wrong")
	}
	var ps, sigs []byte
	var votes []row
	used := map[string]bool{}
	for i, rw := range table {
		p := plain[i*tokenCols : (i+1)*tokenCols]
		tok := p[0].Bytes()
		var sig []byte
		for _, x := range p[1:] {
			sig = append(sig, x.Bytes()[1:30]...)
		}
		sig = sig[:256]
		// RFC 9474 signatures are ordinary RSA-PSS, so the standard library
		// can judge them.
		h := sha512.Sum384(slices.Concat([]byte("ddv1 token\n"), eid, []byte("\n"), tok))
		ok := rsa.VerifyPSS(tokenKey, crypto.SHA384, h[:], sig, &rsa.PSSOptions{SaltLength: 48}) == nil
		if used[string(tok)] {
			return errors.New("a token was used twice")
		}
		used[string(tok)] = true
		if ok != tk.Valid[i] {
			return errors.New("the opened tokens are wrong")
		}
		if ok {
			votes = append(votes, row{rw[tokenCols]})
		}
		ps, sigs = append(ps, tok...), append(sigs, sig...)
	}
	if b64(ps) != tk.Points || b64(sigs) != tk.Sigs {
		return errors.New("the opened tokens are wrong")
	}
	if len(votes) > len(drew) {
		return fmt.Errorf("%d tokens were used but only %d were drawn", len(votes), len(drew))
	}
	good := len(votes)
	table = votes

	if err := mixes(3); err != nil {
		return err
	}
	r.pass("shuffles", "All %d shuffles kept every row and changed none.", 3*len(s.Mixers))
	r.pass("repeats", "%d older votes were replaced by a newer one with the same token. %d of %d remain.", len(rp.Drop), len(rp.Keep), voted)
	r.pass("tokens", "%d votes carry a genuine token, each used once. %d members had drawn one.", good, len(drew))

	r.now = "count"
	var vs struct {
		Dec   []partial
		Picks []int
	}
	if err := next("votes", &vs); err != nil {
		return err
	}
	cts = nil
	for _, rw := range table {
		cts = append(cts, rw[0])
	}
	plain, err = vote.decrypt(s.Eid+"/votes", cts, vs.Dec)
	if err != nil {
		return err
	}
	if len(vs.Picks) != len(plain) {
		return errors.New("the number of opened votes is wrong")
	}
	counts := make([]int, len(choices))
	for i, m := range plain {
		c := slices.IndexFunc(choices, func(x point) bool { return same(x, m) })
		if c < 0 || vs.Picks[i] != c {
			return errors.New("a vote was opened as the wrong choice")
		}
		counts[c]++
	}
	var res struct {
		Counts                           []int
		Tests, Failed, Margin, Projected int
		Verdict                          string
	}
	if err := next("result", &res); err != nil {
		return err
	}
	if !slices.Equal(res.Counts, counts) {
		return fmt.Errorf("the announced count %v is not the real one %v", res.Counts, counts)
	}
	var words []string
	for m, c := range s.Choices {
		words = append(words, c+" "+strconv.Itoa(counts[m]))
	}
	r.pass("count", "Counted again from the opened votes: %s.", strings.Join(words, ", "))

	r.now = "rule"
	top := slices.Clone(counts)
	slices.SortFunc(top, func(a, b int) int { return b - a })
	margin, projected := top[0]-top[1], 0
	if opened > 0 {
		projected = (failed*good + opened - 1) / opened
	}
	verdict := "stands"
	if failed > 0 && 2*projected >= margin {
		verdict = "rerun"
	} else if margin == 0 {
		verdict = "tie"
	}
	if res.Tests != opened || res.Failed != failed || res.Margin != margin || res.Projected != projected || res.Verdict != verdict {
		return errors.New("the redo rule was applied wrongly")
	}
	if at != len(es) {
		return errors.New("there are entries after the result")
	}
	switch verdict {
	case "rerun":
		r.pass("rule", "Test votes point to about %d altered ballots and the margin is %d. The vote is rerun on paper.", projected, margin)
	case "tie":
		r.pass("rule", "The vote is tied.")
	default:
		r.pass("rule", "The margin is %d and no test vote failed badly enough to doubt it. The result stands.", margin)
	}
	return nil
}

func openCheckpoint(text string, p policy) (size int, root []byte, by int, err error) {
	lv, err := note.NewVerifier(p.Log)
	if err != nil {
		return 0, nil, 0, errors.New("bad log key")
	}
	all := []note.Verifier{lv}
	for _, w := range p.Witnesses {
		v, err := fnote.NewVerifierForCosignatureV1(w)
		if err != nil {
			return 0, nil, 0, errors.New("bad witness key")
		}
		all = append(all, v)
	}
	n, err := note.Open([]byte(text), note.VerifierList(all...))
	if err != nil {
		return 0, nil, 0, errors.New("the checkpoint's signatures are false")
	}
	logSigned := false
	for _, s := range n.Sigs {
		if s.Name == lv.Name() && s.Hash == lv.KeyHash() {
			logSigned = true
		} else {
			by++
		}
	}
	if !logSigned {
		return 0, nil, 0, errors.New("the log did not sign this checkpoint")
	}
	l := strings.Split(n.Text, "\n")
	if len(l) < 4 || l[0] != p.Origin {
		return 0, nil, 0, errors.New("this is a different log")
	}
	size, e1 := strconv.Atoi(l[1])
	root, e2 := base64.StdEncoding.DecodeString(l[2])
	if e1 != nil || e2 != nil || len(root) != sha256.Size {
		return 0, nil, 0, errors.New("the checkpoint can't be read")
	}
	return size, root, by, nil
}

func (s *setup) approved(msg []byte, ok []approval) error {
	seen := map[int]bool{}
	for _, o := range ok {
		if o.A < 0 || o.A >= len(s.Auditors) {
			return errors.New("unknown auditor")
		}
		k, e1 := unb64(s.Auditors[o.A].Key)
		sig, e2 := unb64(o.S)
		if e1 != nil || e2 != nil || len(k) != ed25519.PublicKeySize || !ed25519.Verify(k, msg, sig) {
			return fmt.Errorf("signature of %s is false", s.Auditors[o.A].Name)
		}
		seen[o.A] = true
	}
	if len(seen) < s.Need {
		return fmt.Errorf("%d auditors agreed, %d needed", len(seen), s.Need)
	}
	return nil
}

func checkBallot(eid string, pk point, choices []point, ctText, proof string) (row, []byte, error) {
	rs, err := rows(ctText, cols)
	if err != nil {
		return nil, nil, err
	}
	p, err := scalars(proof)
	if err != nil {
		return nil, nil, err
	}
	if len(rs) != 1 || len(p) != 2+tokenCols+2*len(choices) {
		return nil, nil, errors.New("ballot has the wrong shape")
	}
	b := rs[0]
	raw := rowBytes(b)
	h := hash512("ddv1/ballot-hash", raw, scalarBytes(p...))
	c, st, ss, choice := p[0], p[1], p[2:2+tokenCols], p[2+tokenCols:]
	t := []point{add(mulG(st), lin2(pk, ss[0], b[0].b, c))}
	for i, s := range ss {
		t = append(t, lin(s, b[i].a, c))
	}
	want := hashScalar("ddv1/ballot", []byte(eid), pointBytes(pk), raw, pointBytes(t...), scalarBytes(choice...))
	if want.Equal(c) != 1 {
		return b, h, errors.New("the sender does not hold the token's secret")
	}
	id := sha256.Sum256(raw)
	return b, h, checkChoice(fmt.Sprintf("%s/ballot/%x", eid, id), pk, b[tokenCols], choices, choice)
}

// checkNewer confirms that one sealed place in line is after another: their
// difference, less one, is a sum of sealed bits and so can't be negative.
func checkNewer(eid string, vote *keys, newer, older ct, d dropped) error {
	ctx := fmt.Sprintf("%s/order/%d", eid, d.I)
	bits, err := rows(d.Bits, orderBits)
	if err != nil {
		return err
	}
	p, err := scalars(d.P)
	if err != nil {
		return err
	}
	if len(bits) != 1 || len(p) != 4*orderBits {
		return errors.New("an order proof has the wrong shape")
	}
	one := mulG(num(1))
	left := ct{sub(newer.a, older.a), sub(sub(newer.b, older.b), one)}
	for l, b := range bits[0] {
		if err := checkChoice(fmt.Sprintf("%s/bit%d", ctx, l), vote.pk, b, []point{zero(), one}, p[4*l:4*l+4]); err != nil {
			return err
		}
		w := num(1 << l)
		left = ct{sub(left.a, mul(b.a, w)), sub(left.b, mul(b.b, w))}
	}
	m, err := vote.decrypt(ctx, []ct{left}, d.Dec)
	if err != nil {
		return err
	}
	if !same(m[0], zero()) {
		return errors.New("the kept vote is not the newest")
	}
	return nil
}
