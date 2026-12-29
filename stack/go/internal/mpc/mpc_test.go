package mpc

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"math/big"
	"sync"
	"testing"
	"time"

	"unionvote/internal/group"

	"github.com/cloudflare/circl/blindsign/blindrsa"
	tss "github.com/cloudflare/circl/tss/rsa"
)

type hub struct {
	mu    sync.Mutex
	boxes map[string]chan []byte
}

func (h *hub) box(k string) chan []byte {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.boxes[k] == nil {
		h.boxes[k] = make(chan []byte, 1)
	}
	return h.boxes[k]
}

type local struct {
	h  *hub
	me int
}

func (l local) Me() int { return l.me }
func (l local) N() int  { return Players }
func (l local) Exchange(r string, out [][]byte) ([][]byte, error) {
	key := func(a, b int) string { return r + string(rune('0'+a)) + string(rune('0'+b)) }
	for j := range out {
		l.h.box(key(l.me, j)) <- out[j]
	}
	in := make([][]byte, Players)
	for j := range in {
		in[j] = <-l.h.box(key(j, l.me))
	}
	return in, nil
}
func together[T any](t *testing.T, f func(Net) (T, error)) []T {
	h, out := &hub{boxes: map[string]chan []byte{}}, make([]T, Players)
	var wg sync.WaitGroup
	for i := range out {
		wg.Go(func() {
			var err error
			if out[i], err = f(local{h, i}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if t.Failed() {
		t.FailNow()
	}
	return out
}

func TestTokenKeySignsBlindly(t *testing.T) {
	start := time.Now()
	ks := together(t, NewTokenKey)
	t.Logf("five auditors made a key in %v", time.Since(start))
	pub := ks[0].Pub
	c, err := blindrsa.NewClient(blindrsa.SHA384PSSDeterministic, pub)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("a token")
	blinded, st, err := c.Blind(rand.Reader, msg)
	if err != nil {
		t.Fatal(err)
	}
	var parts []tss.SignShare
	for _, i := range []int{4, 0, 2} {
		b, err := ks[i].Sign(blinded)
		if err != nil {
			t.Fatal(err)
		}
		var s tss.SignShare
		if err := s.UnmarshalBinary(b); err != nil {
			t.Fatal(err)
		}
		parts = append(parts, s)
	}
	bs, err := tss.CombineSignShares(pub, Players, Quorum, parts, blinded)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := c.Finalize(st, bs)
	if err != nil {
		t.Fatal(err)
	}
	h := sha512.Sum384(msg)
	if err := rsa.VerifyPSS(pub, 6, h[:], sig, &rsa.PSSOptions{SaltLength: 48}); err != nil {
		t.Fatal("the standard library rejects the token:", err)
	}
}

func TestCodeKey(t *testing.T) {
	ks := together(t, func(n Net) (*CodeKey, error) { return NewCodeKey(n, "codes") })
	want := big.NewInt(1)
	for _, c := range Commits(ks[0].Deals) {
		want = group.Mul(want, c[0])
	}
	ids := []int{1, 3, 5}
	got := big.NewInt(1)
	for a, w := range group.Lagrange(ids) {
		pub := group.Exp(group.G, ks[ids[a]-1].Share)
		if pub.Cmp(group.ShareKey(Commits(ks[0].Deals), ids[a])) != 0 {
			t.Fatal("public share does not match")
		}
		got = group.Mul(got, group.Exp(pub, w))
	}
	if got.Cmp(want) != 0 {
		t.Fatal("three shares don't give the key")
	}
}
