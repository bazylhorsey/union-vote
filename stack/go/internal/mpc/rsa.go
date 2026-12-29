// Package mpc lets the rival auditors make their keys together, so that no
// single party ever holds a whole one.
package mpc

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/gob"
	"errors"
	"fmt"
	"math/big"

	"unionvote/internal/group"

	tss "github.com/cloudflare/circl/tss/rsa"
)

// Net carries one party's private messages. Exchange sends out[j] to party j
// and returns what every party sent back in the same round. Parties are
// numbered from 0; out[Me()] comes straight back.
type Net interface {
	Me() int
	N() int
	Exchange(round string, out [][]byte) ([][]byte, error)
}

// RSA key generation without a dealer, after Boneh and Franklin (1997), for
// five parties of whom any three can sign.
//
// Each prime is a sum of five secret numbers. The parties multiply and test
// those sums without showing them. It protects against parties that follow the
// steps but pool what they see, up to two of them. A party that sends false
// numbers can spoil the key, which the final test notices, but the protocol
// can't say who did it.
const (
	Players = 5
	Quorum  = 3
	E       = 65537
	small   = 60 // 4*3*5: the primes too small for five-party sharing
)

var (
	one = big.NewInt(1)
	// Products are shared in a prime field wider than any modulus: 2^2203 - 1.
	field = new(big.Int).Sub(new(big.Int).Lsh(one, 2203), one)
	sieve = sieveProduct() // the primes from 7 up, about 1024 bits
)

func primes(limit int) []int {
	comp, out := make([]bool, limit), []int{}
	for i := 2; i < limit; i++ {
		if !comp[i] {
			out = append(out, i)
			for j := i * i; j < limit; j += i {
				comp[j] = true
			}
		}
	}
	return out
}
func sieveProduct() *big.Int {
	m := big.NewInt(1)
	for _, p := range primes(2000)[3:] {
		if m.BitLen() > 1024 {
			break
		}
		m.Mul(m, big.NewInt(int64(p)))
	}
	return m
}
func trialProduct() *big.Int {
	m := big.NewInt(1)
	for _, p := range primes(1 << 17)[3:] {
		m.Mul(m, big.NewInt(int64(p)))
	}
	return m
}
func random(max *big.Int) *big.Int {
	x, err := rand.Int(rand.Reader, max)
	if err != nil {
		panic(err)
	}
	return x
}

func enc(v any) []byte {
	var b bytes.Buffer
	if err := gob.NewEncoder(&b).Encode(v); err != nil {
		panic(err)
	}
	return b.Bytes()
}
func dec[T any](b []byte) (v T, err error) {
	err = gob.NewDecoder(bytes.NewReader(b)).Decode(&v)
	return
}

// swap sends a list of numbers to each party and returns the list from each.
func swap(net Net, round string, out [][]*big.Int, want int) ([][]*big.Int, error) {
	raw := make([][]byte, net.N())
	for j := range raw {
		raw[j] = enc(out[j])
	}
	in, err := net.Exchange(round, raw)
	if err != nil {
		return nil, err
	}
	got := make([][]*big.Int, net.N())
	for j := range in {
		if got[j], err = dec[[]*big.Int](in[j]); err != nil {
			return nil, fmt.Errorf("%s: party %d: %w", round, j+1, err)
		}
		if len(got[j]) != want {
			return nil, fmt.Errorf("%s: party %d sent %d numbers, not %d", round, j+1, len(got[j]), want)
		}
	}
	return got, nil
}

// all sends the same list to everyone.
func all(net Net, round string, v []*big.Int) ([][]*big.Int, error) {
	out := make([][]*big.Int, net.N())
	for j := range out {
		out[j] = v
	}
	return swap(net, round, out, len(v))
}

// share evaluates a random polynomial of the given degree with value s at 0.
func share(s *big.Int, degree int, mod *big.Int) []*big.Int {
	c := make([]*big.Int, degree)
	for k := range c {
		c[k] = random(mod)
	}
	out := make([]*big.Int, Players)
	for j := range out {
		x, v := big.NewInt(int64(j+1)), new(big.Int)
		for k := degree - 1; k >= 0; k-- {
			v.Mul(v.Add(v, c[k]), x)
			v.Mod(v, mod)
		}
		out[j] = v.Mod(v.Add(v, s), mod)
	}
	return out
}

// Weights for the value at zero from points 1..5: 5, -10, 10, -5, 1.
var at0 = []int64{5, -10, 10, -5, 1}

// product multiplies two shared sums: every party puts in a[i] and b[i], and
// all learn (sum of a[i]) * (sum of b[i]) and nothing else.
func product(net Net, round string, a, b []*big.Int, mod *big.Int) ([]*big.Int, error) {
	n := len(a)
	out := make([][]*big.Int, Players)
	for j := range out {
		out[j] = make([]*big.Int, 3*n)
	}
	group.Par(n, func(i int) {
		sa, sb, zero := share(a[i], 2, mod), share(b[i], 2, mod), share(new(big.Int), 4, mod)
		for j := range out {
			out[j][3*i], out[j][3*i+1], out[j][3*i+2] = sa[j], sb[j], zero[j]
		}
	})
	in, err := swap(net, round+"/share", out, 3*n)
	if err != nil {
		return nil, err
	}
	mine := make([]*big.Int, n)
	for i := range mine {
		var sum [3]big.Int
		for j := range in {
			for k := range sum {
				sum[k].Add(&sum[k], in[j][3*i+k])
			}
		}
		v := new(big.Int).Mul(&sum[0], &sum[1])
		mine[i] = v.Mod(v.Add(v, &sum[2]), mod)
	}
	got, err := all(net, round+"/open", mine)
	if err != nil {
		return nil, err
	}
	res := make([]*big.Int, n)
	for i := range res {
		v := new(big.Int)
		for j := range got {
			v.Add(v, new(big.Int).Mul(got[j][i], big.NewInt(at0[j])))
		}
		res[i] = v.Mod(v, mod)
	}
	return res, nil
}

// part picks this party's secret piece of one candidate prime. The pieces add
// up to a number near the top of the 1024-bit range that is 11 modulo 60, so
// it is 3 modulo 4 and not a multiple of 2, 3 or 5.
func part(me int) *big.Int {
	x := random(new(big.Int).Div(new(big.Int).Lsh(one, 1019), big.NewInt(small)))
	x.Mul(x, big.NewInt(small))
	if me == 0 {
		top := new(big.Int).Lsh(big.NewInt(3), 1022)
		top.Sub(top, new(big.Int).Mod(top, big.NewInt(small)))
		x.Add(x, top.Add(top, big.NewInt(11)))
	}
	return x
}

// TokenKey is one auditor's share of the key that signs voting tokens.
type TokenKey struct {
	Pub   *rsa.PublicKey
	Share tss.KeyShare
}

const batch = 6000

// NewTokenKey runs with the other auditors until they hold a key together.
func NewTokenKey(net Net) (*TokenKey, error) {
	if net.N() != Players {
		return nil, errors.New("this protocol is for five parties")
	}
	trial := trialProduct()
	var pool []*big.Int
	for try := 0; try < 60; try++ {
		round := fmt.Sprintf("try%d", try)
		// 1. Sieve. Multiply each candidate by a random number and look only at
		// the product. A shared factor with a small prime shows, nothing else does.
		cand, mask := make([]*big.Int, batch), make([]*big.Int, batch)
		for i := range cand {
			cand[i], mask[i] = part(net.Me()), random(sieve)
		}
		seen, err := product(net, round+"/sieve", cand, mask, sieve)
		if err != nil {
			return nil, err
		}
		for i, v := range seen {
			if new(big.Int).GCD(nil, nil, v, sieve).Cmp(one) == 0 {
				pool = append(pool, cand[i])
			}
		}
		// 2. Multiply pairs. Each candidate is used once.
		k := len(pool) / 2
		p, q := pool[:k], pool[k:2*k]
		pool = append([]*big.Int(nil), pool[2*k:]...)
		mods, err := product(net, round+"/multiply", p, q, field)
		if err != nil {
			return nil, err
		}
		var live []int
		ok := make([]bool, k)
		group.Par(k, func(i int) {
			ok[i] = mods[i].BitLen() == 2048 && new(big.Int).GCD(nil, nil, new(big.Int).Mod(trial, mods[i]), mods[i]).Cmp(one) == 0
		})
		for i := range ok {
			if ok[i] {
				live = append(live, i)
			}
		}
		// 3. Test together that a product has exactly two prime factors. One
		// round weeds out nearly all, forty more make sure.
		if live, err = biprime(net, round+"/first", mods, p, q, live, 0, 1); err != nil {
			return nil, err
		}
		if len(live) > 0 {
			if live, err = biprime(net, round+"/sure", mods, p, q, live[:1], 1, 40); err != nil {
				return nil, err
			}
		}
		if len(live) > 0 {
			i := live[0]
			return split(net, round, mods[i], p[i], q[i])
		}
	}
	return nil, errors.New("no key after 60 tries")
}

// base gives everyone the same number with Jacobi symbol 1.
func base(n *big.Int, k int) *big.Int {
	for c := uint64(0); ; c++ {
		var out []byte
		for b := uint64(0); len(out) < 260; b++ {
			h := sha256.New()
			h.Write(n.Bytes())
			binary.Write(h, binary.BigEndian, []uint64{uint64(k), c, b})
			out = h.Sum(out)
		}
		x := new(big.Int).SetBytes(out)
		if x.Mod(x, n); big.Jacobi(x, n) == 1 {
			return x
		}
	}
}
func biprime(net Net, round string, mods, p, q []*big.Int, live []int, from, count int) ([]int, error) {
	mine := make([]*big.Int, len(live)*count)
	group.Par(len(mine), func(at int) {
		i := live[at/count]
		e := new(big.Int).Add(p[i], q[i])
		if net.Me() == 0 {
			e.Sub(new(big.Int).Add(mods[i], one), e)
		}
		mine[at] = new(big.Int).Exp(base(mods[i], from+at%count), e.Rsh(e, 2), mods[i])
	})
	got, err := all(net, round, mine)
	if err != nil {
		return nil, err
	}
	var out []int
next:
	for a, i := range live {
		for c := range count {
			v := big.NewInt(1)
			for j := 1; j < Players; j++ {
				v.Mod(v.Mul(v, got[j][a*count+c]), mods[i])
			}
			first := got[0][a*count+c]
			if v.Cmp(first) != 0 && v.Add(v, first).Cmp(mods[i]) != 0 {
				continue next
			}
		}
		out = append(out, i)
	}
	return out, nil
}

// split turns the secret pieces of p and q into shares of the signing exponent,
// so that any three of the five can sign.
func split(net Net, round string, n, p, q *big.Int) (*TokenKey, error) {
	e := big.NewInt(E)
	phi := new(big.Int).Neg(new(big.Int).Add(p, q)) // the pieces add up to (p-1)(q-1)
	if net.Me() == 0 {
		phi.Add(phi, new(big.Int).Add(n, one))
	}
	// Everyone learns phi modulo e, which is 16 bits, and no one's own piece.
	out, rest := make([][]*big.Int, Players), new(big.Int).Set(phi)
	for j := 1; j < Players; j++ {
		r := random(e)
		out[j] = []*big.Int{r}
		rest.Sub(rest, r)
	}
	out[0] = []*big.Int{rest.Mod(rest, e)}
	in, err := swap(net, round+"/phi", out, 1)
	if err != nil {
		return nil, err
	}
	sum := new(big.Int)
	for j := range in {
		sum.Add(sum, in[j][0])
	}
	open, err := all(net, round+"/phi-open", []*big.Int{sum.Mod(sum, e)})
	if err != nil {
		return nil, err
	}
	l := new(big.Int)
	for j := range open {
		l.Add(l, open[j][0])
	}
	zeta := new(big.Int).ModInverse(l.Neg(l).Mod(l, e), e)
	if zeta == nil {
		return nil, errors.New("e divides phi, run again")
	}
	d := new(big.Int).Div(new(big.Int).Mul(zeta, phi), e) // rounds down
	// Rounding loses at most five. A trial signature shows how much, and party
	// one puts it back.
	t := big.NewInt(3)
	try, err := all(net, round+"/trial", []*big.Int{new(big.Int).Exp(t, d, n)})
	if err != nil {
		return nil, err
	}
	w := big.NewInt(1)
	for j := range try {
		w.Mod(w.Mul(w, try[j][0]), n)
	}
	lost := int64(-1)
	for r := int64(0); r <= Players; r++ {
		if new(big.Int).Exp(w, e, n).Cmp(t) == 0 {
			lost = r
			break
		}
		w.Mod(w.Mul(w, t), n)
	}
	if lost < 0 {
		return nil, errors.New("the trial signature failed: a party sent false numbers")
	}
	if net.Me() == 0 {
		d.Add(d, big.NewInt(lost))
	}
	// Share each piece over the whole numbers. Coefficients are far wider than
	// the secret, and multiples of 5! so that what a share leaks is the secret
	// modulo 120 at most.
	wide := new(big.Int).Lsh(one, 2048+256)
	a1, a2 := random(wide), random(wide)
	a1.Mul(a1, big.NewInt(120))
	a2.Mul(a2, big.NewInt(120))
	for j := range out {
		x := big.NewInt(int64(j + 1))
		v := new(big.Int).Mul(a2, x)
		v.Mul(v.Add(v, a1), x)
		out[j] = []*big.Int{v.Add(v, d)}
	}
	if in, err = swap(net, round+"/shares", out, 1); err != nil {
		return nil, err
	}
	s := new(big.Int)
	for j := range in {
		s.Add(s, in[j][0])
	}
	if s.Sign() <= 0 {
		return nil, errors.New("bad share")
	}
	k := &TokenKey{Pub: &rsa.PublicKey{N: n, E: E}}
	if k.Share, err = circlShare(s, net.Me()+1); err != nil {
		return nil, err
	}
	return k, k.check(net, round)
}

// circlShare packs the share the way CIRCL stores one, so CIRCL does the signing.
func circlShare(s *big.Int, index int) (tss.KeyShare, error) {
	b := binary.BigEndian.AppendUint16(nil, Players)
	b = binary.BigEndian.AppendUint16(b, Quorum)
	b = binary.BigEndian.AppendUint16(b, uint16(index))
	b = binary.BigEndian.AppendUint16(b, uint16(len(s.Bytes())))
	b = append(append(b, s.Bytes()...), 0, 0, 0)
	var k tss.KeyShare
	return k, k.UnmarshalBinary(b)
}

// Sign is this auditor's part of a signature on a blinded number.
func (k *TokenKey) Sign(blinded []byte) ([]byte, error) {
	x := new(big.Int).SetBytes(blinded)
	if len(blinded) != 256 || x.Sign() == 0 || x.Cmp(k.Pub.N) >= 0 {
		return nil, errors.New("not a blinded token")
	}
	s, err := k.Share.Sign(rand.Reader, k.Pub, blinded, false)
	if err != nil {
		return nil, err
	}
	return s.MarshalBinary()
}

// check has every group of three make a signature before the key is used.
func (k *TokenKey) check(net Net, round string) error {
	msg := make([]byte, 256)
	copy(msg[1:], base(k.Pub.N, 1<<20).Bytes()[:200])
	mine, err := k.Sign(msg)
	if err != nil {
		return err
	}
	out := make([][]byte, Players)
	for j := range out {
		out[j] = mine
	}
	in, err := net.Exchange(round+"/check", out)
	if err != nil {
		return err
	}
	parts := make([]tss.SignShare, Players)
	for j := range in {
		if err := parts[j].UnmarshalBinary(in[j]); err != nil {
			return err
		}
	}
	want := new(big.Int).SetBytes(msg)
	for a := range Players {
		for b := a + 1; b < Players; b++ {
			for c := b + 1; c < Players; c++ {
				sig, err := tss.CombineSignShares(k.Pub, Players, Quorum, []tss.SignShare{parts[a], parts[b], parts[c]}, msg)
				if err != nil {
					return err
				}
				x := new(big.Int).SetBytes(sig)
				if x.Exp(x, big.NewInt(E), k.Pub.N).Cmp(want) != 0 {
					return fmt.Errorf("auditors %d, %d and %d can't sign", a+1, b+1, c+1)
				}
			}
		}
	}
	return nil
}

// LoadTokenKey reads a share that was saved.
func LoadTokenKey(n, share []byte) (*TokenKey, error) {
	k := &TokenKey{Pub: &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: E}}
	return k, k.Share.UnmarshalBinary(share)
}
