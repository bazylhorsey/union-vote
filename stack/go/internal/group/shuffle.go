package group

import (
	"errors"
	"math/big"
)

// Ct is one sealed row: a shared gamma and one phi for each thing sealed.
type Ct struct {
	Gamma *N   `json:"gamma"`
	Phis  []*N `json:"phis"`
}

func (c Ct) Flat() []*big.Int { return append([]*big.Int{&c.Gamma.Int}, Us(c.Phis)...) }
func (c Ct) OK(l int) bool {
	return c.Gamma != nil && len(c.Phis) == l && Member(c.Flat()...)
}

// ShuffleProof is a Bayer-Groth argument in crypto-primitives' default shape,
// where all rows form one line (m = 1).
type ShuffleProof struct {
	CA      []*N `json:"cA"`
	CB      []*N `json:"cB"`
	Product struct {
		Cd     *N   `json:"cd"`
		CLow   *N   `json:"cLowDelta"`
		CDelta *N   `json:"cDelta"`
		A      []*N `json:"a"`
		B      []*N `json:"b"`
		R      *N   `json:"r"`
		S      *N   `json:"s"`
	} `json:"product"`
	Multi struct {
		CA0 *N   `json:"cA0"`
		CB  []*N `json:"cB"`
		E   []Ct `json:"e"`
		A   []*N `json:"a"`
		R   *N   `json:"r"`
		B   *N   `json:"b"`
		S   *N   `json:"s"`
		Tau *N   `json:"tau"`
	} `json:"multi"`
}

func Rows(cs []Ct) []any {
	out := make([]any, len(cs))
	for i, c := range cs {
		out[i] = c.Flat()
	}
	return out
}

// CommitKey makes the commitment bases from hashes, so no mixer can pick them.
func CommitKey(n int) []*big.Int {
	var out []*big.Int
next:
	for i := int64(0); len(out) <= n; i++ {
		w := HashToGroup("commitmentKey", big.NewInt(i), big.NewInt(int64(len(out))))
		if w.Cmp(one) == 0 || w.Cmp(G) == 0 {
			continue
		}
		for _, x := range out {
			if x.Cmp(w) == 0 {
				continue next
			}
		}
		out = append(out, w)
	}
	return out
}
func commit(ck, a []*big.Int, r *big.Int) *big.Int {
	return MultiExp(ck[:len(a)+1], append([]*big.Int{r}, a...))
}
func same(a, b *big.Int) bool { return a.Cmp(b) == 0 }

func complete(p *ShuffleProof, n, l int) bool {
	pr, me := &p.Product, &p.Multi
	if len(p.CA) != 1 || len(p.CB) != 1 || len(pr.A) != n || len(pr.B) != n || len(me.CB) != 2 || len(me.E) != 2 ||
		len(me.A) != n || !me.E[0].OK(l) || !me.E[1].OK(l) {
		return false
	}
	group := Us([]*N{p.CA[0], p.CB[0], pr.Cd, pr.CLow, pr.CDelta, me.CA0, me.CB[0], me.CB[1]})
	for _, x := range []*N{pr.R, pr.S, me.R, me.B, me.S, me.Tau} {
		if x == nil || !InQ(&x.Int) {
			return false
		}
	}
	for _, v := range [][]*N{pr.A, pr.B, me.A} {
		for _, x := range v {
			if x == nil || !InQ(&x.Int) {
				return false
			}
		}
	}
	return Member(group...)
}

// CheckShuffle tells whether out holds exactly the rows of in, sealed anew and
// in an order only the mixer knows.
func CheckShuffle(in, out []Ct, pk []*big.Int, p *ShuffleProof) error {
	n, l := len(in), len(pk)
	if n < 2 || len(out) != n || p == nil {
		return errors.New("wrong number of rows")
	}
	for i := range in {
		if !in[i].OK(l) || !out[i].OK(l) {
			return errors.New("a row is malformed")
		}
	}
	if !complete(p, n, l) {
		return errors.New("the proof is malformed")
	}
	pr, me := &p.Product, &p.Multi
	cA, cB := &p.CA[0].Int, &p.CB[0].Int
	ck := CommitKey(n)
	vA, vB := []*big.Int{cA}, []*big.Int{cB}
	rin, rout := Rows(in), Rows(out)
	x := challenge(P, Q, pk, ck, rin, rout, vA)
	y := challenge(vB, P, Q, pk, ck, rin, rout, vA)
	z := challenge("1", vB, P, Q, pk, ck, rin, rout, vA)

	xs := make([]*big.Int, n) // 1, x, x^2, ...
	b, negZ := big.NewInt(1), make([]*big.Int, n)
	for i := range n {
		if i == 0 {
			xs[0] = big.NewInt(1)
		} else {
			xs[i] = MulQ(xs[i-1], x)
		}
		negZ[i] = SubQ(new(big.Int), z)
		b = MulQ(b, SubQ(AddQ(MulQ(y, big.NewInt(int64(i))), xs[i]), z))
	}

	// The committed numbers are the shuffled 0..n-1 paired with powers of x.
	ca := Mul(Mul(Exp(cA, y), cB), commit(ck, negZ, new(big.Int)))
	px := challenge(P, Q, pk, ck, &pr.CDelta.Int, &pr.CLow.Int, &pr.Cd.Int, b, ca)
	at, bt := Us(pr.A), Us(pr.B)
	if !same(Mul(Exp(ca, px), &pr.Cd.Int), commit(ck, at, &pr.R.Int)) {
		return errors.New("product argument: commitment A")
	}
	e := make([]*big.Int, n-1)
	for i := range e {
		e[i] = SubQ(MulQ(px, bt[i+1]), MulQ(bt[i], at[i+1]))
	}
	if !same(Mul(Exp(&pr.CDelta.Int, px), &pr.CLow.Int), commit(ck, e, &pr.S.Int)) {
		return errors.New("product argument: commitment delta")
	}
	if !same(bt[0], at[0]) || !same(bt[n-1], MulQ(px, b)) {
		return errors.New("product argument: product")
	}

	// The same shuffle turns the old rows into the new ones.
	c := combine(in, xs)
	mx := challenge(P, Q, pk, ck, []any{rout}, c, vB, &me.CA0.Int, Us(me.CB), Rows(me.E))
	if !same(&me.CB[1].Int, one) {
		return errors.New("multi-exponentiation argument: middle commitment")
	}
	if !sameAll(me.E[1].Flat(), c) {
		return errors.New("multi-exponentiation argument: middle row")
	}
	if !same(Mul(&me.CA0.Int, Exp(cB, mx)), commit(ck, Us(me.A), &me.R.Int)) {
		return errors.New("multi-exponentiation argument: commitment A")
	}
	if !same(&me.CB[0].Int, commit(ck, []*big.Int{&me.B.Int}, &me.S.Int)) {
		return errors.New("multi-exponentiation argument: commitment B")
	}
	left := combine(me.E, []*big.Int{one, mx})
	right := combine(out, Us(me.A))
	gb := Exp(G, &me.B.Int)
	right[0] = Mul(right[0], Exp(G, &me.Tau.Int))
	for i := range pk {
		right[i+1] = Mul(right[i+1], Mul(gb, Exp(pk[i], &me.Tau.Int)))
	}
	if !sameAll(left, right) {
		return errors.New("multi-exponentiation argument: rows")
	}
	return nil
}
func sameAll(a, b []*big.Int) bool {
	for i := range a {
		if !same(a[i], b[i]) {
			return false
		}
	}
	return len(a) == len(b)
}

// combine multiplies the rows together, row i raised to e[i].
func combine(cs []Ct, e []*big.Int) []*big.Int {
	w := len(cs[0].Phis) + 1
	part := make([][]*big.Int, len(cs))
	Par(len(cs), func(i int) {
		for _, x := range cs[i].Flat() {
			part[i] = append(part[i], Exp(x, e[i]))
		}
	})
	out := make([]*big.Int, w)
	for k := range out {
		out[k] = big.NewInt(1)
		for i := range part {
			out[k] = Mul(out[k], part[i][k])
		}
	}
	return out
}
