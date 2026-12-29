// Package check re-counts an election from its public record. It uses another
// language and other libraries than the system that ran the election, so a bug
// in one is less likely to hide in both. PROTOCOL.md describes the checks.
package check

import (
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"

	r "github.com/gtank/ristretto255"
)

type (
	point  = *r.Element
	scalar = *r.Scalar
)

type ct struct{ a, b point }
type row []ct

func hash512(label string, parts ...[]byte) []byte {
	h := sha512.New()
	put := func(b []byte) {
		h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(b))))
		h.Write(b)
	}
	put([]byte(label))
	for _, p := range parts {
		put(p)
	}
	return h.Sum(nil)
}
func hashScalar(label string, parts ...[]byte) scalar {
	s, err := r.NewScalar().SetUniformBytes(hash512(label, parts...))
	if err != nil {
		panic(err)
	}
	return s
}
func hashPoint(label string, parts ...[]byte) point {
	p, err := r.NewIdentityElement().SetUniformBytes(hash512(label, parts...))
	if err != nil {
		panic(err)
	}
	return p
}
func u32(i int) []byte { return binary.BigEndian.AppendUint32(nil, uint32(i)) }

func num(n uint64) scalar {
	var b [32]byte
	binary.LittleEndian.PutUint64(b[:], n)
	s, err := r.NewScalar().SetCanonicalBytes(b[:])
	if err != nil {
		panic(err)
	}
	return s
}
func zero() point                 { return r.NewIdentityElement() }
func mulG(s scalar) point         { return zero().ScalarBaseMult(s) }
func mul(p point, s scalar) point { return zero().VarTimeMultiScalarMult([]scalar{s}, []point{p}) }
func add(p, q point) point        { return zero().Add(p, q) }
func sub(p, q point) point        { return zero().Subtract(p, q) }
func same(p, q point) bool        { return p.Equal(q) == 1 }
func msm(s []scalar, p []point) point {
	if len(s) != len(p) {
		panic("uneven lists")
	}
	return zero().VarTimeMultiScalarMult(s, p)
}

// lin returns g*z - y*c, the shape of nearly every proof equation.
func lin(z scalar, y point, c scalar) point {
	return zero().VarTimeDoubleScalarBaseMult(r.NewScalar().Negate(c), y, z)
}

// lin2 returns p*z - y*c.
func lin2(p point, z scalar, y point, c scalar) point {
	return msm([]scalar{z, r.NewScalar().Negate(c)}, []point{p, y})
}

func pointBytes(ps ...point) []byte {
	out := make([]byte, 0, 32*len(ps))
	for _, p := range ps {
		out = append(out, p.Bytes()...)
	}
	return out
}
func scalarBytes(ss ...scalar) []byte {
	out := make([]byte, 0, 32*len(ss))
	for _, s := range ss {
		out = append(out, s.Bytes()...)
	}
	return out
}
func rowBytes(rows ...row) []byte {
	var out []byte
	for _, rw := range rows {
		for _, c := range rw {
			out = append(out, pointBytes(c.a, c.b)...)
		}
	}
	return out
}
func unb64(s string) ([]byte, error) {
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, errors.New("bad base64")
	}
	return b, nil
}
func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func points(s string) ([]point, error) {
	b, err := unb64(s)
	if err != nil {
		return nil, err
	}
	if len(b)%32 != 0 {
		return nil, errors.New("point list has the wrong length")
	}
	out := make([]point, 0, len(b)/32)
	for ; len(b) > 0; b = b[32:] {
		p, err := zero().SetCanonicalBytes(b[:32])
		if err != nil {
			return nil, errors.New("not a valid group element")
		}
		out = append(out, p)
	}
	return out, nil
}
func scalars(s string) ([]scalar, error) {
	b, err := unb64(s)
	if err != nil {
		return nil, err
	}
	if len(b)%32 != 0 {
		return nil, errors.New("number list has the wrong length")
	}
	out := make([]scalar, 0, len(b)/32)
	for ; len(b) > 0; b = b[32:] {
		x, err := r.NewScalar().SetCanonicalBytes(b[:32])
		if err != nil {
			return nil, errors.New("number out of range")
		}
		out = append(out, x)
	}
	return out, nil
}
func rows(s string, width int) ([]row, error) {
	ps, err := points(s)
	if err != nil {
		return nil, err
	}
	if width < 1 || len(ps)%(2*width) != 0 {
		return nil, errors.New("ciphertext table has the wrong shape")
	}
	var out []row
	for i := 0; i < len(ps); i += 2 * width {
		rw := make(row, width)
		for w := range rw {
			rw[w] = ct{ps[i+2*w], ps[i+2*w+1]}
		}
		out = append(out, rw)
	}
	return out, nil
}

// ------------------------------------------------------------- split keys

type keyRecord struct {
	N   int      `json:"n"`
	T   int      `json:"t"`
	Com []string `json:"com"`
	Pok []string `json:"pok"`
}
type keys struct {
	pk     point
	shares []point // shares[i] belongs to holder i+1
	t      int
}

func (k keyRecord) check(name, eid string) (*keys, error) {
	if len(k.Com) != k.N || len(k.Pok) != k.N || k.T < 1 || k.T > k.N {
		return nil, fmt.Errorf("%s key: wrong number of holders", name)
	}
	sum := make([]point, k.T)
	for i := range sum {
		sum[i] = zero()
	}
	for d := range k.N {
		com, err := points(k.Com[d])
		if err != nil {
			return nil, err
		}
		pok, err := scalars(k.Pok[d])
		if err != nil {
			return nil, err
		}
		if len(com) != k.T || len(pok) != 2 {
			return nil, fmt.Errorf("%s key: holder %d sent the wrong shape", name, d+1)
		}
		a := lin(pok[1], com[0], pok[0])
		c := hashScalar("ddv1/key", []byte(name), []byte(eid), u32(d+1), pointBytes(com[0], a))
		if c.Equal(pok[0]) != 1 {
			return nil, fmt.Errorf("%s key: holder %d does not know their secret", name, d+1)
		}
		for i := range sum {
			sum[i] = add(sum[i], com[i])
		}
	}
	out := &keys{pk: sum[0], t: k.T}
	for j := 1; j <= k.N; j++ {
		x, pow, w := num(uint64(j)), num(1), make([]scalar, k.T)
		for i := range w {
			w[i] = pow
			pow = r.NewScalar().Multiply(pow, x)
		}
		out.shares = append(out.shares, msm(w, sum))
	}
	return out, nil
}

type partial struct {
	I int    `json:"i"`
	D string `json:"d"`
	P string `json:"p"`
}

func checkShare(ctx string, y point, bases []point, p partial) ([]point, error) {
	outs, err := points(p.D)
	if err != nil {
		return nil, err
	}
	pr, err := scalars(p.P)
	if err != nil {
		return nil, err
	}
	if len(outs) != len(bases) || len(pr) != 2 {
		return nil, fmt.Errorf("share from holder %d has the wrong shape", p.I)
	}
	seed := hash512("ddv1/share-seed", []byte(ctx), pointBytes(y), pointBytes(bases...), pointBytes(outs...))
	w := make([]scalar, len(bases))
	for k := range w {
		w[k] = hashScalar("ddv1/share-weight", seed, u32(k))
	}
	bb, dd := msm(w, bases), msm(w, outs)
	c, z := pr[0], pr[1]
	if hashScalar("ddv1/share", []byte(ctx), pointBytes(y, bb, dd, lin(z, y, c), lin2(bb, z, dd, c))).Equal(c) != 1 {
		return nil, fmt.Errorf("share from holder %d is false", p.I)
	}
	return outs, nil
}

func (k *keys) combine(ctx string, bases []point, parts []partial) ([]point, error) {
	if len(parts) < k.t {
		return nil, fmt.Errorf("%d shares given, %d needed", len(parts), k.t)
	}
	parts = parts[:k.t]
	lists := make([][]point, k.t)
	used := map[int]bool{}
	for i, p := range parts {
		if p.I < 1 || p.I > len(k.shares) || used[p.I] {
			return nil, errors.New("a holder is unknown or listed twice")
		}
		used[p.I] = true
		var err error
		if lists[i], err = checkShare(ctx, k.shares[p.I-1], bases, p); err != nil {
			return nil, err
		}
	}
	l := make([]scalar, k.t)
	for i, p := range parts {
		n, d := num(1), num(1)
		for _, q := range parts {
			if q.I != p.I {
				n.Multiply(n, num(uint64(q.I)))
				d.Multiply(d, r.NewScalar().Subtract(num(uint64(q.I)), num(uint64(p.I))))
			}
		}
		l[i] = r.NewScalar().Multiply(n, r.NewScalar().Invert(d))
	}
	out := make([]point, len(bases))
	for b := range bases {
		col := make([]point, k.t)
		for i := range lists {
			col[i] = lists[i][b]
		}
		out[b] = msm(l, col)
	}
	return out, nil
}
func (k *keys) decrypt(ctx string, cts []ct, parts []partial) ([]point, error) {
	bases := make([]point, len(cts))
	for i, c := range cts {
		bases[i] = c.a
	}
	m, err := k.combine(ctx, bases, parts)
	if err != nil {
		return nil, err
	}
	for i, c := range cts {
		m[i] = sub(c.b, m[i])
	}
	return m, nil
}

// checkChoice accepts a ciphertext only if it holds one of opts.
func checkChoice(ctx string, pk point, c ct, opts []point, proof []scalar) error {
	if len(proof) != 2*len(opts) {
		return errors.New("choice proof has the wrong shape")
	}
	var t []point
	total := num(0)
	for m, o := range opts {
		ch, z := proof[2*m], proof[2*m+1]
		t = append(t, lin(z, c.a, ch), lin2(pk, z, sub(c.b, o), ch))
		total.Add(total, ch)
	}
	if hashScalar("ddv1/choice", []byte(ctx), pointBytes(pk, c.a, c.b), pointBytes(opts...), pointBytes(t...)).Equal(total) != 1 {
		return errors.New("the sealed value is not one of the allowed choices")
	}
	return nil
}

// ---------------------------------------------------------------- shuffle

type shuffleProof struct{ C, H, S string }

func checkShuffle(ctx, eid string, pk point, in, out []row, p shuffleProof) error {
	c, err := points(p.C)
	if err != nil {
		return err
	}
	chain, err := points(p.H)
	if err != nil {
		return err
	}
	s, err := scalars(p.S)
	if err != nil {
		return err
	}
	n, width := len(in), 0
	if n > 0 {
		width = len(in[0])
	}
	if len(out) != n || len(c) != n || len(chain) != n || len(s) != 4+width+2*n {
		return errors.New("shuffle has the wrong shape")
	}
	if n == 0 {
		return nil
	}
	h := make([]point, n+1)
	for i := range h {
		h[i] = hashPoint("ddv1/shuffle-base", []byte(eid), u32(i))
	}
	inB, outB := rowBytes(in...), rowBytes(out...)
	seed := hash512("ddv1/shuffle-seed", []byte(ctx), pointBytes(pk), inB, outB, pointBytes(c...))
	u := make([]scalar, n)
	prod := num(1)
	cBar := zero()
	for i := range u {
		u[i] = hashScalar("ddv1/shuffle-weight", seed, u32(i))
		prod.Multiply(prod, u[i])
		cBar = add(cBar, sub(c[i], h[i+1]))
	}
	ch, s4, sh, sp := s[0], s[4:4+width], s[4+width:4+width+n], s[4+width+n:]
	t := []point{
		lin(s[1], cBar, ch),
		lin(s[2], sub(chain[n-1], mul(h[0], prod)), ch),
		add(lin(s[3], msm(u, c), ch), msm(sp, h[1:])),
	}
	for w := range width {
		for _, side := range []func(ct) point{func(x ct) point { return x.a }, func(x ct) point { return x.b }} {
			before, after := make([]point, n), make([]point, n)
			for i := range n {
				before[i], after[i] = side(in[i][w]), side(out[i][w])
			}
			base := r.NewGeneratorElement()
			if len(t)%2 == 0 {
				base = pk
			}
			t = append(t, sub(msm(sp, after), add(mul(base, s4[w]), mul(msm(u, before), ch))))
		}
	}
	prev := h[0]
	for i := range n {
		t = append(t, add(mulG(sh[i]), lin2(prev, sp[i], chain[i], ch)))
		prev = chain[i]
	}
	want := hashScalar("ddv1/shuffle", []byte(ctx), pointBytes(pk), inB, outB, pointBytes(c...), pointBytes(chain...), pointBytes(t...))
	if want.Equal(ch) != 1 {
		return errors.New("the shuffle changed, added or dropped a row")
	}
	return nil
}
