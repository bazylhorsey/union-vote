// Package group is a second, independent implementation of the parts of Swiss
// Post's crypto-primitives this system relies on: the group, the recursive
// hash, exponentiation proofs and the check of a Bayer-Groth shuffle. The
// auditors use it at the door and the Go checker uses it on the whole record,
// so a bug in the Java library cannot hide from both.
package group

import (
	"crypto/rand"
	"crypto/sha3"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"runtime"
	"sync"
)

// The group is what crypto-primitives returns for getEncryptionParameters(Seed)
// at its 128-bit level: a 3072-bit safe prime nobody could pick freely.
const Seed = "union-vote/v2"
const pHex = "85857193b4ab3b73366a0f859d6515ae94655a8bb740894a26037be144b8af548a4e5cb17ca350c9acb5ea0db90ee1983daef39890bfb7979c336a8d89b758773d194b90c805d6cf28cf580339899f72c5180641de9cdb82fa6c75b89c4d861c86061cc11184d3235b5fe77826d50a62a837f614b7682dabefae7861ea17a560a32da8320c34d42c65f337aec9ab00d8619d02c4ff5a4d81be1302b7a521ba551eaa6eee6f1535089cb52d608f00a77cd2086d079ea3a9df5b3975c18ead285f94e880ca3031e8b6410710b4bba5b16ecb9aba3e541a3830861293c2bbb7de458b4f4eaed334978edf2b168d508aa77a916db1f6c9f8803ffdef1a3048b8e6bc9ae8151130d8a833d977b6dc15dca6b90b497b2d22df5de505a884c8a47dd28f5b6ee97288ba2c6a634d51d3297826283124c69e36cc49ea296cc9ce236f7db740ea857b1c971e99fdc69d4be18085e51fc642258980734afa3c0410183a3b49ba583ab2a39ba404479e8515723d12ec537c29c17801c948ce8f693ec4f30143"

var (
	P, _ = new(big.Int).SetString(pHex, 16)
	Q    = new(big.Int).Rsh(P, 1)
	G    = big.NewInt(3)
	one  = big.NewInt(1)
	two  = big.NewInt(2)
)

// N is a number that travels as lower-case hex in JSON.
type N struct{ big.Int }

func W(x *big.Int) *N { n := new(N); n.Set(x); return n }
func Ws(xs []*big.Int) []*N {
	out := make([]*N, len(xs))
	for i, x := range xs {
		out[i] = W(x)
	}
	return out
}
func Us(xs []*N) []*big.Int {
	out := make([]*big.Int, len(xs))
	for i, x := range xs {
		if x == nil {
			out[i] = new(big.Int) // not a group member, so every check fails
		} else {
			out[i] = &x.Int
		}
	}
	return out
}
func (n *N) MarshalJSON() ([]byte, error) { return json.Marshal(n.Text(16)) }
func (n *N) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	if len(s) == 0 || len(s) > 1200 {
		return errors.New("bad number length")
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return errors.New("numbers must be lower-case hex")
		}
	}
	n.SetString(s, 16)
	return nil
}

func Exp(b, e *big.Int) *big.Int { return new(big.Int).Exp(b, e, P) }
func Mul(a, b *big.Int) *big.Int { x := new(big.Int).Mul(a, b); return x.Mod(x, P) }
func Inv(a *big.Int) *big.Int    { return new(big.Int).ModInverse(a, P) }
func Div(a, b *big.Int) *big.Int { return Mul(a, Inv(b)) }
func MulQ(a, b *big.Int) *big.Int {
	x := new(big.Int).Mul(a, b)
	return x.Mod(x, Q)
}
func AddQ(a, b *big.Int) *big.Int { x := new(big.Int).Add(a, b); return x.Mod(x, Q) }
func SubQ(a, b *big.Int) *big.Int { x := new(big.Int).Sub(a, b); return x.Mod(x, Q) }
func RandQ() *big.Int {
	x, err := rand.Int(rand.Reader, Q)
	if err != nil {
		panic(err)
	}
	return x
}

// Member reports whether every value is in the group (a square mod P).
func Member(xs ...*big.Int) bool {
	for _, x := range xs {
		if x == nil || x.Sign() <= 0 || x.Cmp(P) >= 0 || big.Jacobi(x, P) != 1 {
			return false
		}
	}
	return true
}
func InQ(xs ...*big.Int) bool {
	for _, x := range xs {
		if x == nil || x.Sign() < 0 || x.Cmp(Q) >= 0 {
			return false
		}
	}
	return true
}

// Par runs f(0..n-1) on all cores.
func Par(n int, f func(int)) {
	var wg sync.WaitGroup
	gate := make(chan struct{}, runtime.GOMAXPROCS(0))
	for i := range n {
		wg.Add(1)
		gate <- struct{}{}
		go func() { defer func() { <-gate; wg.Done() }(); f(i) }()
	}
	wg.Wait()
}

// MultiExp is the product of b[i]^e[i].
func MultiExp(b, e []*big.Int) *big.Int {
	part := make([]*big.Int, len(b))
	Par(len(b), func(i int) { part[i] = Exp(b[i], e[i]) })
	out := big.NewInt(1)
	for _, x := range part {
		out = Mul(out, x)
	}
	return out
}

// Hash is crypto-primitives' recursiveHash. It takes strings, bytes, big
// numbers and lists of these.
func Hash(vs ...any) []byte {
	if len(vs) > 1 {
		return hash(vs)
	}
	return hash(vs[0])
}
func hash(v any) []byte {
	h := sha3.New256()
	switch v := v.(type) {
	case []byte:
		h.Write([]byte{0})
		h.Write(v)
	case *big.Int:
		h.Write([]byte{1})
		h.Write(v.Bytes())
	case string:
		h.Write([]byte{2})
		h.Write([]byte(v))
	default:
		h.Write([]byte{3})
		for _, x := range list(v) {
			h.Write(hash(x))
		}
	}
	return h.Sum(nil)
}
func anys[T any](v []T) []any {
	out := make([]any, len(v))
	for i, x := range v {
		out[i] = x
	}
	return out
}
func list(v any) []any {
	switch v := v.(type) {
	case []any:
		return v
	case []*big.Int:
		return anys(v)
	case []string:
		return anys(v)
	}
	panic(fmt.Sprintf("cannot hash %T", v))
}
func hashLen(bits int, v any) []byte {
	var data []byte
	switch v := v.(type) {
	case []byte:
		data = append([]byte{0}, v...)
	case *big.Int:
		data = append([]byte{1}, v.Bytes()...)
	case string:
		data = append([]byte{2}, v...)
	default:
		data = []byte{3}
		for _, x := range list(v) {
			data = append(data, hashLen(bits, x)...)
		}
	}
	out := sha3.SumSHAKE256(data, (bits+7)/8)
	if r := bits % 8; r != 0 {
		out[0] &= 1<<r - 1
	}
	return out
}

// HashToZq is crypto-primitives' recursiveHashToZq for our Q.
func HashToZq(vs ...any) *big.Int {
	all := append([]any{Q, "RecursiveHash"}, vs...)
	x := new(big.Int).SetBytes(hashLen(Q.BitLen()+256, all))
	return x.Mod(x, Q)
}

// HashToGroup gives a group element whose logarithm nobody knows.
func HashToGroup(vs ...any) *big.Int {
	return Exp(new(big.Int).Add(HashToZq(vs...), one), two)
}
func challenge(vs ...any) *big.Int { return new(big.Int).SetBytes(Hash(vs...)) }

// Proof shows that one secret exponent links every base to its result.
type Proof struct {
	E *N `json:"e"`
	Z *N `json:"z"`
}

func proofHash(bases, ys, c []*big.Int, aux []string) *big.Int {
	return challenge([]any{P, Q, bases}, ys, c, []any{"ExponentiationProof", aux})
}
func Prove(bases []*big.Int, x *big.Int, ys []*big.Int, aux []string) *Proof {
	b := RandQ()
	c := make([]*big.Int, len(bases))
	Par(len(bases), func(i int) { c[i] = Exp(bases[i], b) })
	e := proofHash(bases, ys, c, aux)
	return &Proof{W(e), W(AddQ(b, MulQ(e, x)))}
}
func Verify(bases, ys []*big.Int, pr *Proof, aux []string) bool {
	if pr == nil || pr.E == nil || pr.Z == nil || len(bases) != len(ys) || len(bases) == 0 ||
		!Member(bases...) || !Member(ys...) || !InQ(&pr.E.Int, &pr.Z.Int) {
		return false
	}
	c := make([]*big.Int, len(bases))
	Par(len(bases), func(i int) { c[i] = Div(Exp(bases[i], &pr.Z.Int), Exp(ys[i], &pr.E.Int)) })
	return proofHash(bases, ys, c, aux).Cmp(&pr.E.Int) == 0
}

// Lagrange gives the weight of each holder's share for the value at zero.
func Lagrange(ids []int) []*big.Int {
	out := make([]*big.Int, len(ids))
	for a, i := range ids {
		num, den := big.NewInt(1), big.NewInt(1)
		for _, j := range ids {
			if j != i {
				num.Mul(num, big.NewInt(int64(j)))
				den.Mul(den, big.NewInt(int64(j-i)))
			}
		}
		num.Mul(num, den.ModInverse(den.Mod(den, Q), Q))
		out[a] = num.Mod(num, Q)
	}
	return out
}

// ShareKey is the public key of holder i's share, from everyone's commitments.
func ShareKey(deals [][]*big.Int, i int) *big.Int {
	out := big.NewInt(1)
	for _, c := range deals {
		out = Mul(out, evalCommit(c, i))
	}
	return out
}
func evalCommit(c []*big.Int, i int) *big.Int {
	x, v := big.NewInt(int64(i)), big.NewInt(1)
	for k := len(c) - 1; k >= 0; k-- {
		v = Mul(Exp(v, x), c[k])
	}
	return v
}
func CheckShare(c []*big.Int, i int, s *big.Int) bool {
	return InQ(s) && Exp(G, s).Cmp(evalCommit(c, i)) == 0
}

// DecodeSquare undoes "square it", the way a signature is put in the group.
func DecodeSquare(y *big.Int) *big.Int {
	r := Exp(y, new(big.Int).Rsh(new(big.Int).Add(P, one), 2))
	if r.Cmp(Q) > 0 {
		r.Sub(P, r)
	}
	return r
}

// ChoicePrimes are the smallest n primes above 3 in the group. Choice i is
// sealed as the i-th of them.
func ChoicePrimes(n int) []*big.Int {
	var out []*big.Int
	for i := int64(5); len(out) < n; i += 2 {
		x := big.NewInt(i)
		if x.ProbablyPrime(10) && Member(x) {
			out = append(out, x)
		}
	}
	return out
}
