package group

import (
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"testing"
)

// The vectors come from Swiss Post's Java library. This code shares nothing with
// it, so agreement means both follow the same specification.
func TestAgainstSwissPost(t *testing.T) {
	raw, err := os.ReadFile("testdata/swisspost.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Hash    string
		ToGroup *N
		Bases   []*N
		Ys      []*N
		Proof   *Proof
		PK      []*N
		In, Out []Ct
		Shuffle *ShuffleProof
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if h := hex.EncodeToString(Hash("a", []byte{1, 0}, []*big.Int{G, G}, "é")); h != v.Hash {
		t.Error("recursiveHash", h)
	}
	if HashToGroup("uv2", G, "x").Cmp(&v.ToGroup.Int) != 0 {
		t.Error("hash to group")
	}
	if !Verify(Us(v.Bases), Us(v.Ys), v.Proof, []string{"one", "two"}) {
		t.Error("exponentiation proof")
	}
	if Verify(Us(v.Bases), Us(v.Ys), v.Proof, []string{"one", "three"}) {
		t.Error("a proof was accepted in another place")
	}
	if err := CheckShuffle(v.In, v.Out, Us(v.PK), v.Shuffle); err != nil {
		t.Error("shuffle:", err)
	}
	v.Out[0], v.Out[1] = v.Out[1], v.Out[0]
	if CheckShuffle(v.In, v.Out, Us(v.PK), v.Shuffle) == nil {
		t.Error("a changed shuffle was accepted")
	}
	x := RandQ()
	if !Verify([]*big.Int{G}, []*big.Int{Exp(G, x)}, Prove([]*big.Int{G}, x, []*big.Int{Exp(G, x)}, nil), nil) {
		t.Error("own proof")
	}
	s := big.NewInt(123456789)
	if DecodeSquare(Mul(s, s)).Cmp(s) != 0 {
		t.Error("square root")
	}
}
