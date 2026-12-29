package mpc

import (
	"fmt"
	"math/big"
	"strconv"

	"unionvote/internal/group"
)

// CodeKey is one auditor's share of the key behind the codes on the cards.
type CodeKey struct {
	Share *big.Int
	Deals []Deal // what every auditor published
}

// Deal is what one party publishes when it helps to make a shared key.
type Deal struct {
	Commit []*group.N   `json:"commit"`
	Proof  *group.Proof `json:"proof"`
}

func Commits(ds []Deal) [][]*big.Int {
	out := make([][]*big.Int, len(ds))
	for i, d := range ds {
		out[i] = group.Us(d.Commit)
	}
	return out
}

// CheckDeals verifies the public side of a shared key.
func CheckDeals(ds []Deal, parties, quorum int, label string) error {
	if len(ds) != parties {
		return fmt.Errorf("%s: %d deals", label, len(ds))
	}
	for i, d := range ds {
		c := group.Us(d.Commit)
		if len(c) != quorum || !group.Member(c...) ||
			!group.Verify([]*big.Int{group.G}, c[:1], d.Proof, []string{"uv2/deal", label, strconv.Itoa(i + 1)}) {
			return fmt.Errorf("%s: the deal of party %d is false", label, i+1)
		}
	}
	return nil
}

// NewCodeKey is Pedersen's shared key with a proof from each party that it knows
// its own part.
func NewCodeKey(net Net, label string) (*CodeKey, error) {
	c := make([]*big.Int, Quorum)
	pub := make([]*big.Int, Quorum)
	for k := range c {
		c[k] = group.RandQ()
		pub[k] = group.Exp(group.G, c[k])
	}
	deal := Deal{group.Ws(pub), group.Prove([]*big.Int{group.G}, c[0], pub[:1], []string{"uv2/deal", label, strconv.Itoa(net.Me() + 1)})}
	// First only a hash of the deal, so nobody can choose theirs last.
	flat := append(append([]*big.Int(nil), pub...), &deal.Proof.E.Int, &deal.Proof.Z.Int)
	sums, err := all(net, label+"/promise", []*big.Int{new(big.Int).SetBytes(group.Hash(flat))})
	if err != nil {
		return nil, err
	}
	got, err := all(net, label+"/deal", flat)
	if err != nil {
		return nil, err
	}
	k := &CodeKey{Share: new(big.Int)}
	for j, v := range got {
		if new(big.Int).SetBytes(group.Hash(v)).Cmp(sums[j][0]) != 0 {
			return nil, fmt.Errorf("%s: auditor %d changed its deal", label, j+1)
		}
		k.Deals = append(k.Deals, Deal{group.Ws(v[:Quorum]), &group.Proof{E: group.W(v[Quorum]), Z: group.W(v[Quorum+1])}})
	}
	if err := CheckDeals(k.Deals, Players, Quorum, label); err != nil {
		return nil, err
	}
	out := make([][]*big.Int, Players)
	for j := range out {
		x, v := big.NewInt(int64(j+1)), new(big.Int)
		for i := Quorum - 1; i >= 0; i-- {
			v = group.AddQ(group.MulQ(v, x), c[i])
		}
		out[j] = []*big.Int{v}
	}
	in, err := swap(net, label+"/shares", out, 1)
	if err != nil {
		return nil, err
	}
	for j := range in {
		if !group.CheckShare(group.Us(k.Deals[j].Commit), net.Me()+1, in[j][0]) {
			return nil, fmt.Errorf("%s: auditor %d sent a false share", label, j+1)
		}
		k.Share = group.AddQ(k.Share, in[j][0])
	}
	return k, nil
}
