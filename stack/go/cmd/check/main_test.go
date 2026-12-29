package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"unionvote/internal/group"
	"unionvote/internal/wire"
)

// These go past the co-signatures: they ask what the checker sees if the log and
// three auditors sign a false record together. Give a finished record to run
// them: RECORD=../../../out/record.json go test ./cmd/check
func TestFalseRecords(t *testing.T) {
	raw, err := os.ReadFile(os.Getenv("RECORD"))
	if err != nil {
		t.Skip("no RECORD given")
	}
	type m = map[string]any
	first := func(v any, path ...string) m {
		for _, p := range path {
			v = v.(m)[p].([]any)[0]
		}
		return v.(m)
	}
	double := func(v any) any { // still in the group, but another value
		var n group.N
		b, _ := json.Marshal(v)
		n.UnmarshalJSON(b)
		return group.Mul(&n.Int, group.G).Text(16)
	}
	for name, c := range map[string]struct {
		typ    string
		change func(m)
		want   string
	}{
		"honest":     {"", nil, ""},
		"ballot":     {"ballot", func(b m) { b["ct"].(m)["gamma"] = double(b["ct"].(m)["gamma"]) }, "a signature is false"},
		"few signed": {"ballot", func(b m) { b["sigs"] = b["sigs"].([]any)[:2] }, "only 2 auditors"},
		"test list":  {"reveal", func(b m) { b["payload"] = "[]" }, "a signature is false"},
		"shuffle":    {"mix", func(b m) { r := first(b, "rows"); r["gamma"] = double(r["gamma"]) }, "not signed by mixer"},
		"opening": {"open-part", func(b m) {
			o := first(b, "parts", "jobs")["out"].([]any)
			o[0] = double(o[0])
		}, "gave a false part"},
		"result": {"result", func(b m) { v := b["chair"].(m)["votes"].([]any); v[0], v[1] = v[1].(float64)+1, v[0] }, "is not what the record gives"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var rec wire.Record
			json.Unmarshal(raw, &rec)
			k := newChecker()
			if err := k.signed(&rec); err != nil {
				t.Fatal(err)
			}
			for i, line := range rec.Entries {
				var e wire.Entry
				json.Unmarshal([]byte(line), &e)
				if e.Type != c.typ {
					continue
				}
				var b m
				json.Unmarshal([]byte(rec.Blobs[e.Blob]), &b)
				c.change(b)
				j, _ := json.Marshal(b)
				e.Blob = wire.Sha(j)
				rec.Blobs[e.Blob] = string(j)
				l, _ := json.Marshal(e)
				rec.Entries[i] = string(l)
				break
			}
			err := k.replay(&rec)
			if (err == nil) != (c.want == "") || (err != nil && !strings.Contains(err.Error(), c.want)) {
				t.Errorf("got %v, want %q", err, c.want)
			}
		})
	}
}
