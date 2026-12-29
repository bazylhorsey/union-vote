//go:build js && wasm

// Command wasm offers the checker to a web page as ddcheck(json) -> json.
package main

import (
	"encoding/json"
	"syscall/js"

	"ddcheck/check"
)

func main() {
	js.Global().Set("ddcheck", js.FuncOf(func(_ js.Value, args []js.Value) any {
		out, _ := json.Marshal(check.Verify([]byte(args[0].String())))
		return string(out)
	}))
	select {}
}
