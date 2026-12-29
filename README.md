# Union vote prototype

A working model of an online vote that nobody has to trust blindly. It runs a
made-up union contract vote with 40 members, five rival auditors and twelve
key-holders, all in one web page.

> **Don't use this for a real vote.** The cryptography is real, but nobody
> outside the project has reviewed it, and every party runs in the same program.

![Three phone screens: a vote with malware showing the wrong code, the public record, and the count checked by two programs](docs/screens.png)

**There is a second build in [`stack/`](stack/README.md).** It is the full architecture
the project started from: Swiss Post's open libraries, a Tessera log, split keys,
PostgreSQL and 32 containers on Docker Compose, with each party on its own.

## What it does

1. **Your ID draws a token.** Rival auditors check who you are and sign a sealed
   number. They never see the token inside.
2. **Your phone seals your vote** and adds it to a public record without your name.
3. **A mailed card has a secret code for each choice.** If the phone shows a
   different one, something changed your vote.
4. **Any 7 of 12 key-holders open the count.** Neither campaign has seven keys, even
   with the other's.
5. **You can vote again until the last day.** Only the newest vote counts, so a
   screenshot proves nothing.
6. **Voting lasts ten days,** so one outage can't block anyone.
7. **Test votes catch tampering.** If they point to enough altered ballots to change
   the result, the vote is redone on paper.

The page also lets you attack the vote: infect the phone, edit the record, pool
keys, swap a vote in the shuffle or announce a false count.

## What is here

| Path | What it is |
| --- | --- |
| `core/` | The voting code, in Rust. One library for the phone, the servers and the first checker. `src/election.rs` runs a whole vote. `src/roles.rs` holds the separate parties, each with only its own secrets. |
| `checker/` | A second checker, in Go, with other libraries and no shared code. It has the same author as the first, and a real vote needs unrelated teams. |
| `web/` | The page. The Rust and Go code run in it as WebAssembly. |
| [`PROTOCOL.md`](PROTOCOL.md) | The design, the reasons for it and its known gaps. |

## Run it

You need Rust with the `wasm32-unknown-unknown` target, `wasm-bindgen-cli` 0.2.131
and Go 1.27.

```sh
./build.sh                                   # page in web/dist, programs in bin/
./test.sh                                    # all tests, then both checkers
python3 -m http.server -d web/dist           # the page, at http://localhost:8000
```

Or run elections from the command line:

```sh
bin/ddv run --out record.json                # a clean election
bin/ddv run --bad-app 3 --out record.json    # a bad app update on day 3
bin/ddv run --members 1000                   # a bigger one, about 45 seconds
bin/ddcheck record.json                      # count it again with the Go checker
```

## Speed

Measured on one core of a cloud machine.

| | 40 members | 1,000 members |
| --- | --- | --- |
| Setup | 0.2 s | 2.4 s |
| Ten days of voting | 1.2 s | 26 s |
| The count | 0.6 s | 13 s |
| Public record | 0.6 MB | 12.6 MB |
| Rust check | 0.3 s | 7 s |
| Go check | 0.4 s | 9 s |

## License

[Apache 2.0](LICENSE).
