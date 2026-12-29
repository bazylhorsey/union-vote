# The full architecture, as services

This folder builds the design the project started from. Every party is its own
container with its own keys, and the parties only talk over the network. The first
prototype, in the folder above, runs the same idea inside one program.

> **Don't use this for a real vote.** Nobody outside the project has reviewed it.
> See [the gaps](#what-is-not-solved).

## Run it

You need Docker with about 8 GB of memory, and nothing else.

```sh
./run.sh          # a whole election: setup, ten days, attacks, an outage, the count, both checkers
```

To vote yourself, stop halfway:

```sh
./run.sh open     # setup and four days of simulated voters
                  # then vote at http://localhost:8080 and read the alert emails at http://localhost:8025
./run.sh finish   # the other six days, the count and both checkers
./run.sh proofs   # the ProVerif proofs
./run.sh clean    # remove the election before you start a new one
```

The first run builds the images. After that, a whole election with 24 members and
two questions took about 17 minutes on 4 cores: 3 for the setup, 9 for the count.

## The parts

| Part of the plan | Here | Written with |
| --- | --- | --- |
| Swiss Post's Java and TypeScript | Encryption, shuffles, proofs and hashing for the key-holders, mixers, print office, first checker and phone | [crypto-primitives](https://gitlab.com/swisspost-evoting/crypto-primitives/crypto-primitives) and [crypto-primitives-ts](https://gitlab.com/swisspost-evoting/crypto-primitives/crypto-primitives-ts) 1.6.2.1 |
| Tokens signed blind, with a split key | Five auditors make an RSA key together and never hold it whole. Any three sign. | Go, [CIRCL](https://github.com/cloudflare/circl) for signing, own code for making the key |
| A public log that auditors co-sign | Nothing is published without three auditors' signatures | [Tessera](https://github.com/transparency-dev/tessera) |
| Vote key split between twelve, on HSMs | Any seven can count. Each seals its share to a key inside a PKCS#11 module. | Java, SoftHSM in place of the hardware |
| One small Rust library for the phones | ID signatures, blinding, record checks | `phone/core`, on top of the first prototype's `core` |
| PostgreSQL for each organisation | Six databases, each on a private network with its owner | PostgreSQL 18 |
| Formal proofs | Four models in `proofs/` | ProVerif |
| Two separate count checkers | One in Java with Swiss Post's library, one in Go that uses none of it | `java/.../Count.java`, `go/cmd/check` |
| Phone apps | Left out. A web page and simulated voters use the same phone code. | `phone/src/phone.ts` |

```mermaid
flowchart LR
  phone[Phone] -->|"1 ID, blinded token"| A[5 auditors]
  phone -->|"2 sealed vote, proof of token and card"| A
  phone -->|"3 sealed vote, 3 signatures"| B[Ballot box]
  B --> L[Public log]
  A -->|co-sign| L
  A -->|"4 parts of the code"| phone
  P[Print office] -->|paper card| phone
  B --> M[3 mixers] --> H[12 key-holders, any 7]
  H --> R[Result] --> C[2 checkers]
```

## How one vote goes

1. **Setup.** The auditors make one token key for each question and one key for the
   codes. The key-holders make the vote key. The print office makes the cards with
   three auditors' help. The union shuffles the sealed envelopes, and test voters
   pull theirs first. Fingerprints of the test cards go on the record.
2. **Token.** The phone blinds a random token and signs the request with the member's
   ID. Each auditor signs one request a person and emails that person. The draw goes
   on the record before the signature goes out.
3. **Vote.** The phone seals four things in one ballot: the token, its signature, the
   choice and the number of the card line. It shows the auditors the token and the
   card, with proofs that the ballot holds that token, that the voter has the cast
   key from the paper, and that the code request is for the sealed choice. It never
   shows the choice.
4. **Code.** When the ballot is on the co-signed record, three auditors give their
   parts of the code. The voter compares it with the paper.
5. **Voting again.** The same token with the next card line. Malware can't do this
   without the next cast key. There is no panic PIN.
6. **Count.** The test votes are opened first. Then the ballots are shuffled three
   times, by three mixers each time:
   - after the first, a tag made from each token shows which ballots share one, and
     the highest card line stays
   - after the second, the tokens and signatures are opened and checked
   - after the third, only the choices are left, and they are opened

   So nobody sees a token next to a choice.
7. **Redo rule.** If the altered test votes point to enough altered ballots to change
   the result, `out/paper-rerun.html` holds the paper ballots for a vote within 30 days.

Auditors compare only totals: tokens drawn and tokens voted. They never match tokens
with people.

## What `./run.sh` attacks

- three phones have malware that changes the vote. Two voters compare the code and
  vote again. One doesn't look, and that vote is lost.
- one test voter gets a phone with malware
- someone with a stolen ID draws a second token
- someone votes with a guessed cast key, a used card line, another person's card or a
  home-made token
- the ballot box takes a ballot without the auditors
- one auditor and its database are off for four days
- six of the twelve key-holders vanish before the count. It refuses, and goes on when
  one returns.
- someone changes a finished record in three ways. Both checkers refuse each one.

## The proofs

| Model | What holds | Who is the attacker |
| --- | --- | --- |
| 1 | Nobody can tell which person drew which token | Everyone else together, with every key |
| 2 | Nobody can tell what a card voted | All auditors, the ballot box and other voters. The vote key and one mixer are honest. |
| 3 | A matching code means that vote is on the record, and nothing is recorded without the cast key | The phone, the network and the ballot box. Three auditors are honest and the card was private. |
| 4 | Each counted vote has its own person who used their ID | The network, the ballot box and some stolen IDs. Three auditors are honest. |

They treat the cryptography as perfect and look at the protocol. They don't cover
the code, timing, the split keys, the mixers' proofs or the count's three rounds.

## What is not solved

- **Swiss Post's application is not used.** Its license doesn't let its code go into
  other software, it takes one vote for each card, and it needs all its control
  components. Only the open libraries fit this design. The protocol around them is
  new, and new voting protocols are often wrong.
- **The HSMs are software,** one product for all twelve. Real holders need hardware
  from different makers. Standard HSM commands also can't make the proof that each
  opening needs, so a holder's share is in its server's memory while it counts.
- **Making the token key trusts the auditors to follow the steps.** Two curious
  auditors learn nothing. One that cheats while the key is made could weaken it or
  stop it.
- **An auditor sees the token and card of each ballot,** and the time. With a list of
  who got which envelope, that shows who voted, though not what. The office must not
  keep such a list.
- **The print office sees every code** while it prints. If it leaks them to malware,
  a changed vote could go unnoticed. The test votes are the only other check.
- **A test vote can be spotted** if an auditor tells malware which cards are its own.
- **An auditor who leaves for good stops the count,** because its test votes would
  stay hidden. It must come back or hand over its database.
- **The IDs are made up.** A real vote needs a digital ID with a signing key.
- **Services share one password** and talk without TLS on Docker's network. The page
  passes requests on, so its server sees what the auditors see.
- **All parties run on one machine here.** They are only separate if separate
  organisations run them.
- **Both checkers have one author.** They need unrelated teams.
- **The ten days are simulated.** So are the voters and the choice of test cards.
- **It is slow.** Shuffles and proofs use 3072-bit numbers. The
  count took over 4 minutes a question for about 35 ballots, with every party on 4
  shared cores. A large vote needs far more machines, or a faster curve.

## Tests

```sh
cd go && go test ./...                                   # keys made together, Swiss Post's own test values
RECORD=$PWD/../out/record.json go test ./cmd/check       # false records signed by the log and three auditors
cd ../java && mvn test                                   # needs crypto-primitives installed, see java/Dockerfile
```
