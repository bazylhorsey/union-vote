# Protocol

Version `ddv1`. The Rust and Go checkers share no code or libraries, but they have
the same author. A real vote needs checkers from unrelated teams, each written
from a fuller version of this file.

## Parties

| Party | Holds | Trusted for |
| --- | --- | --- |
| 5 auditors, any 3 act | shares of the token key and the code key, the roll, the cast-key list | not inventing voters. Three together could. |
| 12 key-holders, any 7 act | shares of the vote key and the tag key | not opening votes early. Seven together could. |
| 3 mixers | nothing lasting | hiding who sent what. One honest mixer is enough. |
| Log and 5 witnesses (the auditors) | signing keys | nothing: anyone can check them |
| Print office | every card, until it is mailed | keeping cards secret |
| Voter | ID key, token secret, paper card | |

## Building blocks

- Group: ristretto255. `g` is its base point.
- `H(label, parts...)` is SHA-512 over each part with its length in front as a
  4-byte big-endian number, the label first. Reduced mod the group order it gives
  a number. Put through the ristretto map it gives a point.
- Sealing: ElGamal, `(g^r, M * pk^r)`. A list of ciphertexts is their 32-byte
  points in a row, in base64.
- Split keys: each holder deals a random polynomial and proves they know its
  constant term. The key is the sum. No dealer.
- Using a share: a holder raises a list of points to their share, with one
  Chaum-Pedersen proof over a random combination of the list.
- "One of these": the usual OR proof.
- Shuffle: Terelius-Wikström, with rows of many ciphertexts that move together.
  Its bases are hashes, so no mixer can pick them.
- Tokens: RFC 9474 blind RSA (2048-bit, SHA-384, PSS), signed in parts the way
  Shoup described in 2000. A finished token is an ordinary RSA-PSS signature.
- Record: RFC 6962 Merkle tree. Checkpoints are C2SP signed notes with
  `cosignature/v1` lines.

## A vote, step by step

1. **Draw.** The phone picks a secret `t`. The token is `T = g^t`. The phone blinds
   it, signs the request with the member's ID and sends it to the auditors. Each
   checks the roll and that nobody drew for this person before, then signs its
   part. The record gets a sealed line for the person, never a name.
2. **Seal.** A ballot is eleven ciphertexts: `T`, its signature in nine pieces,
   and the choice. It carries proof that the sender knows `t` and all the
   randomness, and that the choice is on the list.
3. **At the door.** The phone opens `T` and its signature to the auditors, but not
   `t` and not the choice. They check it, check the cast key of this card line and
   that the line is unused, then sign the ballot. The ballot goes on the record,
   without the card number.
4. **Code.** For card line secret `k`, the phone also sent `P = M^k` with proof that
   `M` is the sealed choice. Once the ballot is on a co-signed record, each auditor
   raises `Hash(card, line, P)` to its share of the code key. Three parts give the
   code. The auditors can't get `M` back from `P`.
5. **Vote again.** Same token, next line of the card.

## The count

1. **Test votes.** Each is opened and checked against the sealed lines published
   before. The record's hash at the time of the draw decides the choice it had to
   carry. Test ballots leave the count here.
2. **Shuffle 1.** Each row also carries its sealed place in line.
3. **Repeats.** Key-holders raise each sealed token to the secret tag key and open
   the result. Equal tags mean the same token. In each group the newest stays. For
   the others, a proof shows that `newer - older - 1` is a sum of 16 sealed bits, so
   it can't be negative. Nobody outside learns the places.
4. **Shuffle 2.** Tokens and signatures are opened. False ones are dropped.
5. **Shuffle 3.** The choices alone. Then they are opened and counted.
6. **Redo rule.** With `f` of `n` test votes wrong and `v` votes counted, about
   `v * f / n` ballots were altered. If twice that reaches the margin, rerun on paper.

## Choices that are easy to get wrong

- **A new card line for each vote.** Return codes and re-voting clash. With one fixed
  code per choice, malware could vote as told, show the right code and then vote
  again unseen. A cast key that exists only on paper stops that.
- **The code function hashes first.** Without the hash, someone with their own card
  could turn their codes into anyone's with simple arithmetic.
- **Twice in the redo rule.** An altered ballot takes one vote from a side and gives
  one to the other, so it moves the margin by two.
- **The token has a secret.** The auditors see the token at the door. Without `t`,
  they still can't vote with it.
- **No blockchain.** The record is a signed log that rivals co-sign. It uses the same
  open formats as Tessera, so a real deployment can put Tessera behind them.
- **No panic PIN.** A fake vote would have to show the right codes too, and then a right
  code would no longer prove that a vote counts. Voting again does the same job.

## Known gaps

- All parties run in one process. There is no network, no storage and no login.
- One dealer makes the RSA key and splits it. A bad dealer could invent voters.
- The print office with one auditor can learn how a card voted, though not whose
  card it is.
- The number of votes for each tag is public. Someone who forces an odd number of
  votes can look for a larger group. Padding with dummy ballots would hide it.
- Someone who keeps the phone or the card until voting ends controls the vote.
- Timing and network addresses are not hidden. The three auditors at a draw and at
  the door could guess that two close events are the same person.
- Fixed at 2048-bit RSA and ristretto255. The record is permanent, and a large
  quantum computer could one day open the ballots on it. A ballot has no name on it.
- One yes-or-no style question. More questions need one token key each, because a
  blind signer can't see which question a token is for.
- No recovery if a phone is lost after the draw.
- No formal proof yet. Tamarin or ProVerif models are still to be written.
