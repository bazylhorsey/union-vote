#!/bin/sh
# Proves every model and compares with what each one should give. The queries
# expected to be false show that the model can get that far at all.
cd "$(dirname "$0")"
bad=0
expect() { # file, wanted "is true", wanted "is false"
  out=$(proverif "$1.pv" | grep RESULT)
  echo "== $1"; echo "$out"
  t=$(echo "$out" | grep -c 'is true\.'); f=$(echo "$out" | grep -c 'is false\.')
  [ "$t $f" = "$2 $3" ] || { echo "  UNEXPECTED: wanted $2 true and $3 false"; bad=1; }
}
expect 1-who-drew-which-token 1 0
expect 2-what-was-voted 1 0
expect 3-code-card 3 1
expect 4-one-person-one-vote 2 1
[ $bad = 0 ] && echo "all four models hold"
exit $bad
