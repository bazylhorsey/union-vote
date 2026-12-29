#!/bin/sh
# Gives a key-holder its software security module on the first start.
set -eu
export SOFTHSM2_CONF=/data/softhsm2.conf
if [ ! -f "$SOFTHSM2_CONF" ]; then
  mkdir -p /data/tokens
  printf 'directories.tokendir = /data/tokens\nobjectstore.backend = file\nlog.level = ERROR\n' > "$SOFTHSM2_CONF"
  softhsm2-util --init-token --free --label holder --pin "$HSM_PIN" --so-pin "$HSM_PIN" > /dev/null
fi
exec java $JAVA_OPTS -cp '/app/core.jar:/app/lib/*' vote.Main holder
