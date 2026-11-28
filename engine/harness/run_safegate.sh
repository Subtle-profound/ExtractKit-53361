#!/system/bin/sh
# Pure-shell safe-gate runner: each chain2 process gets fresh carrier fds;
# stop as soon as SELinux turns permissive (the phase A goal) or runs end.
BIN=/data/local/tmp/ek56661
OUT=/data/local/tmp/safegate.out
N=${1:-3}
ATT=${2:-300}
: > "$OUT"
i=0
while [ "$i" -lt "$N" ]; do
  i=$((i+1))
  echo "=== RUN $i ===" >> "$OUT"
  "$BIN" chain2 --attempts "$ATT" --gate 0 --safegate 1 --target selinux >> "$OUT" 2>&1
  RC=$?
  ENF=$(cat /sys/fs/selinux/enforce 2>/dev/null)
  echo "=== RUN $i rc=$RC enforce=$ENF" >> "$OUT"
  if [ "$ENF" = "0" ]; then
    echo "=== PHASE_A_OK ===" >> "$OUT"
    break
  fi
done
echo DONE_SAFEGATE >> "$OUT"
