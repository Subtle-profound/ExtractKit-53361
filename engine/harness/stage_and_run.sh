#!/system/bin/sh
# Cold-boot staging + full 56661 -> KernelSU test.
# Run as shell (Shizuku):
#   priv 'sh /sdcard/cccodroid/ek56661/stage_and_run.sh'
# /data/local/tmp may be cleared by the boot, so always re-stage from the
# persistent release directory first.
R=/sdcard/cccodroid/ek56661
D=/data/local/tmp
for f in ek56661 ek56661-post.sh ksu_chain.sh hb-manager.ko ksud-cleanroom ko_patch syms_kernel.txt; do
  cp "$R/$f" "$D/$f" || { echo "STAGE_FAIL=$f"; exit 1; }
done
chmod 755 "$D/ek56661" "$D/ek56661-post.sh" "$D/ksu_chain.sh" \
          "$D/ko_patch" "$D/ksud-cleanroom"
chmod 644 "$D/hb-manager.ko" "$D/syms_kernel.txt"
REL=$(uname -r)
TOKEN=$(echo "$REL" | sed -n 's/.*-g\([0-9a-f]*\).*/g\1/p')
if [ -f "$R/ek56661-$TOKEN.profile" ]; then
  cp "$R/ek56661-$TOKEN.profile" "$D/ek56661.profile"
  export EK56661_PROFILE="$D/ek56661.profile"
  echo "PROFILE=$R/ek56661-$TOKEN.profile"
else
  echo "PROFILE_MISSING token=$TOKEN"
fi
echo "STAGED engine=$(wc -c < "$D/ek56661") bytes"
EK56661_ENGINE="$D/ek56661" sh "$D/ksu_chain.sh"
RC=$?
ENF=$(cat /sys/fs/selinux/enforce 2>/dev/null)
echo "FINAL_RC=$RC FINAL_ENFORCE=$ENF"
if [ "$ENF" != "1" ]; then
  echo "WARNING=selinux_permissive_reboot_or_restore"
fi
exit "$RC"
