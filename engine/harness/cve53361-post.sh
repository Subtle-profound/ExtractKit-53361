#!/system/bin/sh
# Standalone 56661 -> KernelSU post chain.
#
# This script deliberately does not call any other CVE engine, agent mode or
# splice another chain.  The wrapper (ksu_chain.sh) opens the
# permissive window with the same 56661 engine's --target selinux before the
# cred stage; this post only consumes that window.  The caller must also
# guarantee a restore path if this post fails halfway, because the 56661
# capability set has no CAP_MAC_ADMIN.
#
# Inputs (already staged):
#   /data/local/tmp/ek56661_slide            this boot's KASLR slide
#   /data/local/tmp/hb-manager-patched.ko    patched for that slide
#   /data/local/tmp/ksud-cleanroom           pinned ksud
#   /data/local/tmp/ek56661             this branch's engine (loadko)
# Every exit writes ek56661.done; the wrapper prints HB_CHAIN_DONE only
# after that file appears.
D=/data/local/tmp
ENGINE=$(cat "$D/ek56661_engine" 2>/dev/null)
[ -n "$ENGINE" ] || ENGINE="$D/ek56661"
DONE="$D/ek56661.done"
STATUS=1
SU_PROBE_OK=0
# The root child is exec'd with an empty environment.  The wrapper/app writes
# the KSU options here while the device is still permissive.
[ -f "$D/ek56661_options" ] && . "$D/ek56661_options"
# Accept both the current uppercase keys and older lowercase ones.
ALLOW_SHELL="${ALLOW_SHELL:-${allow_shell:-1}}"
SELINUX_HIDE="${SELINUX_HIDE:-${selinux_hide:-0}}"
# KSU features the app exposes through its MagicRoot options.  They are
# applied through `ksud feature set` while the permissive window is open
# (under enforcing the post child cannot even stat the su path).
SU_COMPAT="${SU_COMPAT:-${su_compat:-1}}"
KERNEL_UMOUNT="${KERNEL_UMOUNT:-${kernel_umount:-1}}"
ADB_ROOT="${ADB_ROOT:-${adb_root:-0}}"
MANAGER_PKG="${MANAGER_PKG:-}"
# /data/system/packages.list mode saved by the FinaSU crowning step (4.5);
# restored right after the scan and again from the exit trap.
PL_ORIG_MODE=""

restore_packages_mode() {
  [ -n "$PL_ORIG_MODE" ] || return 0
  chmod "$PL_ORIG_MODE" /data/system/packages.list 2>/dev/null
  if [ "$(stat -c %a /data/system/packages.list 2>/dev/null)" != "$PL_ORIG_MODE" ]; then
    for RSU in /data/adb/ksu/bin/su /system/bin/su; do
      [ -x "$RSU" ] || continue
      /system/bin/timeout 15 "$RSU" -c "chmod $PL_ORIG_MODE /data/system/packages.list" >/dev/null 2>&1
      [ "$(stat -c %a /data/system/packages.list 2>/dev/null)" = "$PL_ORIG_MODE" ] && break
    done
  fi
  PL_ORIG_MODE=""
}

write_done() {
  restore_packages_mode
  ENF=$(cat /sys/fs/selinux/enforce 2>/dev/null)
  # Early failures (before step 4) must not leave the device permissive.
  # Try the direct write first: this child is uid 0, and while the window is
  # still permissive the SELinux setenforce avc check is permissive-allowed,
  # so writing the selinuxfs file needs no CAP_MAC_ADMIN.  The su path below
  # is the fallback for the case where that write is denied.
  if [ "$ENF" != "1" ]; then
    printf '1' > /sys/fs/selinux/enforce 2>/dev/null
    ENF=$(cat /sys/fs/selinux/enforce 2>/dev/null)
  fi
  if [ "$ENF" != "1" ]; then
    for SU in /data/adb/ksu/bin/su /system/bin/su; do
      [ -x "$SU" ] || continue
      /system/bin/timeout 15 "$SU" -c 'setenforce 1' >/dev/null 2>&1
      ENF=$(cat /sys/fs/selinux/enforce 2>/dev/null)
      [ "$ENF" = "1" ] && break
    done
  fi
  OK=0
  [ "$STATUS" -eq 0 ] && OK=1
  echo "EK56661_DONE=$OK rc=$STATUS enforce=$ENF" > "$DONE"
}
trap 'write_done' EXIT

log() { echo "[post56661] $*"; }

log "uid=$(id -u) $(grep '^CapEff:' /proc/self/status 2>/dev/null)"
ENF_BEFORE=$(cat /sys/fs/selinux/enforce 2>/dev/null)
log "slide=$(cat "$D/ek56661_slide" 2>/dev/null) enforce_before=$ENF_BEFORE"
if [ "$ENF_BEFORE" != "0" ]; then
  log "requires an already-permissive window; no other CVE chain is spliced in"
  exit 1
fi
[ -f "$D/hb-manager-patched.ko" ] || {
  log "missing $D/hb-manager-patched.ko for this boot's slide"
  exit 1
}
[ -x "$ENGINE" ] || {
  log "missing engine $ENGINE"
  exit 1
}

# 1) Stage ksud and create the same su/ksud links the other routes create
#    in their install step.  Without these symlinks the su path never appears
#    and a long poll only wastes time (Fina/Nova managers do not create it
#    for us).  This is KSU userspace setup, not another CVE chain.
# A previous manager may have left /data/adb/ksu or .../bin as a symlink or
# plain file; ksud install() refuses that.  Move it aside first.
for p in /data/adb/ksu /data/adb/ksu/bin; do
  if [ -L "$p" ] || { [ -e "$p" ] && [ ! -d "$p" ]; }; then
    mv "$p" "$p.bak" 2>/dev/null || rm -f "$p"
  fi
done
mkdir -p /data/adb /data/adb/ksu/bin
cp "$D/ksud-cleanroom" /data/adb/ksud
KSUD_RC=$?
chmod 755 /data/adb/ksud
# No direct relabel here.  This root child has no CAP_MAC_ADMIN, so
# lsetxattr(security.selinux) on /data/adb/ksud only ever returned EINVAL
# and the misleading EK56661_RELABEL=rc=-1 line.  The capability exists only
# in the fallback's KSU su child (ksu domain); it relabels /data/adb/ksud
# immediately before its own `ksud install`, which is the effective point.
rm -f /data/adb/ksu/bin/su /data/adb/ksu/bin/ksud
ln -s /data/adb/ksud /data/adb/ksu/bin/su
ln -s /data/adb/ksud /data/adb/ksu/bin/ksud
echo "EK56661_KSUD_RC=$KSUD_RC"
echo "EK56661_KSU_LINKS=ok"
# This check runs while the wrapper's permissive window is still open.  The
# other routes see the symlink immediately here; after KSU's module init
# restores enforcing the root child may no longer be allowed to stat it.
if [ -x /system/bin/su ] || [ -x /data/adb/ksu/bin/su ]; then
  echo "EK56661_SU_READY=1"
else
  echo "EK56661_SU_READY=0"
fi
[ "$KSUD_RC" -eq 0 ] || exit 1

# 1.5) Keep the wrapper's permissive window across the module load.  This
#      LKM's late-load init calls setenforce(true) whenever getenforce() is 0,
#      so loading it used to close the window the install still needs: the
#      first su then ran under enforcing against the still-unlabelled
#      /data/adb/ksud and failed silently, and the post had to re-open the
#      window with another chain2 run (~2.6 s).
#      patchko finds that branch through the ELF symbol and relocation tables
#      and flips tbnz -> tbz, so it is manager/flavor-agnostic: when the
#      expected shape is absent it prints fail and leaves the file untouched,
#      and the post keeps the old permissive-fallback behaviour.  It cannot
#      make an enforcing boot permissive: if getenforce() is 1 the module
#      still executes setenforce(1) on an already-enforcing system.
PATCHKO_OUT=$("$ENGINE" patchko "$D/hb-manager-patched.ko" 2>&1)
echo "$PATCHKO_OUT"
case "$PATCHKO_OUT" in
  *"EK56661_PATCHKO=ok"*) PATCHKO_OK=1 ;;
  *) PATCHKO_OK=0 ;;
esac
echo "EK56661_PATCHKO_OK=$PATCHKO_OK"

# 2) Load the manager LKM with the 56661 engine's own loadko mode.  The root
#    child's capability set includes CAP_SYS_MODULE.
#    If a kernelsu module is already live (for example the App's 99491 chain
#    loaded it just before this chain), a second finit_module would fail
#    EEXIST and abort the whole post; reuse the live module instead.
if awk '{print $1}' /proc/modules 2>/dev/null | grep -qx kernelsu; then
  echo "EK56661_LOADKO=skipped_already_live"
  MOD_OK=1
else
  LOAD_PARAMS="allow_shell=${ALLOW_SHELL:-1}"
  # su_compat is a load-time static key; mirror MagicRoot and pass
  # force_feature=su_compat:0 when the user turned it off.  force_feature is
  # optional: the kernel rejects unknown parameters, so only send it when the
  # non-default value is requested.
  [ "$SU_COMPAT" = "0" ] && LOAD_PARAMS="$LOAD_PARAMS force_feature=su_compat:0"
  LOAD_OUT=$("$ENGINE" loadko "$D/hb-manager-patched.ko" "$LOAD_PARAMS" 2>&1)
  echo "$LOAD_OUT"
  case "$LOAD_OUT" in
    *"EK56661_LOADKO=rc=0"*) MOD_OK=1 ;;
    *) MOD_OK=0 ;;
  esac
fi
LOAD_RC=1
[ "$MOD_OK" -eq 1 ] && LOAD_RC=0
echo "EK56661_LOADKO_RC=$LOAD_RC"
# Did the just-loaded module re-enable enforcing (patchko unavailable or
# skipped)?  Publish it before deciding the install path.
ENF_AFTER_LOADKO=$(cat /sys/fs/selinux/enforce 2>/dev/null)
echo "EK56661_ENF_AFTER_LOADKO=$ENF_AFTER_LOADKO"
[ "$MOD_OK" -eq 1 ] || exit 1

# 3) ksud install.  With the symlinks above the su path is immediately
#    visible, so keep the poll short; if the manager's su mode cannot run the
#    install, fall back to a 56661-native permissive window and run ksud
#    directly as the root child.  Never leave enforcing unknown.
SETUP_OK=0
if [ "$ENF_AFTER_LOADKO" != "0" ]; then
  # The module re-enabled enforcing and patchko could not keep the window
  # open on this LKM.  The unlabelled /data/adb/ksud cannot be executed from
  # the shell domain now, so skip the doomed su attempt and let the 56661
  # permissive fallback below re-open the window first (the behaviour every
  # flavour had before patchko existed).
  echo "EK56661_SETUP_NEEDS_WINDOW=1"
elif [ "${ALLOW_SHELL:-1}" = "1" ]; then
  for SU in /data/adb/ksu/bin/su /system/bin/su; do
    [ -x "$SU" ] || continue
    # The ksu-domain su child is the only context with CAP_MAC_ADMIN, so the
    # ksu_file relabel must run inside this su invocation (the root child's
    # direct relabel only ever returned EINVAL).  Without it the su install
    # of an unlabelled ksud fails and the post falls back to a fresh
    # permissive engine run (minutes); with it the install succeeds at once.
    OUT=$(/system/bin/timeout 60 "$SU" -c "$ENGINE relabel /data/adb/ksud; /data/adb/ksud install; echo EK56661_KS_INSTALL=\$?" 2>&1)
    echo "$OUT"
    case "$OUT" in
      *"EK56661_KS_INSTALL=0"*) SETUP_OK=1; SU_PROBE_OK=1; break ;;
    esac
  done
fi
if [ "$SETUP_OK" -eq 0 ]; then
  echo "EK56661_SETUP_FALLBACK=permissive"
  "$ENGINE" --profile "$D/ek56661.profile" chain2 --attempts 300 --gate 0 --safegate 1 --target selinux 2>&1 | tail -20
  ENF_FB=$(cat /sys/fs/selinux/enforce 2>/dev/null)
  echo "EK56661_FALLBACK_ENFORCE=$ENF_FB"
  if [ "$ENF_FB" = "0" ]; then
    # Retry through KSU su while permissive: its ksu-domain child has
    # CAP_MAC_ADMIN, so it can relabel ksud (the root child above cannot)
    # and run the manager's own ksud install.  This is the reference
    # ksu_install_userspace path.
    if [ "$SETUP_OK" -eq 0 ] && [ "${ALLOW_SHELL:-1}" = "1" ]; then
      for SU in /data/adb/ksu/bin/su /system/bin/su; do
        [ -x "$SU" ] || continue
        SUCMD="$ENGINE relabel /data/adb/ksud; /data/adb/ksud install; echo EK56661_KS_INSTALL=\$?"
        OUT=$(/system/bin/timeout 60 "$SU" -c "$SUCMD" 2>&1)
        echo "$OUT"
        case "$OUT" in
          *"EK56661_KS_INSTALL=0"*) SETUP_OK=1; SU_PROBE_OK=1; echo "EK56661_SU_PROBE=ok"; break ;;
        esac
      done
    fi
    if [ "$SETUP_OK" -eq 0 ]; then
      OUT=$(/system/bin/timeout 120 /data/adb/ksud install 2>&1)
      DRC=$?
      echo "$OUT"
      echo "EK56661_KS_INSTALL_DIRECT_RC=$DRC"
      [ "$DRC" -eq 0 ] && SETUP_OK=1
    fi
    # Prove the userspace while the window is still permissive.  After
    # enforcing returns the post child may no longer stat the path, so the
    # final probe must not be the only (or first) check.
    if [ "$SETUP_OK" -eq 1 ] && [ "$SU_PROBE_OK" -eq 0 ] && [ "${ALLOW_SHELL:-1}" = "1" ]; then
      for SU in /data/adb/ksu/bin/su /system/bin/su; do
        [ -x "$SU" ] || continue
        P=$(/system/bin/timeout 20 "$SU" -c 'id' 2>&1)
        echo "$P" | tail -3
        case "$P" in
          *"uid=0"*) SU_PROBE_OK=1; echo "EK56661_SU_PROBE=ok"; break ;;
        esac
      done
    fi
  fi
fi
log "EK56661_SETUP_OK=$SETUP_OK enforce=$(cat /sys/fs/selinux/enforce 2>/dev/null)"

# 3.5) No dynamic-manager step here.  FinaSU is crowned after the feature
#      step (4.5) while the permissive window is still open; see the long
#      explanation there.  `ksud dynamic set-uid` still returns E0005 after a
#      successful crowning on this kernel, so it must never gate the chain.

# 3.6) Manager registration via the manager's own ksud late-load (MagicRoot
#      98260 style).  The LKM is already live, so late-load only runs the
#      userspace stages and registers --package-name.  Never chmod/rename
#      packages.list; late-load owns manager recognition.
LATELOAD=skipped
if [ "$SETUP_OK" -eq 1 ] && [ -n "$MANAGER_PKG" ]; then
  KERNEL=$(uname -r 2>/dev/null)
  KMI_ANDROID=$(printf '%s' "$KERNEL" | sed -n 's/.*android\([0-9][0-9]*\).*/\1/p')
  KMI_VER=$(printf '%s' "$KERNEL" | cut -d. -f1,2)
  if [ -n "$KMI_ANDROID" ] && [ -n "$KMI_VER" ]; then
    KMI="android${KMI_ANDROID}-${KMI_VER}"
  else
    KMI=android16-6.12
  fi
  LDP="/data/local/tmp/HyperBreak/ksu:/data/adb/ksu/lib64:/data/adb/ksu/lib"
  LL_ALLOW=""
  [ "$ALLOW_SHELL" = "1" ] && LL_ALLOW=" --allow-shell"
  echo "EK56661_LATELOAD_BEGIN kmi=$KMI pkg=$MANAGER_PKG"
  for SU in /data/adb/ksu/bin/su /system/bin/su; do
    [ -x "$SU" ] || continue
    OUT=$(/system/bin/timeout 60 "$SU" -c \
      "export LD_LIBRARY_PATH='$LDP'; /data/adb/ksud late-load --kmi '$KMI' --package-name '$MANAGER_PKG'$LL_ALLOW; echo EK56661_LATELOAD_RC=\$?" 2>&1)
    echo "$OUT" | tail -10
    case "$OUT" in
      *"EK56661_LATELOAD_RC=0"*) LATELOAD=ok; break ;;
      *) LATELOAD=fail ;;
    esac
  done
fi
echo "EK56661_LATELOAD=$LATELOAD"

# 4) Apply the requested KSU features while the window is still permissive.
#    The post child is root but stays in the shell domain, so under enforcing
#    it cannot even stat /data/adb/ksu/bin/su; running this step after the
#    enforcing restore is why the feature request always reported skipped.
#    Features ride on the su that was already proven during the install.
#    The wrapper passes the values through /data/local/tmp/ek56661_options.
SU_PATH=""
for SU in /data/adb/ksu/bin/su /system/bin/su; do
  [ -x "$SU" ] || continue
  SU_PATH="$SU"
  break
done
FEATURES_APPLIED=""
if [ "$SETUP_OK" -eq 1 ]; then
  if [ "$ALLOW_SHELL" != "1" ]; then
    # The user opted out of shell su; module+ksud success is the verdict.
    echo "EK56661_SU=skipped"
    [ "$SELINUX_HIDE" = "1" ] && echo "EK56661_SELINUX_HIDE=skipped"
  elif [ "$SU_PROBE_OK" = "1" ]; then
    echo "EK56661_SU=ok"
    if [ -n "$SU_PATH" ]; then
      # One `feature list` over the already-proven su replaces four
      # `feature set` spawns: apply only the values that differ.  The list
      # also answers selinux_hide, so the get is only a fallback.
      LD="LD_LIBRARY_PATH=/data/adb/ksu/lib64:/data/adb/ksu/lib"
      FEATURE_LIST=$(/system/bin/timeout 45 "$SU_PATH" -c "$LD /data/adb/ksud feature list" 2>/dev/null)
      KFV=$(printf '%s\n' "$FEATURE_LIST" | awk '
        /^\[/ {
          v = ($0 ~ /^\[ENABLED \(1\)\]/) ? 1 : 0
          n = $0
          sub(/^\[[^]]*\] /, "", n)
          sub(/ \(ID=.*/, "", n)
          if (n != "") print n "=" v
        }')
      feat_has() {
        printf '%s\n' "$KFV" | grep -qx "$1=$2"
      }
      APPLY_CMD=""
      for _pair in "su_compat=$SU_COMPAT" "kernel_umount=$KERNEL_UMOUNT" \
                   "selinux_hide=$SELINUX_HIDE" "adb_root=$ADB_ROOT"; do
        _n=${_pair%%=*}
        _v=${_pair#*=}
        if feat_has "$_n" "$_v"; then
          echo "EK56661_FEATURE_${_n}=${_v}"
          FEATURES_APPLIED="$FEATURES_APPLIED ${_n}=${_v}"
        else
          APPLY_CMD="$APPLY_CMD /data/adb/ksud feature set $_n $_v >/dev/null 2>&1 && echo \"EK56661_FEATURE_${_n}=${_v}\" || echo \"EK56661_FEATURE_${_n}=unsupported_or_failed\";"
        fi
      done
      unset _pair _n _v
      if [ -n "$APPLY_CMD" ]; then
        SET_OUT=$(/system/bin/timeout 45 "$SU_PATH" -c "$LD; $APPLY_CMD" 2>&1)
        printf '%s\n' "$SET_OUT" | grep '^EK56661_FEATURE_' || true
        while read -r _l; do
          case "$_l" in
            EK56661_FEATURE_*=unsupported_or_failed) ;;
            EK56661_FEATURE_*=*) FEATURES_APPLIED="$FEATURES_APPLIED ${_l#EK56661_FEATURE_}" ;;
          esac
        done <<EOF
$SET_OUT
EOF
      fi
      if [ "$SELINUX_HIDE" = "1" ]; then
        if feat_has selinux_hide 1; then
          echo "EK56661_SELINUX_HIDE=ok"
        else
          HG=$(/system/bin/timeout 45 "$SU_PATH" -c "$LD /data/adb/ksud feature get selinux_hide" 2>&1)
          printf '%s\n' "$HG" | tail -4
          case "$HG" in
            *"Status: enabled"*) echo "EK56661_SELINUX_HIDE=ok" ;;
            *) echo "EK56661_SELINUX_HIDE=fail" ;;
          esac
        fi
      fi
    elif [ "$SELINUX_HIDE" = "1" ]; then
      echo "EK56661_SELINUX_HIDE=skipped"
    fi
  else
    # allow_shell=1 but no working su: do not report a root the manager
    # cannot use.  The app treats this as a failed run.
    echo "EK56661_SU=fail"
    [ "$SELINUX_HIDE" = "1" ] && echo "EK56661_SELINUX_HIDE=fail"
  fi
  [ -n "$FEATURES_APPLIED" ] && echo "EK56661_FEATURES=$FEATURES_APPLIED"
fi

# 4.5) FinaSU manager crowning.  FinaSU 1.7's kernelsu.ko snapshots
#      ksu_cred = prepare_creds() at init, i.e. the creds of the task that
#      finit_module'd it.  The 56661 root child's capability word is the
#      cred address high half (0xffffffXX: SETUID/FSETID/FOWNER/SYS_MODULE,
#      but never bits 0..2), so it has no CAP_DAC_OVERRIDE and no
#      CAP_DAC_READ_SEARCH.  do_track_throne() opens
#      /data/system/packages.list (0640 system:package_info) under that
#      cred, fails EACCES (-13) and never crowns the manager: su works, but
#      the manager UI checks is_manager() and keeps showing "not installed".
#      A late-loaded LKM also never sees a packages.list event (the boot
#      already finished), so nothing else triggers the scan.
#      During the permissive window, make packages.list world-readable,
#      force the scan through the manager's own dynamic-manager ioctl
#      (SET_DYNAMIC_MANAGERS always requests a throne rescan), then restore
#      the mode.  `dynamic set-uid` verifies the appid through the dynamic
#      app table, which the built-in trusted key never populates, so it
#      returns E0005 even after a successful crowning; the verdict comes
#      from a new "Crowning manager" line in dmesg instead.  Best effort:
#      this step never gates the su/KSU result.
MANAGER_STATE=skipped
MANAGER_UID=""
case "$MANAGER_PKG" in
  me.yuki.fina*)
    if [ "$SETUP_OK" -eq 1 ] && [ -n "$SU_PATH" ] \
       && [ "$(cat /sys/fs/selinux/enforce 2>/dev/null)" = "0" ]; then
      MANAGER_STATE=fail
      LDP="${LDP:-/data/local/tmp/HyperBreak/ksu:/data/adb/ksu/lib64:/data/adb/ksu/lib}"
      MANAGER_UID=$(/system/bin/timeout 20 "$SU_PATH" -c \
        "cmd package list packages -U '$MANAGER_PKG'" 2>/dev/null \
        | sed -n 's/.*uid:\([0-9][0-9]*\).*/\1/p' | head -1)
      if [ -n "$MANAGER_UID" ] \
         && /system/bin/timeout 20 "$SU_PATH" -c '/data/adb/ksud dynamic --help' >/dev/null 2>&1; then
        PL_ORIG_MODE=$(/system/bin/timeout 15 "$SU_PATH" -c \
          'stat -c %a /data/system/packages.list' 2>/dev/null)
        [ -n "$PL_ORIG_MODE" ] || PL_ORIG_MODE=640
        /system/bin/timeout 15 "$SU_PATH" -c \
          'chmod 0644 /data/system/packages.list' >/dev/null 2>&1
        CROWN_BEFORE=$(/system/bin/timeout 20 "$SU_PATH" -c 'dmesg' 2>/dev/null \
          | grep 'Crowning manager:' | tail -1)
        SCAN_OUT=$(/system/bin/timeout 60 "$SU_PATH" -c \
          "export LD_LIBRARY_PATH='$LDP'; /data/adb/ksud dynamic set-uid $MANAGER_UID" 2>&1)
        CROWN_AFTER=$(/system/bin/timeout 20 "$SU_PATH" -c 'dmesg' 2>/dev/null \
          | grep 'Crowning manager:' | tail -1)
        restore_packages_mode
        case "$CROWN_AFTER" in
          *"$MANAGER_PKG(uid=$MANAGER_UID)"*)
            if [ "$CROWN_AFTER" != "$CROWN_BEFORE" ]; then
              MANAGER_STATE=crowned
            fi ;;
        esac
        printf '%s\n' "$SCAN_OUT" | tail -2
      fi
      # Drop any manager process started before the crowning so the next
      # launch queries the new kernel state instead of a stale ViewModel.
      if [ "$MANAGER_STATE" = "crowned" ]; then
        /system/bin/timeout 15 "$SU_PATH" -c "am force-stop '$MANAGER_PKG'" >/dev/null 2>&1
      fi
    fi ;;
esac
echo "EK56661_MANAGER=$MANAGER_STATE uid=$MANAGER_UID"

# 5) Restore enforcing even when setup failed, and publish the actual state
#    before the failure exit so the app cannot misreport it as permissive.
#    Direct write first (uid 0 + permissive window => the setenforce avc
#    check is permissive-allowed and no CAP_MAC_ADMIN is needed); the su
#    path is the fallback when that write is denied.  A chain must never
#    leave the device permissive.
printf '1' > /sys/fs/selinux/enforce 2>/dev/null
if [ "$(cat /sys/fs/selinux/enforce 2>/dev/null)" != "1" ]; then
  for SU in /data/adb/ksu/bin/su /system/bin/su; do
    [ -x "$SU" ] || continue
    /system/bin/timeout 15 "$SU" -c 'setenforce 1' >/dev/null 2>&1
    [ "$(cat /sys/fs/selinux/enforce 2>/dev/null)" = "1" ] && break
  done
fi
ENF=$(cat /sys/fs/selinux/enforce 2>/dev/null)
echo "EK56661_ENFORCE=$ENF"
if [ "$SETUP_OK" -ne 1 ]; then
  [ "$ENF" = "1" ] || STATUS=1
  exit 1
fi
if [ "$ENF" = "1" ]; then
  STATUS=0
else
  STATUS=1
fi
exit "$STATUS"
