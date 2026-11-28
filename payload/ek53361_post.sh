#!/system/bin/sh
# 9.480 (m13530「做到和上游一模一样 只有ko从管理器中提取」)
# 逐段对齐上游 harness/cve53361-post.sh（464 行）的顺序与判据，唯一替换：
# 上游的 /data/local/tmp/hb-manager-patched.ko 改成「引擎 extractko 从管理器自家 so
# 里按本机 KMI 抽出来的 $D/manager.ko」，其余（stage ksud / patchko / loadko /
# 已 live 跳过 / ksud install 走 su 的 ksu 域 relabel / late-load 注册 / 恢复 enforcing）
# 与上游一一对应。
#
# 上游明确的两条前提，这里照搬：
#   · finit_module 只需要 CAP_SYS_MODULE（root child 的 cap 集里有），不需要 CAP_MAC_ADMIN
#   · relabel /data/adb/ksud 必须发生在 su 子进程（ksu 域）里，root child 自己做只会 EINVAL
PATH=/system/bin:/system/xbin:/data/adb/ksu/bin
D=/data/local/tmp/ek53361
MGR=__MGR__
KSO="__KSU_SO__"
ENGINE=$D/EK-53361
DONE=$D/ksu.done
KO=$D/manager.ko
L=$D/post.log
: > "$L" 2>/dev/null || L=/data/local/tmp/ek53361_post.log
: > "$L" 2>/dev/null || L=/data/local/tmp/ek53361_post.pid.log
: > "$L" 2>/dev/null
ALLOW_SHELL=1
STATUS=1
say() { echo "$@"; echo "$@" >> "$L" 2>/dev/null; }

# ---- 9.500：管理器只在这里拉一次 ----
#   ksud late-load 末尾自己会 am force-stop + am start，但它把 Activity 写死成
#   me.weishu.kernelsu.ui.MainActivity（上游 tiann 的包名），而且不等待驱动就绪：拉起来的
#   那个进程把「未安装」缓存在进程里，杀掉重开才变「工作中」。
#   这里先 force-stop 掉它，再按 mgr 包名解析真实 LAUNCHER Activity 重启一次。
launch_mgr() {
  [ -n "$MGR" ] || return 0
  /system/bin/am force-stop "$MGR" >/dev/null 2>&1
  sleep 1
  A=$(/system/bin/cmd package resolve-activity --brief -c android.intent.category.LAUNCHER "$MGR" 2>/dev/null | tail -n 1 | tr -d "\r")
  case "$A" in
    */*)
      say "EK53361_MGR_LAUNCH=resolve act=$A"
      /system/bin/am start -n "$A" >/dev/null 2>&1
      ;;
    *)
      say "EK53361_MGR_LAUNCH=fallback pkg=$MGR"
      /system/bin/monkey -p "$MGR" -c android.intent.category.LAUNCHER 1 >/dev/null 2>&1 || \
        /system/bin/am start -a android.intent.action.MAIN -c android.intent.category.LAUNCHER -p "$MGR" >/dev/null 2>&1
      ;;
  esac
}

finish() {
  ENF=$(cat /sys/fs/selinux/enforce 2>/dev/null)
  say "EK53361_ENFORCE=$ENF"
  MOD=$(awk '{print $1}' /proc/modules 2>/dev/null | grep -cx kernelsu)
  [ -n "$MOD" ] || MOD=0
  say "EK53361_MODULE_COUNT=$MOD"
  OK=0
  [ "$STATUS" -eq 0 ] && [ "$MOD" != "0" ] && OK=1
  say "EK53361_KSU_RESULT=$([ "$OK" = 1 ] && echo OK || echo FAIL) module=$MOD rc=$STATUS"
  # 9.500：只有最后这行是 module>0 且 rc=0 时才拉起管理器
  [ "$OK" -eq 1 ] && launch_mgr
  touch "$DONE"
  exit $((1 - OK))
}

say "EK53361_KSU_START uid=$(id -u 2>/dev/null) mgr=$MGR"
[ -n "$MGR" ] || { say "EK53361_KSU_NOMGR=1"; finish; }

# ---- 9.483：管理器 appid（内核只把「签名对得上的管理器」当管理器，#      ksu_manager_appid 由 throne_tracker 按 APK 签名写入，见 kernel/manager_identity.h:42-49）
MGR_APPID=$(stat -c %u "/data/data/$MGR" 2>/dev/null)
[ -n "$MGR_APPID" ] || MGR_APPID=$(cmd package list packages -U "$MGR" 2>/dev/null | grep -o "uid:[0-9]*" | head -n 1 | cut -d: -f2)
[ -n "$MGR_APPID" ] || MGR_APPID=0
MGR_SHORT=$((MGR_APPID % 100000))
say "EK53361_MGR_APPID=$MGR_APPID short=$MGR_SHORT"


# ---- 0) 上游 85-88：没有 permissive 窗口就直接退出，不拼接别的链 ----
ENF_BEFORE=$(cat /sys/fs/selinux/enforce 2>/dev/null)
say "EK53361_KSU_ENF_BEFORE=$ENF_BEFORE"
if [ "$ENF_BEFORE" != "0" ]; then
  say "EK53361_KSU_NEEDS_PERMISSIVE=1"
  finish
fi

# ---- 1) 上游 98-131：stage ksud + 建 su/ksud 符号链接（旧的非目录 symlink 先挪开） ----
BEST=""
[ -x "$D/ksud" ] && BEST=$D/ksud
[ -n "$BEST" ] || { [ -f "$KSO" ] && BEST=$KSO; }
if [ -z "$BEST" ]; then
  APK=$(pm path "$MGR" 2>/dev/null | head -n 1 | sed -e 's/^package://')
  LIBD=$(dirname "$APK")/lib/arm64
  say "EK53361_KSU_APK=$APK LIBD=$LIBD"
  for f in "$LIBD"/*.so; do
    [ -f "$f" ] || continue
    sz=$(wc -c < "$f" 2>/dev/null); [ -n "$sz" ] || continue
    s=0
    grep -qa 'kernelsu\.ko' "$f" 2>/dev/null && s=$((s+6))
    grep -qa 'late-load' "$f" 2>/dev/null && s=$((s+5))
    grep -qa '/data/adb/ksud' "$f" 2>/dev/null && s=$((s+2))
    case "$f" in *ksud*) s=$((s+4));; *kernelsu*) s=$((s+3));; *ksu*) s=$((s+1));; esac
    echo "$s $sz $f"
  done | sort -rn | head -n 1 > $D/score.txt 2>/dev/null
  BEST=$(awk '{print $3}' $D/score.txt 2>/dev/null)
  say "EK53361_KSU_SCORE=$(cat $D/score.txt 2>/dev/null)"
fi
[ -n "$BEST" ] && [ -f "$BEST" ] || { say "EK53361_KSU_NOSO=1"; finish; }
say "EK53361_KSU_SO=$BEST size=$(wc -c < "$BEST" 2>/dev/null)"

for p in /data/adb/ksu /data/adb/ksu/bin; do
  if [ -L "$p" ] || { [ -e "$p" ] && [ ! -d "$p" ]; }; then
    mv "$p" "$p.bak" 2>/dev/null || rm -f "$p"
  fi
done
mkdir -p /data/adb /data/adb/ksu/bin
cp "$BEST" /data/adb/ksud
KSUD_RC=$?
chmod 755 /data/adb/ksud 2>/dev/null
rm -f /data/adb/ksu/bin/su /data/adb/ksu/bin/ksud
ln -s /data/adb/ksud /data/adb/ksu/bin/su
ln -s /data/adb/ksud /data/adb/ksu/bin/ksud
say "EK53361_KSUD_RC=$KSUD_RC"
say "EK53361_KSU_LINKS=ok"
if [ -x /system/bin/su ] || [ -x /data/adb/ksu/bin/su ]; then
  say "EK53361_SU_READY=1"
else
  say "EK53361_SU_READY=0"
fi
[ "$KSUD_RC" -eq 0 ] || finish
KSUD=/data/adb/ksud

# ---- 1.2) ko 来源：优先随包 per-KMI ko（9.501），否则从管理器 so 里抽（上游此处是 hb-manager-patched.ko） ----
REL=$(uname -r 2>/dev/null)
PS=$(getconf PAGE_SIZE 2>/dev/null)
[ -n "$PS" ] || PS=$(getconf PAGESIZE 2>/dev/null)
[ -n "$PS" ] || PS=4096
say "EK53361_KO_REL=$REL pagesize=$PS"
# ---- 9.501：随包的 per-KMI ko（管理器 .so 里 5.10/6.1/6.6/6.12/6.18 一共 8 份，这里只带 6.1/6.6/6.12）
#   管理器 .so 里抽 ko 时若版本比本机内核新/旧（例如 6.6.127 ko 装进 6.1），会有 3~15 个导入内核不认识
#   → finit_module 直接 "Unknown symbol … (err -2)"。同 KMI 的 ko 用同一套导出符号，所以优先用随包那份；
#   只有本机 KMI 没有随包 ko 时才回落到 extractko。
KMI=$(printf '%s' "$REL" | cut -d. -f1,2)
KO_BUNDLE=$D/ko-$KMI.ko
if [ -s "$KO_BUNDLE" ]; then
  KO=$KO_BUNDLE
  say "EK53361_KO=bundled kmi=$KMI path=$KO size=$(wc -c < "$KO" 2>/dev/null)"
elif [ -f "$KO" ]; then
  say "EK53361_KO_REUSE=$KO size=$(wc -c < "$KO" 2>/dev/null)"
else
  EXLOG=$D/extract.log
  : > "$EXLOG" 2>/dev/null
  "$ENGINE" extractko "$BEST" "$D" "$REL" "$PS" > "$EXLOG" 2>&1 &
  EPID=$!
  k=0
  while kill -0 "$EPID" 2>/dev/null && [ "$k" -lt 900 ]; do sleep 0.1; k=$((k+1)); done
  if kill -0 "$EPID" 2>/dev/null; then kill -9 "$EPID" 2>/dev/null; say "EK53361_KO_EXTRACT_TIMEOUT ticks=$k"; fi
  wait "$EPID" 2>/dev/null
  [ -s "$EXLOG" ] && sed 's/^/[extract] /' "$EXLOG" >> "$L" 2>/dev/null
  ERO=$?
  say "EK53361_KO_EXTRACT_RC=$ERO ticks=$k"
  KO=$(sed -n 's/^EK_KO_PATH=//p' "$EXLOG" 2>/dev/null | head -n 1)
  say "EK53361_KO_PATH=$KO"
  say "$(grep -h '^EK_KO=' "$EXLOG" 2>/dev/null | tail -n 1)"
fi
if [ -z "$KO" ] || [ ! -f "$KO" ]; then
  say "EK53361_KO=none manager-so-carried-no-such-kmi"
  finish
fi

# ---- 1.4) 上游 129-145 的 ko_patch 等价物：把 ko 的未定义符号绑成本 boot 的绝对地址 ----
#   内核 simplify_symbols() 只查 st_shndx==SHN_UNDEF 的名字，查不到就 "Unknown symbol
#   X (err -2)" 导致 finit_module 返回 ENOENT（9.480 真机 rc=-1 正是这个）。bindko 把这些
#   符号改成 SHN_ABS + (kallsyms 链接址 + slide)，内核就跳过导出表，只用 st_value 重定位。
SLIDE=""
for f in "$D/slide" "/data/local/tmp/ek53361_slide" "/data/local/tmp/cve53361_slide"; do
  if [ -s "$f" ]; then SLIDE=$(tr -d '[:space:]' < "$f"); break; fi
done
case "$SLIDE" in 0x*) ;; "") echo skip ;; *) SLIDE="0x$SLIDE" ;; esac
# 9.494: 全量 kallsyms。App 会推 `full-<token>.ksyms.gz`（整个 /proc/kallsyms 量级，
#   4 MB~9 MB 压缩后 1 MB~2 MB）；先就地解压，再把 `*.ksyms` 全部合并成一张交给 bindko
#   （bindko 只读一个文件，且 or_insert 先到先得 → 精简表在前、全量表在后补缺）。
mkdir -p "$D/ksyms" 2>/dev/null
for g in "$D"/ksyms/*.ksg "$D"/ksyms/*.ksyms.gz; do
  [ -f "$g" ] || continue
  o=$(printf '%s' "$g" | sed -e 's/\.ksyms\.gz$//' -e 's/\.gz$//' -e 's/\.ksg$//')
  # 9.495: 解压产物必须以 .ksyms 结尾。9.494 用 's/.ksg$//' 得到 full-g554929766a0d，
  #   不以 .ksyms 收尾，下面合并的 full*.ksyms 一个都匹配不上，只剩精简表 271 名。
  case "$o" in *.ksyms) ;; *) o="$o.ksyms" ;; esac
  if [ ! -s "$o" ]; then
    gzip -dc "$g" > "$o" 2>/dev/null || busybox gzip -dc "$g" > "$o" 2>/dev/null
  fi
  if [ -s "$o" ]; then
    say "EK53361_SYMS_GZ=$(basename "$g") -> $(basename "$o") raw=$(wc -c < "$o" 2>/dev/null)"
  else
    say "! EK53361_SYMS_GZ=$(basename "$g") 解压失败（设备没有 gzip/busybox）"
  fi
done
KS=""
if ls "$D"/ksyms/*.ksyms >/dev/null 2>&1; then
  # 先写 .new 再改名：直接覆盖 merged.ksyms 时，若两份 glob 都没命中，会把上一轮的 merged
  # 截成 0 字节，后面 ls|head 又把它挑回来，于是「有表却当空表」。
  cat "$D"/ksyms/ek*.ksyms "$D"/ksyms/full*.ksyms > "$D/ksyms/merged.ksyms.new" 2>/dev/null
  if [ -s "$D/ksyms/merged.ksyms.new" ]; then
    mv -f "$D/ksyms/merged.ksyms.new" "$D/ksyms/merged.ksyms" 2>/dev/null
    KS="$D/ksyms/merged.ksyms"
  else
    rm -f "$D/ksyms/merged.ksyms.new" 2>/dev/null
    KS=$(ls "$D"/ksyms/*.ksyms 2>/dev/null | grep -v 'merged\.ksyms' | head -n 1)
  fi
  if [ -n "$KS" ]; then
    NL=$(grep -c . "$KS" 2>/dev/null)
    NF=$(ls "$D"/ksyms/*.ksyms 2>/dev/null | wc -l | tr -d ' ')
    say "EK53361_SYMS=file lines=$NL files=$NF"
    # 有全量表却只合出几百行 = glob 没吃上，明确喊出来，别让它悄悄退回精简表
    if [ -n "$(ls "$D"/ksyms/full*.ksyms 2>/dev/null)" ] && [ "$NL" -lt 1000 ]; then
      say "! EK53361_SYMS_MERGE_SHORT=1 全量表存在但合并后只有 $NL 行（glob 没匹配上）"
    fi
  fi
fi
# 9.493: 兜底。内置表里除本机外的 profile 没有随包 ksyms（我们不可能替别人的内核带符号表），
#   而 bindko 要的只是「符号名 → 本 boot 绝对地址」。两条来源按优先级：
#     ① 标定产物（9.486 EkSymsStore 从 boot.img 的 kallsyms 解出来，App 推到 $D/ksyms/）
#     ② 运行时自己 dump /proc/kallsyms —— 需要 CAP_SYSLOG（kptr_restrict=2 时连 uid0 都会被
#        清零，那就老实报 blocked，别假装能跑）
if [ -z "$KS" ] || [ ! -s "$KS" ]; then
  KS=""
  mkdir -p "$D/ksyms" 2>/dev/null
  if [ -r /proc/kallsyms ] && ! head -n 1 /proc/kallsyms 2>/dev/null | grep -q '^0000000000000000'; then
    cat /proc/kallsyms > "$D/ksyms/runtime.ksyms" 2>/dev/null
    if [ -s "$D/ksyms/runtime.ksyms" ]; then
      KS="$D/ksyms/runtime.ksyms"
      say "EK53361_SYMS=runtime count=$(wc -l < "$KS" 2>/dev/null)"
    fi
  fi
  if [ -z "$KS" ]; then
    KR=$(cat /proc/sys/kernel/kptr_restrict 2>/dev/null)
    say "EK53361_SYMS=none kptr_restrict=${KR:-?} 读不到地址（缺 CAP_SYSLOG）；先在本机标定 boot.img 再跑"
  fi
fi
say "EK53361_BIND_IN slide=$SLIDE ksyms=$KS"
BOUND=0
if [ -n "$SLIDE" ] && [ -n "$KS" ] && [ -f "$KS" ] && [ -f "$KO" ]; then
  BOUT=$("$ENGINE" bindko "$KO" "$D/manager-bound.ko" "$KS" "$SLIDE" 2>&1)
  printf '%s\n' "$BOUT" | sed 's/^/[bindko] /' >> "$L" 2>/dev/null
  say "$(printf '%s\n' "$BOUT" | grep -h '^EK53361_BINDKO=' 2>/dev/null | tail -n 1)"
  case "$BOUT" in
    *"EK53361_BINDKO=ok"*)      BOUND=2 ;;
    *"EK53361_BINDKO=partial"*) BOUND=1 ;;
    *)                          BOUND=0 ;;
  esac
  # bindko 无论 ok 还是 partial 都先写 dst 再打印判据（bindko.rs:217 的 fs::write 在 229/232 的
  # println! 之前），所以 partial 也能拿到「绑了 N 个、缺 M 个」的模块。
  # 9.494 及以前 partial 分支只打一行日志，接着仍拿原始 mgr.ko 去 patchko/loadko，
  # 内核报 Unknown symbol (err -2)，finit_module 回 ENOENT，整条链在最后一步崩。
  if [ "$BOUND" -gt 0 ] && [ -s "$D/manager-bound.ko" ]; then
    KO=$D/manager-bound.ko
    if [ "$BOUND" = 2 ]; then BMODE=ok; else BMODE=partial; fi
    say "EK53361_BIND_KO=$KO size=$(wc -c < "$KO" 2>/dev/null) mode=$BMODE"
    [ "$BOUND" = 2 ] || say "EK53361_BIND_PARTIAL=1 仍用绑定后的模块；缺的名字由内核在 loadko 时点名"
  else
    say "EK53361_BIND_FAILED=1 bindko 没产出，回退原始模块；内核会报 Unknown symbol/ENOENT"
  fi
else
  say "EK53361_BIND_SKIPPED=1 no-slide-or-ksyms"
fi

# ---- 1.5) 上游 145-151：patchko 不 gating，失败就走旧的 permissive 兜底行为 ----
PATCHKO_OUT=$("$ENGINE" patchko "$KO" 2>&1)
printf '%s\n' "$PATCHKO_OUT" | sed 's/^/[patchko] /' >> "$L" 2>/dev/null
case "$PATCHKO_OUT" in
  *"HB53361_PATCHKO=ok"*|*"EK53361_PATCHKO=ok"*) PATCHKO_OK=1 ;;
  *) PATCHKO_OK=0 ;;
esac
say "EK53361_PATCHKO_OK=$PATCHKO_OK"

# ---- 1.6) 9.484：把管理器的 v2 签名证书写进 /data/adb/ksu/.dynamic_managers ----
#   内核 manager_identity.h 的 is_manager() 只看 ksu_manager_appid；该值由 throne_tracker
#   按「APK v2 证书 cert_size + sha256(证书)」比对后写入，而 kernel/core/init.c 在 late-load
#   分支里先 ksu_dynamic_manager_load() 再 track_throne(false)。所以在 finit_module 之前把
#   条目落盘，内核加载时自己就把管理器认下来：不需要 CAP_MAC_ADMIN，不需要 module_param。
# 9.487: 管理器注册三态。内核里带不带 dynamic_manager 决定谁去认管理器：
#   ① 带（Nova / KSUN 系）⇒ 写 /data/adb/ksu/.dynamic_managers，加载时内核自己读并验签
#   ② 不带（上游 KernelSU）⇒ 内核在 ksu_late_loaded 分支自己扫 packages.list，我们不写
#   ③ 老分支永不认（界面显示未安装），但 root / su 不受影响，不是失败
REG_OK=0
DYN=$(grep -c dynamic_manager "$KO" 2>/dev/null)
[ -n "$DYN" ] || DYN=0
if [ "$DYN" -gt 0 ]; then
  say "EK53361_MGR_MODE=dynamic (ko has dynamic_manager)"
  APK_BASE=$(pm path "$MGR" 2>/dev/null | head -n 1 | sed -e 's/^package://')
  [ -n "$APK_BASE" ] || APK_BASE=$(dirname "$(dirname "$BEST")")/base.apk
  say "EK53361_MGR_APK=$APK_BASE exist=$([ -f "$APK_BASE" ] && echo 1 || echo 0) appid=$MGR_APPID"
  mkdir -p /data/adb/ksu 2>/dev/null
  REG_OUT=$("$ENGINE" mgrreg "$APK_BASE" "$MGR" "$MGR_APPID" 2>&1)
  printf '%s\n' "$REG_OUT" | sed 's/^/[mgrreg] /' >> "$L" 2>/dev/null
  say "$(printf '%s\n' "$REG_OUT" | grep -h '^EK53361_MGRREG=' | tail -n 1)"
  REG_CS=$(printf '%s\n' "$REG_OUT" | sed -n 's/.*cert_size=\([0-9]\{1,\}\).*/\1/p' | head -n 1)
  REG_HASH=$(printf '%s\n' "$REG_OUT" | sed -n 's/.*hash=\([0-9a-f]\{64\}\).*/\1/p' | head -n 1)
  say "EK53361_MGRREG_PARSED cert_size=$REG_CS hash=$REG_HASH"
  case "$REG_OUT" in
    *"EK53361_MGRREG=ok"*) REG_OK=1 ;;
  esac
else
  say "EK53361_MGR_MODE=self (ko has no dynamic_manager; kernel registers the manager itself)"
fi
# ---- 2) 上游 158-182：已 live 就复用，否则 loadko(finit_module)，只认 rc=0 ----
MOD_OK=0
LOAD_RC=skip
if awk '{print $1}' /proc/modules 2>/dev/null | grep -qx kernelsu; then
  say "EK53361_LOADKO=skipped_already_live"
  MOD_OK=1
else
  LOAD_PARAMS="allow_shell=$ALLOW_SHELL"
  say "EK53361_LOADKO_PARAMS=$LOAD_PARAMS"
  LOAD_OUT=$("$ENGINE" loadko "$KO" "$LOAD_PARAMS" 2>&1)
  printf '%s\n' "$LOAD_OUT" | sed 's/^/[loadko] /' >> "$L" 2>/dev/null
  say "EK53361_LOADKO_OUT=$(printf '%s' "$LOAD_OUT" | tr '\n' ' ')"
  LOAD_RC=$(printf '%s\n' "$LOAD_OUT" | sed -n 's/.*EK53361_LOADKO=rc=\(-\{0,1\}[0-9]\{1,\}\).*/\1/p' | tail -n 1)
  [ -n "$LOAD_RC" ] || LOAD_RC=unknown
  case "$LOAD_OUT" in
    *"EK53361_LOADKO=rc=0"*) MOD_OK=1 ;;
    *) MOD_OK=0 ;;
  esac
fi
say "EK53361_LOADKO_RC=$LOAD_RC"
ENF_AFTER_LOADKO=$(cat /sys/fs/selinux/enforce 2>/dev/null)
say "EK53361_ENF_AFTER_LOADKO=$ENF_AFTER_LOADKO"
say "EK53361_PROBE_MODULE=$(awk '{print $1}' /proc/modules 2>/dev/null | grep -cx kernelsu)"
if [ -d /sys/module/kernelsu/parameters ]; then
  say "EK53361_PROBE_PARAMS=$(ls /sys/module/kernelsu/parameters/ 2>&1 | tr '\n' ',')"
else
  say "EK53361_PROBE_PARAMS=absent (info: 这份 ko 没建 module params，管理器与 su 都不依赖它)"
fi
say "EK53361_PROBE_DYNFILE=$(ls -l /data/adb/ksu/.dynamic_managers 2>&1 | tr -s ' ' | head -n 1)"
say "EK53361_PROBE_KSQ=$(ls -ldZ /data/adb/ksud 2>&1 | tr -s ' ')"
echo "EK53361_PROBE_SU=$(/data/adb/ksu/bin/su -c 'id -u' 2>&1 | head -n 1)" >> "$L" 2>/dev/null

# ---- 2.1) 9.484：模块已在本 boot 常驻（前面的 load 走 skipped_already_live）时，
#   内核不会再跑一遍 init，只能用 ksud 自己的 dynamic manager 接口触发一次 track_throne。
if [ -n "$REG_CS" ] && [ -n "$REG_HASH" ] && [ -x "$KSUD" ]; then
  # 9.496: 这条只是兜底。真正的注册是上面 mgrreg 直接写 /data/adb/ksu/.dynamic_managers（内核
  #   late-load 时自己读）。所以 mgrreg 写成且文件非空时直接跳过，不再跑这条 CLI —— 它走驱动
  #   ioctl、会校验调用者 cred，在我们这份改过 caps 的 cred 下会报 EACCES，日志看着像失败。
  if [ "$REG_OK" = "1" ] && [ -s /data/adb/ksu/.dynamic_managers ]; then
    say "EK53361_MGRADD=skipped(mgrreg_ok)"
    say "EK53361_MGR_ENABLED=skipped(mgrreg_ok)"
  else
    # ksud 用法是位置参数 manager add <PACKAGE> <CERT_SIZE> <HASH>；带 --package 会报 unexpected argument
    MADD=$("$KSUD" manager add "$MGR" "$REG_CS" "$REG_HASH" 2>&1)
    say "EK53361_MGRADD=$(printf '%s' "$MADD" | tr '\n' '|')"
    case "$MADD" in
      *"Permission denied"*|*"error 13"*)
        # 被拒是 cred 问题不是配置问题：改用管理器自己的 su（真实 root cred）再试一次
        for S in /data/adb/ksu/bin/su /system/bin/su; do
          [ -x "$S" ] || continue
          MADD2=$(/system/bin/timeout 30 "$S" -c "$KSUD manager add '$MGR' '$REG_CS' '$REG_HASH'" 2>&1)
          say "EK53361_MGRADD_SU=$(printf '%s' "$MADD2" | tr '\n' '|')"
          case "$MADD2" in
            *"Permission denied"*|*"error 13"*) ;;
            *) break ;;
          esac
        done
        ;;
    esac
    MEN=$("$KSUD" manager set-enabled 1 2>&1)
    say "EK53361_MGR_ENABLED=$(printf '%s' "$MEN" | tr '\n' '|')"
  fi
  MLIST=$("$KSUD" manager list 2>&1 | head -n 3)
  say "EK53361_MGR_LIST=$(printf '%s' "$MLIST" | tr '\n' '|')"
fi

if [ "$MOD_OK" -ne 1 ]; then
  say "EK53361_LOADKO_FAILED=1"
  finish
fi
STATUS=0

# ---- 3) 上游 188-253：ksud install，优先走 su 的 ksu 域（唯一有 CAP_MAC_ADMIN 的上下文） ----
SETUP_OK=0
SU_PROBE_OK=0
SU_CMD="$ENGINE relabel /data/adb/ksud; $KSUD install; echo EK53361_KS_INSTALL=\$?"
if [ "$ENF_AFTER_LOADKO" != "0" ]; then
  say "EK53361_SETUP_NEEDS_WINDOW=1"
elif [ "$ALLOW_SHELL" = "1" ]; then
  for SU in /data/adb/ksu/bin/su /system/bin/su; do
    [ -x "$SU" ] || continue
    OUT=$(/system/bin/timeout 60 "$SU" -c "$SU_CMD" 2>&1)
    printf '%s\n' "$OUT" | sed 's/^/[su-install] /' >> "$L" 2>/dev/null
    say "EK53361_SU_TRY=$SU"
    case "$OUT" in
      *"EK53361_KS_INSTALL=0"*) SETUP_OK=1; SU_PROBE_OK=1; break ;;
    esac
  done
fi
if [ "$SETUP_OK" -eq 0 ]; then
  say "EK53361_SETUP_FALLBACK=permissive"
  "$ENGINE" --profile "$D/EK-53361.profile" chain2 --attempts 300 --gate 0 --safegate 1 --target selinux 2>&1 | tail -20 | sed 's/^/[fallback] /' >> "$L" 2>/dev/null
  ENF_FB=$(cat /sys/fs/selinux/enforce 2>/dev/null)
  say "EK53361_FALLBACK_ENFORCE=$ENF_FB"
  if [ "$ENF_FB" = "0" ]; then
    if [ "$ALLOW_SHELL" = "1" ]; then
      for SU in /data/adb/ksu/bin/su /system/bin/su; do
        [ -x "$SU" ] || continue
        OUT=$(/system/bin/timeout 60 "$SU" -c "$SU_CMD" 2>&1)
        printf '%s\n' "$OUT" | sed 's/^/[su-install2] /' >> "$L" 2>/dev/null
        case "$OUT" in
          *"EK53361_KS_INSTALL=0"*) SETUP_OK=1; SU_PROBE_OK=1; say "EK53361_SU_PROBE=ok"; break ;;
        esac
      done
    fi
    if [ "$SETUP_OK" -eq 0 ]; then
      OUT=$(/system/bin/timeout 120 "$KSUD" install 2>&1)
      DRC=$?
      printf '%s\n' "$OUT" | sed 's/^/[direct-install] /' >> "$L" 2>/dev/null
      say "EK53361_KS_INSTALL_DIRECT_RC=$DRC"
      [ "$DRC" -eq 0 ] && SETUP_OK=1
    fi
    if [ "$SETUP_OK" -eq 1 ] && [ "$SU_PROBE_OK" -eq 0 ] && [ "$ALLOW_SHELL" = "1" ]; then
      for SU in /data/adb/ksu/bin/su /system/bin/su; do
        [ -x "$SU" ] || continue
        P=$(/system/bin/timeout 20 "$SU" -c 'id' 2>&1)
        case "$P" in
          *"uid=0"*) SU_PROBE_OK=1; say "EK53361_SU_PROBE=ok"; break ;;
        esac
      done
    fi
  fi
fi
say "EK53361_SETUP_OK=$SETUP_OK enforce=$(cat /sys/fs/selinux/enforce 2>/dev/null)"

# ---- 3.6) 上游 261-290：管理器注册走它自己的 ksud late-load（模块已 live，只跑 userspace 段） ----
LATELOAD=skipped
if [ "$SETUP_OK" -eq 1 ] && [ -n "$MGR" ]; then
  KERNEL=$(uname -r 2>/dev/null)
  KMI_ANDROID=$(printf '%s' "$KERNEL" | sed -n 's/.*android\([0-9][0-9]*\).*/\1/p')
  KMI_VER=$(printf '%s' "$KERNEL" | cut -d. -f1,2)
  if [ -n "$KMI_ANDROID" ] && [ -n "$KMI_VER" ]; then
    KMI="android$KMI_ANDROID-$KMI_VER"
  else
    KMI=android16-6.12
  fi
  LDP="/data/local/tmp/ek53361:/data/adb/ksu/lib64:/data/adb/ksu/lib"
  LL_ALLOW=""
  [ "$ALLOW_SHELL" = "1" ] && LL_ALLOW=" --allow-shell"
  say "EK53361_LATELOAD_BEGIN kmi=$KMI pkg=$MGR"
  for SU in /data/adb/ksu/bin/su /system/bin/su; do
    [ -x "$SU" ] || continue
    OUT=$(/system/bin/timeout 60 "$SU" -c "export LD_LIBRARY_PATH='$LDP'; $KSUD late-load --kmi '$KMI' --package-name '$MGR'$LL_ALLOW; echo EK53361_LATELOAD_RC=\$?" 2>&1)
    printf '%s\n' "$OUT" | tail -10 | sed 's/^/[lateload] /' >> "$L" 2>/dev/null
    case "$OUT" in
      *"EK53361_LATELOAD_RC=0"*) LATELOAD=ok; break ;;
      *) LATELOAD=fail ;;
    esac
  done
fi
say "EK53361_LATELOAD=$LATELOAD"

# ---- 4) 上游 445-453：无论成败都把 enforcing 恢复（直接写优先，不行再走 su） ----
printf '1' > /sys/fs/selinux/enforce 2>/dev/null
if [ "$(cat /sys/fs/selinux/enforce 2>/dev/null)" != "1" ]; then
  for SU in /data/adb/ksu/bin/su /system/bin/su; do
    [ -x "$SU" ] || continue
    /system/bin/timeout 15 "$SU" -c 'setenforce 1' >/dev/null 2>&1
    [ "$(cat /sys/fs/selinux/enforce 2>/dev/null)" = "1" ] && break
  done
fi
finish
