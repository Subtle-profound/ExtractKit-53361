#!/system/bin/sh
# Read-only audit of app data owners against the current package UID map.
# Run as root: the app-data directories are 0700 and not readable by shell.
PM=/system/bin/pm
MAP=/data/local/tmp/hb_app_uids.txt
"$PM" list packages -U 2>/dev/null \
  | sed -n 's/^package:\([^ ]*\) uid:\([0-9]*\).*/\1 \2/p' > "$MAP"

mism=0
orphan=0
check() {
  base="$1"
  label="$2"
  [ -d "$base" ] || return 0
  for d in "$base"/*; do
    [ -d "$d" ] || continue
    pkg=${d##*/}
    exp=$(awk -v p="$pkg" '$1==p{print $2; exit}' "$MAP")
    own=$(stat -c %u "$d" 2>/dev/null)
    if [ -z "$exp" ]; then
      orphan=$((orphan+1))
      continue
    fi
    if [ "$own" != "$exp" ]; then
      echo "MISMATCH $label $pkg own=$own exp=$exp"
      mism=$((mism+1))
    fi
  done
}

check /data/user/0 data
check /data/user_de/0 user_de
check /data/media/0/Android/data ext_data
check /data/media/0/Android/obb ext_obb
check /data/media/0/Android/media ext_media

echo "MISMATCHES=$mism ORPHANS=$orphan"
echo "== root-owned entries (maxdepth 2) =="
find /data/user/0 /data/user_de/0 /data/media/0/Android/data \
  -xdev -maxdepth 2 -uid 0 -print 2>/dev/null | head -100
echo "== shared top-level owners =="
for d in /data/media/0/*; do
  [ -d "$d" ] || continue
  echo "$(stat -c '%u:%g' "$d") ${d##*/}"
done | head -40
