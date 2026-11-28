#!/system/bin/sh
# Apply the external-data ownership fixes found by app_uid_scan.sh.
# Run as root; only touches Android/data, Android/obb and Android/media.
SCAN=/data/local/tmp/app_uid_scan.txt
sh /sdcard/cccodroid/app_uid_scan.sh > "$SCAN" 2>&1

while read -r tag label pkg own exp; do
  [ "$tag" = "MISMATCH" ] || continue
  exp=${exp#exp=}
  case "$label" in
    ext_data)
      path="/data/media/0/Android/data/$pkg"
      chown -R "$exp:1078" "$path" || echo "FAIL $label $pkg"
      ;;
    ext_obb)
      path="/data/media/0/Android/obb/$pkg"
      chown -R "$exp:1079" "$path" || echo "FAIL $label $pkg"
      ;;
    ext_media)
      # Keep the parent media_rw group; only the owner is app-specific.
      path="/data/media/0/Android/media/$pkg"
      chown -R "$exp" "$path" || echo "FAIL $label $pkg"
      ;;
    *)
      continue
      ;;
  esac
  [ -d "$path" ] && echo "FIX $label $pkg $exp"
done < "$SCAN"
echo "DONE"
