#!/system/bin/sh
# Broader app/system audit after UID/restore damage.
# Run as root.  Re-applies each app-data directory's own SELinux context to
# its contents, grants storage/media runtime permissions that apps request
# but are denied, and prints the system data-dir labels for review.
for base in /data/user/0 /data/user_de/0; do
  for d in "$base"/*; do
    [ -d "$d" ] || continue
    ctx=$(ls -Zd "$d" 2>/dev/null | awk '{print $1}')
    [ -n "$ctx" ] || continue
    chcon -R "$ctx" "$d" 2>/dev/null
  done
done
echo "APP_LABELS_DONE"

for d in /data/system /data/misc /data/vendor /data/ota /data/cust /data/update; do
  ls -Zd "$d" 2>/dev/null
done

for pkg in $(pm list packages 2>/dev/null | sed 's/^package://'); do
  out=$(dumpsys package "$pkg" 2>/dev/null)
  for perm in READ_EXTERNAL_STORAGE WRITE_EXTERNAL_STORAGE \
              READ_MEDIA_IMAGES READ_MEDIA_VIDEO READ_MEDIA_AUDIO \
              READ_MEDIA_VISUAL_USER_SELECTED; do
    case "$out" in
      *"android.permission.$perm: granted=false"*)
        pm grant "$pkg" "android.permission.$perm" 2>/dev/null && echo "GRANT $pkg $perm"
        ;;
    esac
  done
done
echo "PERMS_DONE"

if dumpsys package com.hihonor.filemanager 2>/dev/null | grep -q MANAGE_EXTERNAL_STORAGE; then
  appops set com.hihonor.filemanager MANAGE_EXTERNAL_STORAGE allow 2>/dev/null && \
    echo "GRANT com.hihonor.filemanager MANAGE_EXTERNAL_STORAGE"
fi
echo "AUDITDONE"
