#!/system/bin/sh
# Fix /sdcard top-level owners left by Parallel Space / app restores.
# Run as root.  Standard media dirs go back to media_rw; app dirs go to
# their current package UIDs.  Unknown dirs (UCDownloads, smell 6, 制作铃声)
# are intentionally left for the user to identify.
for d in DCIM Documents Download Movies Music Pictures Recordings Sounds \
         CloudDrive Honor "HONOR Share" .File_Recycle .fileMOShare .photoShare; do
  p="/data/media/0/$d"
  [ -d "$p" ] && chown -R 1023:1023 "$p"
done

# App-specific top-level directories.
[ -d "/data/media/0/我的文件" ] && chown -R 10404:1023 "/data/media/0/我的文件"
[ -d "/data/media/0/cccodroid" ] && chown -R 10299:1023 "/data/media/0/cccodroid"
[ -d "/data/media/0/EhViewer" ] && chown -R 10372:1023 "/data/media/0/EhViewer"
[ -d "/data/media/0/ReadEra" ] && chown -R 10227:1023 "/data/media/0/ReadEra"
[ -d "/data/media/0/PayloadDumper" ] && chown -R 10379:1023 "/data/media/0/PayloadDumper"
[ -d "/data/media/0/magicLinkDemo" ] && chown -R 10313:1023 "/data/media/0/magicLinkDemo"
[ -d "/data/media/0/pictorial" ] && chown -R 10236:1023 "/data/media/0/pictorial"

# Loose files at the /sdcard root were created by Parallel Space (10202).
find /data/media/0 -maxdepth 1 -type f -uid 10202 -exec chown 1023:1023 {} +
echo TOPDONE
