---
description: Collect a scoped set of Linux logs with UAC and verify the SHA-256 of the collected file and archive.
---

# Collect Linux Artifacts

Use [UAC](https://github.com/tclahr/uac) to collect selected artifacts from a mounted Linux filesystem. This exercise uses a synthetic filesystem tree and collects only its `/var/log` artifacts. Run it in a disposable Linux environment with Bash, GNU tar, `gzip`, and `sha256sum`, from the extracted [UAC 3.5.0 release](https://github.com/tclahr/uac/releases/tag/v3.5.0). The synthetic input is readable without root.

## Prepare and collect

The fixture contains one log to collect and one control outside the artifact definition. The copied configuration enables SHA-256 for collected files and the archive.

```bash
case_dir=$(mktemp -d) &&
  mkdir -p "$case_dir/source/var/log" "$case_dir/source/etc" "$case_dir/output" "$case_dir/tmp" &&
  printf '%s\n' 'synthetic login audit event' > "$case_dir/source/var/log/fixture.log" &&
  printf '%s\n' 'out-of-scope control' > "$case_dir/source/etc/control.txt" &&
  sed 's/^hash_algorithm:.*/hash_algorithm: [sha256]/' config/uac.conf > "$case_dir/uac.conf" &&
  ./uac --config "$case_dir/uac.conf" --artifacts files/logs/var_log.yaml \
    --mount-point "$case_dir/source" --operating-system linux --hostname fixture-host \
    --output-base-name fixture --hash-collected --run-as-non-root \
    --temp-dir "$case_dir/tmp" "$case_dir/output"
```

## Verify the collection

Run this in the same shell. It checks the archive inventory, compares the archived file to the original, and independently recomputes both recorded hashes.

```bash
(
  set -eu
  archive="$case_dir/output/fixture.tar.gz"
  member='[root]/var/log/fixture.log'

  tar -tzf "$archive" > "$case_dir/members.txt"
  test "$(awk '/^\[root\]\// {print}' "$case_dir/members.txt")" = "$member"
  tar -xOzf "$archive" "$member" > "$case_dir/recovered.log"
  cmp "$case_dir/source/var/log/fixture.log" "$case_dir/recovered.log"

  file_sha=$(sha256sum "$case_dir/recovered.log" | awk '{print $1}')
  tar -xOzf "$archive" hash_list.sha256 > "$case_dir/recorded.sha256"
  printf '%s  %s\n' "$file_sha" "$member" | cmp - "$case_dir/recorded.sha256"

  archive_sha=$(sha256sum "$archive" | awk '{print $1}')
  test "$archive_sha" = "$(sed -n 's/^SHA256 checksum: //p' "$case_dir/output/fixture.log")"
  printf 'Verified one collected log and both SHA-256 hashes. Archive: %s\n' "$archive"
)
```

The archive should contain one collected log and no copy of `control.txt`. The file hash and archive hash should both match their respective records. For a real collection, use a read-only mount where practical, write the archive and acquisition log to separate evidence storage, and record the source, scope, tool version, time, and any collection errors. Matching hashes establish integrity of the bytes checked. Review acquisition logs and collection scope to assess completeness. [UAC documentation](https://github.com/tclahr/uac) · [Linux DFIR Commands](linux-dfir-commands.md)
