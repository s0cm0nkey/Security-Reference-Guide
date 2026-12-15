# Nmap Diffing

Run this example on Linux with Bash, Nmap, Ndiff, and `flock` from util-linux. Each run scans one authorized target or CIDR and compares it with the last successful scan. Use one output directory per target and set of scan options.

Save the script as `scan-diff.sh`. Give it the target and output directory, for example `bash scan-diff.sh 127.0.0.1 ./local-scans`. Schedule the same command if you want a daily comparison.

```bash
#!/usr/bin/env bash
set -u

fail() {
  printf '%s\n' "$*" >&2
  exit 2
}

[[ $# -eq 2 && -n $1 && -n $2 ]] || fail 'Usage: scan-diff.sh TARGET OUTPUT_DIRECTORY'
target=$1
output_dir=$2
mkdir -p -- "$output_dir" || fail 'Cannot create the output directory.'
exec 9>"$output_dir/.lock" || fail 'Cannot open the output lock.'
flock -n 9 || fail 'Cannot lock the output directory.'

stage=$(mktemp -d -- "$output_dir/.scan.XXXXXXXX") || fail 'Cannot create a staging directory.'
trap 'rm -rf -- "$stage"' EXIT
mkdir -- "$stage/run" || fail 'Cannot create a run directory.'

scan="$stage/run/scan.xml"
report="$stage/run/diff.txt"
latest="$output_dir/latest"
nmap -oX "$scan" -- "$target" || fail 'Nmap scan failed.'
[[ -s $scan ]] || fail 'Nmap did not produce a scan file.'

status=0
if [[ -e $latest || -L $latest ]]; then
  ndiff "$latest/scan.xml" "$scan" > "$report" || status=$?
  case $status in
    0) message='No changes.' ;;
    1) message='Changes detected.' ;;
    *) fail 'Ndiff comparison failed.' ;;
  esac
else
  message='Baseline created.'
  printf '%s\n' "$message" > "$report" || fail 'Cannot write the baseline report.'
fi

run_id=${stage##*.scan.}
run_name="run-$run_id"
mv -T -- "$stage/run" "$output_dir/$run_name" || fail 'Cannot save the run.'
ln -s -- "$run_name" "$stage/latest" || fail 'Cannot prepare the latest link.'
mv -Tf -- "$stage/latest" "$latest" || fail 'Cannot publish the completed run.'
printf '%s Report: %s\n' "$message" "$latest/diff.txt"
exit "$status"
```

After a successful scan and comparison, `latest/scan.xml` and `latest/diff.txt` point to the same run. Earlier completed runs remain in their own directories. A failed scan or comparison leaves the previous baseline and report available.

The script returns `0` when it creates the first baseline or finds no changes, `1` when it finds changes, and `2` for an error. Configure any scheduler or wrapper to recognize `1` as a successful comparison with differences.

## Compare saved scans offline

If you already have Nmap XML snapshots taken with the same target and options, compare their files directly. Pass the older snapshot first so the report shows additions and removals in the right direction.

```bash
ndiff previous.xml current.xml
```

For Nmap scanning methodology and scan options, use Scanning and Active Recon.

{% content-ref url="../../red-offensive/scanning-active-recon/" %}
[scanning-active-recon](../../red-offensive/scanning-active-recon/)
{% endcontent-ref %}

## Reference

* [Nmap Ndiff reference](https://nmap.org/book/ndiff-man.html) - Explains what Ndiff compares in Nmap XML output and how it represents scan changes.
