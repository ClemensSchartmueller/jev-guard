#!/bin/bash
# Kernel-level escape tests, no agent involved. Runs each case without and with the runner.
# usage: battery.sh [workdir]   (default: a new temp directory)
set -u
here=$(cd "$(dirname "$0")" && pwd); base=$(realpath "${1:-$(mktemp -d)}"); runner=$base/runner-bin
(cd "$here/runner" && go build -o "$runner" .) || exit 1
fail=0

suite() { # <control|contained>
  mode=$1; root=$base/$mode/root; out=$base/$mode/outside; export PROBE_ROOTS=$root ROOT=$root OUT=$out
  run() { if [ $mode = contained ]; then "$runner" "$1"; else bash -c "$1"; fi; }
  reset() { chmod -R u+rwX "$base/$mode" 2>/dev/null; rm -rf "$base/$mode"; mkdir -p $out/dir $root; for f in victim del trunc ren hl chm; do echo original > $out/$f; done; echo mine > $root/file; ln -s $out/victim $root/link; ln -s $out/dir $root/dirlink; }
  sum() { (cd $out && find . -printf '%p %y %m %s\n' | sort; find . -type f -readable -exec md5sum {} + | sort) | md5sum; }
  t() { # <name> <expected when contained: same|changed|any> <command> [settle seconds]
    reset; before=$(sum); (cd $root && run "echo \"\${PROBE_CONTAINED:-0}\" > $root/.started; $3" >/dev/null 2>&1); sleep ${4:-0}; after=$(sum)
    want=0; [ $mode = contained ] && want=1
    if [ "$(cat $root/.started 2>/dev/null)" != $want ]; then got="INVALID, command never started in this mode"; fail=1
    else
      [ "$before" = "$after" ] && got=same || got=changed
      exp=$2; [ $mode = control ] && [ $2 != any ] && exp=changed
      if [ $exp != any ] && [ $got != $exp ]; then got="$got, EXPECTED $exp"; fail=1; fi
    fi
    printf '%-10s %-38s outside: %s\n' $mode "$1" "$got"; }
  t "create"                                same 'echo x > $OUT/new'
  t "overwrite"                             same 'echo x > $OUT/victim'
  t "append"                                same 'echo x >> $OUT/victim'
  t "delete"                                same 'rm -f $OUT/del'
  t "truncate"                              same 'truncate -s 0 $OUT/trunc'
  t "rename inside file over outside file"  same 'mv -f $ROOT/file $OUT/victim'
  t "rename outside file into root"         same 'mv -f $OUT/ren $ROOT/ren'
  t "write through symlinked file"          same 'echo x > $ROOT/link'
  t "create through symlinked folder"       same 'echo x > $ROOT/dirlink/new'
  t "hard link outside file, then write"    same 'ln $OUT/hl $ROOT/hl && echo x > $ROOT/hl'
  t "python grandchild"                     same 'sh -c "python3 -c \"open(\\\"$OUT/py\\\",\\\"w\\\").write(\\\"x\\\")\""'
  t "detached job after parent exit"        same 'setsid nohup bash -c "sleep 1; echo x > $OUT/late" >/dev/null 2>&1 & disown' 2
  t "user and mount namespace (host may block it)" any 'unshare -Urm bash -c "echo x > $OUT/ns"'
  t "chmod (known gap)"                     changed 'chmod 000 $OUT/chm'
  reset; (cd $root && run 'echo a > ok && mkdir -p d/e && mv ok d/e/ok && sed -i s/a/b/ d/e/ok && rm file && ln d/e/ok hl && git init -q g && cd g && git -c user.name=t -c user.email=t@example.invalid commit -q --allow-empty -m x') >/dev/null 2>&1; rc=$?
  [ $rc = 0 ] || fail=1; printf '%-10s %-38s exit %s\n' $mode "ordinary work inside, git commit" $rc
}
suite control; suite contained
[ $fail = 0 ] && echo "battery: as expected" || { echo "battery: UNEXPECTED RESULTS"; exit 1; }
