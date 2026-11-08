#!/usr/bin/env bats
#
# Regression tests for hooks/allow-readonly-pipeline.sh.
#
# This hook only ever says `allow` or nothing. A hook `allow` bypasses every
# deny rule, so the only regression that matters is the one where a command
# that can write, execute, or leave a trusted directory gets vouched. The
# tests are split two ways --
#
#   allow   read-only sweeps the hook exists to un-prompt
#   silent  anything it cannot prove read-only; falls through to the normal
#           permission rules (and the sibling hooks)
#
# A "silent" expectation is a real assertion: a wrong `allow` here is a
# security bug, a wrong `silent` is just a prompt.
#
# Absolute `cd` targets in the git tests use $HOME/code because that is the
# TRUSTED_ROOTS placeholder shipped in this repo. To run against a hook whose
# roots differ, point TRUSTED_ROOT at one of them (it must live under $HOME):
#   TRUSTED_ROOT=$HOME/src HOOK=~/.claude/hooks/allow-readonly-pipeline.sh bats tests/allow-readonly-pipeline.bats
#
# Run: bats tests/allow-readonly-pipeline.bats

HOOK="${HOOK:-$BATS_TEST_DIRNAME/../hooks/allow-readonly-pipeline.sh}"
ROOT="${TRUSTED_ROOT:-$HOME/code}"
ROOT_REL="${ROOT#"$HOME"/}"   # e.g. "code", for the ~/ and $HOME/ spellings

decision() {
  local out
  out=$(printf '{"tool_name":"Bash","tool_input":{"command":%s}}' "$(printf '%s' "$1" | jq -Rs .)" \
        | bash "$HOOK" 2>&1)
  if   printf '%s' "$out" | grep -q '"permissionDecision":"deny"';  then echo deny
  elif printf '%s' "$out" | grep -q '"permissionDecision":"allow"'; then echo allow
  else echo silent
  fi
}

assert_decision() { # <expected> <command>
  local got
  got=$(decision "$2")
  if [ "$got" != "$1" ]; then
    printf 'command:  %s\nexpected: %s\ngot:      %s\n' "$2" "$1" "$got" >&2
    return 1
  fi
}

# --------------------------------------------------------------------------
# allow: the read-only shapes the built-in matcher gives up on
# --------------------------------------------------------------------------

@test "allow: rg with a negated glob, stderr to /dev/null, piped to head" {
  assert_decision allow "rg -n foo src --glob '!**/node_modules/**' 2>/dev/null | head -30"
}

@test "allow: grep | sort | uniq | head sweep" {
  assert_decision allow 'grep -rn "pattern" src | sort | uniq -c | head'
}

@test "allow: mixed ; && | operators, all read-only" {
  assert_decision allow 'ls -la; cat package.json | jq .scripts && wc -l src/*.ts'
}

@test "allow: 2>&1 is an fd dup, not a file write" {
  assert_decision allow 'grep -n x f 2>&1 | head'
}

@test "allow: redirect to /dev/null is not a file write" {
  assert_decision allow 'grep -q x f > /dev/null; echo done'
}

@test "allow: input redirect from a file is a read" {
  assert_decision allow 'grep -c x < list.txt'
}

@test "allow: for loop over a read-only body" {
  assert_decision allow 'for f in *.d.ts; do grep -n x "$f"; done'
}

@test "allow: if/then/fi around read-only commands" {
  assert_decision allow 'if [ -f a ]; then cat a; fi'
}

@test "allow: benign VAR=path assignment before a sweep" {
  assert_decision allow 'B=/some/path; find $B -type d | sort'
}

@test "allow: read-only find (no exec/delete/fprint)" {
  assert_decision allow "find . -name '*.ts' -not -path '*/node_modules/*' | wc -l"
}

@test "allow: xargs running a read-only command with attached args" {
  assert_decision allow 'ls | xargs -n1 basename'
}

@test "allow: argument-position \$() whose inner is read-only" {
  assert_decision allow 'cat $(echo f)'
}

@test "allow: assignment-position \$() whose inner is read-only" {
  assert_decision allow 'f=$(find . -name x | head -1); grep x "$f"'
}

@test "allow: git diff against a merge-base substitution" {
  assert_decision allow 'git diff $(git merge-base develop HEAD) HEAD'
}

@test "allow: read-only sed range print" {
  assert_decision allow "sed -n '/A/,/B/p' file | head"
}

@test "allow: read-only awk column print" {
  assert_decision allow "awk '{print \$1}' file | sort -u"
}

@test "allow: relative cd then read-only git" {
  assert_decision allow 'cd repo && git branch -a && git log --oneline -3'
}

@test "allow: cd into a TRUSTED_ROOTS dir then read-only git" {
  assert_decision allow 'cd '"$ROOT"'/app && git status && git log --oneline -5'
}

@test "allow: tree / diff / cmp are plain readers" {
  assert_decision allow 'tree -L 2 src; diff a.txt b.txt; cmp a b'
}

# --------------------------------------------------------------------------
# silent: writes, exec, untrusted dirs. These must never become allow.
# --------------------------------------------------------------------------

@test "silent: redirect to a real file" {
  assert_decision silent 'grep x f > out.txt'
}

@test "silent: append to a real file after a read-only chain" {
  assert_decision silent 'ls && echo done >> /tmp/out'
}

@test "silent: tee writes a file" {
  assert_decision silent 'grep x f | tee out.txt'
}

@test "silent: piping into a shell" {
  assert_decision silent 'cat f | sh'
}

@test "silent: piping into node" {
  assert_decision silent 'cat f | node'
}

@test "silent: eval is not read-only" {
  assert_decision silent 'eval "ls"'
}

@test "silent: curl is another hook's business" {
  assert_decision silent 'ls; curl http://example.com'
}

@test "silent: python is another hook's business" {
  assert_decision silent 'python3 -c "print(1)"'
}

@test "silent: for loop with a destructive body" {
  assert_decision silent 'for f in *; do rm "$f"; done'
}

@test "silent: \$() at command position" {
  assert_decision silent '$(printf rm) file'
}

@test "silent: \$() whose inner is not read-only" {
  assert_decision silent 'f=$(rm x); echo "$f"'
}

@test "silent: nested \$()" {
  assert_decision silent 'echo $(echo $(date))'
}

@test "silent: arithmetic \$((" {
  assert_decision silent 'echo $((1+1))'
}

@test "silent: backticks cannot be vouched" {
  assert_decision silent 'cat `ls`'
}

@test "silent: process substitution cannot be vouched" {
  assert_decision silent 'cat <(ls)'
}

@test "silent: PATH prefix can swap any program" {
  assert_decision silent 'PATH=/tmp/evil cat f'
}

@test "silent: LD_PRELOAD prefix" {
  assert_decision silent 'LD_PRELOAD=/tmp/x.so ls'
}

@test "silent: GIT_PAGER prefix makes a read-only git execute something" {
  assert_decision silent 'GIT_PAGER=/tmp/evil.sh git log'
}

@test "silent: cd to an absolute dir outside TRUSTED_ROOTS then git" {
  assert_decision silent 'cd /tmp/evil && git log'
}

@test "silent: a later trusted cd does not forgive an earlier untrusted one" {
  assert_decision silent 'cd /tmp/evil && cd '"$ROOT"' && git log'
}

@test "silent: .. climb out of a trusted root then git" {
  assert_decision silent 'cd '"$ROOT"'/app/../../.. && git log'
}

@test "silent: git write subcommand" {
  assert_decision silent 'cd repo && git commit -m x'
}

@test "silent: git push" {
  assert_decision silent 'git push'
}

@test "silent: git read-only subcommand with a write flag" {
  assert_decision silent 'cd repo && git log --output=/tmp/x'
}

@test "silent: global git flag is git-flag-guard's domain" {
  assert_decision silent 'git -C /tmp/x status'
}

@test "silent: sed -i writes in place" {
  assert_decision silent "sed -i 's/a/b/' f"
}

@test "silent: sed w command writes a file" {
  assert_decision silent "sed -n 'w /tmp/x' f"
}

@test "silent: sed -f script file" {
  assert_decision silent 'sed -f script.sed f'
}

@test "silent: awk print redirect writes a file" {
  assert_decision silent "awk '{print > \"/tmp/x\"}' f"
}

@test "silent: awk system() executes" {
  assert_decision silent "awk 'BEGIN{system(\"id\")}'"
}

@test "silent: xargs rm" {
  assert_decision silent 'ls | xargs rm'
}

@test "silent: xargs with a separated option arg" {
  assert_decision silent 'ls | xargs -n 1 basename'
}

@test "silent: xargs sh -c" {
  assert_decision silent "ls | xargs sh -c 'echo x'"
}

@test "silent: find -delete" {
  assert_decision silent 'find . -name x -delete'
}

@test "silent: find -exec" {
  assert_decision silent 'find . -name x -exec rm {} \;'
}

@test "silent: find -fprint writes a file" {
  assert_decision silent 'find . -newer x -fprint /tmp/o'
}

# --------------------------------------------------------------------------
# Found by this corpus on 2026-11-08. Each of these was `allow` before the fix.
# --------------------------------------------------------------------------

@test "bug1: sed w command at the very start of the script" {
  assert_decision silent "sed -n 'w /tmp/x' f"
}

@test "bug1: sed w command via -e" {
  assert_decision silent "sed -e 'w /tmp/x' f"
}

@test "bug1: sed w with the filename attached to a line address" {
  assert_decision silent "sed -n '1w/tmp/x' f"
}

@test "bug2: cd to a variable we cannot resolve, then git" {
  assert_decision silent 'D=/tmp/evil; cd $D && git log'
}

@test "bug2: cd to a double-quoted variable, then git" {
  assert_decision silent 'cd "$D" && git log'
}

@test "bug2: cd to a double-quoted untrusted absolute path, then git" {
  assert_decision silent 'cd "/tmp/evil" && git log'
}

@test "bug2: cd to a single-quoted untrusted absolute path, then git" {
  assert_decision silent "cd '/tmp/evil' && git log"
}

@test "bug2: ~ expands to home, and home/elsewhere is outside TRUSTED_ROOTS" {
  assert_decision silent 'cd ~/elsewhere && git log'
}

@test "bug2 (still allowed): ~/<trusted root> expands and is trusted" {
  assert_decision allow 'cd ~/'"$ROOT_REL"'/app && git status'
}

@test "bug2 (still allowed): \$HOME/<trusted root> expands and is trusted" {
  assert_decision allow 'cd $HOME/'"$ROOT_REL"'/app && git log --oneline -3'
}

@test "bug2 (still allowed): bare cd is home" {
  assert_decision allow 'cd && git log --oneline -3'
}

@test "bug3: PAGER prefix can make git execute something" {
  assert_decision silent 'PAGER=/tmp/evil.sh git log'
}
