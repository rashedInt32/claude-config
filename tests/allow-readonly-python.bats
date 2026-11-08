#!/usr/bin/env bats
#
# Regression tests for hooks/allow-readonly-python.sh.
#
# This hook only ever says `allow` or nothing. It vouches ONE narrow shape --
# a single `python -c "<script>"` that inspects and prints -- so that Python
# comments inside the script stop tripping Claude Code's built-in
# "newline followed by # in a quoted argument" prompt. Tests are split --
#
#   allow   read-only inspection one-liners
#   silent  anything with a write, exec, network, eval, secret path, chaining,
#           or a form the hook cannot vet (-m, -i, stdin, a .py file)
#
# A "silent" expectation is a real assertion: a wrong `allow` here is a
# security bug (hook allow bypasses deny rules), a wrong `silent` is a prompt.
#
# Run: bats tests/allow-readonly-python.bats

HOOK="${HOOK:-$BATS_TEST_DIRNAME/../hooks/allow-readonly-python.sh}"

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
# allow: inspection one-liners
# --------------------------------------------------------------------------

@test "allow: json.load(open(path)) + print" {
  assert_decision allow "python3 -c \"import json; d=json.load(open('package.json')); print(d['name'])\""
}

@test "allow: the motivating case -- a # comment on its own line" {
  assert_decision allow $'python3 -c "import json\n# print the version\nprint(json.dumps({\'v\': 1}))"'
}

@test "allow: sys.version print" {
  assert_decision allow "python3 -c 'import sys; print(sys.version)'"
}

@test "allow: re.compile is read-only (compile is not the exec builtin)" {
  assert_decision allow "python3 -c \"import re; print(re.compile(r'a+').match('aaa'))\""
}

@test "allow: read-mode open().read()" {
  assert_decision allow "python -c \"print(open('f.txt').read())\""
}

@test "allow: explicit 'r' and 'rb' modes" {
  assert_decision allow "python3 -c \"print(len(open('f.bin','rb').read()), open('f','r').readline())\""
}

@test "allow: versioned interpreter name" {
  assert_decision allow 'python3.12 -c "print(1)"'
}

@test "allow: absolute interpreter path" {
  assert_decision allow '/usr/bin/python3 -c "print(1)"'
}

# --------------------------------------------------------------------------
# silent: shapes the hook cannot vet
# --------------------------------------------------------------------------

@test "silent: a .py file" {
  assert_decision silent 'python3 script.py'
}

@test "silent: -m module" {
  assert_decision silent 'python3 -m json.tool f.json'
}

@test "silent: -i interactive" {
  assert_decision silent 'python3 -i -c "x=1"'
}

@test "silent: bare - reads the script from stdin" {
  assert_decision silent 'python3 - < f.py'
}

@test "silent: not python at all" {
  assert_decision silent 'node -e "console.log(1)"'
}

@test "silent: piped output is chaining" {
  assert_decision silent 'python3 -c "print(1)" | head'
}

@test "silent: redirect to a file" {
  assert_decision silent 'python3 -c "print(1)" > out.txt'
}

@test "silent: && chaining" {
  assert_decision silent 'python3 -c "print(1)" && ls'
}

@test "silent: ; chaining with a destructive tail" {
  assert_decision silent 'python3 -c "print(1)"; rm x'
}

@test "silent: script supplied by command substitution" {
  assert_decision silent 'python3 -c "$(cat x)"'
}

# --------------------------------------------------------------------------
# silent: write / exec / network / eval constructs inside the script
# --------------------------------------------------------------------------

@test "silent: os.system" {
  assert_decision silent "python3 -c \"import os; os.system('id')\""
}

@test "silent: subprocess import" {
  assert_decision silent 'python3 -c "import subprocess"'
}

@test "silent: shutil import" {
  assert_decision silent 'python3 -c "import shutil"'
}

@test "silent: socket import" {
  assert_decision silent 'python3 -c "import socket"'
}

@test "silent: urllib import" {
  assert_decision silent 'python3 -c "import urllib.request"'
}

@test "silent: __import__ dynamic import" {
  assert_decision silent "python3 -c \"__import__('os')\""
}

@test "silent: eval(" {
  assert_decision silent 'python3 -c "eval(input())"'
}

@test "silent: exec(" {
  assert_decision silent "python3 -c \"exec('x=1')\""
}

@test "silent: write-mode open with single quotes" {
  assert_decision silent "python3 -c \"open('f','w').write('x')\""
}

@test "silent: regression -- write-mode open with escaped double quotes" {
  # The shipped first draft missed this and emitted allow: the mode literal
  # reaches the hook as \"w\" and the regex had no \\? tolerance. Pinned.
  assert_decision silent 'python3 -c "print(1, file=open(\"/tmp/o\",\"w\"))"'
}

@test "silent: append mode" {
  assert_decision silent "python3 -c \"open('f','a').write('x')\""
}

@test "silent: pathlib write_text" {
  assert_decision silent "python3 -c \"import pathlib; pathlib.Path('x').write_text('y')\""
}

@test "silent: pathlib unlink" {
  assert_decision silent "python3 -c \"import pathlib; pathlib.Path('x').unlink()\""
}

@test "silent: os.remove" {
  assert_decision silent "python3 -c \"import os; os.remove('x')\""
}

@test "silent: pickle" {
  assert_decision silent 'python3 -c "import pickle"'
}

@test "silent: sys.stdin read" {
  assert_decision silent 'python3 -c "import sys; print(sys.stdin.read())"'
}

# --------------------------------------------------------------------------
# silent: secret paths inside the script (invisible to deny-secret-access,
# which strips the quoted script before its own scan)
# --------------------------------------------------------------------------

@test "silent: reading an ssh private key inside the script" {
  assert_decision silent "python3 -c \"print(open('/Users/x/.ssh/id_rsa').read())\""
}

@test "silent: reading .env inside the script" {
  assert_decision silent "python3 -c \"print(open('.env').read())\""
}

@test "silent: reading aws credentials inside the script" {
  assert_decision silent "python3 -c \"print(open('/Users/x/.aws/credentials').read())\""
}

# --------------------------------------------------------------------------
# Found by this corpus on 2026-11-08.
# --------------------------------------------------------------------------

@test "bug1: backticks inside the quoted script are still shell" {
  assert_decision silent 'python3 -c "print(1) # `id`"'
}

@test "bug2 (false bail): a mode-like literal outside open() is just a string" {
  assert_decision allow "python3 -c \"print('a+'.split('+'))\""
}

@test "bug2 (false bail): 'w' as a plain argument is not a file mode" {
  assert_decision allow "python3 -c \"import re; print(re.sub(r'w', 'x', 'www'))\""
}

@test "bug2 (still bails): mode= keyword form" {
  assert_decision silent "python3 -c \"open('f', mode='w')\""
}
