#!/usr/bin/env bats
#
# Regression tests for hooks/vercel-guard.sh.
#
# Why this hook exists: prefix deny rules can't say "only these subcommands".
# Bare `vercel`, `vercel --prod` and `vercel <unknown word>` all deploy, because
# an unknown first word is read as a path. So the hook denies every vercel
# invocation whose subcommand is not on its read-only list.
#
#   deny    a vercel call that could deploy or change remote state;
#           regressions here are security bugs
#   silent  a read-only subcommand, or no vercel call at all; falls through
#           to the normal permission rules (the hook never allows)
#
# The hook fails closed, so a few deny cases below are documented side
# effects rather than wins: the bare word as an argument, a global flag
# before the subcommand, the words inside a commit message.
#
# Run: bats tests/vercel-guard.bats

HOOK="${HOOK:-$BATS_TEST_DIRNAME/../hooks/vercel-guard.sh}"

decision() {
  local out
  out=$(printf '{"tool_input":{"command":%s}}' "$(printf '%s' "$1" | jq -Rs .)" \
        | bash "$HOOK" 2>&1)
  case "$(printf '%s' "$out" | jq -r '.hookSpecificOutput.permissionDecision // empty' 2>/dev/null)" in
    deny)  echo deny ;;
    allow) echo allow ;;
    *)     echo silent ;;
  esac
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
# Deploys and remote writes. These must never regress to silent.
# --------------------------------------------------------------------------

@test "deny: bare vercel deploys" {
  assert_decision deny 'vercel'
}

@test "deny: --prod with no subcommand" {
  assert_decision deny 'vercel --prod'
}

@test "deny: deploy" {
  assert_decision deny 'vercel deploy'
}

@test "deny: env pull" {
  assert_decision deny 'vercel env pull .env.local'
}

@test "deny: promote, rollback, domains" {
  assert_decision deny 'vercel promote https://x.app'
  assert_decision deny 'vercel rollback'
  assert_decision deny 'vercel domains add x.com'
}

@test "deny: unknown first word is read as a path and deploys" {
  assert_decision deny 'vercel ./dist'
}

@test "deny: through npx, pnpm dlx, bunx" {
  assert_decision deny 'npx vercel deploy'
  assert_decision deny 'pnpm dlx vercel@latest deploy'
  assert_decision deny 'bunx vercel promote x'
}

@test "deny: absolute path to the binary" {
  assert_decision deny '/usr/local/bin/vercel deploy'
}

@test "deny: quoting or upper case can't hide the name" {
  assert_decision deny "'vercel' deploy"
  assert_decision deny 'v""ercel deploy'
  assert_decision deny 'VERCEL deploy'
}

@test "deny: behind a separator with no spaces" {
  assert_decision deny 'ls && vercel deploy'
  assert_decision deny 'echo hi;vercel deploy'
  assert_decision deny 'true|vercel deploy'
}

@test "deny: inside bash -c" {
  assert_decision deny 'bash -c "vercel deploy"'
}

@test "deny: a read-only call does not cover a later write" {
  assert_decision deny 'vercel logs app && vercel deploy'
}

@test "deny (side effect): global flag before the subcommand" {
  assert_decision deny 'vercel --scope team logs'
}

@test "deny (side effect): the bare word as an argument" {
  assert_decision deny 'grep vercel README.md'
}

@test "deny (side effect): the words inside a commit message" {
  assert_decision deny 'git commit -m "fix vercel deploy"'
}

# --------------------------------------------------------------------------
# Read-only subcommands and unrelated commands. These must stay silent.
# --------------------------------------------------------------------------

@test "silent: read-only subcommands" {
  assert_decision silent 'vercel logs my-app'
  assert_decision silent 'vercel inspect https://x.app'
  assert_decision silent 'vercel ls'
  assert_decision silent 'vercel list'
  assert_decision silent 'vercel whoami'
  assert_decision silent 'vercel help'
}

@test "silent: flags after the subcommand" {
  assert_decision silent 'vercel logs my-app --scope team'
}

@test "silent: info flags only" {
  assert_decision silent 'vercel --version'
  assert_decision silent 'vercel -h'
}

@test "silent: read-only call through npx" {
  assert_decision silent 'npx vercel whoami'
}

@test "silent: the documented grep workaround" {
  assert_decision silent 'grep verce[l] README.md'
}

@test "silent: words that only contain the name" {
  assert_decision silent 'cat vercel.json'
  assert_decision silent 'cd apps/vercel-site && ls'
}

@test "silent: no vercel at all" {
  assert_decision silent 'ls -la'
  assert_decision silent 'git status'
}
