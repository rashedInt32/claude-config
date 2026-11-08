#!/usr/bin/env bash
# PreToolUse(Bash) hook: deny Bash commands that EXPOSE secret material.
#
# The settings deny rules (Read(.env), Read(~/.ssh/**), Read(//**/*.pem), ...)
# are scoped to the Read/Edit/Write TOOLS — Bash bypasses them, and the common
# read tools are allowlisted with `:*`, so `cat .env` / `cat ~/.ssh/id_rsa`
# would read secrets straight to stdout. This hook extends that protection to
# Bash, scoped to commands that actually expose contents.
#
# When a command references a secret path it is DENIED if EITHER:
#   * any command-position program is NOT a metadata-only op — i.e. it reads,
#     copies, transmits, or interprets (cat/grep/rg/head/cp/tar/curl/base64/
#     python/...), OR
#   * it redirects output INTO a secret path (echo pwn >> ~/.ssh/authorized_keys).
# Pure metadata ops on a secret are allowed: ls / stat / file / test / chmod /
# chown / find / du, plus git (so commit messages mentioning .env don't trip).
# deny beats every allow, including the other hooks. Fail-safe: only ever
# DENIES or stays silent — never allows anything.

cmd="$(jq -r '.tool_input.command // empty')"
[ -z "$cmd" ] && exit 0

# strip quoted content (so a prose mention isn't treated as a path), then
# neutralize safe .env lookalikes so config templates don't match.
noq=$(printf '%s' "$cmd" | sed -E "s/'[^']*'//g; s/\"[^\"]*\"//g")
noq=$(printf '%s' "$noq" | sed -E 's/\.env\.(example|sample|template|dist|defaults|schema)/.ENVSAFE/g')
# `process.env.FOO` / `import.meta.env.VITE_X` are code, not files: without this
# an unquoted `grep -rn process.env.NODE_ENV src` was denied.
noq=$(printf '%s' "$noq" | sed -E 's/(process|import\.meta|Deno|Bun)\.env(\.[A-Za-z0-9_]+)?/PROCENV/g')

# secret-path patterns (mirrors the Read/Edit/Write deny list)
# NOTE: extension-only secrets (.pem/.key/.p12/.pfx/.keystore/.secret) are matched
# ONLY when the token carries a path separator, or sits directly after a
# file-reading command. `server.key` and `tier.key` are lexically identical, so an
# unanchored `\.key` denied ordinary code such as `resolveMatchTier(s).key`.
# secret_loose keeps the original unanchored form for checks whose input is a
# single extracted token (a redirect target, a cp source), where code cannot appear.
secret='(\.env([^[:alnum:].]|$)|\.env\.[A-Za-z0-9_.-]+|\.ssh([^[:alnum:].]|$)|\.aws([^[:alnum:].]|$)|\.gnupg([^[:alnum:].]|$)|\.azure([^[:alnum:].]|$)|\.kube([^[:alnum:].]|$)|\.config/gcloud|(^|/)secrets/|(^|/)id_(rsa|dsa|ecdsa|ed25519)([^[:alnum:]]|$)|[A-Za-z0-9_~.-]*/[A-Za-z0-9_~./-]*\.(pem|key|p12|pfx|keystore|secret)([^[:alnum:]]|$)|(^|[;|&[:space:]])(cat|bat|less|more|head|tail|nl|xxd|od|strings|base64|cp|mv|scp|rsync|tar|zip|curl|wget|openssl|ssh-keygen|gpg|dd|awk|sed|grep|rg)[[:space:]]+([^[:space:];|&]+[[:space:]]+){0,4}[A-Za-z0-9_~.-]+\.(pem|key|p12|pfx|keystore|secret)([^[:alnum:]]|$)|\.netrc([^[:alnum:]]|$)|\.git-credentials|\.docker/config\.json|service-account[A-Za-z0-9_.-]*\.json|(^|[/[:space:]])credentials(\.(json|ya?ml|db|ini))?([[:space:];|&]|$))'
secret_loose='(\.env([^[:alnum:].]|$)|\.env\.[A-Za-z0-9_.-]+|\.ssh([^[:alnum:].]|$)|\.aws([^[:alnum:].]|$)|\.gnupg([^[:alnum:].]|$)|\.azure([^[:alnum:].]|$)|\.kube([^[:alnum:].]|$)|\.config/gcloud|(^|/)secrets/|(^|/)id_(rsa|dsa|ecdsa|ed25519)([^[:alnum:]]|$)|\.pem([^[:alnum:]]|$)|\.key([^[:alnum:]]|$)|\.p12([^[:alnum:]]|$)|\.pfx([^[:alnum:]]|$)|\.keystore([^[:alnum:]]|$)|\.netrc([^[:alnum:]]|$)|\.git-credentials|\.docker/config\.json|service-account[A-Za-z0-9_.-]*\.json|(^|[/[:space:]])credentials(\.(json|ya?ml|db|ini))?([[:space:];|&]|$)|\.secret([^[:alnum:]]|$))'

# redirect targets are single tokens, so code can never appear in them: they are
# matched with the loose pattern and must be extracted BEFORE the gate below.
redir_targets=$(printf '%s' "$noq" | grep -oE '>>?[[:space:]]*[^[:space:];|&<>]+' | sed -E 's/^>>?[[:space:]]*//')

# no secret path referenced -> nothing to do. The gate stays STRICT: step (b) denies on
# the program name alone, so a loose gate would re-deny `node -e "...tier.key..."`.
if ! printf '%s' "$noq" | grep -Eq "$secret" && ! printf '%s' "$redir_targets" | grep -Eq "$secret_loose"; then
  exit 0
fi

DENY="exposes a secret path (.env / private key / credential store) via a content read, copy, transmit, or write. Bash access to secret contents is blocked by policy."
emit_deny() { printf '%s' "{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"deny\",\"permissionDecisionReason\":\"$DENY\"}}"; exit 0; }

# (a) output redirection ( > / >> ) whose target is a secret path -> deny (write/overwrite a secret)
for t in $redir_targets; do
  printf '%s' "$t" | grep -Eq "$secret_loose" && emit_deny
done

# (a2) narrow carve-outs -> EXIT 0 (no opinion), deferring to the normal prompt,
# which ASKS since cp/mv/ln/docker aren't statically allowlisted. We NEVER emit
# allow here, so a human still confirms; an imperfect match can at worst turn a
# hard deny into an ask, never a silent exposure. Applies only to a single simple
# command (no chaining / redirect / substitution).
if ! printf '%s' "$noq" | grep -Eq '[;&|<>`]|\$\('; then
  set -f; set -- $noq; set +f
  prog0=${1##*/}
  # .env FAMILY only (not .ssh/.aws/keys/credentials): overwriting a .env from a
  # non-secret source is the common `cp .env.example .env` setup; key-store /
  # authorized_keys injection must stay denied, so those are deliberately excluded.
  envfam='(^|/)\.env(\.[A-Za-z0-9_.-]+)?$'
  case "$prog0" in
    cp|mv|ln)
      # -t/--target-directory relocate the target, breaking the "last arg = dest"
      # assumption -> don't carve out, let the deny stand.
      if ! printf '%s' "$noq" | grep -Eq '(^|[[:space:]])(-t|--target-directory)([[:space:]]|=|$)'; then
        shift
        set -f; pos=""; for a in "$@"; do case "$a" in -*) ;; *) pos="$pos $a" ;; esac; done
        set -- $pos; set +f
        if [ $# -eq 2 ]; then
          # dest is a .env-family path AND source references no secret (the source
          # .env.example was already neutralized to .ENVSAFE above).
          if printf '%s' "$2" | grep -Eq "$envfam" && ! printf '%s' "$1" | grep -Eq "$secret_loose"; then
            exit 0
          fi
        fi
      fi
      ;;
    docker|docker-compose|podman|podman-compose)
      # secret only referenced as an --env-file/--env value (passed to a container,
      # not read to stdout) -> defer to the prompt. A -v mount of ~/.ssh, etc. keeps
      # the secret in the command after stripping and still hits the deny below.
      stripped=$(printf '%s' "$noq" | sed -E 's/(--env-file|--env)(=[^[:space:]]+|[[:space:]]+[^[:space:]]+)//g')
      printf '%s' "$stripped" | grep -Eq "$secret" || exit 0
      ;;
  esac
fi

# (a3) object-path syntax (`git show HEAD:.env`, `git cat-file -p REV:path`)
# prints tracked secret CONTENT even though git itself is metadata-safe in (b).
# The token after the colon is a single path, so the loose pattern applies.
for t in $(printf '%s' "$noq" | grep -oE '[^[:space:];|&]+:[^[:space:];|&]+' | sed -E 's/^[^:]*://'); do
  printf '%s' "$t" | grep -Eq "$secret_loose" && emit_deny
done

# (b) every command-position program must be a metadata-only op; anything that
# reads/copies/transmits/interprets contents -> deny.
metasafe=" ls stat file test [ chmod chown chgrp chflags find realpath readlink dirname basename du df which type pwd cd echo printf git mkdir touch "
forsplit=$(printf '%s' "$noq" | sed -E 's/[0-9]*>>?[[:space:]]*[^[:space:];&|]+//g; s/[0-9]*>&[0-9-]+//g; s/[0-9]*<[[:space:]]*[^[:space:];&|]+//g' | tr -d '(){}')
while IFS= read -r seg; do
  seg=$(printf '%s' "$seg" | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//')
  [ -z "$seg" ] && continue
  prog=${seg%%[[:space:]]*}
  prog=${prog##*/}
  case "$metasafe" in
    *" $prog "*) ;;                  # metadata-only op, doesn't expose contents
    *) emit_deny ;;                  # reader / copier / exfil / interpreter -> deny
  esac
done <<< "$(printf '%s' "$forsplit" | awk '{ gsub(/[;&|]/, "\n"); print }')"

exit 0
