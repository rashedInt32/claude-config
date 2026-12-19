#!/usr/bin/env bash
# PreToolUse(Bash) hook: read-only allowlist for the Vercel CLI.
#
# The CLI runs with the logged-in account's full rights (deploy, promote, rollback,
# env pull, domains, ...). Prefix deny rules can't express "only these
# subcommands": bare `vercel`, `vercel --prod` or `vercel <anything unknown>`
# deploys, because an unknown first word is treated as a path. So this hook finds
# every vercel invocation in the command and denies it unless its subcommand is on
# the read-only list. Allowed invocations fall through to the normal permission
# rules (no auto-allow), so a compound command is still judged as a whole.
#
# Fail-closed by design:
#   * any token whose basename is `vercel` or `vercel@<ver>` counts as an
#     invocation, wherever it appears (npx/pnpm dlx/bunx/env/xargs/bash -c/abs path).
#     Quotes and backslashes are stripped first, so 'vercel' or v""ercel can't hide.
#     Side effect: `grep vercel` is denied too; search with `grep verce[l]`.
#   * the subcommand is the first non-flag word after it. A global flag with a value
#     before the subcommand (`vercel --scope team logs`) is read as the subcommand
#     and denied; put flags after the subcommand.
# Not covered: commands that build the word at runtime ($VAR, $(printf ...)).
#
# Safety: tokenizes via a here-string (NO eval, NO command substitution).

cmd="$(jq -r '.tool_input.command // empty')"
[ -z "$cmd" ] && exit 0
stripped="${cmd//\'/}"; stripped="${stripped//\"/}"; stripped="${stripped//\\/}"
case "$stripped" in *[vV][eE][rR][cC][eE][lL]*) ;; *) exit 0 ;; esac

ALLOWED=" logs inspect ls list whoami login logout help "
INFO_FLAGS=" --version -v --help -h "

# Split shell separators off so `a;vercel` or `$(vercel` become their own tokens.
norm="$cmd"
for sep in '&&' '||' ';' '|' '(' ')' '`' '{' '}' '&'; do
	norm="${norm//"$sep"/ $sep }"
done
read -ra toks <<< "$norm"

deny() {
	jq -n --arg r "$1" '{hookSpecificOutput: {hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: $r}}'
	exit 0
}

n=${#toks[@]}
for ((i = 0; i < n; i++)); do
	t="${toks[i]}"
	t="${t//\'/}"; t="${t//\"/}"; t="${t//\\/}"
	base="${t##*/}"
	base="$(printf '%s' "$base" | tr '[:upper:]' '[:lower:]')"
	case "$base" in vercel | vercel@*) ;; *) continue ;; esac

	sub=""
	only_info=1
	for ((j = i + 1; j < n; j++)); do
		a="${toks[j]}"
		a="${a//\'/}"; a="${a//\"/}"; a="${a//\\/}"
		case "$a" in '&&' | '||' | ';' | '|' | '(' | ')' | '`' | '{' | '}' | '&') break ;; esac
		if [[ "$a" == -* ]]; then
			[[ "$INFO_FLAGS" == *" $a "* ]] || only_info=0
			continue
		fi
		sub="$a"
		break
	done

	if [ -z "$sub" ]; then
		[ "$only_info" = 1 ] && [ $((j - i)) -gt 1 ] && continue
		deny "vercel-guard: bare \`vercel\` (or with only flags) deploys. Only read-only subcommands are allowed:$ALLOWED"
	fi
	sub="$(printf '%s' "$sub" | tr '[:upper:]' '[:lower:]')"
	[[ "$ALLOWED" == *" $sub "* ]] && continue
	deny "vercel-guard: \`vercel $sub\` is blocked. Only read-only subcommands are allowed:$ALLOWED. Put global flags like --scope after the subcommand."
done
exit 0
