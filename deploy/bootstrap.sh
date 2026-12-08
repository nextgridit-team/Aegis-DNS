#!/usr/bin/env bash
# aegis-dns zero-interaction bootstrap.
#
# One non-interactive command from an empty volume and no config to a running, answering
# resolver with an admin token written to a path the caller names. No prompt is read, no
# default password exists, and there is no "visit this URL to finish setup".
#
#   deploy/bootstrap.sh --token-file /run/secrets/aegis-admin.json
#
# It prints exactly one JSON object on stdout (the next call needs no discovery step: the
# object carries the URL, the token file, the token id and the scope set) and human
# progress on stderr. Exit codes are stable and are what an agent branches on:
#
#   0  bootstrapped, or already bootstrapped and the existing token authenticates
#   2  bad input (usage) — nothing was changed
#   4  refused: a credential exists and the caller's token file does not hold it, so the
#      one-time bootstrap path is closed. Borrowing that authority silently would be minting
#      a second admin; this refuses instead
#   5  failed: docker/compose error, or aegisd reported an error that is not a refusal
#   6  not yet: aegisd never became live inside --timeout. That is "not yet", not "broken"
#      — run it again, or read the aegisd log
#
# The token is minted INSIDE the aegisd container, over loopback. That is not a shortcut:
# app.IssueToken allows the credential-less bootstrap path only while no token exists, and
# only from a loopback source address (cmd/aegisd -bootstrap-local, default true). A caller
# arriving through the published port comes from the docker bridge gateway and is refused,
# which is the property that makes a bootstrap-only-once admin path safe to expose.
set -uo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)

TOKEN_FILE=""
PROJECT="aegis-dns"
AGENT_ID="bootstrap"
TIMEOUT=90
FILES=()

usage() {
	cat >&2 <<'EOF'
usage: deploy/bootstrap.sh --token-file PATH [options]

  --token-file PATH     where to write the admin token (required, mode 0600). The file is
                        also a valid aegisctl --credentials file: {"url","token"}
  --agent-id NAME       identity recorded on the token and in the audit log (default: bootstrap)
  --project NAME        docker compose project name (default: aegis-dns)
  --file FILE           extra compose file, e.g. deploy/smoke/compose.smoke.yml (repeatable)
  --timeout SECONDS     how long to wait for aegisd liveness (default: 90)
  -h, --help            this text

stdout: one JSON object. stderr: progress. Exit: 0 ok, 2 usage, 4 refused, 5 failed, 6 not yet.
EOF
}

# emit_error writes the one machine-readable object a caller parses on failure.
emit_error() { # emit_error <exit-code> <code> <detail>
	local json
	json=$(printf '{"ok":false,"code":"%s","detail":"%s"}' "$2" "$(json_escape "$3")")
	printf '%s\n' "$json"
	exit "$1"
}

json_escape() {
	printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/\t/\\t/g' | tr -d '\n'
}

while [ $# -gt 0 ]; do
	case "$1" in
	--token-file)
		TOKEN_FILE=${2:-}
		shift 2 || emit_error 2 usage "--token-file needs a path"
		;;
	--token-file=*)
		TOKEN_FILE=${1#*=}
		shift
		;;
	--agent-id)
		AGENT_ID=${2:-}
		shift 2 || emit_error 2 usage "--agent-id needs a value"
		;;
	--project)
		PROJECT=${2:-}
		shift 2 || emit_error 2 usage "--project needs a value"
		;;
	--file)
		FILES+=("-f" "${2:-}")
		shift 2 || emit_error 2 usage "--file needs a path"
		;;
	--timeout)
		TIMEOUT=${2:-}
		shift 2 || emit_error 2 usage "--timeout needs a value"
		;;
	-h | --help)
		usage
		exit 0
		;;
	*)
		usage
		emit_error 2 usage "unknown argument: $1"
		;;
	esac
done

[ -n "$TOKEN_FILE" ] || emit_error 2 usage "--token-file is required: a token the caller cannot name is a token nobody can use"
case "$TIMEOUT" in
'' | *[!0-9]*) emit_error 2 usage "--timeout must be a whole number of seconds" ;;
esac
[ -n "$AGENT_ID" ] || emit_error 2 usage "--agent-id must not be empty"

for f in "${FILES[@]}"; do
	[ "$f" = "-f" ] && continue
	[ -r "$f" ] || emit_error 2 usage "compose file not readable: $f"
done

TOKEN_DIR=$(dirname -- "$TOKEN_FILE")
mkdir -p -- "$TOKEN_DIR" 2>/dev/null || emit_error 2 usage "cannot create $TOKEN_DIR"

API_BASE=${AEGIS_API_BASE:-http://127.0.0.1:${AEGIS_API_PORT:-8080}}
DNS_PORT=${AEGIS_DNS_PORT:-53}

compose() {
	docker compose -p "$PROJECT" -f "$ROOT/docker-compose.yml" "${FILES[@]}" "$@"
}

# in_container runs a command inside the running aegisd container, which is where the
# loopback bootstrap source address exists.
in_container() {
	compose exec -T aegisd /usr/local/bin/aegisctl "$@"
}

progress() { printf 'bootstrap: %s\n' "$*" >&2; }

# ---------------------------------------------------------------- already done?
if [ -s "$TOKEN_FILE" ]; then
	existing=$(sed -n 's/.*"token"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$TOKEN_FILE")
	existing_url=$(sed -n 's/.*"url"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$TOKEN_FILE")
	existing_id=$(sed -n 's/.*"token_id"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$TOKEN_FILE")
	existing_scopes=$(sed -n 's/.*"scopes"[[:space:]]*:[[:space:]]*\[\([^]]*\)\].*/\1/p' "$TOKEN_FILE" |
		tr -d ' "' | tr ',' ' ')

	if [ -n "$existing" ]; then
		progress "token file $TOKEN_FILE exists; verifying it rather than minting a second admin"
		compose up -d >&2 || emit_error 5 failed "docker compose up failed"
		probe=0
		for _ in $(seq 1 "$TIMEOUT"); do
			if in_container health >/dev/null 2>&1; then
				probe=1
				break
			fi
			sleep 1
		done
		[ "$probe" = 1 ] || emit_error 6 not_yet "aegisd did not become live within ${TIMEOUT}s"

		# Verification uses the token against the running daemon. A token that exists in a
		# file but cannot authenticate is caught here rather than three calls later. The
		# credential travels as an environment variable, never as an argv the container's
		# process list would show.
		verdict=$(compose exec -T -e "AEGIS_TOKEN=$existing" aegisd /usr/local/bin/aegisctl status 2>/dev/null)
		code=$?
		if [ "$code" = 0 ] && [ -n "$verdict" ]; then
			scopes_json="[]"
			if [ -n "$existing_scopes" ]; then
				scopes_json=$(printf '%s\n' $existing_scopes | awk 'BEGIN{s=""} {s=s (s==""?"":", ") "\"" $0 "\""} END{print "[" s "]"}' 2>/dev/null)
			fi
			printf '{"ok":true,"already_bootstrapped":true,"token_file":"%s","url":"%s","token_id":"%s","agent_id":"%s","scopes":%s}\n' \
				"$(json_escape "$TOKEN_FILE")" "$(json_escape "${existing_url:-$API_BASE}")" \
				"$(json_escape "$existing_id")" "$(json_escape "$AGENT_ID")" \
				"${scopes_json:-[]}"
			progress "already bootstrapped; the existing token authenticates. Scope set: ${existing_scopes:-unknown (not recorded in the file)}"
			exit 0
		fi
		emit_error 4 refused "the token file exists but its token does not authenticate (aegisctl exit $code). Refusing to mint a second admin: restore the credential, or revoke it and re-bootstrap on an empty store"
	fi
fi

# ---------------------------------------------------------------- bring it up
progress "starting the stack (project $PROJECT)"
compose up -d >&2 || emit_error 5 failed "docker compose up failed"

progress "waiting up to ${TIMEOUT}s for aegisd liveness"
live=0
for _ in $(seq 1 "$TIMEOUT"); do
	if in_container health >/dev/null 2>&1; then
		live=1
		break
	fi
	sleep 1
done
if [ "$live" != 1 ]; then
	compose ps >&2 || true
	emit_error 6 not_yet "aegisd did not answer /healthz within ${TIMEOUT}s; 'not yet' is not 'broken' — retry, or read the aegisd log"
fi

# ---------------------------------------------------------------- mint the token
progress "minting an admin token for agent $AGENT_ID (loopback bootstrap path, no credential present)"
issued=$(in_container token create --agent-id "$AGENT_ID" --scope admin 2>/dev/null)
code=$?
if [ "$code" != 0 ]; then
	# 401 from the bootstrap path means a credential already exists: the one-time path is
	# closed and this caller holds no token. That is a refusal, not a platform failure.
	detail=$(printf '%s' "$issued" | sed -n 's/.*"detail"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')
	if [ "$code" = 4 ]; then
		emit_error 4 refused "a credential already exists, so the one-time bootstrap path is closed: ${detail:-no credential presented}. Restore the token file, or revoke the existing token through a token you still hold"
	fi
	emit_error 5 failed "token issue failed (aegisctl exit $code): ${detail:-no detail}"
fi

secret=$(printf '%s' "$issued" | sed -n 's/.*"secret"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')
token_id=$(printf '%s' "$issued" | sed -n 's/.*"token_id"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')
[ -n "$secret" ] || emit_error 5 failed "aegisd reported success but returned no secret: $issued"

# The scope set comes from the server's own answer, never from what was requested: the
# admin scope widens to read+respond (auth.CanonicalScopes) and the caller must be
# told what it actually holds.
scopes=$(printf '%s' "$issued" | tr '\n' ' ' | sed -n 's/.*"scopes"[[:space:]]*:[[:space:]]*\[\([^]]*\)\].*/\1/p' | tr -d ' "' | tr ',' ' ')
scopes_json="[]"
if [ -n "$scopes" ]; then
	scopes_json=$(printf '%s\n' $scopes | awk '{s=s (s==""?"":", ") "\"" $0 "\""} END{print "[" s "]"}')
fi

# ---------------------------------------------------------------- write the file
umask 077
tmp=$(mktemp "${TOKEN_FILE}.XXXXXX") || emit_error 5 failed "cannot write $TOKEN_FILE"
printf '{"url":"%s","token":"%s","token_id":"%s","agent_id":"%s","scopes":%s}\n' \
	"$API_BASE" "$secret" "$token_id" "$AGENT_ID" "$scopes_json" >"$tmp" ||
	{ rm -f "$tmp"; emit_error 5 failed "cannot write $TOKEN_FILE"; }
chmod 600 "$tmp"
mv -f -- "$tmp" "$TOKEN_FILE" || { rm -f "$tmp"; emit_error 5 failed "cannot replace $TOKEN_FILE"; }

# ---------------------------------------------------------------- prove it answers
# The contract is a running, ANSWERING resolver, so the bootstrap does not stop at a
# listening API. The probe is a real query against the published port.
resolver_state="unverified (dig not installed: query the resolver yourself to prove it)"
if command -v dig >/dev/null 2>&1; then
	probe_name=${AEGIS_PROBE_NAME:-example.com}
	rcode=""
	for _ in $(seq 1 15); do
		rcode=$(dig +time=2 +tries=1 @127.0.0.1 -p "$DNS_PORT" "$probe_name" A 2>/dev/null |
			awk '/status:/{for (i = 1; i <= NF; i++) if ($i == "status:") print $(i + 1)}' | tr -d ',')
		case "$rcode" in
		NOERROR | NXDOMAIN) break ;;
		esac
		sleep 1
	done
	case "$rcode" in
	NOERROR | NXDOMAIN) resolver_state="answering ($probe_name -> $rcode)" ;;
	*)
		emit_error 5 failed "the resolver is running but did not answer $probe_name on port $DNS_PORT (rcode '${rcode:-none}'). The management plane is bootstrapped; fix the upstream route and re-run"
		;;
	esac
fi

printf '{"ok":true,"already_bootstrapped":false,"token_file":"%s","url":"%s","token_id":"%s","agent_id":"%s","scopes":%s,"resolver":"%s"}\n' \
	"$(json_escape "$TOKEN_FILE")" "$(json_escape "$API_BASE")" \
	"$(json_escape "$token_id")" "$(json_escape "$AGENT_ID")" "$scopes_json" "$(json_escape "$resolver_state")"

progress "admin token written to $TOKEN_FILE (mode 0600)"
progress "scope set: ${scopes}"
progress "resolver: $resolver_state"
progress "next call, no discovery needed: aegisctl --credentials $TOKEN_FILE status"
