#!/usr/bin/env bash
# The verifier runner. One run, one repository, one patch, then it exits. Version 3 adds
# session mode: the same image can also serve a sequence of jobs for one fix, over one
# clone, until the platform ends the session (see "Session mode" in verifier/contract.md).
# Version 4 adds scan mode: one clone at a pinned commit, the platform's rule pack run over it by
# semgrep as the unprivileged user with no network, and the findings reported (see "Scan mode").
# Version 5 adds lockfile mode: one clone at a pinned commit, one package manager command the runner
# chooses itself (never one the bootstrap carries) to move named packages to named versions in a
# lockfile, and the lockfile and its manifest reported back (see "Lockfile mode").
# Version 6 adds five lockfile kinds (uv, Poetry, Pipenv, Cargo, Bundler), each a short list of
# commands the runner chooses; for those the manifest is put back and only the lockfile returned.
# Version 7 adds image mode: no repository, one container image whose packages Trivy lists and the
# runner reports (see "Image mode").
# The contract it implements is verifier/contract.md; read that first.
#
# Trust model in one paragraph: this script holds a read-only token and a one-time
# result URL and runs commands written by somebody else. Those commands never run as
# this process and never see its environment: each one is started as an unprivileged
# user (when this script is root, as it is in the images) in its own session, with a
# whitelisted, rebuilt environment, and EVERYTHING it started is killed when the step
# ends, so nothing a command leaves behind can outlive its step, read what this
# process holds, or race this process's own work. The secrets are never on a command
# line and never in a step's environment: curl reads each URL from a mode-600 file
# only root can open, and git gets the token through its own environment for the one
# clone. Root never writes inside a directory the unprivileged user can write: the
# clone is staged in a root-owned directory and moved into place with one rename, and
# every later write to the tree (the patch, its removal) is made BY the unprivileged
# user. The runner's own few operations on the tree (git, a file write) are held to
# the same discipline as a step: the repository's commands can plant what they run (a
# git hook, a filter, a FIFO where a file goes), so each runs as the unprivileged user,
# in its own session, under the run's clock, with git's hooks and untrusted
# configuration switched off, and ends everything it started. And the reverse: root never
# executes what the unprivileged user could have written. Every program root runs is found on
# SAFE_PATH (set first, below), never on the image's PATH, and a root runner refuses to start
# unless those programs and the directories on the way are root's and closed to group and other.

set -uo pipefail

# Everything this process runs as root resolves its tools through this PATH and no other. It is
# set before the first command, once, and is neither the image's PATH (a language toolchain's
# directory can be writable by the unprivileged user, and a binary it plants there would run as
# root the next time the runner called that tool) nor anything a job could change. The
# repository's own commands get the image's PATH instead, as the unprivileged user (IMAGE_PATH).
SAFE_PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
IMAGE_PATH=${PATH:-$SAFE_PATH}
# The one exception is for the host tests of the unprivileged runner (stand-ins in front of the real
# programs); a root runner, which is the only kind that has anything to protect, never takes it.
if [ "$EUID" -ne 0 ] && [ "${VERIFIER_ALLOW_UNPRIVILEGED:-0}" = 1 ] && [ -n "${VERIFIER_TEST_BIN:-}" ]; then SAFE_PATH=$VERIFIER_TEST_BIN:$SAFE_PATH; fi
PATH=$SAFE_PATH
export PATH
hash -r

# The lockfile kinds of version 6 call their tools by absolute path, never through a PATH the image or
# the repository shapes. The same test-only exception as above puts stand-ins in front of those paths.
LF_TOOL_ROOT=""
if [ "$EUID" -ne 0 ] && [ "${VERIFIER_ALLOW_UNPRIVILEGED:-0}" = 1 ] && [ -n "${VERIFIER_TEST_TOOL_ROOT:-}" ]; then LF_TOOL_ROOT=$VERIFIER_TEST_TOOL_ROOT; fi
# Pipenv is run against PyPI alone. The same test-only exception lets the tests of the unprivileged runner
# name their loopback index; neither the bootstrap nor the repository sets a variable of the runner.
LF_TEST_INDEX=""
if [ "$EUID" -ne 0 ] && [ "${VERIFIER_ALLOW_UNPRIVILEGED:-0}" = 1 ] && [ -n "${VERIFIER_TEST_PIPENV_INDEX:-}" ]; then LF_TEST_INDEX=$VERIFIER_TEST_PIPENV_INDEX; fi

log() { printf '[verifier] %s\n' "$*" >&2; }

# ---------------------------------------------------------------------------
# Inputs. The platform sets exactly one variable, BOOTSTRAP_URL, a single-claim URL
# that expires in minutes. The rest are knobs baked into the image or set by a test,
# never by the platform.
# ---------------------------------------------------------------------------
BOOTSTRAP_URL=${BOOTSTRAP_URL:-}
RUNTIME=${VERIFIER_RUNTIME:-unknown}
STEP_ENV_FILE=${VERIFIER_STEP_ENV_FILE:-/etc/verifier/step.env}
WORK=${VERIFIER_WORKDIR:-/work}
ALLOW_UNPRIVILEGED=${VERIFIER_ALLOW_UNPRIVILEGED:-0}
SANDBOX_USER=${VERIFIER_SANDBOX_USER:-sandbox}

# Proxy settings come from the task definition, not from the platform's response.
# They are forwarded to the steps (package managers need them), except on the hosted
# verifier, where VERIFIER_PROXY_URL names the egress proxy (host and port) and the
# credentials that decide what a command may reach come from the bootstrap.
PROXY_VARS=(HTTP_PROXY HTTPS_PROXY NO_PROXY http_proxy https_proxy no_proxy)
PROXY_ENDPOINT=""
if [ -n "${VERIFIER_PROXY_URL:-}" ]; then
  PROXY_ENDPOINT=${VERIFIER_PROXY_URL#http://}
  PROXY_ENDPOINT=${PROXY_ENDPOINT%/}
  if ! [[ "$PROXY_ENDPOINT" =~ ^[A-Za-z0-9.-]+(:[0-9]{1,5})?$ ]]; then
    printf '[verifier] VERIFIER_PROXY_URL is not a host and port\n' >&2
    exit 2
  fi
fi
RUNNER_VERSION=7

EXCERPT_FLOOR=400
RESULT_BUDGET=56000

if [ -z "$BOOTSTRAP_URL" ]; then
  log "BOOTSTRAP_URL is not set: nothing can be fetched and nothing can be reported"
  exit 2
fi

# Every program the runner starts as root, by name. None is looked up anywhere but SAFE_PATH, and
# when the runner is root nothing on the way to any of them may be changed by anybody but root:
# every directory of SAFE_PATH, the file each name resolves to (links followed) and every
# directory above those are owned by root and writable by neither group nor other. A directory of
# SAFE_PATH counts even when it holds none of the tools, because a name found later in the list
# would otherwise be shadowed by what the unprivileged user planted in an earlier one. (Nothing
# of the repository has run yet at this point, so this checks the image, not a race; the
# unprivileged user cannot change a root-owned directory later.) ipcrm is optional, and checked
# when the image has it.
ROOT_TOOLS=(
  base64 cat chmod chown cmp comm cp curl cut date env find getent git grep gzip head id install jq
  mkdir mkfifo mv readlink realpath rm sed setpriv setsid sleep sort stat tail timeout tr
  wc xargs
)
ROOT_TOOLS_OPTIONAL=(ipcrm)

# trusted_path PATH [OWNER_UID]: PATH is owned by OWNER_UID (root) and not writable by group or
# other. A sticky or setgid bit does not make a directory the unprivileged user cannot write
# trustworthy, so any group or other write bit refuses it.
declare -A TRUSTED_SEEN=()
trusted_path() {
  local target=$1 owner_wanted=${2:-0} owner mode
  [ -z "${TRUSTED_SEEN[$owner_wanted:$target]:-}" ] || return 0
  read -r owner mode < <(stat -c '%u %a' -- "$target" 2>/dev/null) || return 1
  [ "$owner" = "$owner_wanted" ] || return 1
  [ $((8#$mode & 8#022)) -eq 0 ] || return 1
  TRUSTED_SEEN[$owner_wanted:$target]=1
}

# trusted_chain PATH [OWNER_UID]: PATH after resolving every link (or, when it does not exist,
# the nearest existing place above it, which is what could create it), and each directory above
# that, pass trusted_path. The first that does not is left in UNTRUSTED.
UNTRUSTED=""
trusted_chain() {
  local walk owner_wanted=${2:-0}
  walk=$(readlink -m -- "$1" 2>/dev/null) || walk=""
  while [ -n "$walk" ] && [ ! -e "$walk" ] && [ "$walk" != / ]; do
    walk=${walk%/*}
    [ -n "$walk" ] || walk=/
  done
  walk=$(readlink -f -- "${walk:-/nonexistent}" 2>/dev/null) || walk=""
  if [ -z "$walk" ]; then
    UNTRUSTED=$1
    return 1
  fi
  while :; do
    if ! trusted_path "$walk" "$owner_wanted"; then
      UNTRUSTED=$walk
      return 1
    fi
    [ "$walk" != / ] || return 0
    walk=${walk%/*}
    [ -n "$walk" ] || walk=/
  done
}

# verify_root_tools: answers 0, or 1 with a log line naming the first place that fails.
verify_root_tools() {
  local tool found dir dirs
  IFS=: read -r -a dirs <<<"$SAFE_PATH"
  for dir in "${dirs[@]}" "$BASH"; do
    if ! trusted_chain "$dir"; then
      log "refusing to run: $UNTRUSTED is not owned by root or can be written by group or other, and the runner runs programs from $dir as root"
      return 1
    fi
  done
  for tool in "${ROOT_TOOLS[@]}" "${ROOT_TOOLS_OPTIONAL[@]}"; do
    if ! found=$(command -v -- "$tool"); then
      if [[ " ${ROOT_TOOLS_OPTIONAL[*]} " == *" $tool "* ]]; then continue; fi
      log "the image has no $tool on $SAFE_PATH"
      return 1
    fi
    if ! trusted_chain "$found"; then
      log "refusing to run: $UNTRUSTED is not owned by root or can be written by group or other, and the runner runs $tool as root"
      return 1
    fi
  done
}
if [ "$EUID" -eq 0 ] && ! verify_root_tools; then exit 2; fi

# bash's own seconds counter measures every deadline: nothing forks to read a clock.
SECONDS=0
OUT="$WORK/out"
REPO="$WORK/repo"
STAGE="$OUT/stage"
STEPS_FILE="$OUT/steps.ndjson"
BASELINE_GREEN=false
RUNNER_ERROR=""
N=0
# Defaults until the bootstrap says otherwise.
WALL_CLOCK_SECONDS=900
MAX_OUTPUT_BYTES=1000000

mkdir -p "$OUT" "$WORK/home"
chmod 0700 "$OUT"
: >"$STEPS_FILE"

# ---------------------------------------------------------------------------
# Running as somebody who cannot read this process.
# ---------------------------------------------------------------------------
SANDBOX_UID=""
SANDBOX_GID=""
SANDBOX_HOME="$WORK/home"
SETPRIV=""
if [ "$(id -u)" = 0 ]; then
  if SANDBOX_UID=$(id -u "$SANDBOX_USER" 2>/dev/null) && SANDBOX_GID=$(id -g "$SANDBOX_USER" 2>/dev/null); then
    if [ "$SANDBOX_UID" = 0 ] || [ "$SANDBOX_GID" = 0 ]; then
      # Every command would run as root, and the uid-wide kill at the end of a step
      # would kill the runner itself; a primary group of 0 is root's group, which owns
      # what root's files are group-writable by.
      SANDBOX_UID=""
      log "the sandbox user '$SANDBOX_USER' is root or in root's group: refusing to run commands as it"
      RUNNER_ERROR="the image's sandbox user is root (uid or primary group 0), so commands cannot be separated from the runner"
    else
      install -d -o "$SANDBOX_UID" -g "$SANDBOX_GID" -m 0700 "$WORK/home"
      SETPRIV=$(command -v setpriv)
    fi
  else
    SANDBOX_UID=""
    log "no unprivileged user '$SANDBOX_USER' in this image"
    RUNNER_ERROR="the image has no unprivileged user to run commands as"
  fi
else
  if [ "$ALLOW_UNPRIVILEGED" != 1 ]; then
    log "not root: refusing to run commands in the same uid as the runner (set VERIFIER_ALLOW_UNPRIVILEGED=1 in a test)"
    RUNNER_ERROR="the runner was not started as root, so it cannot separate commands from its own secrets"
  fi
fi

BASE_ENV=("PATH=$IMAGE_PATH" "HOME=$SANDBOX_HOME" "LANG=C.UTF-8" "CI=true" "TERM=dumb" "GIT_TERMINAL_PROMPT=0")
TASK_PROXY_ENV=()
for name in "${PROXY_VARS[@]}"; do
  if [ -n "${!name:-}" ]; then TASK_PROXY_ENV+=("$name=${!name}"); fi
done
IMAGE_ENV=()
# What a mode adds to the environment of every command it runs, after the image's own lines (so it
# wins). Empty except in lockfile mode.
MODE_ENV=()
if [ -r "$STEP_ENV_FILE" ]; then
  while IFS= read -r line; do
    case "$line" in
      '' | '#'*) ;;
      [A-Za-z_]*=*) IMAGE_ENV+=("$line") ;;
    esac
  done <"$STEP_ENV_FILE"
fi

# What the commands may reach is decided per phase, by what they are handed:
#   setup     the install phase: the proxy settings of the task definition, or on the hosted
#             verifier the `setup` credential, which the platform revokes the moment setup is
#             over (setup_done_url), before the baseline or any other command;
#   checks    everything after setup, a session's baseline included: nothing, unless the
#             repository's setting allows it (the bootstrap's "network" key) and, on the hosted
#             verifier, the platform answered setup done with a `checks` credential.
# PROXY_USER, SETUP_CRED, CHECKS_CRED and NETWORK are filled in as the bootstrap and the
# platform's answers arrive. NETWORK is true, false, or legacy for a version 2 platform's
# run bootstrap, which has no such key and keeps the task definition's proxy everywhere.
STEP_PROXY_ENV=()
PROXY_USER=""
RUNNER_CRED=""
SETUP_CRED=""
CHECKS_CRED=""
NETWORK=legacy
RUNNER_PROXY_URL=""

# uri_encode STRING: percent-encodes everything but the unreserved characters, in the
# shell itself, because a credential must never be handed to another program as an
# argument. The result is in REPLY.
uri_encode() {
  local LC_ALL=C text=$1 out="" char hex i
  for ((i = 0; i < ${#text}; i++)); do
    char=${text:i:1}
    case "$char" in
      [A-Za-z0-9._~-]) out+=$char ;;
      *)
        printf -v hex '%%%02X' "'$char"
        out+=$hex
        ;;
    esac
  done
  REPLY=$out
}

# proxy_url USER SECRET: the hosted proxy's URL with the credential in it, in REPLY.
proxy_url() {
  local user secret
  uri_encode "$1"
  user=$REPLY
  uri_encode "$2"
  secret=$REPLY
  REPLY="http://$user:$secret@$PROXY_ENDPOINT"
}

# use_step_env PHASE: rebuilds the environment and the prefix every command of the
# repository runs under: the unprivileged user, no way to gain privileges, an empty
# capability set, and an environment rebuilt from a whitelist. Anything not on it does not
# exist for the command.
use_step_env() {
  local phase=$1 mode=none secret="" proxy_env=() url
  if [ -n "$PROXY_ENDPOINT" ] && [ -n "$PROXY_USER" ]; then
    case "$phase" in
      setup) if [ -n "$SETUP_CRED" ]; then mode=hosted secret=$SETUP_CRED; fi ;;
      checks) if [ -n "$CHECKS_CRED" ]; then mode=hosted secret=$CHECKS_CRED; fi ;;
    esac
  else
    case "$phase" in
      setup) mode=task ;;
      checks) if [ "$NETWORK" = true ] || [ "$NETWORK" = legacy ]; then mode=task; fi ;;
    esac
  fi
  case "$mode" in
    task) proxy_env=("${TASK_PROXY_ENV[@]}") ;;
    hosted)
      proxy_url "$PROXY_USER" "$secret"
      url=$REPLY
      # Loopback is never proxied: a repository's tests talk to services they start.
      proxy_env=("HTTP_PROXY=$url" "HTTPS_PROXY=$url" "http_proxy=$url" "https_proxy=$url"
        "NO_PROXY=localhost,127.0.0.1,::1" "no_proxy=localhost,127.0.0.1,::1")
      ;;
  esac
  STEP_ENV=("${BASE_ENV[@]}" "${IMAGE_ENV[@]}" "${MODE_ENV[@]}")
  STEP_PROXY_ENV=("${proxy_env[@]}")
  if [ -n "$SANDBOX_UID" ]; then
    SANDBOX_PREFIX=(setpriv --reuid="$SANDBOX_UID" --regid="$SANDBOX_GID" --clear-groups
      --no-new-privs --bounding-set=-all --inh-caps=-all -- env -i "${STEP_ENV[@]}")
  else
    SANDBOX_PREFIX=(env -i "${STEP_ENV[@]}")
  fi
}
use_step_env setup

# The runner's own operations on the tree (a git command, a file write). A smaller
# environment than a step's, and none of what lets git read configuration the
# repository's commands could have written: no system or global git configuration, and
# a home that does not exist. `-c` settings outrank the repository's own config, so
# hooks and the file system monitor stay off whatever `.git/config` says.
OP_ENV=("PATH=$SAFE_PATH" "HOME=/nonexistent" "LANG=C.UTF-8" "GIT_TERMINAL_PROMPT=0"
  "GIT_CONFIG_NOSYSTEM=1" "GIT_CONFIG_GLOBAL=/dev/null" "GIT_OPTIONAL_LOCKS=0" "GIT_NO_REPLACE_OBJECTS=1")
if [ -n "$SANDBOX_UID" ]; then
  OP_PREFIX=(setpriv --reuid="$SANDBOX_UID" --regid="$SANDBOX_GID" --clear-groups
    --no-new-privs --bounding-set=-all --inh-caps=-all -- env -i "${OP_ENV[@]}")
else
  OP_PREFIX=(env -i "${OP_ENV[@]}")
fi
GIT=(git -c core.hooksPath=/dev/null -c core.fsmonitor=false)

# ---------------------------------------------------------------------------
# Nothing a step started may outlive it.
# ---------------------------------------------------------------------------

# Whether any process of the unprivileged user is still running (a zombie is not).
sandbox_alive() {
  [ -n "$SANDBOX_UID" ] || return 1
  local dir uid state line
  for dir in /proc/[0-9]*; do
    uid="" state=""
    while IFS= read -r line; do
      case "$line" in
        Uid:*) read -r _ uid _ <<<"$line" ;;
        State:*) read -r _ state _ <<<"$line" ;;
      esac
    # stderr first: a process that vanishes between the listing and the read must
    # not leave a message behind
    done 2>/dev/null <"$dir/status"
    if [ "$uid" = "$SANDBOX_UID" ] && [ "$state" != Z ]; then return 0; fi
  done
  return 1
}

# End everything a step started: its process group first (TERM, then KILL), then
# every process the unprivileged user still owns, which catches a daemon that left
# the group with its own session. Only ever the dedicated user: when the runner is
# not root (a test) the group is all there is, and nothing else is signalled.
reap_step() {
  local pid=$1 waited=0
  kill -TERM -- "-$pid" 2>/dev/null
  while kill -0 -- "-$pid" 2>/dev/null && [ "$waited" -lt 20 ]; do
    sleep 0.1
    waited=$((waited + 1))
  done
  kill -KILL -- "-$pid" 2>/dev/null
  if [ -n "$SANDBOX_UID" ]; then
    # `env -i` runs first, as root: the process that becomes the unprivileged user
    # never held the runner's variables where another process of that user, one that is
    # about to be killed, could read them from /proc.
    env -i "$SETPRIV" --reuid="$SANDBOX_UID" --regid="$SANDBOX_GID" --clear-groups -- \
      "$BASH" -c 'kill -s KILL -- -1' 2>/dev/null
    waited=0
    while sandbox_alive && [ "$waited" -lt 100 ]; do
      sleep 0.03
      waited=$((waited + 1))
    done
  fi
}

# sandbox_op ARGV...: one short operation on the tree (a git command, a file write) as
# the unprivileged user, from the repository. Held to what a step is held to: its own
# session, the time the run has left, and everything it started is ended when it
# returns. Answers the command's status, or 124 when the run's clock ran out first.
# OP_STDIN and OP_STDOUT name files the runner opens itself (so they are root's, whoever
# the operation is): what the operation reads, and where its output goes.
OP_STDIN=/dev/null
OP_STDOUT=/dev/null
sandbox_op() {
  local pid rc timed_out=0
  if [ "$((DEADLINE - SECONDS))" -le 0 ]; then return 124; fi
  (cd "$REPO" && exec setsid "${OP_PREFIX[@]}" "$@" <"$OP_STDIN" >"$OP_STDOUT" 2>/dev/null) &
  pid=$!
  while kill -0 "$pid" 2>/dev/null; do
    if [ "$SECONDS" -ge "$DEADLINE" ]; then
      timed_out=1
      break
    fi
    sleep 0.02
  done
  reap_step "$pid"
  wait "$pid" 2>/dev/null
  rc=$?
  if [ "$timed_out" -eq 1 ]; then return 124; fi
  return "$rc"
}

# ---------------------------------------------------------------------------
# Recording steps.
# ---------------------------------------------------------------------------
now_ms() { date +%s%3N; }

# record NAME STATUS DURATION_MS EXCERPT [EXIT_CODE] [INDEX] [LIMIT]
# INDEX is the command's index in the run's list, never its text.
record() {
  local name=$1 status=$2 duration=$3 text=$4 exit_code=${5:-} index=${6:-} limit=${7:-}
  local args=(--arg name "$name" --arg status "$status" --argjson duration "$duration" --arg excerpt "$text")
  local filter='{name: $name, status: $status, duration_ms: $duration, excerpt: $excerpt}'
  if [ -n "$exit_code" ]; then
    args+=(--argjson exit_code "$exit_code")
    filter="$filter + {exit_code: \$exit_code}"
  fi
  if [ -n "$index" ]; then
    args+=(--argjson index "$index")
    filter="$filter + {index: \$index}"
  fi
  if [ -n "$limit" ]; then
    args+=(--arg limit "$limit")
    filter="$filter + {limit: \$limit}"
  fi
  jq -nc "${args[@]}" "$filter" >>"$STEPS_FILE"
}

# The tail of a log, which is where a failure is. Never more than the cap the
# platform accepts per step, and never a NUL byte.
tail_of() { tail -c 3500 "$1" 2>/dev/null | tr -d '\000'; }

# run_step NAME COMMAND INDEX [yes] [record]
# Runs COMMAND in the repository as the unprivileged user, in its own session,
# bounded by the time left and by MAX_OUTPUT_BYTES, and ends everything it started
# when it returns. The optional fourth argument inverts the judgement: the step
# passes when the command FAILS (the new test on the unmodified tree). With a fifth
# argument of "no" nothing is recorded and the caller reads the LAST_* variables
# (the baseline folds several commands into one reported step).
# Sets LAST_STATUS to pass|fail|timeout|limit|error, plus LAST_DURATION, LAST_EXCERPT,
# LAST_RC, LAST_LIMIT.
# STEP_OUT_CAP replaces MAX_OUTPUT_BYTES as the cap on the command's standard output, and
# STEP_ERR_LOG names a file for its standard error (capped at STEP_ERR_CAP) instead of folding
# the two together. Scan mode needs both: semgrep's JSON is on standard output and is read
# whole, so a line of its progress must not land in it. Both are empty for every other step.
# STEP_ARGV, when it holds anything, replaces COMMAND: the step is that program and those arguments,
# started with `exec "$@"` and never read by a shell as text. Lockfile mode needs it, because the
# names it passes come from a customer's lockfile.
STEP_OUT_CAP=""
STEP_ERR_LOG=""
STEP_ERR_CAP=100000
STEP_ARGV=()
LAST_STATUS=""
LAST_DURATION=0
LAST_EXCERPT=""
LAST_RC=""
LAST_LIMIT=""
run_step() {
  local name=$1 cmd=$2 index=${3:-} expect_failure=${4:-no} do_record=${5:-yes}
  local remaining=$((DEADLINE - SECONDS))
  N=$((N + 1))
  local log="$OUT/step-$N.log" fifo="$OUT/step-$N.fifo"
  : >"$log"
  LAST_LIMIT=""

  if [ "$remaining" -le 0 ]; then
    LAST_STATUS=timeout
    LAST_DURATION=0
    LAST_EXCERPT="the wall clock was used up before this step started"
    LAST_RC=""
    if [ "$do_record" = yes ]; then record "$name" timeout 0 "$LAST_EXCERPT" "" "$index"; fi
    return 0
  fi

  local started pid reader rc status size duration timed_out=0 spent=0 nap=0.05
  local out_cap=${STEP_OUT_CAP:-$MAX_OUTPUT_BYTES} err_fifo="" err_reader=""
  local launch='while IFS= read -r -d "" kv <&3; do [ -n "$kv" ] && export "$kv"; done; exec 3<&-; exec "$BASH" -c "$1"'
  local launch_args=("$cmd")
  if [ "${#STEP_ARGV[@]}" -gt 0 ]; then
    launch='while IFS= read -r -d "" kv <&3; do [ -n "$kv" ] && export "$kv"; done; exec 3<&-; exec "$@"'
    launch_args=("${STEP_ARGV[@]}")
  fi
  started=$(now_ms)

  # The output goes through a pipe the runner owns, read by `head`, which stops at the
  # cap; the step's own writes past it fail. The reader is a child of this process
  # (not of the step), so it outlives a step that is killed and ends when the last
  # writer is gone.
  mkfifo -m 0600 "$fifo"
  head -c "$out_cap" <"$fifo" >"$log" &
  reader=$!
  if [ -n "$STEP_ERR_LOG" ]; then
    err_fifo="$OUT/step-$N.err.fifo"
    mkfifo -m 0600 "$err_fifo"
    : >"$STEP_ERR_LOG"
    head -c "$STEP_ERR_CAP" <"$err_fifo" >"$STEP_ERR_LOG" &
    err_reader=$!
  fi

  # A new session, so one kill to the negative PID reaches the whole group. A background job is not
  # a process group leader, so setsid does not fork and PID is the step's own.
  # The proxy settings of the command (they can hold a secret) reach it through a pipe on
  # descriptor 3, which the command's own shell reads and closes before it runs anything,
  # so they are on no command line, in no file and in no environment but the command's.
  if [ -n "$err_fifo" ]; then
    (cd "$REPO" && exec setsid "${SANDBOX_PREFIX[@]}" "$BASH" -c "$launch" sh "${launch_args[@]}" \
      </dev/null 3< <(printf '%s\0' "${STEP_PROXY_ENV[@]}")) >"$fifo" 2>"$err_fifo" &
  else
    (cd "$REPO" && exec setsid "${SANDBOX_PREFIX[@]}" "$BASH" -c "$launch" sh "${launch_args[@]}" \
      </dev/null 3< <(printf '%s\0' "${STEP_PROXY_ENV[@]}")) >"$fifo" 2>&1 &
  fi
  pid=$!

  while kill -0 "$pid" 2>/dev/null; do
    if [ "$SECONDS" -ge "$DEADLINE" ]; then
      timed_out=1
      break
    fi
    sleep "$nap"
    spent=$((spent + 1))
    # Quick to notice a short step, cheap to wait out a long one.
    if [ "$spent" -eq 40 ]; then nap=0.5; fi
  done

  reap_step "$pid"
  wait "$pid" 2>/dev/null
  rc=$?
  # The reader ends when the last writer is gone. A writer that escaped (possible only
  # when the runner is not root) must not hang the runner: it is cut loose.
  spent=0
  while kill -0 "$reader" 2>/dev/null && [ "$spent" -lt 50 ]; do
    sleep 0.1
    spent=$((spent + 1))
  done
  kill "$reader" 2>/dev/null
  wait "$reader" 2>/dev/null
  rm -f "$fifo"
  if [ -n "$err_reader" ]; then
    spent=0
    while kill -0 "$err_reader" 2>/dev/null && [ "$spent" -lt 50 ]; do
      sleep 0.1
      spent=$((spent + 1))
    done
    kill "$err_reader" 2>/dev/null
    wait "$err_reader" 2>/dev/null
    rm -f "$err_fifo"
  fi

  duration=$(($(now_ms) - started))
  size=$(wc -c <"$log")

  if [ "$timed_out" -eq 1 ]; then
    status=timeout
  elif [ "$size" -ge "$out_cap" ]; then
    status=limit
    LAST_LIMIT=output
    printf '\n[verifier] output limit of %s bytes reached; the step was cut off\n' "$out_cap" >>"$log"
  elif [ "$rc" -eq 137 ]; then
    # Killed with SIGKILL, and not by this runner's own clock: the kernel's out of
    # memory killer is what does that to a step.
    status=limit
    LAST_LIMIT=memory
    printf '\n[verifier] the step was killed (exit 137), most likely for running out of memory\n' >>"$log"
  elif [ "$expect_failure" = yes ]; then
    if [ "$rc" -eq 0 ]; then
      status=fail
      printf '\n[verifier] this command passed on the unmodified tree, so it proves nothing about the change\n' >>"$log"
    else
      status=pass
    fi
  else
    if [ "$rc" -eq 0 ]; then status=pass; else status=fail; fi
  fi

  LAST_STATUS=$status
  LAST_DURATION=$duration
  LAST_EXCERPT=$(tail_of "$log")
  LAST_RC=$rc
  if [ "$do_record" = yes ]; then record "$name" "$status" "$duration" "$LAST_EXCERPT" "$rc" "$index" "$LAST_LIMIT"; fi
}


# ---------------------------------------------------------------------------
# The result. Always written and always uploaded once the bootstrap has been read,
# even when the run could not start: a silent runner holds the organization's
# running slot until the reaper. The result URL is in a file only root can open, and
# curl reads it from there: it is on no command line. A session reports the same way:
# once for the ready report, once per job.
# ---------------------------------------------------------------------------
build_result() {
  # build_result FILE: the result schema, from the steps recorded so far.
  local out=$1 count per
  count=$(wc -l <"$STEPS_FILE")
  if [ "$count" -lt 1 ]; then count=1; fi
  per=$((RESULT_BUDGET / count))
  if [ "$per" -gt 3500 ]; then per=3500; fi
  if [ "$per" -lt "$EXCERPT_FLOOR" ]; then per=$EXCERPT_FLOOR; fi

  jq -n \
    --argjson baseline "$BASELINE_GREEN" \
    --arg runner_error "$RUNNER_ERROR" \
    --arg runtime "$RUNTIME" \
    --argjson version "$RUNNER_VERSION" \
    --argjson per "$per" \
    --slurpfile steps "$STEPS_FILE" \
    '{schema: 1, baseline_green: $baseline,
      steps: ($steps | map(.excerpt |= (.[-$per:]))),
      runner: {runtime: $runtime, version: $version}}
     + (if $runner_error == "" then {} else {runner_error: $runner_error} end)' >"$out"
}

# put_json CONFIG FILE [ENCODING]: PUT FILE to the URL in the curl config CONFIG, again after two seconds
# on a network error or a 5xx (three attempts). Answers 0 for a 2xx; the last HTTP status
# (000 for none) is left in PUT_CODE and the answer's body in $OUT/response.txt.
# A 409 on a repeat is a 2xx lost on the way: the URL is one-time, an earlier attempt got no
# answer (a network error or a 5xx), and the platform answers a second use of the URL with 409,
# so the first attempt was stored. It is taken as accepted (the answer's body, which may have
# carried something, is lost with it). A 409 on a first attempt is a refusal.
PUT_CODE=000
put_json() {
  local config=$1 file=$2 encoding=${3:-} attempt unanswered=no
  local headers=(-H 'content-type: application/json') max_time=60
  # A body that is already compressed says so; curl's own Expect header is not sent for it (a proxy
  # or a platform that does not answer `100 Continue` would hold a body of many megabytes back), and
  # it gets longer to go over the wire (up to 20 MB, against 64 KB for a result of a run).
  if [ -n "$encoding" ]; then
    headers+=(-H "content-encoding: $encoding" -H 'Expect:')
    max_time=120
  fi
  PUT_CODE=000
  for attempt in 1 2 3; do
    PUT_CODE=$(curl -sS --config "$config" -o "$OUT/response.txt" -w '%{http_code}' --max-time "$max_time" \
      -X PUT "${headers[@]}" --data-binary @"$file") || PUT_CODE=000
    case "$PUT_CODE" in
      2??) return 0 ;;
      409)
        if [ "$unanswered" = yes ]; then
          log "the repeated upload was answered 409: the first one was stored"
          printf '{}' >"$OUT/response.txt"
          return 0
        fi
        return 1
        ;;
      000 | 5??)
        log "upload attempt $attempt failed ($PUT_CODE)"
        unanswered=yes
        sleep 2
        ;;
      *) return 1 ;;
    esac
  done
  return 1
}

finish() {
  build_result "$OUT/result.json"
  if put_json "$RESULT_CONFIG" "$OUT/result.json"; then
    log "result accepted"
    exit 0
  fi
  case "$PUT_CODE" in 000 | 5??) ;; *) log "result refused ($PUT_CODE)" ;; esac
  exit 1
}

fail_run() {
  RUNNER_ERROR=$1
  log "$1"
  finish
}

# ---------------------------------------------------------------------------
# The URLs. Each goes to curl through a file only root can open, so it is on no command
# line; on the hosted verifier the file also names the proxy and the runner's credential.
# ---------------------------------------------------------------------------
curl_config() {
  # curl_config FILE URL: a config file holding one URL, readable by root only.
  local file=$1 url=$2
  case "$url" in
    *'"'* | *$'\n'* | *$'\r'* | *'\'*)
      log "refusing a URL that cannot be written to a curl config"
      return 1
      ;;
  esac
  (
    umask 077
    {
      printf 'url = "%s"\n' "$url"
      if [ -n "$RUNNER_PROXY_URL" ]; then printf 'proxy = "%s"\n' "$RUNNER_PROXY_URL"; fi
    } >"$file"
  )
}

# with_query URL PARAM: the URL with one more query parameter, in REPLY.
with_query() {
  case "$1" in
    *'?'*) REPLY="$1&$2" ;;
    *) REPLY="$1?$2" ;;
  esac
}

# json_string FILE FILTER: a string out of a JSON file, in REPLY; empty when it is not one.
json_string() {
  REPLY=$(jq -r "($2) | if type == \"string\" then . else \"\" end" "$1" 2>/dev/null) || REPLY=""
}

# The hosted verifier's credentials, from the bootstrap: the user (`run:<id>` or
# `session:<id>`), the runner's own and the one for setup commands. Without all three the
# bootstrap is treated as one from a platform that has no proxy credentials.
read_proxy_credentials() {
  [ -n "$PROXY_ENDPOINT" ] || return 0
  json_string "$1" '.proxy.user'
  PROXY_USER=$REPLY
  json_string "$1" '.proxy.runner'
  RUNNER_CRED=$REPLY
  json_string "$1" '.proxy.setup'
  SETUP_CRED=$REPLY
  if [ -n "$PROXY_USER" ] && [ -n "$RUNNER_CRED" ] && [ -n "$SETUP_CRED" ]; then
    proxy_url "$PROXY_USER" "$RUNNER_CRED"
    RUNNER_PROXY_URL=$REPLY
  else
    PROXY_USER="" RUNNER_CRED="" SETUP_CRED="" RUNNER_PROXY_URL=""
  fi
  use_step_env setup
}

# The `checks` credential, when the platform's answer to setup done carries one.
read_checks_credential() {
  json_string "$1" '.proxy.checks'
  CHECKS_CRED=$REPLY
}

# A run or a session on the hosted verifier tells the platform when setup is over, before any
# other command runs; the platform revokes the `setup` credential and answers with the `checks`
# credential only when the repository's setting allows commands after setup to reach the
# network. Answers 0 when there is nothing to tell or the platform accepted it, 1 when it did
# not: the `setup` credential may then still be live (a setup command could have saved it), so
# a caller must not run another command.
SETUP_DONE_URL=""
setup_done() {
  [ -n "$SETUP_DONE_URL" ] || return 0
  if ! curl_config "$OUT/setup-done.curl" "$SETUP_DONE_URL"; then return 1; fi
  printf '{}' >"$OUT/setup-done.body"
  if put_json "$OUT/setup-done.curl" "$OUT/setup-done.body"; then
    read_checks_credential "$OUT/response.txt"
    return 0
  fi
  log "setup done was not accepted ($PUT_CODE)"
  return 1
}

BOOTSTRAP_CONFIG="$OUT/bootstrap.curl"
RESULT_CONFIG="$OUT/result.curl"
READY_CONFIG="$OUT/ready.curl"
NEXT_CONFIG="$OUT/next.curl"
JOB_RESULT_CONFIG="$OUT/job-result.curl"
BOOTSTRAP_FILE="$OUT/bootstrap.json"
JOB_FILE="$OUT/job.json"

# ---------------------------------------------------------------------------
# Clone at the base commit into a root-owned staging directory nobody else can
# reach. The token is used for this one command, through git's own environment
# configuration, so it is written to no file and no git config and is on no command
# line (nor is the proxy credential). Once the tree is complete it is handed to the
# unprivileged user and moved into place with one rename: root never writes inside a
# directory that user can write. The fetch is held to the clock.
# ---------------------------------------------------------------------------
do_clone() {
  local clone_started clone_rc clone_text remaining
  clone_started=$(now_ms)
  remaining=$((DEADLINE - SECONDS))
  if [ "$remaining" -lt 1 ]; then remaining=1; fi
  mkdir -p "$STAGE"
  (
    cd "$STAGE" || exit 1
    git init -q . || exit 1
    git remote add origin "$REPO_URL" || exit 1
    export GIT_TERMINAL_PROMPT=0
    n=0
    if [ -n "$REPO_TOKEN" ]; then
      auth=$(printf 'x-access-token:%s' "$REPO_TOKEN" | base64 -w0)
      export "GIT_CONFIG_KEY_$n=http.extraheader" "GIT_CONFIG_VALUE_$n=Authorization: Basic $auth"
      n=$((n + 1))
    fi
    if [ -n "$RUNNER_PROXY_URL" ]; then
      export "GIT_CONFIG_KEY_$n=http.proxy" "GIT_CONFIG_VALUE_$n=$RUNNER_PROXY_URL"
      n=$((n + 1))
      export "GIT_CONFIG_KEY_$n=http.proxyAuthMethod" "GIT_CONFIG_VALUE_$n=basic"
      n=$((n + 1))
    fi
    export GIT_CONFIG_COUNT=$n
    timeout -k 5 "$remaining" git fetch -q --depth 1 --no-tags --end-of-options origin "${BASE_SHA:-HEAD}"
    fetch_rc=$?
    unset GIT_CONFIG_COUNT auth
    # The status survives, so a clone the clock cut off (124, or 137 once killed) is reported as that.
    [ "$fetch_rc" -eq 0 ] || exit "$fetch_rc"
    git checkout -q FETCH_HEAD || exit 1
  ) >"$OUT/clone.log" 2>&1
  clone_rc=$?
  if [ "$clone_rc" -ne 0 ]; then
    if [ "$clone_rc" -eq 124 ] || [ "$clone_rc" -eq 137 ]; then
      clone_text="the clone was cut off by the clock"
    else
      clone_text=$(tail -c 1500 "$OUT/clone.log" | tr -d '\000')
    fi
    if [ -n "$REPO_TOKEN" ]; then clone_text=${clone_text//"$REPO_TOKEN"/[token]}; fi
    if [ -n "$RUNNER_CRED" ]; then clone_text=${clone_text//"$RUNNER_CRED"/[credential]}; fi
    record clone error $(($(now_ms) - clone_started)) "$clone_text"
    unset REPO_TOKEN
    return 1
  fi
  unset REPO_TOKEN

  if [ -n "$SANDBOX_UID" ]; then
    chown -R "$SANDBOX_UID:$SANDBOX_GID" "$STAGE"
    chmod 0711 "$WORK"
  fi
  mv "$STAGE" "$REPO"
  record clone pass $(($(now_ms) - clone_started)) ""
}

# ---------------------------------------------------------------------------
# The patch (a run) or a job's files (a session). Paths are checked again (the
# platform already contained them) because this is the process that decides where it
# is written, and every write is then made by the unprivileged user.
# ---------------------------------------------------------------------------
PATCH_FILE="$OUT/patch.json"
FILE_COUNT=0
WRITTEN="$OUT/written.list"
: >"$WRITTEN"
# Each file's content, written by root into a directory only root can write, so the
# unprivileged user that writes the file into the tree reads it from there.
INCOMING="$WORK/incoming"
mkdir -p "$INCOMING"
chmod 0755 "$INCOMING"

safe_path() {
  local path=$1 expected actual
  [ -n "$path" ] || return 1
  case "$path" in
    /* | ../* | */../* | */.. | .. | ./* | */./* | */. | *//* | */) return 1 ;;
  esac
  case "$path" in .git | .git/* | */.git | */.git/*) return 1 ;; esac
  case "$path" in *$'\n'* | *$'\r'*) return 1 ;; esac
  # A brace could spell a placeholder, and nothing that reaches a command may be able to.
  case "$path" in *'{'* | *'}'*) return 1 ;; esac
  expected="$(realpath -m "$REPO")/$path"
  actual=$(realpath -m "$REPO/$path")
  [ "$expected" = "$actual" ] || return 1
  [ ! -L "$REPO/$path" ] || return 1
  return 0
}

# The run's clock ran out while the tree was being prepared: that is a limit, not a
# refused patch, and the steps that never ran are not judged.
out_of_time() {
  record patch timeout 0 "the wall clock was used up while the runner was preparing the tree"
  finish
}

# apply_files all|tests. Each file is written by the unprivileged user from a file only
# root can write: a leftover process of the repository cannot turn this into a
# privileged write, and a FIFO planted where the file goes cannot hold the runner past
# its clock. Answers 0, 124 when the clock ran out, or 1 with APPLY_ERROR.
APPLY_ERROR=""
apply_files() {
  local which=$1 i path is_test rc
  APPLY_ERROR=""
  for ((i = 0; i < FILE_COUNT; i++)); do
    path=$(jq -r ".files[$i].path" "$PATCH_FILE")
    is_test=$(jq -r ".files[$i].test == true" "$PATCH_FILE")
    if [ "$which" = tests ] && [ "$is_test" != true ]; then continue; fi
    if ! safe_path "$path"; then
      APPLY_ERROR="the patch names a path the runner refuses"
      return 1
    fi
    sandbox_op "${GIT[@]}" ls-files --error-unmatch -- "$path"
    rc=$?
    if [ "$rc" -eq 124 ]; then return 124; fi
    if [ "$rc" -eq 0 ]; then
      printf 'tracked\t%s\n' "$path" >>"$WRITTEN"
    else
      printf 'untracked\t%s\n' "$path" >>"$WRITTEN"
    fi
    jq -j ".files[$i].content" "$PATCH_FILE" >"$INCOMING/$i"
    chmod 0644 "$INCOMING/$i"
    sandbox_op sh -c 'mkdir -p -- "$(dirname -- "$1")" && cat -- "$2" >"$1"' sh "$path" "$INCOMING/$i"
    rc=$?
    if [ "$rc" -eq 124 ]; then return 124; fi
    if [ "$rc" -ne 0 ]; then
      APPLY_ERROR="the patch could not be written"
      return 1
    fi
  done
  return 0
}

# apply_or_end all|tests: apply_files for a run, which ends at the first refusal.
apply_or_end() {
  local rc
  apply_files "$1"
  rc=$?
  case "$rc" in
    0) ;;
    124) out_of_time ;;
    *) fail_run "$APPLY_ERROR" ;;
  esac
}

# Put every written file back as it was: tracked files from git, new ones removed, both
# by the unprivileged user and under the run's clock. A revert that runs out of time
# leaves the tree as it is, and the next write finds no time left and ends the run as
# a timeout of the `patch` step.
revert_written() {
  local kind path
  while IFS=$'\t' read -r kind path; do
    [ -n "$path" ] || continue
    if [ "$kind" = tracked ]; then
      sandbox_op "${GIT[@]}" checkout -q -- "$path"
    else
      sandbox_op rm -f -- "$path"
    fi
  done <"$WRITTEN"
  : >"$WRITTEN"
}

# ---------------------------------------------------------------------------
# The steps, by kind.
# ---------------------------------------------------------------------------
STEPS_JSON="[]"
commands_of() { jq -c --arg kind "$1" '.[] | select(.kind == $kind)' <<<"$STEPS_JSON"; }

# The platform's rule pack: only plain `.yml` file names, at most 20 files of at most 20,000
# bytes each, so a name can never point outside the directory and the pack can never grow
# without bound.
RULES_JSON="{}"
rules_valid() {
  jq -e 'type == "object" and length <= 20 and all(to_entries[]; (.key | test("^[a-z0-9][a-z0-9-]{0,60}[.]yml$")) and (.value | type == "string" and utf8bytelength <= 20000))' <<<"$RULES_JSON" >/dev/null 2>&1
}

# The rule pack, written by root into a directory only root can write, which the analysis
# commands read as {rules_dir}. Nothing of the repository is in it.
RULES_DIR="$WORK/rules"
RULES_DIR_QUOTED=$(printf '%q' "$RULES_DIR")
write_rules() {
  local rule_name
  if [ "$(jq 'length' <<<"$RULES_JSON")" -gt 0 ]; then
    install -d -m 0755 "$RULES_DIR"
    while IFS= read -r rule_name; do
      jq -j --arg k "$rule_name" '.[$k]' <<<"$RULES_JSON" >"$RULES_DIR/$rule_name"
      chmod 0644 "$RULES_DIR/$rule_name"
    done < <(jq -r 'keys[]' <<<"$RULES_JSON")
  fi
}

# expand_tokens TEXT: TEXT with its placeholders replaced, in REPLY, in ONE pass over TEXT: what
# a replacement says is never looked at again, so no value can introduce a placeholder of its
# own. The values are XT_TOUCHED, XT_TESTS (a session job's files, already quoted), XT_PACK and
# XT_RULES; a value that is empty leaves its placeholder as written, except that with XT_FILES
# set a files placeholder with no files sets XT_EMPTY (the command must not run).
XT_FILES=no
XT_TOUCHED=""
XT_TESTS=""
XT_PACK=""
XT_RULES=""
XT_EMPTY=no
expand_tokens() {
  local rest=$1 out="" token
  XT_EMPTY=no
  while [[ "$rest" == *'{'* ]]; do
    out+=${rest%%'{'*}
    rest="{${rest#*'{'}"
    case "$rest" in
      '{touched_files}'*)
        token='{touched_files}'
        if [ "$XT_FILES" != yes ]; then
          out+=$token
        elif [ -z "$XT_TOUCHED" ]; then
          XT_EMPTY=yes
          out+=$token
        else
          out+=$XT_TOUCHED
        fi
        rest=${rest#"$token"}
        ;;
      '{test_files}'*)
        token='{test_files}'
        if [ "$XT_FILES" != yes ]; then
          out+=$token
        elif [ -z "$XT_TESTS" ]; then
          XT_EMPTY=yes
          out+=$token
        else
          out+=$XT_TESTS
        fi
        rest=${rest#"$token"}
        ;;
      '{rule_pack}'*)
        token='{rule_pack}'
        if [ -n "$XT_PACK" ]; then out+=$XT_PACK; else out+=$token; fi
        rest=${rest#"$token"}
        ;;
      '{rules_dir}'*)
        token='{rules_dir}'
        if [ -n "$XT_RULES" ]; then out+=$XT_RULES; else out+=$token; fi
        rest=${rest#"$token"}
        ;;
      *)
        out+='{'
        rest=${rest:1}
        ;;
    esac
  done
  REPLY=$out$rest
}

# Static analysis on the files the proposal touches. A finding is evidence for the person
# reading the pull request and never a verdict, and a tool this image does not carry is
# `skipped` (the shell's "command not found", 127), not a failure: the platform judges
# neither, it shows them.
run_analysis_step() {
  local name=$1 index=$2 cmd=$3
  XT_FILES=no XT_TOUCHED="" XT_TESTS="" XT_PACK="" XT_RULES=$RULES_DIR_QUOTED
  expand_tokens "$cmd"
  cmd=$REPLY
  run_analysis_command "$name" "$index" "$cmd"
}

# run_analysis_command NAME INDEX CMD: CMD as it is, reported as an analysis step.
run_analysis_command() {
  local name=$1 index=$2 cmd=$3
  run_step "$name" "$cmd" "$index" no no
  if [ "$LAST_STATUS" = fail ] && [ "$LAST_RC" = 127 ]; then
    record "$name" skipped "$LAST_DURATION" "the analysis tool is not installed in this image, so nothing was analysed" "$LAST_RC" "$index"
  else
    record "$name" "$LAST_STATUS" "$LAST_DURATION" "$LAST_EXCERPT" "$LAST_RC" "$index" "$LAST_LIMIT"
  fi
}

# ---------------------------------------------------------------------------
# Session mode (runner version 3). One clone, one setup, a baseline, a ready report, then
# jobs until the platform says the session is over. Each job starts from the base commit
# exactly (the previous job's edits, commits and strays are gone), is held to its own
# clock, and is reported on its own URL; nothing a job started outlives it.
# ---------------------------------------------------------------------------

# fail_ready MESSAGE: the session cannot start. Say so on the ready URL, then end.
fail_ready() {
  RUNNER_ERROR=$1
  BASELINE_GREEN=false
  log "$1"
  build_result "$OUT/ready.json"
  put_json "$READY_CONFIG" "$OUT/ready.json" || log "the ready report was not accepted ($PUT_CODE)"
  exit 0
}

# What a job can leave behind, and how the next job is kept from meeting it. The restore is the
# boundary between two jobs, and the unprivileged user owns everything a job touches, so the
# restore trusts nothing that user can write and puts back from copies held where only root
# can write (PRISTINE):
#   the git directory   the whole of it, as it was right after the clone: configuration, hooks,
#                       index, objects, replace refs, alternates, grafts, info files, HEAD;
#   the tree            the base commit's files (every tracked path rewritten from that git
#                       directory), and every untracked path removed except the ones setup left
#                       ignored, which are listed once, at ready, and matched by exact name; a
#                       job's own ignore rules, attributes and excludes decide nothing;
#   the home and the    every file the unprivileged user owns in its home, TMPDIR, /tmp, /var/tmp
#   temporary places    and /dev/shm that is not exactly as setup left it (path, type, mode,
#                       size, mtime and ctime, which a process cannot set) is removed, and SysV
#                       IPC objects are removed; what setup left unchanged stays (the dependency
#                       caches), what a job deleted stays deleted.
# What persists on purpose: the paths setup left ignored (dependency and build caches) and
# whatever a job writes inside them; the files setup left in the places above, unchanged.
PRISTINE="$WORK/pristine"
TMP_DIR="$WORK/tmp"
STATE_ROOTS=()

# snapshot_git_state: the git directory as the clone left it, before the first command runs.
snapshot_git_state() {
  install -d -m 0755 "$PRISTINE"
  cp -a -- "$REPO/.git" "$PRISTINE/git"
  chown -R 0:0 "$PRISTINE/git" 2>/dev/null
  chmod -R go-w,a+rX "$PRISTINE"
}

# state_scan OUTFILE SECONDS: one line per entry of the places a command can write outside the
# tree, sorted. A directory is listed by path, type, mode and owner only (its times change
# whenever an entry does); anything else also by size, mtime and ctime.
state_scan() {
  local out=$1 limit=$2 root uid_args=() rc
  if [ -n "$SANDBOX_UID" ]; then uid_args=(-uid "$SANDBOX_UID"); fi
  {
    for root in "${STATE_ROOTS[@]}"; do
      [ -d "$root" ] || continue
      # Status 1 is a directory find could not enter: only possible when the runner is not
      # root (a test), where a job can lock a directory against its own user; the directory
      # is still listed, and the restore removes it.
      timeout -k 5 "$limit" find -P "$root" "${uid_args[@]}" \
        \( \( -type d -printf '%p\td\t%m\t%U\t0\t0\t0\0' \) -o -printf '%p\t%y\t%m\t%U\t%s\t%T@\t%C@\0' \) 2>/dev/null
      rc=$?
      if [ "$rc" -gt 1 ]; then return 1; fi
    done
  } | LC_ALL=C sort -z -u >"$out"
}

# write_keep_patterns LIST OUT: gitignore patterns that match exactly the paths in LIST (the
# NUL-separated output of git ls-files), each anchored at the root of the tree.
write_keep_patterns() {
  local entry escaped
  : >"$2"
  while IFS= read -r -d '' entry; do
    case "$entry" in *$'\n'*) continue ;; esac
    escaped=${entry//\\/\\\\}
    escaped=${escaped//\*/\\*}
    escaped=${escaped//\?/\\?}
    escaped=${escaped//\[/\\[}
    case "$escaped" in *' ') escaped="${escaped%?}\\ " ;; esac
    printf '/%s\n' "$escaped" >>"$2"
  done <"$1"
  chmod a+r "$2"
}

# record_ready_state: what setup and the baseline left, as the restore keeps it. Answers 0, or
# the failing operation's status.
record_ready_state() {
  local root pw_home
  STATE_ROOTS=("$SANDBOX_HOME" "$TMP_DIR")
  if [ -n "$SANDBOX_UID" ]; then
    pw_home=$(getent passwd "$SANDBOX_USER" 2>/dev/null | cut -d: -f6)
    if [ -n "$pw_home" ] && [ "$pw_home" != "$SANDBOX_HOME" ]; then STATE_ROOTS+=("$pw_home"); fi
    STATE_ROOTS+=(/tmp /var/tmp /dev/shm /run/lock /dev/mqueue)
  fi
  : >"$PRISTINE/state.roots"
  for root in "${STATE_ROOTS[@]}"; do printf '%s\n' "$root" >>"$PRISTINE/state.roots"; done
  state_scan "$PRISTINE/state.manifest" 300 || return 1
  OP_STDOUT="$PRISTINE/ignored.z" sandbox_op "${GIT[@]}" ls-files -z --others --ignored --exclude-standard --directory
  local rc=$?
  OP_STDOUT=/dev/null
  if [ "$rc" -ne 0 ]; then return "$rc"; fi
  write_keep_patterns "$PRISTINE/ignored.z" "$PRISTINE/keep.patterns"
  chmod -R go-w,a+rX "$PRISTINE"
}

# restore_state: removes what the last job added or changed in the places outside the tree.
restore_state() {
  local left=$((DEADLINE - SECONDS)) rc status
  if [ "$left" -le 0 ]; then return 124; fi
  state_scan "$OUT/state.now" "$left" || return 1
  comm -z -13 "$PRISTINE/state.manifest" "$OUT/state.now" |
    sed -z -E 's/(\t[^\t]*){6}$//' |
    grep -zvxFf "$PRISTINE/state.roots" >"$OUT/state.delete"
  status=("${PIPESTATUS[@]}")
  if [ "${status[0]}" -ne 0 ] || [ "${status[1]}" -ne 0 ] || [ "${status[2]}" -gt 1 ]; then return 1; fi
  if [ -s "$OUT/state.delete" ]; then
    OP_STDIN="$OUT/state.delete" sandbox_op xargs -0 -r sh -c 'find -P "$@" -type d -exec chmod u+rwx -- {} \; 2>/dev/null; rm -rf -- "$@"' sh
    rc=$?
    OP_STDIN=/dev/null
    if [ "$rc" -ne 0 ]; then return "$rc"; fi
  fi
  if [ -n "$SANDBOX_UID" ] && command -v ipcrm >/dev/null 2>&1; then
    sandbox_op ipcrm --all
  fi
  return 0
}

# restore_tree: the tree as the base commit has it, as the unprivileged user and under the
# job's clock. Answers 0, or the failing operation's status (124 for the clock).
restore_tree() {
  local rc
  restore_state
  rc=$?
  if [ "$rc" -ne 0 ]; then return "$rc"; fi
  sandbox_op sh -c 'find -P .git -type d -exec chmod u+rwx -- {} \; 2>/dev/null; rm -rf -- .git && cp -R -- "$1" .git' sh "$PRISTINE/git"
  rc=$?
  if [ "$rc" -ne 0 ]; then return "$rc"; fi
  # A directory the last job locked against its own user would fail every write below.
  sandbox_op sh -c 'find -P . -path ./.git -prune -o -type d -exec chmod u+rwx -- {} \; 2>/dev/null'
  rc=$?
  if [ "$rc" -ne 0 ]; then return "$rc"; fi
  # Untracked paths and directories (nested repositories too), whatever any ignore rule says,
  # except the exact paths setup left ignored.
  OP_STDOUT="$OUT/untracked.z" sandbox_op "${GIT[@]}" ls-files -z --others --directory "--exclude-from=$PRISTINE/keep.patterns"
  rc=$?
  OP_STDOUT=/dev/null
  if [ "$rc" -ne 0 ]; then return "$rc"; fi
  OP_STDIN="$OUT/untracked.z" sandbox_op xargs -0 -r rm -rf --
  rc=$?
  OP_STDIN=/dev/null
  if [ "$rc" -ne 0 ]; then return "$rc"; fi
  # The index is rebuilt from nothing, so no stat entry or flag (assume-unchanged,
  # skip-worktree) can hide an edit, and every tracked file is written again.
  sandbox_op rm -f .git/index
  rc=$?
  if [ "$rc" -ne 0 ]; then return "$rc"; fi
  sandbox_op "${GIT[@]}" read-tree --reset -u --end-of-options "$BASE_SHA"
  rc=$?
  if [ "$rc" -ne 0 ]; then return "$rc"; fi
  OP_STDOUT="$OUT/head.txt" sandbox_op "${GIT[@]}" rev-parse HEAD
  rc=$?
  OP_STDOUT=/dev/null
  if [ "$rc" -ne 0 ]; then return "$rc"; fi
  [ "$(cat "$OUT/head.txt")" = "$BASE_SHA" ]
}

# snapshot_name INDEX: the name the session's snapshot gives a command, in REPLY. A job's
# own spelling of it is never used.
snapshot_name() {
  REPLY=$(jq -r --argjson i "$1" '.[] | select(.index == $i) | .name' "$OUT/snapshot.json")
}

# quote_path PATH: PATH in single quotes, a single quote inside it written '\'' , in REPLY.
quote_path() {
  local quote="'"
  REPLY="'${1//"$quote"/"$quote\\$quote$quote"}'"
}

# What a job may run is the session's own command text, never the job's. A job step names a
# command by `index` and `kind`; the text that runs is that command's text in the snapshot (the
# profile's commands as the bootstrap gave them) with these placeholders replaced, from the
# job's own files:
#   {touched_files}  every file of the job, in the job's order, each in single quotes;
#   {test_files}     the files the job marks `test`, the same way;
#   {rule_pack}      the version of the bootstrap's rule pack.
# A command that names a placeholder that would be empty is not run (it is reported skipped).
# {rules_dir} is expanded where an analysis command is run. A job step that also carries a `cmd`
# must carry exactly this text: anything else is a job the platform and the runner disagree on,
# refused like a command outside the snapshot, and the job's text never runs either way.
RULE_PACK=""
JS_KIND=()
JS_INDEX=()
JS_CMD=()
JS_SKIP=()

# resolve_job_steps: fills the JS_ arrays from the job; answers 1 when a step's `cmd` is not the
# expansion of its snapshot command. Each expansion is one pass over the snapshot's text.
resolve_job_steps() {
  local touched="" tests="" line is_test path n i index kind template given text shown
  JS_KIND=() JS_INDEX=() JS_CMD=() JS_SKIP=()
  while IFS= read -r line; do
    is_test=${line:0:1}
    path=${line:1}
    quote_path "$path"
    touched+="${touched:+ }$REPLY"
    if [ "$is_test" = t ]; then tests+="${tests:+ }$REPLY"; fi
  done < <(jq -r '.files[] | (if .test == true then "t" else "f" end) + .path' "$JOB_FILE")
  n=$(jq '.steps | length' "$JOB_FILE")
  for ((i = 0; i < n; i++)); do
    index=$(jq -r ".steps[$i].index" "$JOB_FILE")
    kind=$(jq -r ".steps[$i].kind" "$JOB_FILE")
    template=$(jq -r --argjson i "$index" '[.[] | select(.index == $i)][0].cmd' "$OUT/snapshot.json")
    XT_FILES=yes XT_TOUCHED=$touched XT_TESTS=$tests XT_PACK=$RULE_PACK XT_RULES=""
    expand_tokens "$template"
    shown=$REPLY
    if [ "$kind" = analysis ]; then
      XT_RULES=$RULES_DIR_QUOTED
      expand_tokens "$template"
    fi
    text=$REPLY
    if [ "$(jq ".steps[$i].cmd == null" "$JOB_FILE")" != true ] && [ "$XT_EMPTY" = no ]; then
      given=$(jq -r ".steps[$i].cmd" "$JOB_FILE")
      if [ "$given" != "$shown" ]; then return 1; fi
    fi
    JS_KIND+=("$kind")
    JS_INDEX+=("$index")
    JS_CMD+=("$text")
    JS_SKIP+=("$XT_EMPTY")
  done
}

# job_run SEQ: restores the tree, writes the job's files and runs its steps in kind order.
# Records into STEPS_FILE; a refusal is left in RUNNER_ERROR, and END_SESSION is set when the
# tree can no longer be trusted or the clock ended the job.
job_run() {
  local rc kind i index name cmd
  if ! jq -e '(.files | type == "array") and all(.files[]; (.path | type == "string") and (.content | type == "string"))' "$JOB_FILE" >/dev/null 2>&1; then
    RUNNER_ERROR="the job's files are not a list of paths and contents"
    return
  fi
  if ! jq -e 'all(.files[]; .path | test("[{}\\n\\r]") | not)' "$JOB_FILE" >/dev/null 2>&1; then
    RUNNER_ERROR="the job names a path the runner refuses"
    return
  fi
  if [ "$(jq '.files | length' "$JOB_FILE")" -gt 20 ]; then
    RUNNER_ERROR="the job carries more than 20 files"
    return
  fi
  if ! jq -e --slurpfile snap "$OUT/snapshot.json" '
      (.steps | type == "array" and length <= 12) and
      all(.steps[]; (type == "object") and (.kind | IN("check", "analysis", "test", "new_test"))
        and (.cmd == null or (.cmd | type == "string"))
        and (. as $s | any($snap[0][]; .index == $s.index and .kind == $s.kind)))' "$JOB_FILE" >/dev/null 2>&1; then
    RUNNER_ERROR="the job names a command that is not in the session's snapshot"
    return
  fi
  if ! resolve_job_steps; then
    RUNNER_ERROR="the job names a command that is not in the session's snapshot"
    return
  fi

  restore_tree
  rc=$?
  if [ "$rc" -eq 124 ]; then
    record patch timeout 0 "the wall clock was used up while the runner was preparing the tree"
    END_SESSION=true
    return
  elif [ "$rc" -ne 0 ]; then
    RUNNER_ERROR="the tree could not be restored to the base commit"
    END_SESSION=true
    return
  fi

  PATCH_FILE=$JOB_FILE
  FILE_COUNT=$(jq '.files | length' "$JOB_FILE")
  : >"$WRITTEN"
  apply_files all
  rc=$?
  if [ "$rc" -eq 124 ]; then
    record patch timeout 0 "the wall clock was used up while the runner was preparing the tree"
    END_SESSION=true
    return
  elif [ "$rc" -ne 0 ]; then
    RUNNER_ERROR=${APPLY_ERROR/the patch/the job}
    return
  fi

  for kind in check analysis test new_test; do
    for ((i = 0; i < ${#JS_KIND[@]}; i++)); do
      [ "${JS_KIND[$i]}" = "$kind" ] || continue
      index=${JS_INDEX[$i]}
      cmd=${JS_CMD[$i]}
      snapshot_name "$index"
      name=$REPLY
      if [ "${JS_SKIP[$i]}" = yes ]; then
        LAST_STATUS=skipped
        record "$name" skipped 0 "the command names files this job does not have, so it was not run" "" "$index"
      elif [ "$kind" = analysis ]; then
        run_analysis_command "$name" "$index" "$cmd"
      else
        run_step "$name" "$cmd" "$index"
      fi
      if [ "$LAST_STATUS" = timeout ]; then END_SESSION=true; fi
    done
  done
}

# handle_job: runs the job in JOB_FILE and reports it. Answers 1 for a job that cannot be
# reported at all (no seq, no result URL, a seq already answered); exits the runner when
# the platform says the session is over or refuses the result.
handle_job() {
  local seq result_url now budget
  seq=$(jq -r '.seq | if type == "number" and . >= 1 and . == floor then tostring else "" end' "$JOB_FILE" 2>/dev/null)
  json_string "$JOB_FILE" '.result_url'
  result_url=$REPLY
  if [ -z "$seq" ] || [ -z "$result_url" ]; then
    log "the job names no seq or no result URL, so it cannot be reported"
    return 1
  fi
  if [ "$seq" -le "$LAST_SEQ" ]; then
    log "the job's seq ($seq) is not after the last one answered ($LAST_SEQ); ignored"
    return 1
  fi
  if ! curl_config "$JOB_RESULT_CONFIG" "$result_url"; then return 1; fi

  : >"$STEPS_FILE"
  RUNNER_ERROR=""
  BASELINE_GREEN=true
  END_SESSION=false
  printf -v now '%(%s)T' -1
  budget=$JOB_SECONDS
  if [ $((END_EPOCH - now)) -lt "$budget" ]; then budget=$((END_EPOCH - now)); fi
  DEADLINE=$((SECONDS + budget))

  job_run

  build_result "$OUT/job-result.json"
  if ! put_json "$JOB_RESULT_CONFIG" "$OUT/job-result.json"; then
    case "$PUT_CODE" in
      410)
        log "the session is over (the result was answered 410)"
        exit 0
        ;;
      *)
        log "the job's result was not accepted ($PUT_CODE)"
        exit 1
        ;;
    esac
  fi
  rm -f "$JOB_FILE" "$JOB_RESULT_CONFIG" "$OUT"/step-*.log "$INCOMING"/*
  LAST_SEQ=$seq
  IDLE_DEADLINE=$((SECONDS + IDLE_SECONDS))
  if [ "$END_SESSION" = true ]; then
    log "the session ends after this job"
    exit 0
  fi
  return 0
}

# session_loop: asks for the next job until the platform ends the session (410), the
# session is idle for IDLE_SECONDS, or it reaches its end time. A 404, a 429, a 5xx or no
# answer at all is waited out (2, 4, 8, then 20 seconds), never past the end time or the idle
# limit; any other answer ends the runner.
LAST_SEQ=0
IDLE_DEADLINE=0
session_loop() {
  local fails=0 delays=(2 4 8 20) now code started delay wait_for
  IDLE_DEADLINE=$((SECONDS + IDLE_SECONDS))
  while :; do
    printf -v now '%(%s)T' -1
    if [ "$now" -ge "$END_EPOCH" ]; then
      log "the session has reached its end time"
      exit 0
    fi
    if [ "$SECONDS" -ge "$IDLE_DEADLINE" ]; then
      log "no job for $IDLE_SECONDS seconds; the session is idle"
      exit 0
    fi
    with_query "$NEXT_URL" "after=$LAST_SEQ"
    if ! curl_config "$NEXT_CONFIG" "$REPLY"; then exit 1; fi
    started=$SECONDS
    # The platform holds the request up to 20 seconds; never past the end time.
    printf -v now '%(%s)T' -1
    wait_for=$((END_EPOCH - now))
    if [ "$wait_for" -gt 40 ]; then wait_for=40; fi
    if [ "$wait_for" -lt 1 ]; then wait_for=1; fi
    code=$(curl -sS --config "$NEXT_CONFIG" -o "$JOB_FILE" -w '%{http_code}' --max-time "$wait_for") || code=000
    case "$code" in
      200)
        if handle_job; then
          fails=0
          continue
        fi
        ;;
      204)
        fails=0
        # The platform holds the request for up to 20 seconds; an instant answer is not
        # a reason to ask again at once.
        if [ $((SECONDS - started)) -lt 1 ]; then sleep 1; fi
        continue
        ;;
      410)
        log "the session is over"
        exit 0
        ;;
      404 | 429 | 5?? | 000) ;;
      *)
        log "the next request was refused ($code)"
        exit 1
        ;;
    esac
    delay=${delays[$((fails < 3 ? fails : 3))]}
    fails=$((fails + 1))
    printf -v now '%(%s)T' -1
    if [ $((now + delay)) -ge "$END_EPOCH" ] || [ $((SECONDS + delay)) -ge "$IDLE_DEADLINE" ]; then
      log "the next request answered $code and there is no time left to wait for it"
      exit 0
    fi
    log "the next request answered $code; asking again in $delay seconds"
    sleep "$delay"
  done
}

SESSION_VALID='
  (.session | type == "object")
  and ((.session.ready_url | type) == "string")
  and ((.session.next_url | type) == "string")
  and ((.session.end_at | type) == "string")
  and ((.session.setup_done_url // "") | type == "string")
  and ([.session.idle_seconds, .session.job_seconds, .session.setup_seconds]
       | all(type == "number" and . >= 1 and . <= 7200 and . == floor))
  and ((.repo_url | type) == "string")
  and ((.base_sha | type) == "string") and (.base_sha | test("^([0-9a-f]{40}|[0-9a-f]{64})$"))
  and ((.steps | type) == "array") and (.steps | length <= 12)
  and all(.steps[]; (type == "object") and (.index | type == "number" and . >= 0 and . == floor)
       and ((.name | type) == "string") and (.kind | IN("setup", "check", "analysis", "test", "new_test"))
       and ((.cmd | type) == "string"))
  and ((.steps | map(.index) | unique | length) == (.steps | length))
'

session_main() {
  local ready_url end_at entry SETUP_OK
  json_string "$BOOTSTRAP_FILE" '.session.ready_url'
  ready_url=$REPLY
  if [ -z "$ready_url" ]; then
    log "the session bootstrap names no ready URL; nothing can be reported"
    exit 1
  fi
  read_proxy_credentials "$BOOTSTRAP_FILE"
  if ! curl_config "$READY_CONFIG" "$ready_url"; then exit 1; fi
  log "session mode"

  if ! jq -e "$SESSION_VALID" "$BOOTSTRAP_FILE" >/dev/null 2>&1; then
    fail_ready "the session bootstrap is not what the contract says"
  fi
  json_string "$BOOTSTRAP_FILE" '.session.next_url'
  NEXT_URL=$REPLY
  json_string "$BOOTSTRAP_FILE" '.session.end_at'
  end_at=$REPLY
  IDLE_SECONDS=$(jq -r '.session.idle_seconds' "$BOOTSTRAP_FILE")
  JOB_SECONDS=$(jq -r '.session.job_seconds' "$BOOTSTRAP_FILE")
  local setup_seconds
  setup_seconds=$(jq -r '.session.setup_seconds' "$BOOTSTRAP_FILE")
  REPO_URL=$(jq -r '.repo_url' "$BOOTSTRAP_FILE")
  REPO_TOKEN=$(jq -r '.repo_token // ""' "$BOOTSTRAP_FILE")
  BASE_SHA=$(jq -r '.base_sha // ""' "$BOOTSTRAP_FILE")
  MAX_OUTPUT_BYTES=$(jq -r '.max_output_bytes // 1000000' "$BOOTSTRAP_FILE")
  NETWORK=$(jq -r 'if .network == true then "true" else "false" end' "$BOOTSTRAP_FILE")
  json_string "$BOOTSTRAP_FILE" '.session.setup_done_url'
  SETUP_DONE_URL=$REPLY
  json_string "$BOOTSTRAP_FILE" '.analysis.rule_pack'
  if [[ "$REPLY" =~ ^[A-Za-z0-9._-]{1,64}$ ]]; then RULE_PACK=$REPLY; fi
  if [ -n "$PROXY_USER" ] && [ -z "$SETUP_DONE_URL" ]; then
    # Without the message the platform cannot revoke the `setup` credential before the baseline.
    fail_ready "the session bootstrap carries proxy credentials and no setup_done_url"
  fi
  STEPS_JSON=$(jq -c .steps "$BOOTSTRAP_FILE")
  RULES_JSON=$(jq -c 'if (.analysis | type) == "object" then (.analysis.files // {}) elif .analysis == null then {} else "invalid" end' "$BOOTSTRAP_FILE")
  printf '%s' "$STEPS_JSON" >"$OUT/snapshot.json"
  # The token has been read; the response that carried it is not kept.
  rm -f "$BOOTSTRAP_FILE"

  case "$MAX_OUTPUT_BYTES" in '' | *[!0-9]* | 0) MAX_OUTPUT_BYTES=1000000 ;; esac
  if ! [[ "$end_at" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]+)?Z$ ]] ||
    ! END_EPOCH=$(date -u -d "$end_at" +%s 2>/dev/null); then
    fail_ready "the session bootstrap is not what the contract says"
  fi
  if ! rules_valid; then fail_ready "the bootstrap's rule pack is not what the contract says"; fi
  if [ -n "$RUNNER_ERROR" ]; then fail_ready "$RUNNER_ERROR"; fi
  if [ -z "$REPO_URL" ]; then fail_ready "the bootstrap named no repository"; fi

  # Every command of a session gets a temporary directory of its own to reach: the restore
  # between jobs puts it back, along with the home, from the manifest taken at ready.
  if [ -n "$SANDBOX_UID" ]; then
    install -d -o "$SANDBOX_UID" -g "$SANDBOX_GID" -m 0700 "$TMP_DIR"
  else
    install -d -m 0700 "$TMP_DIR"
  fi
  BASE_ENV+=("TMPDIR=$TMP_DIR")

  # Boot: clone, setup, the baseline on the unmodified tree. One clock for all of it.
  DEADLINE=$((SECONDS + setup_seconds))
  if ! do_clone; then fail_ready "the repository could not be cloned"; fi
  snapshot_git_state
  write_rules

  use_step_env setup
  SETUP_OK=true
  while IFS= read -r entry; do
    [ -n "$entry" ] || continue
    run_step "$(jq -r .name <<<"$entry")" "$(jq -r .cmd <<<"$entry")" "$(jq -r '.index // empty' <<<"$entry")"
    if [ "$LAST_STATUS" != pass ]; then SETUP_OK=false; fi
  done < <(commands_of setup)
  if [ "$SETUP_OK" != true ]; then
    # Nothing can be judged on a tree that does not build, and no job can be run on it.
    BASELINE_GREEN=false
    build_result "$OUT/ready.json"
    put_json "$READY_CONFIG" "$OUT/ready.json" || log "the ready report was not accepted ($PUT_CODE)"
    exit 0
  fi

  # Setup is over. The platform revokes the `setup` credential here and answers with the
  # `checks` credential only when the repository's setting allows commands after setup the
  # network; the baseline below is such a command, so it runs under whatever that answer
  # allows and never under the `setup` credential a setup command may have saved. A platform
  # that did not take the message leaves that credential live: no further command runs.
  if ! setup_done; then
    fail_ready "the platform did not accept the end of setup, so no further command was run"
  fi
  use_step_env checks

  # Every test command, each reported on its own: a red one does not end the session, the
  # platform shows it as "red on the unmodified tree" next to the same command's result.
  BASELINE_GREEN=true
  while IFS= read -r entry; do
    [ -n "$entry" ] || continue
    run_step baseline "$(jq -r .cmd <<<"$entry")" "$(jq -r '.index // empty' <<<"$entry")"
    if [ "$LAST_STATUS" != pass ]; then BASELINE_GREEN=false; fi
  done < <(commands_of test)

  if ! record_ready_state; then
    fail_ready "the state of the tree could not be recorded for the restore between jobs"
  fi

  build_result "$OUT/ready.json"
  if ! put_json "$READY_CONFIG" "$OUT/ready.json"; then
    log "the ready report was not accepted ($PUT_CODE)"
    case "$PUT_CODE" in 409 | 410) exit 0 ;; *) exit 1 ;; esac
  fi
  : >"$STEPS_FILE"
  session_loop
}

# ---------------------------------------------------------------------------
# Scan mode (runner version 4). One clone at a pinned commit, semgrep with the platform's rule
# pack over the tree, the findings reported once. Nothing of the repository is run: no `setup`,
# `test` or other command of a profile reaches this mode (a bootstrap that carries `steps` or
# `files` has them ignored), and the only program started over the tree is semgrep, which parses
# files and executes none of them. It runs like every command does (the unprivileged user, its
# own session, a rebuilt environment, ended with everything it started) and with no proxy
# variable at all, so it has no network. The repository token is used for the clone alone and
# is gone from the process before semgrep starts; the platform is told the clone is over, as it
# is told setup is over in a run, and revokes the token there. The tree is checked afterwards:
# a scan that changed it is not reported.
# ---------------------------------------------------------------------------
SCAN_MAX_FINDINGS=1000
SCAN_TEXT_CHARS=2000
SCAN_MESSAGE_CHARS=500
SCAN_JSON_CAP=67108864
# What the platform's result endpoint takes (it refuses a larger body and ends the scan): the runner's
# report is cut to fit under it, findings first, and says so in `truncated`. The reserve is the room
# for the envelope (schema, counts, runner) the findings do not include.
SCAN_REPORT_MAX_BYTES=2000000
SCAN_REPORT_RESERVE=4096
SCAN_ERR_FILE="$OUT/semgrep.err"

# The bootstrap of a scan: a pinned commit (never "the repository's HEAD"), where to report, the
# end-of-clone message, and a rule pack.
SCAN_VALID='
  ((.repo_url | type) == "string") and (.repo_url | length > 0)
  and ((.base_sha | type) == "string") and (.base_sha | test("^([0-9a-f]{40}|[0-9a-f]{64})$"))
  and ((.result_url | type) == "string") and (.result_url | length > 0)
  and ((.setup_done_url | type) == "string") and (.setup_done_url | length > 0)
  and ((.analysis | type) == "object") and ((.analysis.files | type) == "object") and (.analysis.files | length >= 1)
  and (((.wall_clock_seconds // 900) | type) == "number")
'

# The files a finding can be about must be plain relative paths inside the tree.
SCAN_FINDINGS_JQ='
  [ .results[]
    | select((.path | type) == "string" and (.check_id | type) == "string"
             and (.start.line | type) == "number" and (.end.line | type) == "number")
    | {rule_id: .check_id, path: (.path | ltrimstr("./")), start_line: (.start.line | floor),
       end_line: (.end.line | floor), message: ((.extra.message // "") | tostring)}
    | select(.start_line >= 1 and .end_line >= .start_line
             and (.path | length) > 0 and (.path | length) <= 1024 and (.rule_id | length) <= 200)
    | select((.path | test("^/|(^|/)[.][.](/|$)|(^|/)[.]git(/|$)|[\n\r]")) | not) ]
  | sort_by([.path, .start_line, .rule_id])
'

# Read as the unprivileged user, in the tree: for each finding (path in base64, first and last
# line) the lines it covers, in base64, one output line each, empty when the path is not a plain
# file inside the tree (a link, or anything that resolves elsewhere). root never opens a path the
# repository named.
SCAN_LINES_SCRIPT='
here=$(realpath -e .) || exit 1
while read -r enc first last; do
  path=$(printf %s "$enc" | base64 -d 2>/dev/null) || path=""
  if [ -n "$path" ] && [ -f "$path" ] && [ ! -L "$path" ] && [ "$(realpath -e -- "$path" 2>/dev/null)" = "$here/$path" ]; then
    sed -n "${first},${last}p" -- "$path" 2>/dev/null | head -c 8000 | base64 -w0
  fi
  echo
done
'

# scan_report FILES TRUNCATED: the scan result, uploaded, and the runner's end. The findings are
# in $OUT/findings-final.json (a list, empty when the scan failed).
scan_report() {
  jq -nc --slurpfile findings "$OUT/findings-final.json" --argjson files "$1" --argjson truncated "$2" \
    --arg runner_error "$RUNNER_ERROR" --arg runtime "$RUNTIME" --argjson version "$RUNNER_VERSION" \
    '{schema: 1, findings: $findings[0], files_scanned: $files, truncated: $truncated,
      runner: {runtime: $runtime, version: $version}}
     + (if $runner_error == "" then {} else {runner_error: $runner_error} end)' >"$OUT/scan-result.json"
  if put_json "$RESULT_CONFIG" "$OUT/scan-result.json"; then
    log "result accepted"
    exit 0
  fi
  case "$PUT_CODE" in 000 | 5??) ;; *) log "result refused ($PUT_CODE)" ;; esac
  exit 1
}

scan_fail() {
  RUNNER_ERROR=$1
  log "$1"
  printf '[]' >"$OUT/findings-final.json"
  scan_report 0 false
}

# The proxy credentials of a scan: the runner's own, for the clone and for the platform. There is
# no `setup` secret and never a `checks` one, so nothing but the runner reaches the network.
read_scan_proxy_credentials() {
  [ -n "$PROXY_ENDPOINT" ] || return 0
  json_string "$1" '.proxy.user'
  PROXY_USER=$REPLY
  json_string "$1" '.proxy.runner'
  RUNNER_CRED=$REPLY
  if [ -n "$PROXY_USER" ] && [ -n "$RUNNER_CRED" ]; then
    proxy_url "$PROXY_USER" "$RUNNER_CRED"
    RUNNER_PROXY_URL=$REPLY
  else
    PROXY_USER="" RUNNER_CRED="" RUNNER_PROXY_URL=""
  fi
}

scan_main() {
  local result_url wall_clock cmd rc files_scanned truncated total errors_cut detail errors_text
  json_string "$BOOTSTRAP_FILE" '.result_url'
  result_url=$REPLY
  if [ -z "$result_url" ]; then
    log "the scan bootstrap names no result URL; nothing can be reported"
    exit 1
  fi
  read_scan_proxy_credentials "$BOOTSTRAP_FILE"
  if ! curl_config "$RESULT_CONFIG" "$result_url"; then exit 1; fi
  log "scan mode"

  printf '[]' >"$OUT/findings-final.json"
  if [ -n "$PROXY_ENDPOINT" ] && [ -z "$PROXY_USER" ]; then
    scan_fail "the scan bootstrap carries no proxy credentials, so nothing can be fetched"
  fi
  if ! jq -e "$SCAN_VALID" "$BOOTSTRAP_FILE" >/dev/null 2>&1; then
    scan_fail "the scan bootstrap is not what the contract says"
  fi
  REPO_URL=$(jq -r '.repo_url' "$BOOTSTRAP_FILE")
  REPO_TOKEN=$(jq -r '.repo_token // ""' "$BOOTSTRAP_FILE")
  BASE_SHA=$(jq -r '.base_sha' "$BOOTSTRAP_FILE")
  wall_clock=$(jq -r '.wall_clock_seconds // 900 | floor' "$BOOTSTRAP_FILE")
  json_string "$BOOTSTRAP_FILE" '.setup_done_url'
  SETUP_DONE_URL=$REPLY
  RULES_JSON=$(jq -c '.analysis.files' "$BOOTSTRAP_FILE")
  # The token has been read; the response that carried it is not kept.
  rm -f "$BOOTSTRAP_FILE"

  case "$wall_clock" in '' | *[!0-9]*) wall_clock=900 ;; esac
  # The upload needs its own thirty seconds at the end.
  DEADLINE=$((wall_clock - 30))
  NETWORK=false
  SETUP_CRED=""
  CHECKS_CRED=""
  use_step_env checks

  if [ -n "$RUNNER_ERROR" ]; then scan_fail "$RUNNER_ERROR"; fi
  if ! rules_valid; then scan_fail "the bootstrap's rule pack is not what the contract says"; fi

  if ! do_clone; then scan_fail "the repository could not be cloned"; fi
  # The token is gone from this process (do_clone unset it). The platform revokes it here, and
  # semgrep does not start unless it has taken the message.
  if ! setup_done; then scan_fail "the platform did not accept the end of the clone, so semgrep was not run"; fi
  # An answer that carried a `checks` secret is not used: a scan has no network after the clone.
  CHECKS_CRED=""
  use_step_env checks
  write_rules

  cmd="GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_COUNT=2 GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0=/dev/null GIT_CONFIG_KEY_1=core.fsmonitor GIT_CONFIG_VALUE_1=false"
  cmd+=" exec semgrep scan --config $RULES_DIR_QUOTED --json --quiet --metrics=off --timeout 30 --max-target-bytes 1000000"
  cmd+=" --disable-version-check --oss-only --no-rewrite-rule-ids ."
  STEP_OUT_CAP=$SCAN_JSON_CAP STEP_ERR_LOG=$SCAN_ERR_FILE run_step semgrep "$cmd" "" no no
  local json="$OUT/step-$N.log"
  case "$LAST_STATUS" in
    timeout) scan_fail "the scan ran out of time: semgrep was cut off by the run's clock" ;;
    limit)
      if [ "$LAST_LIMIT" = memory ]; then
        scan_fail "semgrep was killed, most likely for running out of memory"
      fi
      scan_fail "semgrep's output was over the limit of $SCAN_JSON_CAP bytes"
      ;;
  esac
  rc=$LAST_RC
  if [ "$rc" = 127 ]; then scan_fail "semgrep is not installed in this image, so nothing was scanned"; fi
  if [ "$rc" != 0 ] && [ "$rc" != 1 ]; then
    # semgrep says why a rule pack it refuses on standard output (the JSON's errors) and why
    # anything else failed on standard error.
    detail=$(tail -c 1000 "$SCAN_ERR_FILE" 2>/dev/null | tr -d '\000')
    errors_text=$(jq -r '[.errors[]? | (.long_msg // .short_msg // .message // empty)] | .[:3] | join("; ")' "$json" 2>/dev/null | head -c 500)
    scan_fail "semgrep failed (exit $rc): ${detail}${detail:+${errors_text:+; }}${errors_text}"
  fi

  # Nothing may have been written into the tree. The listing is the runner's own: modified,
  # deleted and untracked paths, ignored ones included.
  OP_STDOUT="$OUT/tree-changes.z" sandbox_op "${GIT[@]}" ls-files -z --others --modified --deleted
  rc=$?
  OP_STDOUT=/dev/null
  if [ "$rc" -ne 0 ]; then scan_fail "the work tree could not be checked after the scan"; fi
  if [ -s "$OUT/tree-changes.z" ]; then scan_fail "semgrep changed the work tree, so its result was not reported"; fi

  if ! jq -e '(type == "object") and (.results | type == "array") and (.paths.scanned | type == "array")' "$json" >/dev/null 2>&1; then
    scan_fail "semgrep's output could not be read"
  fi
  files_scanned=$(jq '.paths.scanned | length' "$json")
  errors_cut=$(jq '[.errors[]? | select((.type | tojson) | test("Timeout|OutOfMemory|Out of memory|Too many"; "i"))] | length > 0' "$json")
  jq -c "$SCAN_FINDINGS_JQ" "$json" >"$OUT/findings-all.json"
  total=$(jq 'length' "$OUT/findings-all.json")
  truncated=false
  if [ "$total" -gt "$SCAN_MAX_FINDINGS" ] || [ "$errors_cut" = true ]; then truncated=true; fi
  jq -c --argjson max "$SCAN_MAX_FINDINGS" '.[:$max]' "$OUT/findings-all.json" >"$OUT/findings.json"

  jq -r '.[] | [(.path | @base64), (.start_line | tostring),
                ((if .end_line > .start_line + 49 then .start_line + 49 else .end_line end) | tostring)] | join(" ")' \
    "$OUT/findings.json" >"$OUT/lines.in"
  OP_STDIN="$OUT/lines.in" OP_STDOUT="$OUT/lines.out" sandbox_op "$BASH" -c "$SCAN_LINES_SCRIPT" bash
  rc=$?
  OP_STDIN=/dev/null
  OP_STDOUT=/dev/null
  if [ "$rc" -ne 0 ]; then scan_fail "the matched lines could not be read"; fi
  jq -Rn '[inputs]' "$OUT/lines.out" >"$OUT/texts.json"

  jq -c --slurpfile texts "$OUT/texts.json" --argjson chars "$SCAN_TEXT_CHARS" --argjson mchars "$SCAN_MESSAGE_CHARS" '
    def clean: explode | map(select(. == 9 or . == 10 or (. >= 32 and . != 127))) | implode;
    . as $findings
    | [range(0; length) | $findings[.]
       + {text: (($texts[0][.] // "") | (try @base64d catch "") | clean | .[0:$chars])}
       | .message |= (clean | .[0:$mchars])]' "$OUT/findings.json" >"$OUT/findings-final.json"
  # The report is held under the platform's body bound by whole findings, counted in bytes (a
  # character can be four): a cut is `truncated`, never a body the platform would refuse.
  jq -c --argjson budget "$((SCAN_REPORT_MAX_BYTES - SCAN_REPORT_RESERVE))" '
    reduce .[] as $f ({kept: [], bytes: 0, cut: false};
      ($f | tojson | utf8bytelength + 1) as $n
      | if .cut or (.bytes + $n > $budget) then .cut = true
        else .kept += [$f] | .bytes += $n end)' "$OUT/findings-final.json" >"$OUT/findings-fit.json"
  if [ "$(jq '.cut' "$OUT/findings-fit.json")" = true ]; then truncated=true; fi
  jq -c '.kept' "$OUT/findings-fit.json" >"$OUT/findings-final.json"
  scan_report "$files_scanned" "$truncated"
}

# ---------------------------------------------------------------------------
# Lockfile mode (runner version 5). One clone at a pinned commit, then ONE package manager
# command that the runner chooses itself, keyed by the lockfile's file name, to move the named
# packages to the named versions, and the lockfile and its manifest reported back. Nothing in the
# bootstrap is a command: it names an ecosystem, a lockfile, its manifest and a list of
# {name, version}; every name and version is checked against a strict pattern for the ecosystem
# BEFORE anything is cloned or run (they come from a customer's lockfile through the platform), a
# value that fails is refused whole, and what passes is handed to the tool as separate arguments
# of an argument vector, after `--` where the tool supports it. No shell reads any of it as text.
#
# The tool runs like every command does (the unprivileged user, its own session, a rebuilt
# environment, ended with everything it started), in the `setup` phase: with the `setup` proxy
# credential on the hosted verifier (the platform's answer to setup_done_url revokes the clone
# token and, in this mode, keeps `setup` until the result is stored). Install and lifecycle
# scripts are off by flag AND by environment variable for every tool that has them, and the
# tool's own plugins (Composer's) are off. Mix and Composer read the repository's mix.exs and
# composer.json, which is the repository's own code run as the unprivileged user, as any command
# of a run is.
#
# The kinds of version 6 (uv, Poetry, Pipenv, Cargo, Bundler) are a list of steps: a command, or the
# manifest written or put back. Bundler evaluates the Gemfile and gemspecs, and Poetry can build a
# source distribution it has to read; what else these tools were found to run or build from the
# repository is refused before they start (see "Lockfile mode" in verifier/contract.md). Their manifest is never returned.
#
# What is trusted afterwards: nothing the tool could have written. The runner reads the two files
# as the unprivileged user (a link or anything that is not a plain file inside the tree is
# refused, and root never opens a path the repository named), compares them with copies it took
# before the tool started, rebuilds git's index from the pinned commit (so an index flag the tool
# set hides nothing) and reports ok only when no other tracked file differs. That check is a
# sanity check, not a boundary: the tool runs as the owner of `.git`, so one that rewrites git's
# own files (its config, its attributes, a .gitignore that ignores itself) can hide a change from
# it. Nothing but the two named files is ever read back and returned, which is what bounds the
# result.
# ---------------------------------------------------------------------------
LOCKFILE_MAX_UPDATES=50
LOCKFILE_MAX_FILE_BYTES=16000000
LOCKFILE_BODY_MAX_BYTES=20000000
LOCKFILE_WALL_DEFAULT=600
LOCKFILE_WALL_MAX=3600
# What the platform keeps of an excerpt: its tail is what says why, so the tail is all that is sent.
LOCKFILE_EXCERPT_CHARS=2000
# The most a set of name@version lines may take on disk (bash's ulimit -f counts 1024 byte blocks).
LOCKFILE_SET_LIMIT_KB=131072

LOCKFILE_VALID='
  ((.repo_url | type) == "string") and (.repo_url | length > 0)
  and ((.base_sha | type) == "string") and (.base_sha | test("\\A([0-9a-f]{40}|[0-9a-f]{64})\\z"))
  and ((.result_url | type) == "string") and (.result_url | length > 0)
  and ((.setup_done_url | type) == "string") and (.setup_done_url | length > 0)
  and (((.wall_clock_seconds // 600) | type) == "number")
  and (((.max_output_bytes // 1000000) | type) == "number")
  and ((.lockfile | type) == "object")
  and ((.lockfile.ecosystem | type) == "string") and (.lockfile.ecosystem | length <= 20)
  and ((.lockfile.lockfile_path | type) == "string") and (.lockfile.lockfile_path | length <= 300)
  and ((.lockfile.manifest_path | type) == "string") and (.lockfile.manifest_path | length <= 300)
  and ((.lockfile.updates | type) == "array") and (.lockfile.updates | length >= 1 and length <= 50)
  and all(.lockfile.updates[]; (type == "object")
       and ((.name | type) == "string") and (.name | length <= 300)
       and ((.version | type) == "string") and (.version | length <= 100))
'

# Per ecosystem, what a package name and a version may look like. A value that does not match is
# refused, never cleaned. None of them admits a leading dash, a colon, a space, a quote, a `$`, a
# backtick, a backslash, a `..` segment, a URL or a path.
LF_RE_NPM_NAME='^(@[A-Za-z0-9][A-Za-z0-9._~-]*/)?[A-Za-z0-9][A-Za-z0-9._~-]*$'
LF_RE_GO_NAME='^[A-Za-z0-9][A-Za-z0-9-]*([.][A-Za-z0-9-]+)+(/[A-Za-z0-9]([A-Za-z0-9._~-]*[A-Za-z0-9_~-])?)*$'
LF_RE_MIX_NAME='^[a-z][a-z0-9_]*$'
LF_RE_COMPOSER_NAME='^[a-z0-9]([a-z0-9._-]*[a-z0-9])?/[a-z0-9]([a-z0-9._-]*[a-z0-9])?$'
LF_RE_SEMVER='^[0-9]+[.][0-9]+[.][0-9]+(-[0-9A-Za-z][0-9A-Za-z.-]*)?([+][0-9A-Za-z][0-9A-Za-z.-]*)?$'
LF_RE_COMPOSER_VERSION='^[0-9]+([.][0-9]+){1,3}(-[0-9A-Za-z][0-9A-Za-z.-]*)?([+][0-9A-Za-z][0-9A-Za-z.-]*)?$'
LF_RE_GO_VERSION='^[0-9]+[.][0-9]+[.][0-9]+(-[0-9A-Za-z][0-9A-Za-z.-]*)?([+]incompatible)?$'
LF_RE_PATH='^[A-Za-z0-9._@+~/-]+$'
LF_RE_PYPI_NAME='^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$'
LF_RE_PYPI_VERSION='^[0-9]+([.][0-9]+){0,4}([.]post[0-9]+)?$'
LF_RE_CRATE_NAME='^[A-Za-z][A-Za-z0-9_-]*$'
LF_RE_GEM_NAME='^[A-Za-z0-9][A-Za-z0-9._-]*$'
LF_RE_GEM_VERSION='^[0-9]+([.][0-9]+){0,5}$'

LF_ECO=""
LF_TOOL=""
LF_LOCK=""
LF_MANIFEST=""
LF_LOCK_BASE=""
LF_MANIFEST_BASE=""
LF_DIR="."
LF_NAMES=()
LF_VERSIONS=()
# The names and versions as the lockfile check compares them (PyPI's spelled one way).
LF_CHECK_NAMES=()
LF_CHECK_VERSIONS=()
# The sections of Pipfile.lock each name was in, by the same index.
LF_SECTIONS=()
# The steps of the command: "run <n>" (the argument vector in $OUT/lf-step-<n>, NUL separated),
# "restore-manifest" or "write-manifest <file>". A command that fails ends the list.
LF_STEPS=()
LF_PYTHON=image
LF_WHY=""
LF_PATHS_OUT=()
LF_B64_OUT=()

# lockfile_path_ok PATH: a plain relative path of safe characters, judged on its text alone (the
# full check, against the tree, is safe_path, after the clone).
lockfile_path_ok() {
  local LC_ALL=C path=$1
  [[ "$path" =~ $LF_RE_PATH ]] || return 1
  case "$path" in
    -* | /* | ../* | */../* | */.. | .. | ./* | */./* | */. | . | *//* | */) return 1 ;;
    .git | .git/* | */.git | */.git/*) return 1 ;;
  esac
  return 0
}

# lockfile_plan: which tool and which manifest the lockfile's file name and the ecosystem mean.
# Answers 0 with LF_TOOL, LF_MANIFEST_BASE and LF_DIR set, or 1 with LF_WHY.
lockfile_plan() {
  local expected
  LF_LOCK_BASE=${LF_LOCK##*/}
  if [[ "$LF_LOCK" == */* ]]; then LF_DIR=${LF_LOCK%/*}; else LF_DIR=.; fi
  case "$LF_ECO:$LF_LOCK_BASE" in
    npm:package-lock.json) LF_TOOL=npm LF_MANIFEST_BASE=package.json ;;
    npm:yarn.lock) LF_TOOL=yarn LF_MANIFEST_BASE=package.json ;;
    npm:pnpm-lock.yaml) LF_TOOL=pnpm LF_MANIFEST_BASE=package.json ;;
    go:go.mod) LF_TOOL=go LF_MANIFEST_BASE=go.sum ;;
    hex:mix.lock) LF_TOOL=mix LF_MANIFEST_BASE=mix.exs ;;
    packagist:composer.lock) LF_TOOL=composer LF_MANIFEST_BASE=composer.json ;;
    pypi:uv.lock) LF_TOOL=uv LF_MANIFEST_BASE=pyproject.toml ;;
    pypi:poetry.lock) LF_TOOL=poetry LF_MANIFEST_BASE=pyproject.toml ;;
    pypi:Pipfile.lock) LF_TOOL=pipenv LF_MANIFEST_BASE=Pipfile ;;
    crates.io:Cargo.lock) LF_TOOL=cargo LF_MANIFEST_BASE=Cargo.toml ;;
    rubygems:Gemfile.lock) LF_TOOL=bundler LF_MANIFEST_BASE=Gemfile ;;
    *)
      LF_WHY="the lockfile ${LF_LOCK_BASE:-?} of the ecosystem ${LF_ECO:-?} is not one this runner regenerates"
      return 1
      ;;
  esac
  if [ "$LF_DIR" = . ]; then expected=$LF_MANIFEST_BASE; else expected=$LF_DIR/$LF_MANIFEST_BASE; fi
  if [ "$LF_MANIFEST" != "$expected" ]; then
    LF_WHY="the manifest of $LF_LOCK_BASE is $LF_MANIFEST_BASE in the same directory"
    return 1
  fi
  return 0
}

# Whether the tool is one of version 6, whose manifest is never returned.
lockfile_keeps_manifest() {
  case "$LF_TOOL" in uv | poetry | pipenv | cargo | bundler) return 0 ;; esac
  return 1
}

# lockfile_pypi_name NAME and lockfile_pypi_version VERSION: one spelling for every way PyPI takes
# the same name (PEP 503) or release (trailing `.0` parts), in REPLY.
lockfile_pypi_name() {
  local name=${1,,}
  name=${name//[_.]/-}
  while [[ "$name" == *--* ]]; do name=${name//--/-}; done
  REPLY=$name
}
lockfile_pypi_version() {
  local release=$1 post=""
  if [[ "$release" == *.post* ]]; then
    post=.post${release#*.post}
    release=${release%%.post*}
  fi
  while [[ "$release" == *.0 ]]; do release=${release%.0}; done
  REPLY=$release$post
}

# lockfile_check_updates ROWS: each row is `name<TAB>version`. Fills LF_NAMES and LF_VERSIONS with
# the values the tool will be given (a Go version without its `v`), or answers 1 with LF_WHY.
lockfile_check_updates() {
  local LC_ALL=C name version seen=" " name_re version_re check_name check_version
  LF_NAMES=() LF_VERSIONS=() LF_CHECK_NAMES=() LF_CHECK_VERSIONS=()
  case "$LF_TOOL" in
    npm | yarn | pnpm) name_re=$LF_RE_NPM_NAME version_re=$LF_RE_SEMVER ;;
    go) name_re=$LF_RE_GO_NAME version_re=$LF_RE_GO_VERSION ;;
    mix) name_re=$LF_RE_MIX_NAME version_re=$LF_RE_SEMVER ;;
    composer) name_re=$LF_RE_COMPOSER_NAME version_re=$LF_RE_COMPOSER_VERSION ;;
    uv | poetry | pipenv) name_re=$LF_RE_PYPI_NAME version_re=$LF_RE_PYPI_VERSION ;;
    cargo) name_re=$LF_RE_CRATE_NAME version_re=$LF_RE_SEMVER ;;
    bundler) name_re=$LF_RE_GEM_NAME version_re=$LF_RE_GEM_VERSION ;;
  esac
  while IFS=$'\t' read -r name version; do
    if [ "$LF_TOOL" = go ] && [[ "$version" == v* ]]; then version=${version#v}; fi
    if [ "${#name}" -gt 214 ] || ! [[ "$name" =~ $name_re ]]; then
      LF_WHY="a package name is not one the ecosystem allows, so nothing was run"
      return 1
    fi
    # A Go path with two dots in a row is a package pattern (`...`) or no path at all, never a module.
    if [ "$LF_TOOL" = go ] && [[ "$name" == *..* ]]; then
      LF_WHY="a package name is not one the ecosystem allows, so nothing was run"
      return 1
    fi
    if [ "${#version}" -gt 64 ] || ! [[ "$version" =~ $version_re ]]; then
      LF_WHY="a package version is not an exact version of the ecosystem, so nothing was run"
      return 1
    fi
    check_name=$name check_version=$version
    case "$LF_TOOL" in
      uv | poetry | pipenv)
        lockfile_pypi_name "$name"
        check_name=$REPLY
        lockfile_pypi_version "$version"
        check_version=$REPLY
        ;;
    esac
    case "$seen" in *" $check_name "*)
      LF_WHY="a package is named twice, so nothing was run"
      return 1
      ;;
    esac
    seen+="$check_name "
    LF_NAMES+=("$name")
    LF_VERSIONS+=("$version")
    LF_CHECK_NAMES+=("$check_name")
    LF_CHECK_VERSIONS+=("$check_version")
  done <<<"$1"
  if [ "${#LF_NAMES[@]}" -lt 1 ] || [ "${#LF_NAMES[@]}" -gt "$LOCKFILE_MAX_UPDATES" ]; then
    LF_WHY="the update list is not 1 to $LOCKFILE_MAX_UPDATES packages"
    return 1
  fi
}

# Where uv takes a Python from: the releases themselves, which the `setup` credential reaches.
LF_PYTHON_MIRROR=https://github.com/astral-sh/python-build-standalone/releases/download

# What the Python kinds read of the repository before anything runs, with the image's own Python in
# isolated mode (nothing of the repository is imported). Where it cannot show that nothing of the
# repository would be built, it refuses. It prints one of `ok image` (the image's Python will do),
# `ok X.Y`, or `refuse dynamic|static|local|plain|parent|members|index|pylock|python`.
LF_PY_PREFLIGHT='
import fnmatch, json, os, re, sys, tomllib

tool, base, test_index = sys.argv[1], sys.argv[2], sys.argv[3]

INDEXES = ("https://pypi.org/simple", "https://pypi.org/simple/")
MAX_MEMBERS = 200
MAX_ENTRIES = 100000

MANIFEST_BYTES = 2000000
LOCK_BYTES = 16000000
NAME = r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,200}[A-Za-z0-9])?"
NUMBER = r"[0-9]{1,12}"
RELEASE = NUMBER + r"(?:\." + NUMBER + r"){0,9}"
SUFFIX = r"(?:[._-]?(?:alpha|beta|preview|pre|rc|a|b|c)[._-]?[0-9]{0,9})?(?:[._-]?post[._-]?[0-9]{0,9})?(?:[._-]?dev[._-]?[0-9]{0,9})?"
LOCAL = r"(?:\+[A-Za-z0-9]+(?:[._-][A-Za-z0-9]+){0,9})?"
CLAUSE = "(?:" + "|".join((
    r"(?:==|!=)[ \t]*" + RELEASE + r"(?:\.\*|" + SUFFIX + LOCAL + ")",
    r"(?:<=|>=|<|>)[ \t]*" + RELEASE + SUFFIX,
    r"~=[ \t]*" + NUMBER + r"(?:\." + NUMBER + r"){1,9}" + SUFFIX,
)) + ")"
SPECIFIERS = CLAUSE + r"(?:[ \t]*,[ \t]*" + CLAUSE + r"){0,19}"
EXTRAS = r"\[[ \t]*" + NAME + r"(?:[ \t]*,[ \t]*" + NAME + r"){0,19}[ \t]*\]"
HEAD = r"[ \t]*" + NAME + r"[ \t]*(?:" + EXTRAS + r")?[ \t]*(?:\([ \t]*" + SPECIFIERS + r"[ \t]*\)|" + SPECIFIERS + r")?[ \t]*"
TOKEN = r"[ \t]*(\(|\)|\x27[^\x27\x22\\\x00-\x1f]*\x27|\x22[^\x27\x22\\\x00-\x1f]*\x22|==|!=|<=|>=|~=|<|>|[A-Za-z_]+)"
VERSION_MARKERS = ("python_version", "python_full_version", "implementation_version")
TEXT_MARKERS = ("os_name", "sys_platform", "platform_release", "platform_system", "platform_version",
                "platform_machine", "platform_python_implementation", "implementation_name", "extra")
PIPFILE_KEYS = {"version", "extras", "markers", "index"} | (set(VERSION_MARKERS + TEXT_MARKERS) - {"extra"})
LOCAL_KEYS = {"path", "file", "git", "hg", "svn", "bzr", "url", "ref", "editable", "subdirectory"}


def say(line):
    print(line)
    sys.exit(0)


def refuse(code):
    say("refuse " + code)


def read(path, limit):
    if not os.path.isfile(path):
        raise ValueError("not a file")
    with open(path, "rb") as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise ValueError("too large")
    return data.decode("utf-8")


def load(name, directory=base, limit=MANIFEST_BYTES):
    return tomllib.loads(read(os.path.join(directory, name), limit))


# Where Pipenv may take packages from: a list of sources that are all PyPI, with certificates checked.
def indexes(value):
    if not isinstance(value, list):
        refuse("index")
    for source in value:
        if not isinstance(source, dict):
            refuse("index")
        url = source.get("url")
        if test_index and url == test_index:
            continue
        if url not in INDEXES or source.get("verify_ssl", True) is not True:
            refuse("index")


# The directories the member patterns match. No symlink is followed: a symlinked directory that a
# pattern matches or a `**` would walk is refused, because uv would read a project nothing checked.
def members(patterns):
    found, seen = set(), [0]

    def entries(directory):
        with os.scandir(directory) as listing:
            for entry in listing:
                seen[0] += 1
                if seen[0] > MAX_ENTRIES:
                    refuse("members")
                if entry.is_symlink() or entry.is_dir(follow_symlinks=False):
                    yield entry

    def real(entry):
        if not entry.is_symlink():
            return True
        if entry.is_dir():
            refuse("members")
        return False

    for pattern in patterns:
        if not isinstance(pattern, str) or re.fullmatch(r"[A-Za-z0-9._@+~/*?-]+", pattern) is None:
            refuse("members")
        path = os.path.normpath(os.path.join(base, pattern))
        if os.path.isabs(path) or path == ".." or path.startswith("../"):
            refuse("members")
        current = {"."}
        for part in [] if path == "." else path.split("/"):
            matched = set()
            for directory in sorted(current):
                if part == "**":
                    stack = [directory]
                    while stack:
                        top = stack.pop()
                        if top in matched:
                            continue
                        matched.add(top)
                        stack.extend(os.path.normpath(entry.path) for entry in entries(top) if real(entry))
                elif "*" in part or "?" in part:
                    matched.update(os.path.normpath(entry.path) for entry in entries(directory) if fnmatch.fnmatchcase(entry.name, part) and real(entry))
                else:
                    child = os.path.normpath(os.path.join(directory, part))
                    if os.path.isdir(child):
                        if os.path.islink(child):
                            refuse("members")
                        matched.add(child)
            current = matched
        found.update(current)
        if len(found) > MAX_MEMBERS:
            refuse("members")
    return found


def table(value, *keys):
    for key in keys:
        value = value.get(key) if isinstance(value, dict) else None
    return value if isinstance(value, dict) else {}


def version(value):
    if re.fullmatch(r"3\.[0-9]{1,2}", value) is None:
        refuse("python")
    say("ok " + value)


def satisfied(spec):
    have = tuple(sys.version_info[:3])
    for clause in spec.split(","):
        found = re.fullmatch(r"\s*(>=|<=|==|!=|~=|>|<)\s*([0-9]+(?:\.[0-9]+){0,2})(\.\*)?\s*", clause)
        if found is None:
            return False
        op, wanted = found.group(1), tuple(int(x) for x in found.group(2).split("."))
        full = (wanted + (0, 0, 0))[:3]
        if op in ("==", "!="):
            same = have[: len(wanted)] == wanted if found.group(3) else have == full
            ok = same == (op == "==")
        elif op == "~=":
            ok = have >= full and have[: len(wanted) - 1] == wanted[:-1]
        else:
            ok = {">=": have >= full, ">": have > full, "<=": have <= full, "<": have < full}[op]
        if not ok:
            return False
    return True


# A marker of PEP 508, strictly: each comparison is one variable and one quoted string.
def marker(text):
    tokens, position = [], 0
    text = text.strip(" \t")
    while position < len(text):
        found = re.compile(TOKEN).match(text, position)
        if found is None or len(tokens) > 100:
            return False
        tokens.append(found.group(1))
        position = found.end()

    def take():
        return tokens.pop(0) if tokens else ""

    def either(depth):
        while True:
            if not term(depth):
                return False
            if not tokens or tokens[0] not in ("and", "or"):
                return True
            take()

    def term(depth):
        if tokens and tokens[0] == "(":
            take()
            return depth < 8 and either(depth + 1) and take() == ")"
        left, op = take(), take()
        if op == "not":
            op = "not " + take()
        right = take()
        quoted = [value[:1] in ("\x27", "\x22") for value in (left, right)]
        if sum(quoted) != 1:
            return False
        name, value = (right, left[1:-1]) if quoted[0] else (left, right[1:-1])
        if op in ("in", "not in"):
            return name in VERSION_MARKERS + TEXT_MARKERS
        if name in TEXT_MARKERS:
            return op in ("==", "!=")
        if name not in VERSION_MARKERS:
            return False
        value = op + value
        return re.fullmatch(CLAUSE, value) is not None

    return either(0) and not tokens


# A plain requirement: a name, extras, version specifiers and a marker. No URL, path or option.
def requirement(value):
    if not isinstance(value, str) or len(value) > 500:
        return False
    head, semicolon, rest = value.partition(";")
    return re.fullmatch(HEAD, head) is not None and (not semicolon or marker(rest))


def direct(value):
    return isinstance(value, str) and ("@" in value.partition(";")[0] or "://" in value.partition(";")[0])


def requirements(value):
    if not isinstance(value, list):
        refuse("static")
    for entry in value:
        if direct(entry):
            refuse("local")
        if not requirement(entry):
            refuse("static" if tool == "uv" else "plain")


def named(value):
    if not isinstance(value, dict):
        refuse("static")
    for key, entry in value.items():
        if re.fullmatch(NAME, key) is None:
            refuse("static" if tool == "uv" else "plain")
        yield entry


def groups(manifest):
    for entry in named(manifest.get("dependency-groups", {})):
        if not isinstance(entry, list):
            refuse("static" if tool == "uv" else "plain")
        requirements([item for item in entry if not (isinstance(item, dict) and set(item) == {"include-group"})])


def names_somewhere(spec, keys):
    if isinstance(spec, list):
        return any(names_somewhere(entry, keys) for entry in spec)
    return isinstance(spec, dict) and bool(keys & set(spec))


# uv builds a project whose name, version or dependencies it cannot read as they stand, whatever
# --no-build says, and builds what an editable or workspace source names. So every project it may
# read has to state them plainly, and no source may name a directory, file or repository.
def project(manifest):
    stated = manifest.get("project")
    if not isinstance(stated, dict):
        refuse("static")
    dynamic = stated.get("dynamic", [])
    if not isinstance(dynamic, list) or {"version", "dependencies", "optional-dependencies"} & {x for x in dynamic if isinstance(x, str)}:
        refuse("dynamic")
    uv = table(manifest, "tool", "uv")
    sources = uv.get("sources", {})
    if not isinstance(sources, dict):
        refuse("local")
    for source in sources.values():
        for entry in source if isinstance(source, list) else [source]:
            if not isinstance(entry, dict) or set(entry) - {"index", "workspace", "marker", "extra", "group"}:
                refuse("local")
    for key in ("dev-dependencies", "constraint-dependencies", "override-dependencies"):
        requirements(uv.get(key, []))
    groups(manifest)
    for entry in named(stated.get("optional-dependencies", {})):
        requirements(entry)
    if "dependencies" in stated:
        requirements(stated["dependencies"])
    tools = manifest.get("tool", {})
    if dynamic or "poetry" in tools or "dependencies" not in stated:
        refuse("static")
    if not isinstance(stated.get("name"), str) or re.fullmatch(NAME, stated["name"]) is None:
        refuse("static")
    if not isinstance(stated.get("version"), str) or re.fullmatch(r"v?(?:" + NUMBER + "!)?" + RELEASE + SUFFIX + LOCAL, stated["version"]) is None:
        refuse("static")


if tool == "uv":
    manifest = load("pyproject.toml")
    # uv looks upwards for a workspace that takes this directory in, and reads all of it.
    above = os.path.normpath(base)
    while above != ".":
        above = os.path.dirname(above) or "."
        path = os.path.join(above, "pyproject.toml")
        if os.path.lexists(path) and "workspace" in table(load("pyproject.toml", above), "tool", "uv"):
            refuse("parent")
    project(manifest)
    uv = table(manifest, "tool", "uv")
    if "workspace" in uv:
        # Every directory a member pattern matches is checked, hidden ones too; `exclude` is not
        # applied, because uv matches it as patterns and not as paths.
        patterns = table(uv, "workspace").get("members", [])
        if not isinstance(uv["workspace"], dict) or not isinstance(patterns, list):
            refuse("members")
        for directory in sorted(members(patterns) - {os.path.normpath(base)}):
            if os.path.lexists(os.path.join(directory, "pyproject.toml")):
                project(load("pyproject.toml", directory))
    with open(os.path.join(base, "uv.lock"), "rb") as handle:
        head = handle.read(4096).decode("utf-8", "replace")
    found = re.search(r"(?m)^requires-python = \"([^\"]*)\"", head)
    spec = found.group(1) if found else table(manifest, "project").get("requires-python")
    if not isinstance(spec, str) or satisfied(spec):
        say("ok image")
    for clause in spec.split(","):
        lower = re.match(r"\s*(>=|==|~=|>)\s*([0-9]+)(?:\.([0-9]+))?", clause)
        if lower:
            version(lower.group(2) + "." + (lower.group(3) or "0"))
    say("ok image")

if tool == "poetry":
    manifest = load("pyproject.toml")
    requirements(table(manifest, "project").get("dependencies", []))
    for entry in named(table(manifest, "project").get("optional-dependencies", {})):
        requirements(entry)
    groups(manifest)
    poetry = table(manifest, "tool", "poetry")
    tables = [table(poetry, "dependencies"), table(poetry, "dev-dependencies")]
    tables += [table(group, "dependencies") for group in table(poetry, "group").values()]
    for entry in tables:
        for spec in named(entry):
            if names_somewhere(spec, {"path", "file", "git", "url"}):
                refuse("local")
    asked = table(load("poetry.lock", limit=LOCK_BYTES), "metadata").get("python-versions")
    found = re.search(r"[0-9]+\.[0-9]+", asked) if isinstance(asked, str) else None
    if found is None:
        say("ok image")
    version(found.group(0))

if tool == "pipenv":
    # PIP_ONLY_BINARY does not stop pipenv building a package named by a directory, a file or a
    # repository, and it takes one from a key or a value as well as from a `path`. So each entry of
    # each category has to be shown to be a plain name with plain specifiers.
    def plain(value):
        if isinstance(value, str):
            if "@" in value or "://" in value or value.startswith("-"):
                refuse("local")
            if value != "*" and re.fullmatch(r"[ \t]*" + SPECIFIERS + r"[ \t]*", value) is None:
                refuse("plain")
        else:
            refuse("plain")

    pipfile = load("Pipfile")
    if "source" in pipfile:
        indexes(pipfile["source"])
    # Pipenv reads a pylock file before Pipfile.lock, and takes its index from it.
    named_pylock = "pylock_name" in table(pipfile, "pipenv")
    if named_pylock or any(n == "pylock.toml" or (n.startswith("pylock.") and n.endswith(".toml")) for n in os.listdir(base)):
        refuse("pylock")
    for category, entries in pipfile.items():
        if category in ("source", "requires", "scripts", "pipenv"):
            continue
        if not isinstance(entries, dict):
            refuse("plain")
        for name, spec in entries.items():
            if re.fullmatch(NAME, name) is None:
                refuse("local" if re.search(r"[@/\\]|^-|^\.", name) else "plain")
            if not isinstance(spec, dict):
                plain(spec)
                continue
            if LOCAL_KEYS & set(spec):
                refuse("local")
            for key, value in spec.items():
                if key not in PIPFILE_KEYS:
                    refuse("plain")
                if key == "version":
                    plain(value)
                    continue
                for item in value if isinstance(value, list) else [value]:
                    if not isinstance(item, str):
                        refuse("plain")
                    if key in ("extras", "index"):
                        if re.fullmatch(NAME, item) is None:
                            refuse("plain")
                    elif not marker(item if key == "markers" else key + " " + item):
                        refuse("plain")
    meta = table(json.loads(read(os.path.join(base, "Pipfile.lock"), LOCK_BYTES)), "_meta")
    # The sources the lockfile records outrank the Pipfile for part of what Pipenv does.
    if "sources" in meta:
        indexes(meta["sources"])
    requires = table(meta, "requires")
    asked = requires.get("python_version")
    if asked is None:
        full = requires.get("python_full_version")
        found = re.match(r"[0-9]+\.[0-9]+", full) if isinstance(full, str) else None
        asked = found.group(0) if found else None
    if asked is None or asked == "*":
        say("ok image")
    version(asked if isinstance(asked, str) else "")
'

# lockfile_preflight: runs the program above and sets LF_PYTHON, or answers 1 with LF_WHY.
lockfile_preflight() {
  local rc code="" value=""
  : >"$OUT/preflight"
  OP_STDOUT="$OUT/preflight" sandbox_op "$LF_TOOL_ROOT/usr/local/bin/python3" -I -c "$LF_PY_PREFLIGHT" "$LF_TOOL" "$LF_DIR" "$LF_TEST_INDEX"
  rc=$?
  OP_STDOUT=/dev/null
  if [ "$rc" -eq 0 ]; then read -r code value <"$OUT/preflight"; fi
  case "$code" in
    ok)
      LF_PYTHON=$value
      [ "$value" = image ] || [[ "$value" =~ ^3[.][0-9]{1,2}$ ]] || { LF_WHY="the project's files could not be read, so nothing was run"; return 1; }
      return 0
      ;;
    refuse)
      local own="update this lockfile with your own runner"
      local static="write name, version and dependencies in [project], remove dynamic and [tool.poetry], or $own"
      case "$value" in
        dynamic) LF_WHY="a project in this repository computes its version or dependencies when it is built, and reading it would run its code, so nothing was run; $static" ;;
        static) LF_WHY="a project in this repository does not state its name, version and dependencies plainly, so reading it could run its code, and nothing was run; $static" ;;
        local) LF_WHY="a dependency of this project is a directory, file or repository that would be built, which runs its code, so nothing was run; depend on a release from a package index, or $own" ;;
        plain) LF_WHY="a dependency of this project is not written as a plain package name and version, so nothing was run; write it as a name with version specifiers, or $own" ;;
        parent) LF_WHY="a directory above the lockfile is a uv workspace, which would read projects this runner has not checked, so nothing was run; remove that workspace table, or $own" ;;
        members) LF_WHY="the uv workspace members are written in a way this runner does not follow, so nothing was run; list at most 200 plain directories of the repository, none reached through a symlink, or $own" ;;
        index) LF_WHY="this project names another package index than https://pypi.org/simple, or turns its certificate check off, so nothing was run; a private index needs your own runner" ;;
        pylock) LF_WHY="this project has a pylock.toml, which Pipenv would take its index from, so nothing was run; remove it, or $own" ;;
        *) LF_WHY="the Python version this project asks for is not one this runner uses, so nothing was run" ;;
      esac
      return 1
      ;;
  esac
  LF_WHY="the project's files could not be read, so nothing was run"
  return 1
}

# Of the copies Cargo.lock holds of a wanted crate, those on the target's breaking line (the same
# major, or for 0.x the same minor) that are lower than the target, as `name@old<TAB>target`.
LF_AWK_CARGO_OLD='
function core(v) { sub(/[+].*$/, "", v); sub(/-.*$/, "", v); return v }
function pre(v) { sub(/[+].*$/, "", v); return index(v, "-") ? substr(v, index(v, "-") + 1) : "" }
function line(v,   p) { split(core(v), p, "."); return (p[1] + 0 > 0) ? "M" (p[1] + 0) : "m" (p[2] + 0) }
function lower(a, b,   x, y, i, m, n) {
  split(core(a), x, "."); split(core(b), y, ".")
  for (i = 1; i <= 3; i++) if (x[i] + 0 != y[i] + 0) return x[i] + 0 < y[i] + 0
  m = pre(a); n = pre(b)
  if (m == "") return 0
  return n == "" || ("x" m) < ("x" n)
}
$1 == "W" { want[$2] = $3; next }
{
  at = index($0, "@")
  if (at < 2) next
  name = substr($0, 1, at - 1); v = substr($0, at + 1)
  if (!(name in want) || v !~ /^[0-9A-Za-z.+-]+$/) next
  if (line(v) != line(want[name]) || !lower(v, want[name]) || seen[name, v]++) next
  print name "@" v "\t" want[name]
}'

# lockfile_env: what the tool is given on top of the image's own lines, in MODE_ENV. Install and
# lifecycle scripts are switched off here by environment as well as by flag, because a tool reads
# a project's own configuration (an .npmrc, a .yarnrc.yml) and an environment variable outranks it.
lockfile_env() {
  MODE_ENV=()
  case "$LF_TOOL" in
    npm)
      # `git` is the program npm runs for a git dependency, and a project's .npmrc may name its own.
      MODE_ENV=(npm_config_ignore_scripts=true npm_config_update_notifier=false npm_config_fund=false
        npm_config_audit=false npm_config_git=git NODE_USE_ENV_PROXY=1)
      ;;
    pnpm)
      # The repository's .pnpmfile.cjs is JavaScript pnpm loads whatever --ignore-scripts says.
      # pnpm 11 and later reads `pnpm_config_*` and not `npm_config_*`.
      MODE_ENV=(npm_config_ignore_scripts=true npm_config_ignore_pnpmfile=true npm_config_frozen_lockfile=false
        pnpm_config_ignore_scripts=true pnpm_config_ignore_pnpmfile=true pnpm_config_frozen_lockfile=false
        npm_config_update_notifier=false COREPACK_ENABLE_AUTO_PIN=0 COREPACK_ENABLE_DOWNLOAD_PROMPT=0
        COREPACK_ENV_FILE=0 NODE_USE_ENV_PROXY=1)
      ;;
    yarn)
      MODE_ENV=(npm_config_ignore_scripts=true YARN_ENABLE_SCRIPTS=false YARN_IGNORE_PATH=1
        YARN_ENABLE_IMMUTABLE_INSTALLS=false COREPACK_ENABLE_AUTO_PIN=0 COREPACK_ENABLE_DOWNLOAD_PROMPT=0
        COREPACK_ENV_FILE=0 NODE_USE_ENV_PROXY=1)
      ;;
    go) MODE_ENV=(GOTOOLCHAIN=local "GOFLAGS=-buildvcs=false -mod=mod" GOWORK=off) ;;
    composer)
      # Composer 2.10 and later refuses to resolve to a version with a security advisory, which
      # also refuses a fix whenever another package the update unlocks has only flagged versions
      # in range. Only that block is off: the malware and cooldown policies stay the project's.
      MODE_ENV=(COMPOSER_NO_INTERACTION=1 COMPOSER_NO_AUDIT=1 COMPOSER_NO_PLUGINS=1 COMPOSER_POLICY_ADVISORIES_BLOCK=0)
      ;;
    uv)
      # A project environment of the runner's own: a committed .venv holds a "python" uv would run.
      MODE_ENV=("UV_PYTHON_INSTALL_MIRROR=$LF_PYTHON_MIRROR" "UV_PROJECT_ENVIRONMENT=$SANDBOX_HOME/uv-env"
        UV_KEYRING_PROVIDER=disabled UV_NO_PROGRESS=1)
      ;;
    poetry)
      MODE_ENV=("UV_PYTHON_INSTALL_MIRROR=$LF_PYTHON_MIRROR" "VIRTUAL_ENV=$SANDBOX_HOME/lockenv"
        POETRY_KEYRING_ENABLED=false POETRY_NO_INTERACTION=1)
      ;;
    pipenv)
      # The repository's .env is not loaded: it could set PYTHONPATH or name the Python pipenv runs.
      MODE_ENV=("UV_PYTHON_INSTALL_MIRROR=$LF_PYTHON_MIRROR" "VIRTUAL_ENV=$SANDBOX_HOME/lockenv"
        PIP_ONLY_BINARY=:all: PIPENV_DONT_LOAD_ENV=1 PIPENV_IGNORE_VIRTUALENVS=0 PIPENV_YES=1 PIPENV_NOSPIN=1)
      ;;
    cargo)
      # A `.cargo/config.toml` can name its own rustc; the command also runs outside the repository.
      MODE_ENV=("RUSTC=$LF_TOOL_ROOT/opt/rust/bin/rustc" RUSTC_WRAPPER= RUSTC_WORKSPACE_WRAPPER=)
      ;;
    bundler)
      local i pins=""
      for i in "${!LF_NAMES[@]}"; do pins+="${pins:+,}${LF_NAMES[$i]}=${LF_VERSIONS[$i]}"; done
      MODE_ENV=(BUNDLE_VERSION=system "BUNDLE_APP_CONFIG=$SANDBOX_HOME/bundle-config" BUNDLE_GEMFILE=Gemfile
        BUNDLE_PLUGINS=false BUNDLE_FROZEN=false BUNDLE_DEPLOYMENT=false "LF_PINS=$pins")
      ;;
  esac
}

# lockfile_step ARGV...: one more command of the list.
lockfile_step() {
  local n=${#LF_STEPS[@]}
  printf '%s\0' "$@" >"$OUT/lf-step-$n"
  LF_STEPS+=("run $n")
}

# What Bundler is made to read besides the Gemfile, once: constant text, the names and versions come
# from the environment (LF_PINS).
LF_GEMFILE_SNIPPET='pins = ENV.fetch("LF_PINS").split(",").to_h { |pin| pin.split("=", 2) }
dependencies.reject! { |dependency| pins.key?(dependency.name) }
pins.each { |name, version| gem name, "= #{version}" }'

# lockfile_command: LF_STEPS for the tool, from LF_NAMES and LF_VERSIONS, which have been checked.
# What depends on the lockfile (the yarn flavour, Poetry's generation, Pipenv's sections, Cargo's
# copies) is read from it as it was cloned ($OUT/lock-before).
lockfile_command() {
  local i specs=() names=() run=()
  LF_STEPS=()
  for i in "${!LF_NAMES[@]}"; do names+=("${LF_NAMES[$i]}"); done
  if [ "$LF_DIR" != . ]; then run=(env "--chdir=$LF_DIR"); fi
  case "$LF_TOOL" in
    npm | pnpm | yarn) lockfile_command_node ;;
    go)
      for i in "${!LF_NAMES[@]}"; do specs+=("${LF_NAMES[$i]}@v${LF_VERSIONS[$i]}"); done
      lockfile_step "${run[@]}" go get -- "${specs[@]}"
      lockfile_step "${run[@]}" go mod tidy
      ;;
    mix)
      lockfile_step "${run[@]}" mix deps.update -- "${names[@]}"
      ;;
    composer) LF_STEPS=(composer-update) ;;
    uv | poetry | pipenv) lockfile_command_python ;;
    cargo) lockfile_command_cargo ;;
    bundler)
      local bundle=$LF_TOOL_ROOT/usr/local/bin/bundle
      {
        cat "$OUT/manifest-before"
        if [ -n "$(tail -c 1 "$OUT/manifest-before")" ]; then printf '\n'; fi
        printf '%s\n' "$LF_GEMFILE_SNIPPET"
      } >"$OUT/manifest-pinned"
      LF_STEPS+=("write-manifest $OUT/manifest-pinned")
      lockfile_step "${run[@]}" "$bundle" lock --update "${names[@]}" --conservative
      LF_STEPS+=(restore-manifest)
      lockfile_step "${run[@]}" "$bundle" lock
      ;;
  esac
}

# ---------------------------------------------------------------------------
# Composer. `update --with` moves the named packages and the dependencies the project does not
# require itself. Where Composer says that is not enough, it is run once more with every dependency
# of the named packages allowed to move, and only as far as it has to (--minimal-changes). The
# lockfile is then compared with the one before (lockfile_composer_check).
# ---------------------------------------------------------------------------
LF_COMPOSER_ALL=no

# lockfile_composer_exec FLAGS...: `composer update` of the named packages with FLAGS.
lockfile_composer_exec() {
  local i withs=()
  for i in "${!LF_NAMES[@]}"; do withs+=(--with "${LF_NAMES[$i]}:${LF_VERSIONS[$i]}"); done
  STEP_ARGV=(composer update --no-scripts --no-plugins --no-install --no-interaction --no-progress
    --ignore-platform-reqs "$@" "${withs[@]}" -- "${LF_NAMES[@]}")
  if [ "$LF_DIR" != . ]; then STEP_ARGV=(env "--chdir=$LF_DIR" "${STEP_ARGV[@]}"); fi
  run_step lockfile "" "" no no
  STEP_ARGV=()
}

lockfile_composer_update() {
  lockfile_composer_exec --with-dependencies
  [ "$LAST_STATUS" = fail ] || return 0
  grep -qF -- '--with-all-dependencies' <<<"$LAST_EXCERPT" || return 0
  LF_COMPOSER_ALL=yes
  lockfile_composer_exec --with-all-dependencies --minimal-changes
}

# composer.json's own constraint does not allow the version: Composer refuses before it resolves.
lockfile_composer_pin_failure() {
  local i line name constraint
  line=$(grep -m 1 -F 'must be a subset of the constraint in your composer.json' <<<"$1") || return 0
  for i in "${!LF_NAMES[@]}"; do
    name=${LF_NAMES[$i]}
    [[ "$line" == *" for \"$name\" must be a subset "* ]] || continue
    constraint=${line##*in your composer.json (}
    constraint=${constraint%)*}
    constraint=${constraint//||/|}
    constraint=${constraint//|/ or }
    # Repository text: said only when it looks like a constraint.
    [[ "$constraint" =~ ^[0-9A-Za-z.*^~\<\>=!,@\ _-]{1,80}$ ]] || constraint="a constraint"
    LF_REASON=held_by_dependents
    lockfile_failed "composer.json requires $name as $constraint, which does not allow ${LF_VERSIONS[$i]}, and a lockfile run never changes composer.json, so nothing was changed. Widen that constraint in composer.json first"
  done
}

# Reads composer.json, the old lockfile and the new one. `down` is a package that now has a lower
# version (or one that cannot be compared), `gone` a removed package that composer.json or an
# unchanged package still asks for (something else replaced it), `moved` every other change of a
# package that was not asked for.
LF_JQ_COMPOSER_MOVES='
  def packages: [(.packages // [])[], (.["packages-dev"] // [])[]]
    | map(select((.name | type) == "string" and (.version | type) == "string"))
    | map({key: (.name | ascii_downcase), value: .}) | from_entries;
  def key:
    (capture("^v?(?<n>[0-9]+([.][0-9]+){0,3})([-.]?(?<s>dev|alpha|a|beta|b|rc|patch|pl|p)[.-]?(?<m>[0-9]*))?([+].*)?$"; "i") // null)
    | if . == null then null else
        [((.n | split(".") | map(tonumber)) + [0, 0, 0])[0:4],
         (if .s == null then 4 else {"dev": 0, "alpha": 1, "a": 1, "beta": 2, "b": 2, "rc": 3, "patch": 5, "pl": 5, "p": 5}[.s | ascii_downcase] end),
         (.m // "" | if . == "" then 0 else tonumber end)]
      end;
  def clean: gsub("[^0-9A-Za-z._/+-]"; "?") | .[0:100];
  . as [$manifest, $old, $new]
  | ($old | packages) as $a | ($new | packages) as $b
  | ([$manifest.require, $manifest["require-dev"]] | map(select(type == "object") | keys[]) | map(ascii_downcase)) as $root
  | ($asked | split("\n")) as $named
  | $a | to_entries[] | .key as $name | .value as $was | ($b[$name]) as $is
  | if $is == null then
      ([$name] + ([$was.replace, $was.provide] | map(select(type == "object") | keys[]))) as $as
      | [ (if any($as[]; . as $x | $root | index($x)) then "composer.json" else empty end),
          ($a | to_entries[] | .key as $by | select($by != $name and $b[$by].version == .value.version)
           | select([.value.require | select(type == "object") | keys[] | ascii_downcase] | any(. as $r | $as | index($r))) | $by) ]
      | if length > 0 then ["gone", ($name | clean), ($was.version | clean), (.[0] | clean)]
        else ["moved", ($name | clean), ($was.version | clean), "removed"] end
    elif $is.version == $was.version then empty
    else
      ($was.version | key) as $x | ($is.version | key) as $y
      | if $x == null or $y == null or $y < $x then ["down", ($name | clean), ($was.version | clean), ($is.version | clean)]
        elif ($named | index($name)) then empty
        else ["moved", ($name | clean), ($was.version | clean), ($is.version | clean)] end
    end
  | @tsv'

# lockfile_composer_check: a run that lowered or lost a package nobody asked for is not used. After
# the run with every dependency, the note names what else moved.
lockfile_composer_check() {
  local rc kind name old new moved="" count=0
  printf '%s\n' "${LF_NAMES[@]}" >"$OUT/names"
  cat "$OUT/manifest-before" "$OUT/lock-before" "$OUT/lock-after" >"$OUT/composer-three"
  OP_STDIN="$OUT/composer-three" OP_STDOUT="$OUT/composer-moves" sandbox_op jq -rs --arg asked "$(cat "$OUT/names")" "$LF_JQ_COMPOSER_MOVES"
  rc=$?
  OP_STDIN=/dev/null
  OP_STDOUT=/dev/null
  case "$rc" in
    0) ;;
    124) lockfile_failed "$LOCKFILE_CLOCK_SENTENCE" ;;
    *) lockfile_failed "the lockfile the command left could not be read for the check" ;;
  esac
  while IFS=$'\t' read -r kind name old new; do
    case "$kind" in
      down)
        LF_REASON=held_by_dependents
        lockfile_failed "composer could only do this by moving $name from $old down to $new, so the result was not used and nothing was changed"
        ;;
      gone)
        LF_REASON=held_by_dependents
        lockfile_failed "composer could only do this by removing $name $old, which $new still asks for, so the result was not used and nothing was changed"
        ;;
      moved)
        count=$((count + 1))
        if [ "$count" -le 10 ]; then
          if [ "$new" = removed ]; then moved+="${moved:+, }$name $old removed"; else moved+="${moved:+, }$name $old to $new"; fi
        fi
        ;;
    esac
  done <"$OUT/composer-moves"
  if [ "$LF_COMPOSER_ALL" = yes ] && [ -n "$moved" ]; then
    if [ "$count" -gt 10 ]; then moved+=" and $((count - 10)) more"; fi
    LF_NOTE="composer had to move other dependencies too (--with-all-dependencies): $moved"
  fi
}

# ---------------------------------------------------------------------------
# npm, Yarn and pnpm. A vulnerable package is usually one that only another package asks for, and
# none of the three moves such a package to an exact version by naming it: `npm install` adds it to
# the project, pnpm 11 and later refuses, `yarn up --recursive` takes no version. So the runner does
# it in steps. A package the manifest names on the target's major is moved with the tool's own
# command. Whatever still holds an older copy is pinned for one install by an override (npm and pnpm)
# or a resolution (Yarn) and then the manifest is put back and installed once more: where every
# dependent's range allows the version, the lockfile keeps it and the manifest does not change. Where
# one does not, the override stays in the manifest, and the result says which.
# ---------------------------------------------------------------------------

# The versions of one package among the `name@version` lines of $OUT/lock-set: `stale` are those on
# the target's major and below it, `others` are those of every other major, `major` are all of the
# target's major, `higher` those above the target on its breaking line (the major; below 1.0 the
# minor too; below 0.1 the patch, so there is none), which is a fix that went further than asked.
LF_AWK_NODE_VERSIONS='
function core(v) { sub(/[+].*$/, "", v); return v }
function cmp(a, b,   x, y, i, pa, pb, ra, rb) {
  a = core(a); b = core(b)
  pa = index(a, "-"); pb = index(b, "-")
  ra = pa ? substr(a, pa + 1) : ""; rb = pb ? substr(b, pb + 1) : ""
  if (pa) a = substr(a, 1, pa - 1)
  if (pb) b = substr(b, 1, pb - 1)
  split(a, x, "."); split(b, y, ".")
  for (i = 1; i <= 3; i++) if (x[i] + 0 != y[i] + 0) return (x[i] + 0 > y[i] + 0) ? 1 : -1
  if (ra == rb) return 0
  if (ra == "") return 1
  if (rb == "") return -1
  return (ra > rb) ? 1 : -1
}
FNR == NR { split($0, row, "\t"); at[row[2]] = row[1]; wanted[row[2]] = row[3]; next }
{
  n = split($0, parts, "@")
  if (n < 2) next
  v = parts[n]
  name = substr($0, 1, length($0) - length(v) - 1)
  if (!(name in wanted) || v !~ /^[0-9]+[.]/) next
  split(v, has, "."); split(wanted[name], wants, ".")
  if (has[1] + 0 != wants[1] + 0) { print at[name] "\tothers\t" v; next }
  print at[name] "\tmajor\t" v
  if (cmp(v, wanted[name]) < 0) print at[name] "\tstale\t" v
  else if (cmp(v, wanted[name]) > 0 && index(core(v), "-") == 0 &&
    (wants[1] + 0 > 0 || (wants[2] + 0 > 0 && has[2] + 0 == wants[2] + 0))) print at[name] "\thigher\t" v
}'

# Who uses which version of a wanted package, from each lockfile kind: `id<TAB>name<TAB>version<TAB>
# range<TAB>holder`. The id tells one dependent from another across two states of the lockfile (a
# package and its version, or a project file; a Yarn descriptor), the holder is how a sentence names
# it, and the range is what it asks for where the lockfile says. An old package-lock.json (version 1)
# gives no rows.
LF_JQ_NPM_EDGES='
  def up: if test("/node_modules/") then sub("/node_modules/(?:(?!/node_modules/).)*$"; "") else "" end;
  def place($p; $at; $d):
    (if $at == "" then "node_modules/" + $d else $at + "/node_modules/" + $d end) as $c
    | if $p[$c] != null then $c elif $at == "" then null else place($p; ($at | up); $d) end;
  ($names | split("\n") | map(select(length > 0)) | map({(.): true}) | add // {}) as $want
  | (.packages // {}) as $p
  | $p | to_entries[] | select((.value | type) == "object" and (.value.link | not))
  | .key as $k | .value as $v
  | (if $k == "" then "package.json"
     elif ($k | test("(^|/)node_modules/")) then "\($v.name // ($k | sub("^.*node_modules/"; "")))@\($v.version)"
     else "\($k)/package.json" end) as $who
  | [$v.dependencies, $v.devDependencies, $v.optionalDependencies, $v.peerDependencies]
  | .[] | select(type == "object") | to_entries[] | .key as $d | .value as $range
  | place($p; $k; $d) as $c | select($c != null)
  | $p[$c] as $e | (if $e.link == true then $p[$e.resolved // ""] // $e else $e end) as $t
  | ($t.name // $d) as $name | select($want[$name] == true and ($t.version | type) == "string")
  | [$who, $name, $t.version, ($range | tostring), $who] | select(all(.[]; test("[\t\n\r]") | not)) | join("\t")'

LF_AWK_PNPM_EDGES='
function clean(s) { gsub(q, "", s); gsub(a, "", s); sub(/^[ \t]+/, "", s); sub(/[ \t\r]+$/, "", s); return s }
function emit(id, name, v, range) {
  sub(/[(].*$/, "", v); sub(/_.*$/, "", v)
  if (!(name in want) || v !~ /^[0-9]/) return
  print id "\t" name "\t" v "\t" range "\t" id
}
BEGIN { q = sprintf("%c", 34); a = sprintf("%c", 39) }
FNR == NR { if ($0 != "") want[$0] = 1; next }
{ line = $0; if (length(line) > 2000) line = substr(line, 1, 2000) }
line ~ /^[^ ]/ { section = line; sub(/:.*$/, "", section); id = ""; dep = ""; inside = 0
  if (section ~ /^(dependencies|devDependencies|optionalDependencies)$/) { id = "package.json"; inside = 1 }
  next }
section ~ /^(dependencies|devDependencies|optionalDependencies)$/ {
  if (line ~ /^  [^ ]/) { dep = clean(substr(line, 3)); sub(/:$/, "", dep); range = "" }
  else if (line ~ /^    specifier:/) { range = clean(substr(line, 15)) }
  else if (line ~ /^    version:/) { emit(id, dep, clean(substr(line, 13)), range) }
  next }
section == "importers" {
  if (line ~ /^  [^ ]/) { id = clean(substr(line, 3)); sub(/:$/, "", id); id = (id == ".") ? "package.json" : id "/package.json"; inside = 0 }
  else if (line ~ /^    [^ ]/) { inside = line ~ /^    (dependencies|devDependencies|optionalDependencies):/ }
  else if (inside && line ~ /^      [^ ]/) { dep = clean(substr(line, 7)); sub(/:$/, "", dep); range = "" }
  else if (inside && line ~ /^        specifier:/) { range = clean(substr(line, 19)) }
  else if (inside && line ~ /^        version:/) { emit(id, dep, clean(substr(line, 17)), range) }
  next }
section == "packages" || section == "snapshots" {
  if (line ~ /^  [^ ]/) { id = clean(substr(line, 3)); sub(/:( [{][}])?$/, "", id); sub(/^\//, "", id); sub(/[(].*$/, "", id); inside = 0 }
  else if (line ~ /^    [^ ]/) { inside = line ~ /^    (dependencies|optionalDependencies):/ }
  else if (inside && line ~ /^      [^ ]/) {
    text = substr(line, 7); at = index(text, ": "); if (!at) next
    emit(id, clean(substr(text, 1, at - 1)), clean(substr(text, at + 2)), "")
  }
}'

# $1 the wanted names, $2 the manifest, $3 the output of LF_AWK_YARN_GRAPH (read twice).
LF_AWK_YARN_EDGES='
FILENAME == ARGV[1] { if ($0 != "") want[$0] = 1; next }
FILENAME == ARGV[2] { split($0, m, "\t"); direct[m[1] "@" m[2]] = 1; direct[m[1] "@npm:" m[2]] = 1; next }
FILENAME == ARGV[3] {
  if ($1 == "P") {
    spec = $3 "@" $4; holders[spec] = holders[spec] (holders[spec] == "" ? "" : " and ") $2
    spec = $3 "@npm:" $4; holders[spec] = holders[spec] (holders[spec] == "" ? "" : " and ") $2
  }
  next }
$1 == "D" {
  at = index(substr($2, 2), "@"); if (!at) next
  name = substr($2, 1, at); range = substr($2, at + 2); sub(/^npm:/, "", range)
  if (!(name in want)) next
  holder = ($2 in direct) ? "package.json" : (($2 in holders) ? holders[$2] : "a workspace package.json")
  print $2 "\t" name "\t" $3 "\t" range "\t" holder
}'

# Yarn lockfiles of both kinds: `D descriptor version` for every entry, `P parent dependency range`
# for every dependency an entry lists.
LF_AWK_YARN_GRAPH='
BEGIN { q = sprintf("%c", 34) }
/^#/ || /^$/ { next }
/^[^ ]/ {
  line = $0; gsub(q, "", line); sub(/:$/, "", line)
  count = split(line, list, ", "); deps = 0
  next
}
/^  version:? / {
  v = $0; sub(/^  version:? /, "", v); gsub(q, "", v)
  for (i = 1; i <= count; i++) print "D\t" list[i] "\t" v
  next
}
/^  (dependencies|optionalDependencies):/ { deps = 1; next }
/^  [^ ]/ { deps = 0; next }
deps && /^    / {
  line = $0; sub(/^    /, "", line); gsub(q, "", line)
  sp = index(line, " "); if (!sp) next
  dep = substr(line, 1, sp - 1); sub(/:$/, "", dep)
  range = substr(line, sp + 1)
  for (i = 1; i <= count; i++) {
    at = index(substr(list[i], 2), "@")
    if (at) print "P\t" substr(list[i], 1, at) "\t" dep "\t" range
  }
}'

# The packages an override stayed in the manifest for, as the JSON the result carries, and the
# sentence that goes before the tool's output.
LF_OVERRIDES='[]'
LF_NOTE=""
LF_FLAVOUR=""
LF_PNPM_MAJOR=0
# The catalog entries of pnpm-workspace.yaml that were raised, the word that says what kind of
# failure this is, whether the platform takes pnpm-workspace.yaml back, and that file's path when
# the run changed it for good.
LF_CATALOG='[]'
LF_REASON=""
LF_ACCEPTS_WORKSPACE=no
LF_WORKSPACE_KEPT=""

lockfile_command_node() {
  if ! jq -e 'type == "object"' "$OUT/manifest-before" >/dev/null 2>&1; then
    LF_WHY="package.json is not a JSON object, so nothing was run"
    return 1
  fi
  LF_FLAVOUR=$LF_TOOL
  if [ "$LF_TOOL" = yarn ]; then
    if grep -q '^__metadata:' "$OUT/lock-before"; then
      LF_FLAVOUR=berry
    elif ! grep -q '^# yarn lockfile v1' "$OUT/lock-before"; then
      LF_WHY="the yarn.lock is neither a Yarn 1 nor a Yarn Berry lockfile"
      return 1
    fi
  fi
  LF_STEPS=(node-moves)
}

# lockfile_node_exec ARGV...: one command of the npm family, in the lockfile's directory. Answers 1
# when it did not pass (LAST_STATUS says how, and the caller of the steps reports it).
lockfile_node_exec() {
  STEP_ARGV=("$@")
  if [ "$LF_DIR" != . ]; then STEP_ARGV=(env "--chdir=$LF_DIR" "$@"); fi
  run_step lockfile "" "" no no
  STEP_ARGV=()
  [ "$LAST_STATUS" = pass ]
}

# lockfile_node_read: $OUT/lock-now and $OUT/lock-set from the lockfile as it is now.
lockfile_node_read() {
  local rc
  lockfile_read "$LF_LOCK" "$OUT/lock-now"
  rc=$?
  case "$rc" in
    3) lockfile_failed "$LF_LOCK is no longer a plain file inside the repository" ;;
    4) lockfile_failed "$LF_LOCK is now larger than $LOCKFILE_MAX_FILE_BYTES bytes, so it was not used" ;;
  esac
  if [ "$rc" -eq 0 ]; then lockfile_set "$OUT/lock-now"; rc=$?; fi
  case "$rc" in
    0) lockfile_node_index "$OUT/lock-set" ;;
    124) lockfile_failed "$LOCKFILE_CLOCK_SENTENCE" ;;
    *) lockfile_failed "the lockfile the command left could not be read for the check" ;;
  esac
}

# lockfile_node_index SET: SET.versions, the older and the other-major versions of every update in the
# set, in one pass over it.
lockfile_node_index() {
  local i
  for i in "${!LF_NAMES[@]}"; do printf '%s\t%s\t%s\n' "$i" "${LF_NAMES[$i]}" "${LF_VERSIONS[$i]}"; done >"$OUT/wanted.tsv"
  awk "$LF_AWK_NODE_VERSIONS" "$OUT/wanted.tsv" "$1" | sort -u >"$1.versions"
}

# lockfile_node_versions WANT INDEX SET: the `stale` or `others` versions of update INDEX in the set.
lockfile_node_versions() {
  awk -F '\t' -v i="$2" -v want="$1" '$1 == i && $2 == want { print $3 }' "$3.versions"
}

# lockfile_node_edges LOCKFILE OUTFILE: the rows of LF_*_EDGES for the wanted packages. Where the
# lockfile cannot be read this way there are no rows, and the checks that use them refuse more.
lockfile_node_edges() {
  : >"$2"
  printf '%s\n' "${LF_NAMES[@]}" >"$OUT/names"
  case "$LF_FLAVOUR" in
    npm) jq -r --rawfile names "$OUT/names" "$LF_JQ_NPM_EDGES" "$1" >"$2" 2>/dev/null || : >"$2" ;;
    pnpm) awk "$LF_AWK_PNPM_EDGES" "$OUT/names" "$1" >"$2" ;;
    yarn | berry)
      jq -r '[.dependencies, .devDependencies, .optionalDependencies] | .[] | select(type == "object")
        | to_entries[] | select(.value | type == "string") | "\(.key)\t\(.value)"' "$OUT/manifest-before" >"$OUT/direct"
      awk "$LF_AWK_YARN_GRAPH" "$1" >"$OUT/yarn-graph-edges"
      # Read twice, under two names: the first pass learns who asks for what, the second prints.
      cp "$OUT/yarn-graph-edges" "$OUT/yarn-graph-again"
      awk -F '\t' "$LF_AWK_YARN_EDGES" "$OUT/names" "$OUT/direct" "$OUT/yarn-graph-edges" "$OUT/yarn-graph-again" >"$2"
      ;;
  esac
}

# lockfile_node_holders INDEX VERSIONS EDGES: who asks for the copies of update INDEX at VERSIONS
# (space separated), as a sentence's words, at most three.
lockfile_node_holders() {
  awk -F '\t' -v name="${LF_NAMES[$1]}" -v versions=" $2 " '
    $2 == name && index(versions, " " $3 " ") {
      text = substr($5, 1, 120) ($4 == "" ? "" : " asks for it with " substr($4, 1, 60))
      if ($4 == "") text = substr($5, 1, 120) " uses " $3
      if (seen[text]++) next
      if (++n <= 3) out = out (out == "" ? "" : ", ") text
    }
    END { if (n > 3) out = out " and " (n - 3) " more"; print out }' "$3"
}

# lockfile_node_stale: LF_STALE, the indexes of the updates the lockfile still holds an older copy of.
LF_STALE=()
lockfile_node_stale() {
  local i
  LF_STALE=()
  lockfile_node_read
  for i in "${!LF_NAMES[@]}"; do
    if [ -n "$(lockfile_node_versions stale "$i" "$OUT/lock-set")" ]; then LF_STALE+=("$i"); fi
  done
}

# lockfile_node_range NAME: the range the manifest asks for NAME with, or status 1 when no table of
# it names the package.
lockfile_node_range() {
  jq -er --arg n "$1" '
    [.dependencies, .devDependencies, .optionalDependencies, .peerDependencies]
    | map(select(type == "object" and has($n)) | .[$n] | strings) | .[0] // empty' "$OUT/manifest-before"
}

# lockfile_node_direct INDEX: the manifest names the package on the target's major (a range with no
# number in it, such as "*", takes any). One on another major is the project's own and is not moved.
lockfile_node_direct() {
  local range first target=${LF_VERSIONS[$1]}
  range=$(lockfile_node_range "${LF_NAMES[$1]}") || return 1
  # A catalog entry is not the manifest's to move: the tool would write it into pnpm-workspace.yaml
  # or replace `catalog:` by a version.
  case "$range" in catalog:* | npm:* | workspace:* | file:* | link:* | git* | http* | */*) return 1 ;; esac
  first=${range#"${range%%[0-9]*}"}
  first=${first%%[!0-9]*}
  [ -z "$first" ] || [ "$first" = "${target%%.*}" ]
}

# lockfile_node_move INDEX...: the tool's own command for packages the manifest names.
lockfile_node_move() {
  local i specs=() range prefix
  for i in "$@"; do
    if [ "$LF_FLAVOUR" = berry ]; then
      # Berry writes the range it is given, so the manifest's own operator is kept.
      range=$(lockfile_node_range "${LF_NAMES[$i]}")
      case "$range" in "~"*) prefix="~" ;; [0-9]*) prefix="" ;; *) prefix="^" ;; esac
      specs+=("${LF_NAMES[$i]}@$prefix${LF_VERSIONS[$i]}")
    else
      specs+=("${LF_NAMES[$i]}@${LF_VERSIONS[$i]}")
    fi
  done
  case "$LF_FLAVOUR" in
    npm) lockfile_node_exec npm install --package-lock-only --ignore-scripts --no-audit --no-fund -- "${specs[@]}" ;;
    pnpm) lockfile_node_exec pnpm update --lockfile-only --ignore-scripts --ignore-pnpmfile -- "${specs[@]}" ;;
    yarn) lockfile_node_exec yarn upgrade --ignore-scripts --ignore-engines --non-interactive --no-progress -- "${specs[@]}" ;;
    berry) lockfile_node_exec yarn up --mode=update-lockfile -- "${specs[@]}" ;;
  esac
}

# lockfile_node_pins INDEX...: $OUT/pins.json, the override entries `{key, value, name, major}` for
# these updates, from the lockfile as it is now. npm and pnpm key an override to the target's major,
# Berry to each descriptor that resolves to an older copy, Yarn 1 (which keys by path only) to the
# whole name when the lockfile has no other major of it, else to each package that asks for an old copy.
lockfile_node_pins() {
  local i name version major value stale others higher selector
  : >"$OUT/pins.tsv"
  if [ "$LF_FLAVOUR" = yarn ] || [ "$LF_FLAVOUR" = berry ]; then
    awk "$LF_AWK_YARN_GRAPH" "$OUT/lock-now" >"$OUT/yarn-graph"
  fi
  for i in "$@"; do
    name=${LF_NAMES[$i]} version=${LF_VERSIONS[$i]} major=${LF_VERSIONS[$i]%%.*} value=${LF_VERSIONS[$i]}
    stale=$(lockfile_node_versions stale "$i" "$OUT/lock-set" | tr '\n' ' ')
    others=$(lockfile_node_versions others "$i" "$OUT/lock-set")
    higher=$(lockfile_node_versions higher "$i" "$OUT/lock-set")
    case "$LF_FLAVOUR" in
      npm)
        # npm refuses an override of a dependency of the project unless it says "the same as mine".
        # The key is the major whatever else is there: npm 10 ignores a selector with a range, and a
        # lockfile npm 11 writes under one fails `npm ci` on npm 10. A copy the lockfile holds above
        # the version stays where it is under this key.
        if lockfile_node_direct "$i"; then value="\$$name"; fi
        printf '%s\t%s\t%s\t%s\t%s\n' "$name@^$major" "$value" "$name" "$major" "$version" >>"$OUT/pins.tsv"
        ;;
      pnpm)
        # pnpm would take a dependent that asks for more than the version back down to it under a
        # major's key, so where a copy above it is there the override covers older ranges only.
        selector="^$major"
        if [ -n "$higher" ]; then selector=">=$major.0.0 <$version"; fi
        printf '%s\t%s\t%s\t%s\n' "$name@$selector" "$value" "$name" "$major" >>"$OUT/pins.tsv"
        ;;
      berry)
        awk -F '\t' -v name="$name" -v stale=" $stale" -v value="$value" -v major="$major" '
          $1 == "D" && index($2, name "@npm:") == 1 && index(stale, " " $3 " ") { print $2 "\t" value "\t" name "\t" major }' \
          "$OUT/yarn-graph" >>"$OUT/pins.tsv"
        ;;
      yarn)
        if [ -z "$others$higher" ]; then
          printf '%s\t%s\t%s\t%s\n' "**/$name" "$value" "$name" "$major" >>"$OUT/pins.tsv"
        else
          awk -F '\t' -v name="$name" -v stale=" $stale" -v value="$value" -v major="$major" '
            $1 == "D" && index($2, name "@") == 1 && index(stale, " " $3 " ") { old[$2] = 1 }
            $1 == "P" && $3 == name && ((name "@" $4) in old) { print "**/" $2 "/" name "\t" value "\t" name "\t" major }' \
            "$OUT/yarn-graph" | sort -u >>"$OUT/pins.tsv"
        fi
        ;;
    esac
  done
  jq -Rn '[inputs | split("\t") | {key: .[0], value: .[1], name: .[2], major: .[3], version: .[4]}]' "$OUT/pins.tsv" >"$OUT/pins.json"
}

# lockfile_node_manifest BASE [exact]: the manifest becomes BASE with the entries of $OUT/pins.json in
# the table the tool reads, in BASE's own indentation. An entry the project already had for the same
# package on the same major is replaced, so that it cannot keep the old version. With `exact`, a
# dependency of the project that an entry refers to ("$name", npm) is itself set to the version.
lockfile_node_manifest() {
  local table style=(--indent 2) indent exact=${2:-no}
  case "$LF_FLAVOUR" in
    npm) table='["overrides"]' ;;
    pnpm) table='["pnpm","overrides"]' ;;
    *) table='["resolutions"]' ;;
  esac
  indent=$(sed -n '/^[ \t]\+"/{s/".*//;p;q}' "$1")
  case "$indent" in
    $'\t'*) style=(--tab) ;;
    "    ") style=(--indent 4) ;;
  esac
  jq "${style[@]}" --argjson path "$table" --slurpfile pins "$OUT/pins.json" --arg exact "$exact" '
    def same($major): type == "string" and (startswith("$") or ((capture("^[^0-9]*(?<m>[0-9]+)") | .m) // "") == $major);
    # The project entries for these packages go first, all of them, so that one pin never removes another.
    setpath($path;
      ((getpath($path) // {})
       | with_entries(. as $entry | select(all($pins[0][]; . as $pin
           | (($entry.key == $pin.name) or ($entry.key == "**/" + $pin.name) or ($entry.key | startswith($pin.name + "@")))
             and ($entry.value | same($pin.major)) | not)))))
    | reduce $pins[0][] as $pin (.;
      setpath($path; ((getpath($path) // {}) | .[$pin.key] = $pin.value))
      | if $exact == "exact" and ($pin.value | startswith("$")) then
          reduce ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies") as $t (.;
            if (.[$t] | type) == "object" and (.[$t] | has($pin.name)) then .[$t][$pin.name] = $pin.version else . end)
        else . end)' "$1" >"$OUT/manifest-pinned" &&
    lockfile_write "$LF_MANIFEST" "$OUT/manifest-pinned"
}

# lockfile_node_workspace_pin: pnpm 11 and later reads overrides from pnpm-workspace.yaml only. For
# one install the file (made where there is none) holds the workspace's own overrides and the pins;
# lockfile_node_workspace_restore puts it back as it was.
LF_WORKSPACE=""
LF_WORKSPACE_WAS=""
lockfile_node_workspace_pin() {
  local merged rc
  LF_WORKSPACE=pnpm-workspace.yaml
  if [ "$LF_DIR" != . ]; then LF_WORKSPACE=$LF_DIR/pnpm-workspace.yaml; fi
  lockfile_node_pnpm_output pnpm config get overrides --json || return 1
  jq -e 'type == "object"' "$OUT/pnpm-out" >/dev/null 2>&1 || printf '{}' >"$OUT/pnpm-out"
  merged=$(jq -c --slurpfile pins "$OUT/pins.json" '. + ([$pins[0][] | {(.key): .value}] | add)' "$OUT/pnpm-out")
  : >"$OUT/workspace-before"
  if sandbox_op test ! -e "$LF_WORKSPACE" -a ! -L "$LF_WORKSPACE"; then
    LF_WORKSPACE_WAS=absent
  else
    lockfile_read "$LF_WORKSPACE" "$OUT/workspace-before"
    rc=$?
    if [ "$rc" -ne 0 ]; then lockfile_failed "pnpm-workspace.yaml is not a plain file inside the repository, so nothing was changed"; fi
    LF_WORKSPACE_WAS=present
  fi
  {
    awk '/^overrides[ \t]*:/ { skip = 1; next } skip && (/^[ \t#]/ || /^\r?$/) { next } { skip = 0; print }' "$OUT/workspace-before"
    printf '\noverrides: %s\n' "$merged"
  } >"$OUT/workspace-pinned"
  lockfile_write "$LF_WORKSPACE" "$OUT/workspace-pinned" || lockfile_failed "pnpm-workspace.yaml could not be written, so nothing was changed"
}

lockfile_node_workspace_restore() {
  if [ "$LF_WORKSPACE_WAS" = absent ]; then
    sandbox_op rm -f -- "$LF_WORKSPACE"
  else
    lockfile_write "$LF_WORKSPACE" "$OUT/workspace-before"
  fi
}

# lockfile_node_add_direct BASE OUT: BASE with every package of $OUT/pins.json that no table of it
# installs as a development dependency at the exact version. pnpm keeps the version it installed by
# itself for a peer dependency whatever an override says, until the project names the package.
lockfile_node_add_direct() {
  local style=(--indent 2) indent
  indent=$(sed -n '/^[ \t]\+"/{s/".*//;p;q}' "$1")
  case "$indent" in
    $'\t'*) style=(--tab) ;;
    "    ") style=(--indent 4) ;;
  esac
  jq "${style[@]}" --slurpfile pins "$OUT/pins.json" '
    reduce $pins[0][] as $pin (.;
      if ((.dependencies // {}) | has($pin.name)) or ((.devDependencies // {}) | has($pin.name))
         or ((.optionalDependencies // {}) | has($pin.name))
      then . else .devDependencies[$pin.name] = $pin.value end)' "$1" >"$2"
}

# The catalog entries of pnpm-workspace.yaml for the wanted packages that are a plain version,
# `~` or `^` range lower than the version asked for on the same breaking line are raised to it, in
# place, with their operator. Anything written another way is left alone. $1 is pins.tsv; the
# entries raised go to the file named by LOG as `catalog<TAB>name<TAB>version<TAB>range`.
LF_AWK_CATALOG='
function line_of(v,   p) { split(v, p, "."); return (p[1] + 0 > 0) ? "M" (p[1] + 0) : "m" (p[2] + 0) "." ((p[2] + 0 > 0) ? "" : p[3] + 0) }
function lower(a, b,   x, y, i) {
  sub(/[+-].*$/, "", a); sub(/[+-].*$/, "", b); split(a, x, "."); split(b, y, ".")
  for (i = 1; i <= 3; i++) if (x[i] + 0 != y[i] + 0) return x[i] + 0 < y[i] + 0
  return 0
}
function bare(s) { sub(/^[ \t]+/, "", s); sub(/[ \t\r]+$/, "", s); gsub(q, "", s); gsub(a, "", s); return s }
BEGIN { q = sprintf("%c", 34); a = sprintf("%c", 39); FS = "\t" }
FNR == NR { want[$3] = $2; next }
/^[^ \t#\r]/ {
  section = ""
  if ($0 ~ /^catalog:[ \t\r]*(#.*)?$/) section = "catalog"
  if ($0 ~ /^catalogs:[ \t\r]*(#.*)?$/) section = "catalogs"
  names = -1; which = "default"; print; next
}
section == "" || /^[ \t\r]*(#.*)?$/ { print; next }
{
  match($0, /^[ \t]*/); depth = RLENGTH
  colon = index($0, ":")
  if (!colon) { print; next }
  key = bare(substr($0, 1, colon - 1))
  if (section == "catalogs" && (names < 0 || depth == names)) { names = depth; which = key; print; next }
  value = substr($0, colon + 1); sub(/[ \t]#.*$/, "", value); value = bare(value)
  if ((key in want) && value ~ /^[~^]?[0-9]+[.][0-9]+[.][0-9]+$/) {
    op = substr(value, 1, 1); if (op != "~" && op != "^") op = ""
    old = substr(value, length(op) + 1)
    if (line_of(old) == line_of(want[key]) && lower(old, want[key])) {
      at = index(substr($0, colon + 1), value) + colon
      $0 = substr($0, 1, at - 1) op want[key] substr($0, at + length(value))
      printf "%s\t%s\t%s\t%s\n", which, key, want[key], op want[key] >>LOG
    }
  }
  print
}'

# The permanent overrides of pnpm-workspace.yaml: the entries of pins.tsv written into its
# `overrides:` block (made when there is none), replacing the project own for the same package on
# the same major. Exit 3 when the block is written on one line. Read as: pins.tsv, the file, the file.
LF_AWK_WORKSPACE_OVERRIDES='
function bare(s) { sub(/^[ \t]+/, "", s); sub(/[ \t\r]+$/, "", s); gsub(q, "", s); gsub(a, "", s); return s }
function entries(indent,   i) { for (i = 1; i <= count; i++) print indent a key[i] a ": " a value[i] a }
BEGIN { q = sprintf("%c", 34); a = sprintf("%c", 39); FS = "\t" }
FILENAME == ARGV[1] { ++count; key[count] = $1; value[count] = $2; name[count] = $3; major[count] = $4; next }
FILENAME == ARGV[2] {
  if ($0 ~ /^[^ \t#\r]/) { inside = ($0 ~ /^overrides[ \t]*:/); if (inside && $0 !~ /^overrides[ \t]*:[ \t\r]*([{][ \t]*[}][ \t\r]*)?(#.*)?$/) exit 3 }
  else if (inside && pad == "" && $0 !~ /^[ \t\r]*(#.*)?$/) { match($0, /^[ \t]*/); pad = substr($0, 1, RLENGTH) }
  next
}
$0 ~ /^[^ \t#\r]/ {
  inside = ($0 ~ /^overrides[ \t]*:/)
  if (inside) { seen = 1; print "overrides:"; entries(pad == "" ? "  " : pad); next }
  print; next
}
inside {
  colon = index($0, ": ")
  if (colon) {
    k = bare(substr($0, 1, colon - 1)); v = bare(substr($0, colon + 2)); sub(/^[^0-9]*/, "", v); sub(/[.].*$/, "", v)
    for (i = 1; i <= count; i++) if ((k == name[i] || index(k, name[i] "@") == 1) && v == major[i]) next
  }
  print; next
}
{ print }
END { if (!seen && count) { print ""; print "overrides:"; entries("  ") } }'

# lockfile_node_pinned_round DIRECT: one install with $OUT/pins.json in force (and, with `yes`, the
# pinned packages named by the project), then one without. The workspace file and the manifest are
# as they were afterwards. Answers 1 when a command did not pass.
lockfile_node_pinned_round() {
  local direct=$1
  if [ "$LF_FLAVOUR" = pnpm ] && [ "$LF_PNPM_MAJOR" -ge 11 ]; then
    lockfile_node_workspace_pin || return 1
    if [ "$direct" = yes ]; then
      lockfile_node_add_direct "$OUT/manifest-moved" "$OUT/manifest-pinned" &&
        lockfile_write "$LF_MANIFEST" "$OUT/manifest-pinned" || lockfile_failed "the manifest could not be written, so nothing was run"
    fi
    lockfile_node_install || return 1
    lockfile_node_workspace_restore || lockfile_failed "pnpm-workspace.yaml could not be put back, so the result was not used"
  else
    lockfile_node_manifest "$OUT/manifest-moved" exact || lockfile_failed "the manifest could not be written, so nothing was run"
    if [ "$direct" = yes ]; then
      cp "$OUT/manifest-pinned" "$OUT/manifest-overridden"
      lockfile_node_add_direct "$OUT/manifest-overridden" "$OUT/manifest-pinned" &&
        lockfile_write "$LF_MANIFEST" "$OUT/manifest-pinned" || lockfile_failed "the manifest could not be written, so nothing was run"
    fi
    lockfile_node_install || return 1
  fi
  lockfile_write "$LF_MANIFEST" "$OUT/manifest-moved" || lockfile_failed "$LOCKFILE_RESTORE_SENTENCE"
  lockfile_node_install || return 1
}

# lockfile_node_catalog_held: a project takes one of the old packages from a catalog.
lockfile_node_catalog_held() {
  local i
  lockfile_node_edges "$OUT/lock-now" "$OUT/edges-now"
  for i in "${LF_STALE[@]}"; do
    awk -F '\t' -v name="${LF_NAMES[$i]}" '$2 == name && index($4, "catalog:") == 1 { found = 1 } END { exit !found }' "$OUT/edges-now" && return 0
  done
  return 1
}

# lockfile_node_workspace_keep: pnpm, for a platform that takes pnpm-workspace.yaml back. The
# catalog entries that hold the old version are raised; what pnpm 11 and later still holds old
# afterwards gets an override there that stays. Sets LF_WORKSPACE_KEPT, LF_CATALOG, LF_OVERRIDES.
lockfile_node_workspace_keep() {
  local rc i kept=()
  LF_WORKSPACE=pnpm-workspace.yaml
  if [ "$LF_DIR" != . ]; then LF_WORKSPACE=$LF_DIR/pnpm-workspace.yaml; fi
  : >"$OUT/workspace-original"
  : >"$OUT/catalog.tsv"
  if sandbox_op test -e "$LF_WORKSPACE" -o -L "$LF_WORKSPACE"; then
    lockfile_read "$LF_WORKSPACE" "$OUT/workspace-original" ||
      lockfile_failed "pnpm-workspace.yaml is not a plain file inside the repository, so nothing was changed"
  fi
  LF_WORKSPACE_KEPT=$LF_WORKSPACE

  lockfile_node_pins "${LF_STALE[@]}"
  awk -v LOG="$OUT/catalog.tsv" "$LF_AWK_CATALOG" "$OUT/pins.tsv" "$OUT/workspace-original" >"$OUT/workspace-kept"
  if [ -s "$OUT/catalog.tsv" ]; then
    lockfile_write "$LF_WORKSPACE" "$OUT/workspace-kept" || lockfile_failed "pnpm-workspace.yaml could not be written, so nothing was changed"
    lockfile_node_pinned_round yes || return 1
    lockfile_node_stale
  fi

  # pnpm 10 and earlier keeps what is left in package.json, as without this platform.
  if [ "${#LF_STALE[@]}" -gt 0 ] && [ "$LF_PNPM_MAJOR" -ge 11 ]; then
    kept=("${LF_STALE[@]}")
    lockfile_node_pins "${kept[@]}"
    # Read twice, under two names: the first pass learns the indentation, the second prints.
    cp "$OUT/workspace-kept" "$OUT/workspace-catalog"
    cp "$OUT/workspace-kept" "$OUT/workspace-again"
    awk "$LF_AWK_WORKSPACE_OVERRIDES" "$OUT/pins.tsv" "$OUT/workspace-catalog" "$OUT/workspace-again" >"$OUT/workspace-kept"
    rc=$?
    [ "$rc" -eq 0 ] || lockfile_failed "pnpm-workspace.yaml writes its overrides on one line, which this runner does not edit. Write them as a block, or add the override there yourself"
    lockfile_write "$LF_WORKSPACE" "$OUT/workspace-kept" || lockfile_failed "pnpm-workspace.yaml could not be written, so nothing was changed"
    lockfile_node_add_direct "$OUT/manifest-moved" "$OUT/manifest-pinned" &&
      lockfile_write "$LF_MANIFEST" "$OUT/manifest-pinned" || lockfile_failed "the manifest could not be written, so nothing was run"
    lockfile_node_install || return 1
    lockfile_write "$LF_MANIFEST" "$OUT/manifest-moved" || lockfile_failed "$LOCKFILE_RESTORE_SENTENCE"
    lockfile_node_install || return 1
    for i in "${kept[@]}"; do printf '%s\t%s\n' "${LF_NAMES[$i]}" "${LF_VERSIONS[$i]}"; done >"$OUT/overrides.tsv"
    LF_OVERRIDES=$(jq -Rnc '[inputs | split("\t") | {name: .[0], version: .[1]}]' "$OUT/overrides.tsv")
  fi
  # Whatever the tool did to the file on the way, what goes back is what was meant.
  lockfile_write "$LF_WORKSPACE" "$OUT/workspace-kept" || lockfile_failed "pnpm-workspace.yaml could not be written, so nothing was changed"
  LF_CATALOG=$(jq -Rnc '[inputs | split("\t") | {catalog: .[0], name: .[1], version: .[2], range: .[3]}] | unique' "$OUT/catalog.tsv")
  LF_NOTE=$(jq -rn --argjson catalog "$LF_CATALOG" --argjson overrides "$LF_OVERRIDES" '
    [($catalog[] | "pnpm-workspace.yaml now sets the catalog entry of \(.name) to \(.range)"),
     ($overrides[] | "pnpm-workspace.yaml now overrides \(.name) to \(.version), because a dependency asks for a range that does not allow it")]
    | if length == 0 then "" else join("; ") + "; check that it still works." end')
}

# lockfile_node_exact INDEX...: Berry resolves a descriptor it is given back to the newest version of
# its range, so a descriptor of these packages that ended above the version asked for is set to it
# (`yarn set resolution`, which writes the lockfile only). It installs, so it does so into
# node_modules, which is not a change of the repository.
lockfile_node_exact() {
  local i descriptor listed version
  [ "$LF_FLAVOUR" = berry ] || return 0
  for i in "$@"; do
    lockfile_node_read
    awk "$LF_AWK_YARN_GRAPH" "$OUT/lock-now" >"$OUT/yarn-graph"
    version=${LF_VERSIONS[$i]}
    awk -F '\t' -v name="${LF_NAMES[$i]}" -v want="$version" -v major="${version%%.*}" '
      function floor_above(range,   r, f, w, i) {
        if (!match(range, /[0-9]+([.][0-9]+)?([.][0-9]+)?/)) return 0
        split(substr(range, RSTART, RLENGTH), f, "."); split(want, w, ".")
        for (i = 1; i <= 3; i++) if (f[i] + 0 != w[i] + 0) return f[i] + 0 > w[i] + 0
        return 0
      }
      $1 == "D" && index($2, name "@npm:") == 1 && $3 != want { split($3, v, "."); if (v[1] == major && !floor_above(substr($2, length(name) + 6))) print $2 }' \
      "$OUT/yarn-graph" >"$OUT/berry-newer"
    lockfile_node_versions stale "$i" "$OUT/lock-set" >"$OUT/berry-stale"
    while IFS= read -r descriptor; do
      listed=$(awk -F '\t' -v d="$descriptor" '$1 == "D" && $2 == d { print $3; exit }' "$OUT/yarn-graph")
      if grep -qxF -- "$listed" "$OUT/berry-stale"; then continue; fi
      lockfile_node_exec env YARN_NODE_LINKER=node-modules yarn set resolution "$descriptor" "npm:$version" || return 1
    done <"$OUT/berry-newer"
  done
}

# lockfile_node_install: the tool's install of the manifest as it now is, the lockfile only where the
# tool can.
lockfile_node_install() {
  case "$LF_FLAVOUR" in
    npm) lockfile_node_exec npm install --package-lock-only --ignore-scripts --no-audit --no-fund ;;
    yarn) lockfile_node_exec yarn install --ignore-scripts --ignore-engines --non-interactive --no-progress ;;
    berry) lockfile_node_exec yarn install --mode=update-lockfile ;;
    pnpm) lockfile_node_exec pnpm install --lockfile-only --ignore-scripts --ignore-pnpmfile --no-frozen-lockfile ;;
  esac
}

# lockfile_node_pnpm_output ARGV...: what a pnpm command printed on standard output, in $OUT/pnpm-out.
lockfile_node_pnpm_output() {
  local rc
  STEP_ERR_LOG="$OUT/pnpm-err"
  lockfile_node_exec "$@"
  rc=$?
  STEP_ERR_LOG=""
  cp "$OUT/step-$N.log" "$OUT/pnpm-out"
  if [ "$rc" -ne 0 ]; then LAST_EXCERPT=$(cat "$OUT/pnpm-err" "$OUT/pnpm-out" | tail -c "$LOCKFILE_EXCERPT_CHARS"); fi
  return "$rc"
}

# lockfile_node_moves: the whole sequence. Stops at the first command that does not pass.
lockfile_node_moves() {
  local i direct=() moving kept holders
  LF_OVERRIDES='[]' LF_NOTE="" LF_RESOLVED='[]'
  lockfile_node_stale
  cp "$OUT/lock-set.versions" "$OUT/set-before.versions"
  cp "$OUT/lock-now" "$OUT/lock-first"
  if [ "${#LF_STALE[@]}" -gt 0 ]; then lockfile_node_private_preflight; fi
  if [ "${#LF_STALE[@]}" -eq 0 ]; then
    for i in "${!LF_NAMES[@]}"; do
      if ! lockfile_names "${LF_NAMES[$i]}" "${LF_VERSIONS[$i]}" &&
        [ -z "$(lockfile_node_versions higher "$i" "$OUT/lock-set")" ] &&
        [ -n "$(lockfile_node_versions others "$i" "$OUT/lock-set")" ]; then
        lockfile_failed "the lockfile holds no version of ${LF_NAMES[$i]} below ${LF_VERSIONS[$i]} on major ${LF_VERSIONS[$i]%%.*}, so nothing was changed (a package is never moved to another major)"
      fi
    done
    return 0
  fi

  for i in "${LF_STALE[@]}"; do
    if lockfile_node_direct "$i"; then direct+=("$i"); fi
  done
  if [ "${#direct[@]}" -gt 0 ]; then
    lockfile_node_move "${direct[@]}" || return 0
    lockfile_node_exact "${direct[@]}" || return 0
    lockfile_node_stale
  fi
  if [ "${#LF_STALE[@]}" -eq 0 ]; then return 0; fi

  # The manifest as the tool's own command left it: what is put back after the pinned install.
  if ! lockfile_read "$LF_MANIFEST" "$OUT/manifest-moved"; then lockfile_failed "$LF_MANIFEST could not be read after the command"; fi
  if [ "$LF_FLAVOUR" = pnpm ]; then
    lockfile_node_pnpm_output pnpm --version || return 0
    LF_PNPM_MAJOR=$(grep -E '^[0-9]+[.][0-9]+[.][0-9]+' "$OUT/pnpm-out" | tail -n 1)
    LF_PNPM_MAJOR=${LF_PNPM_MAJOR%%.*}
    case "$LF_PNPM_MAJOR" in '' | *[!0-9]*) lockfile_failed "the version of pnpm could not be read, so nothing was changed" ;; esac
  fi

  moving=("${LF_STALE[@]}")
  lockfile_node_pins "${moving[@]}"
  lockfile_node_pinned_round no || return 0
  lockfile_node_exact "${moving[@]}" || return 0
  lockfile_node_stale
  if [ "${#LF_STALE[@]}" -eq 0 ]; then return 0; fi

  # A peer dependency pnpm installed by itself keeps its version under an override: naming the
  # package in the project for one install moves it, and pnpm keeps it there afterwards.
  if [ "$LF_FLAVOUR" = pnpm ]; then
    lockfile_node_pins "${LF_STALE[@]}"
    lockfile_node_pinned_round yes || return 0
    lockfile_node_stale
    if [ "${#LF_STALE[@]}" -eq 0 ]; then return 0; fi
  fi

  # A catalog entry that excludes the version, or with pnpm 11 and later any range that does, is
  # changed in pnpm-workspace.yaml, for a platform that takes that file.
  if [ "$LF_FLAVOUR" = pnpm ] && [ "$LF_ACCEPTS_WORKSPACE" = yes ] &&
    { [ "$LF_PNPM_MAJOR" -ge 11 ] || lockfile_node_catalog_held; }; then
    lockfile_node_workspace_keep || return 0
    if [ "$LF_PNPM_MAJOR" -ge 11 ]; then return 0; fi
    lockfile_node_stale
    if [ "${#LF_STALE[@]}" -eq 0 ]; then return 0; fi
  fi

  # Some dependent's range does not allow the version: only an override that stays can move it.
  if [ "$LF_FLAVOUR" = pnpm ] && [ "$LF_PNPM_MAJOR" -ge 11 ]; then
    i=${LF_STALE[0]}
    lockfile_node_edges "$OUT/lock-now" "$OUT/edges-now"
    holders=$(lockfile_node_holders "$i" "$(lockfile_node_versions stale "$i" "$OUT/lock-set" | tr '\n' ' ')" "$OUT/edges-now")
    LF_REASON=workspace_file
    lockfile_failed "a dependency of this project asks for a range of ${LF_NAMES[$i]} that does not allow ${LF_VERSIONS[$i]}${holders:+ ($holders)}, and pnpm $LF_PNPM_MAJOR keeps overrides in pnpm-workspace.yaml, which this runner may not change. Add an override there, or update the package that depends on ${LF_NAMES[$i]}"
  fi
  kept=("${LF_STALE[@]}")
  lockfile_node_pins "${kept[@]}"
  lockfile_node_manifest "$OUT/manifest-moved" exact || lockfile_failed "the manifest could not be written, so nothing was run"
  if [ "$LF_FLAVOUR" = pnpm ]; then
    cp "$OUT/manifest-pinned" "$OUT/manifest-overridden"
    lockfile_node_add_direct "$OUT/manifest-overridden" "$OUT/manifest-pinned" &&
      lockfile_write "$LF_MANIFEST" "$OUT/manifest-pinned" || lockfile_failed "the manifest could not be written, so nothing was run"
  fi
  lockfile_node_install || return 0
  # The project's own range goes back to what the tool wrote; the lockfile keeps the version.
  lockfile_node_manifest "$OUT/manifest-moved" || lockfile_failed "the manifest could not be written, so nothing was run"
  lockfile_node_install || return 0
  for i in "${kept[@]}"; do printf '%s\t%s\n' "${LF_NAMES[$i]}" "${LF_VERSIONS[$i]}"; done >"$OUT/overrides.tsv"
  LF_OVERRIDES=$(jq -Rnc '[inputs | split("\t") | {name: .[0], version: .[1]}]' "$OUT/overrides.tsv")
  LF_NOTE+="${LF_NOTE:+ }package.json now overrides $(jq -r '[.[] | "\(.name) to \(.version)"] | join(", ")' <<<"$LF_OVERRIDES"), because a dependency asks for a range that does not allow it; check that it still works."
}

# lockfile_node_edges_ready: who used what before and after. Reading it costs a pass over each whole
# lockfile, so it is done once, and only for a check that needs it.
LF_EDGES_READY=""
lockfile_node_edges_ready() {
  [ -z "$LF_EDGES_READY" ] || return 0
  LF_EDGES_READY=yes
  lockfile_node_edges "$OUT/lock-first" "$OUT/edges-before"
  lockfile_node_edges "$OUT/lock-after" "$OUT/edges-after"
}

# lockfile_node_moved_dependent INDEX GONE: whether a dependent that used the copy at GONE is still
# there and now uses another major, in MOVED_WHO and MOVED_TO. A copy that left with the package that
# used it (one of the updates replaced that package) moved nothing. Answers 0 when one moved, or when
# the lockfile does not say who used the copy.
MOVED_WHO="" MOVED_TO=""
lockfile_node_moved_dependent() {
  local found
  MOVED_WHO="" MOVED_TO=""
  lockfile_node_edges_ready
  found=$(awk -F '\t' -v name="${LF_NAMES[$1]}" -v gone="$2" '
    function major(v,   p) { split(v, p, "."); return p[1] + 0 }
    FNR == NR { if ($2 == name && $3 == gone) { used[$1] = $5 } next }
    $2 == name && ($1 in used) { after[$1] = after[$1] " " major($3); to[$1] = $3 }
    END {
      for (id in used) {
        known = 1
        if ((id in after) && index(after[id] " ", " " major(gone) " ") == 0) { print substr(used[id], 1, 120) "\t" to[id]; exit }
      }
      if (!known) print "?"
    }' "$OUT/edges-before" "$OUT/edges-after")
  [ -n "$found" ] || return 1
  if [ "$found" != "?" ]; then IFS=$'\t' read -r MOVED_WHO MOVED_TO <<<"$found"; fi
  return 0
}

# lockfile_node_check: no older copy of a requested package is left on its major, the version asked
# for or a higher one on its breaking line is listed (or a replaced dependent took the package off that
# major), and no dependent of another major now uses a different one. LF_RESOLVED names the packages
# that did not end exactly at the version asked for, and LF_NOTE says so.
LF_RESOLVED='[]'
lockfile_node_check() {
  local i left gone now holders listed sentence
  lockfile_node_index "$OUT/lock-set"
  LF_EDGES_READY=""
  : >"$OUT/resolved.tsv"
  for i in "${!LF_NAMES[@]}"; do
    if [ "$SECONDS" -ge "$DEADLINE" ]; then lockfile_failed "$LOCKFILE_CLOCK_SENTENCE"; fi
    left=$(lockfile_node_versions stale "$i" "$OUT/lock-set" | tr '\n' ' ')
    if [ -n "$left" ]; then
      lockfile_node_edges_ready
      holders=$(lockfile_node_holders "$i" "$left" "$OUT/edges-after")
      LF_REASON=held_by_dependents
      if [ "$LF_FLAVOUR" = pnpm ] && [[ "$holders" == *"with catalog:"* ]]; then LF_REASON=workspace_file; fi
      lockfile_failed "${LF_NAMES[$i]} is still at ${left%% *} after the command, below ${LF_VERSIONS[$i]}${holders:+ ($holders)}: something in the project holds it there, such as an override, a resolution or pnpm-workspace.yaml"
    fi
    if ! lockfile_names "${LF_NAMES[$i]}" "${LF_VERSIONS[$i]}"; then
      now=$(lockfile_node_versions higher "$i" "$OUT/lock-set" | sort -V | tail -n 1)
      if [ -n "$now" ]; then
        printf '%s\t%s\t%s\n' "${LF_NAMES[$i]}" "${LF_VERSIONS[$i]}" "$now" >>"$OUT/resolved.tsv"
      elif [ -n "$(lockfile_node_versions stale "$i" "$OUT/set-before")" ] && [ -z "$(lockfile_node_versions major "$i" "$OUT/lock-set")" ]; then
        printf '%s\t%s\t\n' "${LF_NAMES[$i]}" "${LF_VERSIONS[$i]}" >>"$OUT/resolved.tsv"
      else
        listed=$(awk -v name="${LF_NAMES[$i]}" 'index($0, name "@") == 1 { v = substr($0, length(name) + 2); if (v ~ /^[0-9]/) print v }' "$OUT/lock-set" | sort -V | head -n 8 | tr '\n' ' ')
        listed=${listed% }
        sentence="the lockfile does not list ${LF_NAMES[$i]} at ${LF_VERSIONS[$i]} or a higher version on the same line after the command"
        if [ -n "$listed" ]; then sentence+=": it lists ${listed// /, }, which is another line, and a package is never moved to another one"; else sentence+=": it does not list the package at all"; fi
        LF_REASON=held_by_dependents
        lockfile_failed "$sentence"
      fi
    fi
    while IFS= read -r gone; do
      [ -n "$gone" ] || continue
      lockfile_node_moved_dependent "$i" "$gone" || continue
      LF_REASON=held_by_dependents
      lockfile_failed "moving ${LF_NAMES[$i]} to ${LF_VERSIONS[$i]} would also have moved its copy at $gone, another major${MOVED_WHO:+ ($MOVED_WHO would use $MOVED_TO instead)}, so the result was not used"
    done < <(comm -23 <(lockfile_node_versions others "$i" "$OUT/set-before") <(lockfile_node_versions others "$i" "$OUT/lock-set"))
  done
  LF_RESOLVED=$(jq -Rnc '[inputs | split("\t") | {name: .[0], asked: .[1], version: .[2]}]' "$OUT/resolved.tsv")
  sentence=$(jq -r '[.[] | if .version == "" then "\(.name) is no longer in the lockfile on the line of \(.asked), because nothing asks for it any more" else "\(.name) is at \(.version), above the \(.asked) asked for and on the same line" end] | join("; ")' <<<"$LF_RESOLVED")
  if [ -n "$sentence" ]; then LF_NOTE+="${LF_NOTE:+ }$sentence."; fi
}

lockfile_command_python() {
  local i pins=() specs=() default=() develop=() sections rc python
  local uv=$LF_TOOL_ROOT/opt/lock-tools/bin/uv poetry=$LF_TOOL_ROOT/opt/lock-tools/bin/poetry
  local pipenv=$LF_TOOL_ROOT/opt/lock-tools/bin/pipenv image_python=$LF_TOOL_ROOT/usr/local/bin/python3
  local run=(env)
  if [ "$LF_DIR" != . ]; then run=(env "--chdir=$LF_DIR"); fi
  # What makes a Python is run from outside the repository, so that none of its configuration is read.
  local outside=(env "--chdir=$SANDBOX_HOME")
  if [ "$LF_TOOL" = poetry ] && ! grep -q '^# This file is automatically @generated by Poetry 2[.]' "$OUT/lock-before"; then
    LF_WHY="this poetry.lock was not written by Poetry 2, so it was left as it is"
    return 1
  fi
  lockfile_preflight || return 1
  if [ "$LF_PYTHON" = image ]; then python=$image_python; else python=$LF_PYTHON; fi
  for i in "${!LF_NAMES[@]}"; do specs+=("${LF_NAMES[$i]}==${LF_VERSIONS[$i]}"); done
  if [ "$LF_TOOL" = uv ]; then
    for i in "${!specs[@]}"; do pins+=(--upgrade-package "${specs[$i]}"); done
    if [ "$LF_PYTHON" != image ]; then lockfile_step "${outside[@]}" "$uv" python install "$LF_PYTHON"; fi
    # Named, so that neither a .python-version (which may name a program) nor anything else picks it.
    MODE_ENV+=("UV_PYTHON=$python")
    use_step_env setup
    lockfile_step "${run[@]}" UV_PYTHON_DOWNLOADS=never "$uv" lock --no-build "${pins[@]}"
    return 0
  fi
  if [ "$LF_TOOL" = pipenv ]; then
    lockfile_set "$OUT/lock-before"
    rc=$?
    if [ "$rc" -ne 0 ]; then
      LF_WHY="Pipfile.lock could not be read, so nothing was run"
      return 1
    fi
    LF_SECTIONS=()
    for i in "${!LF_NAMES[@]}"; do
      sections=""
      if grep -q "^default:${LF_CHECK_NAMES[$i]}@" "$OUT/lock-set"; then
        sections=default
        default+=("${specs[$i]}")
      fi
      if grep -q "^develop:${LF_CHECK_NAMES[$i]}@" "$OUT/lock-set"; then
        sections+=" develop"
        develop+=("${specs[$i]}")
      fi
      if [ -z "$sections" ]; then
        LF_WHY="a package is in neither the default nor the develop section of Pipfile.lock, so nothing was run"
        return 1
      fi
      LF_SECTIONS+=("$sections")
    done
  fi
  # No --seed: it would fetch whatever pip is newest at run time, and neither tool needs one there.
  lockfile_step "${outside[@]}" "$uv" venv --python "$python" "$SANDBOX_HOME/lockenv"
  if [ "$LF_TOOL" = poetry ]; then
    lockfile_step "${run[@]}" "$poetry" add --lock --no-interaction --no-plugins -- "${specs[@]}"
    LF_STEPS+=(restore-manifest)
    lockfile_step "${run[@]}" "$poetry" lock --no-interaction --no-plugins
    return 0
  fi
  if [ "${#default[@]}" -gt 0 ]; then lockfile_step "${run[@]}" "$pipenv" upgrade "${default[@]}"; fi
  if [ "${#develop[@]}" -gt 0 ]; then lockfile_step "${run[@]}" "$pipenv" upgrade --dev "${develop[@]}"; fi
  LF_STEPS+=(restore-manifest)
}

# `cargo update` moves one locked copy at a time, and a bare name is ambiguous when a crate is locked
# twice. It is started outside the repository: cargo reads the configuration of the directory it is
# started in, and a repository's can name a credential program (or a rustc) that it then runs.
lockfile_command_cargo() {
  local i rc spec target prefix="" cargo=$LF_TOOL_ROOT/opt/rust/bin/cargo
  if [ "$LF_DIR" != . ]; then prefix=$LF_DIR/; fi
  lockfile_set "$OUT/lock-before"
  rc=$?
  if [ "$rc" -eq 0 ]; then
    {
      for i in "${!LF_NAMES[@]}"; do printf 'W\t%s\t%s\n' "${LF_NAMES[$i]}" "${LF_VERSIONS[$i]}"; done
      cat "$OUT/lock-set"
    } >"$OUT/cargo-in"
    OP_STDIN="$OUT/cargo-in" OP_STDOUT="$OUT/cargo-old" sandbox_op awk -F '\t' "$LF_AWK_CARGO_OLD"
    rc=$?
    OP_STDIN=/dev/null
    OP_STDOUT=/dev/null
  fi
  if [ "$rc" -ne 0 ]; then
    LF_WHY="Cargo.lock could not be read, so nothing was run"
    return 1
  fi
  while IFS=$'\t' read -r spec target; do
    lockfile_step env "--chdir=$SANDBOX_HOME" "$cargo" update --manifest-path "$REPO/${prefix}Cargo.toml" "$spec" --precise "$target"
  done <"$OUT/cargo-old"
}

# What a lockfile lists, as one `name@version` per line in $OUT/lock-set, built in ONE pass over
# the file by a program of the unprivileged user (so the run's clock cuts it off and the tool's
# lockfile is never parsed by root). Every requested package is then one fixed-string whole-line
# lookup, however many were asked for. A line of a header is read to its first 20,000 characters
# and a key line to its first 600: longer than any real one, and a name past the cut is "not
# listed" (a failure), never a wrong success.
LF_AWK_YARN='
/^#/ || /^$/ { n = 0; next }
/^[^ ]/ {
  n = 0
  delete names
  line = $0
  if (length(line) > 20000) line = substr(line, 1, 20000)
  q = sprintf("%c", 34)
  gsub(q, "", line)
  sub(/:$/, "", line)
  count = split(line, parts, ", ")
  for (i = 1; i <= count; i++) {
    d = parts[i]
    at = index(substr(d, 2), "@")
    if (at > 0) { names[substr(d, 1, at)] = 1; n++ }
  }
  next
}
/^  version:? / {
  if (n == 0) next
  v = $0
  sub(/^  version:? /, "", v)
  q = sprintf("%c", 34)
  gsub(q, "", v)
  v = substr(v, 1, 100)
  for (name in names) print name "@" v
  n = 0
}'
LF_AWK_PNPM='
{
  line = $0
  if (length(line) > 600) line = substr(line, 1, 600)
  sub(/^[ \t]+/, "", line)
  q = sprintf("%c", 34); a = sprintf("%c", 39)
  gsub(q, "", line)
  gsub(a, "", line)
  sub(/^\//, "", line)
  c = index(line, ":")
  key = (c > 0) ? substr(line, 1, c - 1) : line
  if (key == "") next
  # name@version, the form of lockfile versions 6 and 9 (a scoped name has its own slash first)
  if (substr(key, 1, 1) == "@") {
    s = index(key, "/")
    at = 0
    if (s > 0) { r = index(substr(key, s + 1), "@"); if (r > 0) at = s + r }
  } else {
    at = index(key, "@")
  }
  if (at > 1) emit(substr(key, 1, at - 1), substr(key, at + 1))
  # name/version, the form of lockfile version 5
  s = index(key, "/")
  if (s > 1) {
    if (substr(key, 1, 1) == "@") {
      r = index(substr(key, s + 1), "/")
      if (r > 0) emit(substr(key, 1, s + r - 1), substr(key, s + r + 1))
    } else {
      emit(substr(key, 1, s - 1), substr(key, s + 1))
    }
  }
}
function emit(name, ver,   p) {
  p = index(ver, "("); if (p > 0) ver = substr(ver, 1, p - 1)
  p = index(ver, "_"); if (p > 0) ver = substr(ver, 1, p - 1)
  if (ver != "") print name "@" ver
}'
LF_AWK_GO_SUM='
NF >= 2 {
  v = $2
  sub(/\/go\.mod$/, "", v)
  sub(/^v/, "", v)
  print $1 "@" v
}'
LF_AWK_MIX='
length($0) <= 2000 {
  q = sprintf("%c", 34)
  n = split($0, f, q)
  if (n >= 5 && f[3] == ": {:hex, :" f[2] ", " && substr(f[5], 1, 1) == ",") print f[2] "@" f[4]
}'
LF_JQ_PACKAGE_LOCK='
  def v1: (.dependencies // {}) | to_entries[] | ({n: .key, v: .value.version}, (.value | v1));
  ( [ (.packages // {}) | to_entries[] | select(.key != "")
      | {n: (.value.name // (.key | sub("^.*node_modules/"; ""))), v: .value.version} ]
    + [ v1 ] )
  | .[] | select((.n | type) == "string" and (.v | type) == "string" and ((.n + .v) | test("[\n\r]") | not))
  | "\(.n)@\(.v)"'
LF_JQ_COMPOSER='
  [(.packages // [])[], (.["packages-dev"] // [])[]]
  | .[] | select((.name | type) == "string" and (.version | type) == "string" and ((.name + .version) | test("[\n\r]") | not))
  | "\(.name)@\(.version | ltrimstr("v"))"'
# The `[[package]]` tables of uv.lock, poetry.lock and Cargo.lock: the first `name` and `version` of
# each, before any table of its own. With pypi=1 both are spelled one way.
LF_AWK_TOML_PACKAGES='
function value(line) {
  if (length(line) > 600) line = substr(line, 1, 600)
  sub(/^[a-z]+ = "/, "", line)
  sub(/".*$/, "", line)
  return line
}
function release(v,   p, post) {
  p = index(v, ".post")
  if (p > 0) { post = substr(v, p); v = substr(v, 1, p - 1) }
  while (v ~ /[.]0$/) sub(/[.]0$/, "", v)
  return v post
}
{ sub(/\r$/, "") }
/^\[\[package\]\]/ { name = ""; version = ""; inside = 1; next }
/^\[/ { inside = 0; next }
inside && /^name = "/ && name == "" { name = value($0) }
inside && /^version = "/ && version == "" { version = value($0) }
inside && name != "" && version != "" {
  if (pypi) { name = tolower(name); gsub(/[-_.]+/, "-", name); version = release(version) }
  print name "@" version
  inside = 0
}'
LF_JQ_PIPFILE='
  def name: ascii_downcase | gsub("[-_.]+"; "-");
  def release: split(".post") as $p | ($p[0] | sub("(\\.0)+$"; "")) + (if ($p | length) > 1 then ".post" + $p[1] else "" end);
  ("default", "develop") as $section
  | (.[$section] // {}) | to_entries[]
  | select((.value.version | type) == "string" and (.value.version | startswith("==")) and ((.key + .value.version) | test("[\n\r]") | not))
  | "\(.key | name)@\(.value.version | ltrimstr("==") | release)" as $entry
  | $entry, "\($section):\($entry)"'
# The `name (version)` lines of the GEM sections of Gemfile.lock, without a platform suffix.
LF_AWK_GEMS='
{ sub(/\r$/, "") }
/^[^ ]/ { gem = ($0 == "GEM"); next }
gem && length($0) <= 600 && /^    [^ (]+ [(][^)]*[)]$/ {
  name = $1; v = $2
  gsub(/[()]/, "", v)
  sub(/-.*$/, "", v)
  print name "@" v
}'
# Gemfile.lock as the command left it, with the "RUBY VERSION" and "BUNDLED WITH" sections of the
# lock as it was (Bundler writes its own). Reads the old lock, a marker line, the new one.
LF_AWK_GEM_SECTIONS='
{ plain = $0; sub(/\r$/, "", plain) }
plain == "\001LF-NEW" { part = 2; keep = 0; next }
plain == "RUBY VERSION" || plain == "BUNDLED WITH" {
  if (part == 2) { skip = 1; held = "" } else { keep = 1; old = old "\n" $0 "\n" }
  next
}
part != 2 { if (keep) { if (plain == "") keep = 0; else old = old $0 "\n" } next }
skip { if (plain == "") skip = 0; next }
plain == "" { held = held $0 "\n"; next }
{ printf "%s%s\n", held, $0; held = "" }
END { printf "%s", old }'

# lockfile_set FILE: $OUT/lock-set from the file that names the versions (the lockfile, or go.sum
# for Go). Answers 0, 124 (the run's clock ran out) or another status (it could not be read).
lockfile_set() {
  local rc file=$1
  : >"$OUT/lock-set"
  case "$LF_LOCK_BASE" in
    package-lock.json) set -- jq -r "$LF_JQ_PACKAGE_LOCK" ;;
    composer.lock) set -- jq -r "$LF_JQ_COMPOSER" ;;
    yarn.lock) set -- awk "$LF_AWK_YARN" ;;
    pnpm-lock.yaml) set -- awk "$LF_AWK_PNPM" ;;
    go.mod) set -- awk "$LF_AWK_GO_SUM" ;;
    mix.lock) set -- awk "$LF_AWK_MIX" ;;
    uv.lock | poetry.lock) set -- awk -v pypi=1 "$LF_AWK_TOML_PACKAGES" ;;
    Cargo.lock) set -- awk -v pypi=0 "$LF_AWK_TOML_PACKAGES" ;;
    Pipfile.lock) set -- jq -r "$LF_JQ_PIPFILE" ;;
    Gemfile.lock) set -- awk "$LF_AWK_GEMS" ;;
    *) return 1 ;;
  esac
  OP_STDIN="$file" OP_STDOUT="$OUT/lock-set" sandbox_op "$BASH" -c 'ulimit -f "$0"; exec "$@"' "$LOCKFILE_SET_LIMIT_KB" "$@"
  rc=$?
  OP_STDIN=/dev/null
  OP_STDOUT=/dev/null
  return "$rc"
}

# lockfile_names NAME VERSION: whether the set lists NAME at VERSION.
lockfile_names() {
  grep -qxF -- "$1@$2" "$OUT/lock-set"
}

LOCKFILE_READ_SCRIPT='
here=$(realpath -e .) || exit 1
path=$1
[ -f "$path" ] && [ ! -L "$path" ] || exit 3
[ "$(realpath -e -- "$path" 2>/dev/null)" = "$here/$path" ] || exit 3
size=$(stat -c %s -- "$path") || exit 1
[ "$size" -le "$2" ] || exit 4
exec cat -- "$path"
'

# lockfile_read PATH OUTFILE: the file as the unprivileged user reads it, into a file of root's.
# Answers 0, 3 (not a plain file inside the tree), 4 (over the size bound) or another status.
lockfile_read() {
  local rc
  OP_STDOUT="$2" sandbox_op "$BASH" -c "$LOCKFILE_READ_SCRIPT" bash "$1" "$LOCKFILE_MAX_FILE_BYTES"
  rc=$?
  OP_STDOUT=/dev/null
  return "$rc"
}

LOCKFILE_WRITE_SCRIPT='
here=$(realpath -e .) || exit 1
path=$1
case "$path" in */*) directory=$here/${path%/*} ;; *) directory=$here ;; esac
[ "$(realpath -e -- "$directory" 2>/dev/null)" = "$directory" ] || exit 3
[ ! -d "$path" ] || exit 3
rm -f -- "$path" || exit 1
set -C
exec cat >"$path"
'

# lockfile_write PATH FILE: PATH of the tree becomes a new file with the content of FILE, written by
# the unprivileged user (a link a command left there is replaced, never followed).
lockfile_write() {
  local rc
  OP_STDIN="$2" sandbox_op "$BASH" -c "$LOCKFILE_WRITE_SCRIPT" bash "$1"
  rc=$?
  OP_STDIN=/dev/null
  return "$rc"
}

# lockfile_restore_manifest: the manifest as the commit has it.
lockfile_restore_manifest() { lockfile_write "$LF_MANIFEST" "$OUT/manifest-before"; }

# lockfile_restore_parts: what of the old lockfile Pipenv and Bundler rewrite is put back into
# $OUT/lock-after: Pipenv's `_meta` (whose hash is of the Pipfile as it was) and Bundler's two
# trailing sections. Answers 0, or the status of the program that failed.
lockfile_restore_parts() {
  local rc
  case "$LF_TOOL" in
    pipenv)
      cat "$OUT/lock-before" "$OUT/lock-after" >"$OUT/lock-both"
      set -- jq --indent 4 -s 'if length == 2 then .[0]._meta as $meta | .[1] | ._meta = $meta else error("not one document each") end'
      ;;
    bundler)
      {
        cat "$OUT/lock-before"
        printf '\n\001LF-NEW\n'
        cat "$OUT/lock-after"
      } >"$OUT/lock-both"
      set -- awk "$LF_AWK_GEM_SECTIONS"
      ;;
    *) return 0 ;;
  esac
  OP_STDIN="$OUT/lock-both" OP_STDOUT="$OUT/lock-restored" sandbox_op "$@"
  rc=$?
  OP_STDIN=/dev/null
  OP_STDOUT=/dev/null
  if [ "$rc" -eq 0 ]; then mv "$OUT/lock-restored" "$OUT/lock-after"; fi
  return "$rc"
}

# lockfile_cache PATH: an untracked path inside a directory the tool is known to fill (its
# dependency tree or cache), which is not a change of the repository.
lockfile_cache() {
  local prefix
  case "$LF_TOOL" in
    npm | yarn | pnpm)
      case "$1" in
        node_modules/* | */node_modules/* | .pnpm-store/* | */.pnpm-store/* | .yarn/cache/* | */.yarn/cache/* | \
          .yarn/unplugged/* | */.yarn/unplugged/* | .yarn/install-state.gz | */.yarn/install-state.gz | \
          .yarn/build-state.yml | */.yarn/build-state.yml) return 0 ;;
      esac
      ;;
    mix)
      if [ "$LF_DIR" = . ]; then prefix=""; else prefix=$LF_DIR/; fi
      case "$1" in "${prefix}deps/"* | "${prefix}_build/"*) return 0 ;; esac
      ;;
  esac
  return 1
}

# lockfile_clean TEXT: TEXT without a credential this run holds and without control characters.
lockfile_clean() {
  local text=$1
  if [ -n "$SETUP_CRED" ]; then text=${text//"$SETUP_CRED"/[credential]}; fi
  if [ -n "$RUNNER_CRED" ]; then text=${text//"$RUNNER_CRED"/[credential]}; fi
  printf '%s' "$text" | tr -d '\000-\010\013\014\016-\037\177'
}

# lockfile_body STATUS EXCERPT RUNNER_ERROR: the result JSON of the files collected so far, and its
# compressed form, in $OUT.
lockfile_body() {
  # What the tool said reaches jq in files: it can name a URL, and command lines are readable by every user.
  printf '%s' "$2" >"$OUT/lockfile-excerpt"
  printf '%s' "$3" >"$OUT/lockfile-error"
  jq -nc --slurpfile files "$OUT/lockfile-files.json" --arg status "$1" --rawfile excerpt "$OUT/lockfile-excerpt" \
    --rawfile runner_error "$OUT/lockfile-error" --argjson version "$RUNNER_VERSION" --argjson overrides "$LF_OVERRIDES" \
    --argjson resolved "$LF_RESOLVED" --argjson catalog "$LF_CATALOG" --arg reason "$LF_REASON" \
    '{schema: 1, status: $status, files: $files[0], excerpt: $excerpt, runner: $version}
     + (if $runner_error == "" then {} else {runner_error: $runner_error} end)
     + (if $status == "ok" and ($overrides | length) > 0 then {overrides: $overrides} else {} end)
     + (if $status == "ok" and ($resolved | length) > 0 then {resolved: $resolved} else {} end)
     + (if $status == "ok" and ($catalog | length) > 0 then {catalog: $catalog} else {} end)
     + (if $status == "failed" and $reason != "" then {reason: $reason} else {} end)' >"$OUT/lockfile-result.json"
  gzip -c -n "$OUT/lockfile-result.json" >"$OUT/lockfile-result.json.gz"
}

# lockfile_report STATUS EXCERPT [RUNNER_ERROR]: the result, compressed and uploaded once, and the
# runner's end. The files are LF_PATHS_OUT, each with its base64 in the file of the same index of
# LF_B64_OUT. A result with a `runner_error` is one where the tool did not run, or where what it
# left cannot be trusted; its `files` is empty.
lockfile_report() {
  local verdict=$1 excerpt runner_error=${3:-} i body="$OUT/lockfile-result.json"
  excerpt=$(lockfile_clean "$2")
  if [ "${#excerpt}" -gt "$LOCKFILE_EXCERPT_CHARS" ]; then excerpt=${excerpt: -$LOCKFILE_EXCERPT_CHARS}; fi
  if [ -n "$runner_error" ] || [ "$verdict" != ok ]; then LF_PATHS_OUT=() LF_B64_OUT=(); fi
  printf '[]' >"$OUT/lockfile-files.json"
  for i in "${!LF_PATHS_OUT[@]}"; do
    jq -c --arg path "${LF_PATHS_OUT[$i]}" --rawfile content "${LF_B64_OUT[$i]}" \
      '. + [{path: $path, content_base64: $content}]' "$OUT/lockfile-files.json" >"$OUT/lockfile-files.next" &&
      mv "$OUT/lockfile-files.next" "$OUT/lockfile-files.json"
  done
  lockfile_body "$verdict" "$excerpt" "$runner_error"
  if [ "$(wc -c <"$body.gz")" -gt "$LOCKFILE_BODY_MAX_BYTES" ]; then
    # More than the platform takes: the files are not sent, and the report says why.
    printf '[]' >"$OUT/lockfile-files.json"
    verdict=failed
    excerpt="the result is larger than the $LOCKFILE_BODY_MAX_BYTES bytes the platform takes, so the files were not sent"
    lockfile_body "$verdict" "$excerpt" "$runner_error"
  fi
  if put_json "$RESULT_CONFIG" "$body.gz" gzip; then
    log "result accepted"
    exit 0
  fi
  case "$PUT_CODE" in 000 | 5??) ;; *) log "result refused ($PUT_CODE)" ;; esac
  exit 1
}

# lockfile_refuse MESSAGE: the runner could not do it (or what the tool left cannot be trusted).
lockfile_refuse() {
  log "$1"
  lockfile_report failed "$1" "$1"
}

# lockfile_failed EXCERPT: the tool ran and did not produce a lockfile that can be used.
lockfile_failed() {
  log "lockfile run failed"
  lockfile_report failed "$1"
}

LOCKFILE_CLOCK_SENTENCE="the run's clock ran out while the lockfile was being checked"

# lockfile_text_ok FILE: answers 0 when FILE is text the platform takes (not empty, no NUL byte,
# valid UTF-8), else 1 with LF_PROBLEM saying what is wrong with it.
LF_PROBLEM=""
lockfile_text_ok() {
  LF_PROBLEM=""
  if [ ! -s "$1" ]; then
    LF_PROBLEM="empty"
    return 1
  fi
  if [ "$(tr -d '\000' <"$1" | wc -c)" != "$(wc -c <"$1")" ]; then
    LF_PROBLEM="not text (it holds a NUL byte)"
    return 1
  fi
  if LC_ALL=C.UTF-8 grep -qaxv '.*' "$1"; then
    LF_PROBLEM="not valid UTF-8 text"
    return 1
  fi
  return 0
}

# lockfile_constraint_hint: the usual reason a requested version is not reached.
lockfile_constraint_hint() {
  case "$LF_TOOL" in
    mix) printf '; the version constraint in mix.exs may not allow it' ;;
    uv | pipenv) printf '; the version constraint in %s may not allow it, or a package has no wheel' "$LF_MANIFEST_BASE" ;;
    poetry | cargo | bundler) printf '; the version constraint in %s may not allow it' "$LF_MANIFEST_BASE" ;;
  esac
}

LOCKFILE_RESTORE_SENTENCE="the manifest could not be put back, so the result was not used"

# The public registries: any other one a project names is private to the sandbox.
lockfile_public_host() {
  case "$1" in registry.npmjs.org | registry.yarnpkg.com | registry.npmmirror.com | npm.jsr.io) return 0 ;; esac
  return 1
}

# A host of a URL, only characters a host has (and its port), else empty.
lockfile_url_host() {
  local host=${1#*://}
  host=${host%%/*}
  host=${host##*@}
  [[ "$host" =~ ^[A-Za-z0-9.-]{1,100}(:[0-9]{1,5})?$ ]] || host=""
  printf '%s' "$host"
}

# `need<TAB>scope or *<TAB>host` for each registry an .npmrc names that asks for a credential the
# repository does not hold: GitHub Packages, or a host with a token taken from the environment.
LF_AWK_NPMRC='
function host_of(url) { sub(/^[A-Za-z]+:\/\//, "", url); sub(/^\/\//, "", url); sub(/\/.*$/, "", url); if (index(url, "@")) sub(/^.*@/, "", url); return url }
/^[ \t]*[#;]/ { next }
{
  at = index($0, "=")
  if (!at) next
  key = substr($0, 1, at - 1); value = substr($0, at + 1)
  gsub(/^[ \t]+|[ \t\r]+$/, "", key); gsub(/^[ \t]+|[ \t\r]+$/, "", value); gsub(q, "", value)
  if (key == "registry") registry["*"] = value
  else if (key ~ /^@[^:]+:registry$/) registry[substr(key, 1, length(key) - 9)] = value
  else if (key ~ /^\/\/.*:(_authToken|_auth|_password)$/) {
    if (value == "" || index(value, "${")) asked[host_of(key)] = 1
    else held[host_of(key)] = 1
  }
}
END {
  for (scope in registry) {
    url = registry[scope]; if (index(url, "${")) continue
    host = host_of(url)
    if (host == "" || (host in held) || (url ~ /\/\/[^\/]*:[^\/]*@/)) continue
    if (host == "npm.pkg.github.com" || (host in asked)) print scope "\t" host
  }
}'

# lockfile_node_private_preflight: before the first command of pnpm or Yarn (which fetch a private
# package to resolve again, where npm does not), a registry the lockfile takes packages from and the
# sandbox has no credential for ends the run.
lockfile_node_private_preflight() {
  local file scope host
  [ "$LF_FLAVOUR" != npm ] || return 0
  : >"$OUT/npmrc"
  for file in .npmrc "$LF_DIR/.npmrc"; do
    [ "$file" != "./.npmrc" ] || continue
    if lockfile_read "$file" "$OUT/npmrc-one"; then cat "$OUT/npmrc-one" >>"$OUT/npmrc"; printf '\n' >>"$OUT/npmrc"; fi
  done
  while IFS=$'\t' read -r scope host; do
    [ -n "$(lockfile_url_host "$host")" ] || continue
    lockfile_public_host "$host" && continue
    if [ "$scope" != '*' ] && ! grep -qF -- "$scope/" "$OUT/lock-first"; then continue; fi
    LF_REASON=private_registry
    lockfile_refuse "this project installs packages from the private registry $host, and the sandbox has no credential for it, so nothing was changed. Update this lockfile with your own runner"
  done < <(awk -v q='"' "$LF_AWK_NPMRC" "$OUT/npmrc")
}

# A 401 or 403 from a registry other than the public ones ends the run with a sentence that names
# the host and nothing else of what the tool said (the log names the private package).
lockfile_node_private_failure() {
  local host
  grep -qE 'E40[13]([^0-9]|$)|FETCH_40[13]|40[13] (Unauthorized|Forbidden)|(Unauthorized|Forbidden) - 40[13]' <<<"$1" || return 0
  host=$(grep -E '40[13]|Unauthorized|Forbidden|GET ' <<<"$1" | grep -m 1 -oE 'https?://[^/ "]+' | head -n 1)
  host=$(lockfile_url_host "$host")
  [ -n "$host" ] || return 0
  lockfile_public_host "$host" && return 0
  LF_REASON=private_registry
  lockfile_failed "the registry $host refused the request (401 or 403), and the sandbox has no credential for it, so nothing was changed. Update this lockfile with your own runner"
}

# An engine check the project made strict: said as which Node it asks for and which the sandbox runs.
lockfile_node_engine_failure() {
  local wanted have sentence
  grep -qE 'ERR_PNPM_UNSUPPORTED_ENGINE|EBADENGINE' <<<"$1" || return 0
  wanted=$(sed -nE 's/.*(wanted|Required):[[:space:]]*\{[^}]*"node":"([^"]{1,40})".*/\2/p' <<<"$1" | head -n 1)
  [ -n "$wanted" ] || wanted=$(sed -nE 's/^[[:space:]]*Expected version:[[:space:]]*(.{1,40})$/\1/p' <<<"$1" | head -n 1)
  have=$(sed -nE 's/.*(current|Actual):[[:space:]]*\{[^}]*"node":"v?([0-9]+)[.][^"]*".*/\2/p' <<<"$1" | head -n 1)
  [ -n "$have" ] || have=$(sed -nE 's/^[[:space:]]*Got:[[:space:]]*v?([0-9]+)[.].*/\1/p' <<<"$1" | head -n 1)
  LF_REASON=engine
  if [[ "$wanted" =~ ^[0-9A-Za-z\ .^~\<\>=\|*+-]+$ ]] && [ -n "$have" ]; then
    sentence="this project requires Node $wanted and the sandbox runs Node $have"
  else
    sentence="this project or a dependency of it requires an engine version the sandbox does not run"
  fi
  lockfile_failed "$sentence, and strict engines are on (engine-strict), so nothing was changed. Turn engine-strict off, or update this lockfile with your own runner"
}

# A command that ran and failed. The platform shows the start of this text, so the hint comes before
# the log, and the log is cut (to its tail) to what is left: the report keeps the tail of a longer
# text, which would cut the start off.
lockfile_command_failed() {
  local head output room line
  head="the command failed (exit $LAST_RC)$(lockfile_constraint_hint): "
  output=$(lockfile_clean "$LAST_EXCERPT")
  case "$LF_TOOL" in
    composer)
      lockfile_composer_pin_failure "$output"
      # What could not be resolved, which the platform would otherwise not see past the log's start.
      line=$(awk '/^ +Problem 1$/ { inside = 1; next } inside && /^$/ { exit } inside' <<<"$output" | tr -s ' \n' ' ' | head -c 400)
      if [ -n "$line" ]; then head+="${line# }"$'\n'; fi
      ;;
    npm | yarn | pnpm)
      lockfile_node_private_failure "$output"
      lockfile_node_engine_failure "$output"
      # The tool's own error, when warnings come before it: the platform shows the start.
      line=$(grep -m 3 -E 'ERR_PNPM_[A-Z0-9_]+|^npm error |^error |YN0001' <<<"$output" | head -c 300 | tr '\n' ' ')
      if [ -n "$line" ] && [[ "${output:0:200}" != *"${line:0:40}"* ]]; then head+="$line"$'\n'; fi
      ;;
  esac
  room=$((LOCKFILE_EXCERPT_CHARS - ${#head}))
  if [ "${#output}" -gt "$room" ]; then output=${output: -$room}; fi
  lockfile_failed "$head$output"
}

# lockfile_run_steps: the list, in order, until a command fails. What the list would have put back
# after a command that failed is put back all the same.
lockfile_run_steps() {
  local step
  LAST_STATUS=pass LAST_RC=0 LAST_EXCERPT="" LAST_LIMIT=""
  for step in "${LF_STEPS[@]}"; do
    case "$step" in
      node-moves) lockfile_node_moves ;;
      composer-update) lockfile_composer_update ;;
      "run "*)
        [ "$LAST_STATUS" = pass ] || continue
        mapfile -d '' -t STEP_ARGV <"$OUT/lf-step-${step#run }"
        run_step lockfile "" "" no no
        STEP_ARGV=()
        ;;
      restore-manifest)
        if ! lockfile_restore_manifest && [ "$LAST_STATUS" = pass ]; then lockfile_failed "$LOCKFILE_RESTORE_SENTENCE"; fi
        ;;
      "write-manifest "*)
        [ "$LAST_STATUS" = pass ] || continue
        if ! lockfile_write "$LF_MANIFEST" "${step#write-manifest }"; then lockfile_failed "the manifest could not be written, so nothing was run"; fi
        ;;
    esac
  done
}

lockfile_main() {
  local result_url wall_clock rows rc i name path after entry xy bad="" count verified section
  local lock_changed=no manifest_changed=no
  json_string "$BOOTSTRAP_FILE" '.result_url'
  result_url=$REPLY
  if [ -z "$result_url" ]; then
    log "the lockfile bootstrap names no result URL; nothing can be reported"
    exit 1
  fi
  read_proxy_credentials "$BOOTSTRAP_FILE"
  if ! curl_config "$RESULT_CONFIG" "$result_url"; then exit 1; fi

  if [ -n "$PROXY_ENDPOINT" ] && [ -z "$PROXY_USER" ]; then
    lockfile_refuse "the lockfile bootstrap carries no proxy credentials, so nothing can be fetched"
  fi
  if ! jq -e "$LOCKFILE_VALID" "$BOOTSTRAP_FILE" >/dev/null 2>&1; then
    lockfile_refuse "the lockfile bootstrap is not what the contract says"
  fi
  if jq -e '[.lockfile.updates[] | .name, .version] | any(explode | any(. < 32 or . == 127))' "$BOOTSTRAP_FILE" >/dev/null 2>&1; then
    lockfile_refuse "a package name or version holds a control character, so nothing was run"
  fi
  REPO_URL=$(jq -r '.repo_url' "$BOOTSTRAP_FILE")
  REPO_TOKEN=$(jq -r '.repo_token // ""' "$BOOTSTRAP_FILE")
  BASE_SHA=$(jq -r '.base_sha' "$BOOTSTRAP_FILE")
  wall_clock=$(jq -r '((.wall_clock_seconds // 600) | floor) as $w | [[$w, 60] | max, 3600] | min' "$BOOTSTRAP_FILE")
  MAX_OUTPUT_BYTES=$(jq -r '(.max_output_bytes // 1000000) | floor' "$BOOTSTRAP_FILE")
  json_string "$BOOTSTRAP_FILE" '.setup_done_url'
  SETUP_DONE_URL=$REPLY
  LF_ECO=$(jq -r '.lockfile.ecosystem | ascii_downcase' "$BOOTSTRAP_FILE")
  LF_LOCK=$(jq -r '.lockfile.lockfile_path' "$BOOTSTRAP_FILE")
  LF_MANIFEST=$(jq -r '.lockfile.manifest_path' "$BOOTSTRAP_FILE")
  rows=$(jq -r '.lockfile.updates[] | [.name, .version] | @tsv' "$BOOTSTRAP_FILE")
  if jq -e '.lockfile.accepts_workspace_file == true' "$BOOTSTRAP_FILE" >/dev/null 2>&1; then LF_ACCEPTS_WORKSPACE=yes; fi
  # The token has been read; the response that carried it is not kept.
  rm -f "$BOOTSTRAP_FILE"

  case "$wall_clock" in '' | *[!0-9]*) wall_clock=$LOCKFILE_WALL_DEFAULT ;; esac
  if [ "$wall_clock" -lt 60 ]; then wall_clock=60; fi
  if [ "$wall_clock" -gt "$LOCKFILE_WALL_MAX" ]; then wall_clock=$LOCKFILE_WALL_MAX; fi
  log "lockfile mode, wall clock ${wall_clock}s"
  case "$MAX_OUTPUT_BYTES" in '' | *[!0-9]* | 0) MAX_OUTPUT_BYTES=1000000 ;; esac
  # The upload needs its own thirty seconds at the end.
  DEADLINE=$((wall_clock - 30))
  NETWORK=false

  if [ -n "$RUNNER_ERROR" ]; then lockfile_refuse "$RUNNER_ERROR"; fi
  if ! lockfile_path_ok "$LF_LOCK" || ! lockfile_path_ok "$LF_MANIFEST"; then
    lockfile_refuse "the lockfile or its manifest names a path the runner refuses"
  fi
  if ! lockfile_plan; then lockfile_refuse "$LF_WHY"; fi
  if ! lockfile_check_updates "$rows"; then lockfile_refuse "$LF_WHY"; fi
  lockfile_env
  use_step_env setup

  if ! do_clone; then lockfile_refuse "the repository could not be cloned"; fi
  # The clone token is gone from this process. The platform revokes it here, and the tool does not
  # start unless the platform has taken the message. The `setup` credential is not revoked by it.
  if ! setup_done; then lockfile_refuse "the platform did not accept the end of the clone, so no command was run"; fi
  CHECKS_CRED=""
  use_step_env setup
  if ! safe_path "$LF_LOCK" || ! safe_path "$LF_MANIFEST"; then
    lockfile_refuse "the lockfile or its manifest is not a plain file inside the repository"
  fi
  if [ "$LF_DIR" != . ] && ! safe_path "$LF_DIR"; then
    lockfile_refuse "the lockfile's directory is not a plain directory inside the repository"
  fi

  # The two files as the commit has them, before anything has run.
  for path in "$LF_LOCK" "$LF_MANIFEST"; do
    if [ "$path" = "$LF_LOCK" ]; then name=lock-before; else name=manifest-before; fi
    lockfile_read "$path" "$OUT/$name"
    rc=$?
    case "$rc" in
      0) ;;
      3) lockfile_refuse "$path is not a plain file inside the repository" ;;
      4) lockfile_refuse "$path is larger than $LOCKFILE_MAX_FILE_BYTES bytes" ;;
      124) lockfile_refuse "the wall clock was used up before the tool started" ;;
      *) lockfile_refuse "$path could not be read" ;;
    esac
  done
  if ! lockfile_command; then lockfile_refuse "$LF_WHY"; fi

  lockfile_run_steps
  case "$LAST_STATUS" in
    timeout) lockfile_failed "the command ran out of time: it was cut off by the run's clock" ;;
    limit)
      if [ "$LAST_LIMIT" = memory ]; then lockfile_failed "the command was killed, most likely for running out of memory"; fi
      lockfile_failed "the command's output was over the limit of $MAX_OUTPUT_BYTES bytes, so it was cut off"
      ;;
  esac
  if [ "$LAST_RC" = 127 ]; then lockfile_failed "the package manager is not installed in this image, so nothing was changed"; fi
  if [ "$LAST_RC" != 0 ]; then lockfile_command_failed; fi

  # No other tracked file may differ from the commit. The index is rebuilt from the pinned commit
  # first, so a flag the tool set on a path (assume-unchanged, skip-worktree) hides nothing.
  sandbox_op rm -f .git/index
  rc=$?
  if [ "$rc" -eq 0 ]; then sandbox_op "${GIT[@]}" read-tree --end-of-options "$BASE_SHA"; rc=$?; fi
  if [ "$rc" -eq 0 ]; then
    OP_STDOUT="$OUT/tree-changes.z" sandbox_op "${GIT[@]}" status --porcelain=v1 -z --untracked-files=all
    rc=$?
    OP_STDOUT=/dev/null
  fi
  if [ "$rc" -ne 0 ]; then lockfile_failed "the work tree could not be checked after the command"; fi
  count=0
  while IFS= read -r -d '' entry; do
    xy=${entry:0:2}
    path=${entry:3}
    case "$xy" in R? | C?) IFS= read -r -d '' _ ;; esac
    if [ -n "$LF_WORKSPACE_KEPT" ] && [ "$path" = "$LF_WORKSPACE_KEPT" ]; then continue; fi
    if [ "$xy" = '??' ]; then
      if lockfile_cache "$path"; then continue; fi
    elif [ "$path" = "$LF_LOCK" ] || [ "$path" = "$LF_MANIFEST" ]; then
      continue
    fi
    count=$((count + 1))
    if [ "$count" -le 5 ]; then bad+="${bad:+, }${path:0:120}"; fi
    if [ "$((count % 10000))" -eq 0 ] && [ "$SECONDS" -ge "$DEADLINE" ]; then
      lockfile_failed "$LOCKFILE_CLOCK_SENTENCE"
    fi
  done <"$OUT/tree-changes.z"
  if [ "$count" -gt 0 ]; then
    lockfile_failed "the command changed files other than the lockfile and its manifest ($count: $bad), so its result was not used"
  fi

  for path in "$LF_LOCK" "$LF_MANIFEST"; do
    if [ "$path" = "$LF_LOCK" ]; then name=lock-after; else name=manifest-after; fi
    lockfile_read "$path" "$OUT/$name"
    rc=$?
    case "$rc" in
      0) ;;
      3) lockfile_failed "$path is no longer a plain file inside the repository" ;;
      4) lockfile_failed "$path is now larger than $LOCKFILE_MAX_FILE_BYTES bytes, so it was not used" ;;
      *) lockfile_failed "$path could not be read after the command" ;;
    esac
  done

  if lockfile_keeps_manifest; then
    if ! cmp -s "$OUT/manifest-before" "$OUT/manifest-after"; then lockfile_failed "$LOCKFILE_RESTORE_SENTENCE"; fi
  fi

  # Every package asked for must be in the lockfile at the version asked for, whatever the tool said.
  # The versions Go names are in go.sum (the file beside go.mod), the others' in the lockfile itself.
  # One pass builds the set (a program of the unprivileged user, cut off by the run's clock) and each
  # name is one lookup in it; the clock is looked at before each phase and each name.
  if [ "$LF_TOOL" = go ]; then verified="$OUT/manifest-after"; else verified="$OUT/lock-after"; fi
  if [ "$SECONDS" -ge "$DEADLINE" ]; then lockfile_failed "$LOCKFILE_CLOCK_SENTENCE"; fi
  lockfile_set "$verified"
  rc=$?
  case "$rc" in
    0) ;;
    124) lockfile_failed "$LOCKFILE_CLOCK_SENTENCE" ;;
    *) lockfile_failed "the lockfile the command left could not be read for the check" ;;
  esac
  # npm, Yarn and pnpm are judged by lockfile_node_check, which takes a higher version of the same line.
  for i in "${!LF_NAMES[@]}"; do
    case "$LF_TOOL" in npm | pnpm | yarn) break ;; esac
    if [ "$SECONDS" -ge "$DEADLINE" ]; then lockfile_failed "$LOCKFILE_CLOCK_SENTENCE"; fi
    if ! lockfile_names "${LF_CHECK_NAMES[$i]}" "${LF_CHECK_VERSIONS[$i]}"; then
      lockfile_failed "the lockfile does not list ${LF_NAMES[$i]} at ${LF_VERSIONS[$i]} after the command$(lockfile_constraint_hint)"
    fi
    # A Pipenv package in both sections has to be at the version in both.
    if [ "$LF_TOOL" = pipenv ]; then
      for section in ${LF_SECTIONS[$i]}; do
        if ! lockfile_names "$section:${LF_CHECK_NAMES[$i]}" "${LF_CHECK_VERSIONS[$i]}"; then
          lockfile_failed "the lockfile does not list ${LF_NAMES[$i]} at ${LF_VERSIONS[$i]} after the command$(lockfile_constraint_hint)"
        fi
      done
    fi
  done

  case "$LF_TOOL" in
    npm | pnpm | yarn) lockfile_node_check ;;
    composer) lockfile_composer_check ;;
  esac

  # Only now, so that nothing of the old lockfile can answer for what the tool wrote.
  if ! lockfile_restore_parts; then lockfile_failed "the lockfile the command left could not be read for the check"; fi

  # What changed is judged on the bytes, and only a file that changed is sent.
  if ! cmp -s "$OUT/lock-before" "$OUT/lock-after"; then lock_changed=yes; fi
  if ! cmp -s "$OUT/manifest-before" "$OUT/manifest-after"; then manifest_changed=yes; fi
  # The platform takes a file that is UTF-8 text with no NUL byte and is not empty; one that is not
  # is said so here rather than refused there.
  for path in "$LF_LOCK" "$LF_MANIFEST"; do
    if [ "$path" = "$LF_LOCK" ]; then after=lock; else after=manifest; fi
    if [ "$after" = lock ] && [ "$lock_changed" = no ]; then continue; fi
    if [ "$after" = manifest ] && [ "$manifest_changed" = no ]; then continue; fi
    if ! lockfile_text_ok "$OUT/$after-after"; then
      lockfile_failed "$path is $LF_PROBLEM, so it was not used"
    fi
  done
  for after in lock manifest; do
    base64 -w0 "$OUT/$after-after" >"$OUT/$after-after.b64"
  done
  LF_PATHS_OUT=() LF_B64_OUT=()
  if [ "$lock_changed" = yes ]; then LF_PATHS_OUT+=("$LF_LOCK"); LF_B64_OUT+=("$OUT/lock-after.b64"); fi
  if [ "$manifest_changed" = yes ]; then LF_PATHS_OUT+=("$LF_MANIFEST"); LF_B64_OUT+=("$OUT/manifest-after.b64"); fi
  # The third file, only for a platform that asked for it and only when it was changed for good.
  if [ -n "$LF_WORKSPACE_KEPT" ]; then
    lockfile_read "$LF_WORKSPACE_KEPT" "$OUT/workspace-after" || lockfile_failed "$LF_WORKSPACE_KEPT could not be read after the command"
    if ! cmp -s "$OUT/workspace-original" "$OUT/workspace-after"; then
      lockfile_text_ok "$OUT/workspace-after" || lockfile_failed "$LF_WORKSPACE_KEPT is $LF_PROBLEM, so it was not used"
      base64 -w0 "$OUT/workspace-after" >"$OUT/workspace-after.b64"
      LF_PATHS_OUT+=("$LF_WORKSPACE_KEPT")
      LF_B64_OUT+=("$OUT/workspace-after.b64")
    fi
  fi
  if [ "${#LF_PATHS_OUT[@]}" -eq 0 ]; then
    lockfile_report unchanged "the lockfile already lists every package at the version asked for${LF_NOTE:+: $LF_NOTE}" ""
  fi
  if [ -n "$LF_NOTE" ]; then
    # The sentence about the override is kept whole; the tool's output takes what is left.
    local room=$((LOCKFILE_EXCERPT_CHARS - ${#LF_NOTE} - 1))
    if [ "${#LAST_EXCERPT}" -gt "$room" ]; then LAST_EXCERPT=${LAST_EXCERPT: -$room}; fi
    lockfile_report ok "$LF_NOTE"$'\n'"$LAST_EXCERPT"
  fi
  lockfile_report ok "$LAST_EXCERPT"
}

# ---------------------------------------------------------------------------
# Image mode (runner version 7). No repository: Trivy pulls ONE container image from its registry
# and lists the packages in it, and the list is reported once. It is given no vulnerability database
# (the platform matches) and nothing of the image is run. The image reference is a customer's text
# and becomes a host Trivy connects to, so it is checked before anything starts and passed after
# `--`. A registry password reaches Trivy through its environment only (the pipe on descriptor 3,
# as the proxy credential does): it is on no command line, in no file the runner writes and, after
# masking, in no log line and no error that is reported. The list is reduced by packages.jq, run as
# the unprivileged user, so nothing else about the image (paths, labels, environment, layers)
# leaves. A listing that could not be read is a failure with a reason word, never an empty image.
# ---------------------------------------------------------------------------
IMAGE_SCANNER="trivy 0.77.0"
# What the platform takes of one result, and the most of Trivy's own file that is parsed.
IMAGE_SBOM_MAX_BYTES=100000000
IMAGE_REPORT_MAX_BYTES=8000000
IMAGE_WIRE_MAX_BYTES=2000000
IMAGE_ERROR_CHARS=500
IMAGE_SECRETS=()
IMAGE_PULL_CRED=""

IMAGE_VALID='
  ((.result_url | type) == "string") and (.result_url | length > 0)
  and (((.wall_clock_seconds // 600) | type) == "number")
  and ((.image | type) == "object")
  and ((.image.ref | type) == "string") and (.image.ref | test("\\A[a-z0-9][A-Za-z0-9._:/@-]{0,511}\\z"))
  and (.image.ref | contains("://") | not)
  and (.image.ref | test("\\A[^@]*(@sha256:[0-9a-f]{64})?\\z"))
  and ((.image.platforms | type) == "array") and (.image.platforms | length >= 1 and length <= 2)
  and all(.image.platforms[]; (type == "string") and test("\\Alinux/[a-z0-9]{1,16}(/v[0-9])?\\z"))
  and ((.image.max_image_size | type) == "string") and (.image.max_image_size | test("\\A[1-9][0-9]{0,3}(MB|GB)\\z"))
  and ((.image.max_packages | type) == "number")
  and (.image.max_packages | . >= 1 and . <= 20000 and . == floor)
  and (.registry_auth == null
       or ((.registry_auth | type) == "object"
           and all(.registry_auth.username, .registry_auth.password;
                   (type == "string") and (length >= 1 and length <= 16384) and (explode | all(. >= 32 and . != 127)))))
'

# $1 Trivy's file, $2 the most bytes of it, $3 the most packages, $4 packages.jq. A file without the
# format's own name is not a listing: an empty answer must never read as an image with nothing in it.
IMAGE_REDUCE_SCRIPT='
[ -f "$1" ] && [ ! -L "$1" ] || exit 3
size=$(stat -c %s -- "$1") || exit 3
[ "$size" -le "$2" ] || exit 4
jq -e ".bomFormat == \"CycloneDX\"" "$1" >/dev/null || exit 3
exec jq -c --argjson max "$3" -f "$4" "$1"
'

# The proxy credentials of an image scan: the runner's own, for the platform, and `pull`, which the
# platform's proxy opens to the image's registry alone and which is all Trivy gets.
read_image_proxy_credentials() {
  [ -n "$PROXY_ENDPOINT" ] || return 0
  json_string "$1" '.proxy.user'
  PROXY_USER=$REPLY
  json_string "$1" '.proxy.runner'
  RUNNER_CRED=$REPLY
  json_string "$1" '.proxy.pull'
  IMAGE_PULL_CRED=$REPLY
  if [ -n "$PROXY_USER" ] && [ -n "$RUNNER_CRED" ]; then
    proxy_url "$PROXY_USER" "$RUNNER_CRED"
    RUNNER_PROXY_URL=$REPLY
  fi
}

# image_secret_forms USER SECRET: the spellings in which SECRET could show up in an error text, added
# to IMAGE_SECRETS, the longer ones first: with its user as a Basic header, as base64 (the padding
# left off, so that both forms match), percent-encoded, and as it is. Built with the shell's own
# printf and a pipe: a secret is never an argument of a program.
image_secret_forms() {
  local user=$1 secret=$2 encoded
  [ -n "$secret" ] || return 0
  if [ -n "$user" ]; then
    encoded=$(printf '%s:%s' "$user" "$secret" | base64 -w0)
    IMAGE_SECRETS+=("${encoded%%=*}")
  fi
  encoded=$(printf '%s' "$secret" | base64 -w0)
  IMAGE_SECRETS+=("${encoded%%=*}")
  uri_encode "$secret"
  IMAGE_SECRETS+=("$REPLY" "$secret")
}

# image_mask TEXT: TEXT with every credential of this run replaced, in REPLY.
image_mask() {
  local text=$1 secret
  for secret in "${IMAGE_SECRETS[@]}"; do
    [ -n "$secret" ] && text=${text//"$secret"/[masked]}
  done
  REPLY=$text
}

# image_reason TEXT: the reason word for what Trivy printed, in REPLY. The patterns are the texts
# Trivy 0.77.0 prints. A proxy that refuses the host reads `Get "https://..": Forbidden`, which is
# the registry not reached and not the registry denying the pull.
image_reason() {
  case "$1" in
    *TOOMANYREQUESTS* | *toomanyrequests* | *"unexpected status code 429"* | *"429 Too Many Requests"*) REPLY=rate_limited ;;
    *"no child with platform"*) REPLY=no_platform ;;
    *"exceeds maximum allowed size"*) REPLY=too_large ;;
    *"out of memory"* | *"cannot allocate memory"*) REPLY=memory ;;
    *"context deadline exceeded"* | *"Provide a higher timeout value"*) REPLY="timeout" ;;
    *MANIFEST_UNKNOWN* | *NAME_UNKNOWN* | *NOT_FOUND* | *"unexpected status code 404"*) REPLY=not_found ;;
    *UNAUTHORIZED* | *"DENIED:"* | *" 401 "* | *"unexpected status code 401"* | *"unexpected status code 403"*) REPLY=denied ;;
    *"remote error"* | *'Get "'* | *"dial tcp"* | *proxyconnect*) REPLY=registry ;;
    *) REPLY=scanner ;;
  esac
}

# image_upload: $OUT/image-result.json, compressed, sent once, and the runner's end.
image_upload() {
  if put_json "$RESULT_CONFIG" "$OUT/image-result.json.gz" gzip; then
    log "result accepted"
    exit 0
  fi
  case "$PUT_CODE" in 000 | 5??) ;; *) log "result refused ($PUT_CODE)" ;; esac
  exit 1
}

# image_fail REASON TEXT: TEXT is already masked (or the runner's own words).
image_fail() {
  local text
  log "image scan failed: $1"
  text=$(printf '%s' "$2" | tr -d '\000-\010\013\014\016-\037\177')
  if [ "${#text}" -gt "$IMAGE_ERROR_CHARS" ]; then text=${text: -$IMAGE_ERROR_CHARS}; fi
  jq -nc --arg reason "$1" --arg error "$text" --arg scanner "$IMAGE_SCANNER" --argjson version "$RUNNER_VERSION" \
    '{schema: 1, status: "failed", runner: $version, scanner: $scanner, reason: $reason, runner_error: $error}' \
    >"$OUT/image-result.json"
  gzip -c -n "$OUT/image-result.json" >"$OUT/image-result.json.gz"
  image_upload
}

# image_scanner_failed: the step that ran Trivy did not end well. Its standard error (which may
# hold a credential) is read, removed, masked whole and only then cut.
image_scanner_failed() {
  local raw="" longest=0 secret size
  size=$(wc -c <"$OUT/trivy.err")
  raw=$(tr -d '\000' <"$OUT/trivy.err")
  rm -f "$OUT/trivy.err"
  if [ "$size" -ge "$STEP_ERR_CAP" ]; then
    # Cut off by the cap, possibly in the middle of a secret that masking would then miss.
    for secret in "${IMAGE_SECRETS[@]}"; do
      if [ "${#secret}" -gt "$longest" ]; then longest=${#secret}; fi
    done
    raw=${raw:0:${#raw}>longest?${#raw}-longest:0}
  fi
  image_reason "$raw"
  IMAGE_REASON=$REPLY
  image_mask "$raw"
  IMAGE_ERROR=$REPLY
}

image_main() {
  local result_url valid=yes wall_clock ref="" max_size="" max_packages=0 username="" password="" platforms=() platform
  local trivy="$LF_TOOL_ROOT/opt/trivy/bin/trivy" trivy_dir="$LF_TOOL_ROOT/opt/trivy" rc list="$OUT/image-list.json"
  json_string "$BOOTSTRAP_FILE" '.result_url'
  result_url=$REPLY
  if [ -z "$result_url" ]; then
    log "the image bootstrap names no result URL; nothing can be reported"
    exit 1
  fi
  read_image_proxy_credentials "$BOOTSTRAP_FILE"
  if ! curl_config "$RESULT_CONFIG" "$result_url"; then exit 1; fi
  log "image mode"

  jq -e "$IMAGE_VALID" "$BOOTSTRAP_FILE" >/dev/null 2>&1 || valid=no
  if [ "$valid" = yes ]; then
    ref=$(jq -r '.image.ref' "$BOOTSTRAP_FILE")
    mapfile -t platforms < <(jq -r '.image.platforms[]' "$BOOTSTRAP_FILE")
    max_size=$(jq -r '.image.max_image_size' "$BOOTSTRAP_FILE")
    max_packages=$(jq -r '.image.max_packages | floor' "$BOOTSTRAP_FILE")
    username=$(jq -r '.registry_auth.username // ""' "$BOOTSTRAP_FILE")
    password=$(jq -r '.registry_auth.password // ""' "$BOOTSTRAP_FILE")
  fi
  wall_clock=$(jq -r '((.wall_clock_seconds // 600) | floor) as $w | [[$w, 31] | max, 3600] | min' "$BOOTSTRAP_FILE" 2>/dev/null)
  case "$wall_clock" in '' | *[!0-9]*) wall_clock=600 ;; esac
  # The registry password has been read; the response that carried it is removed before anything runs.
  rm -f "$BOOTSTRAP_FILE"
  # The upload needs its own thirty seconds at the end.
  DEADLINE=$((wall_clock - 30))

  if [ -n "$PROXY_ENDPOINT" ] && { [ -z "$PROXY_USER" ] || [ -z "$RUNNER_CRED" ] || [ -z "$IMAGE_PULL_CRED" ]; }; then
    image_fail bootstrap "the image bootstrap carries no proxy credentials, so nothing can be fetched"
  fi
  if [ "$valid" != yes ]; then image_fail bootstrap "the image bootstrap is not what the contract says, so nothing was run"; fi
  if [ -n "$RUNNER_ERROR" ]; then image_fail scanner "$RUNNER_ERROR"; fi

  IMAGE_SECRETS=()
  image_secret_forms "$username" "$password"
  image_secret_forms "$PROXY_USER" "$RUNNER_CRED"
  image_secret_forms "$PROXY_USER" "$IMAGE_PULL_CRED"
  IMAGE_SECRETS+=("$username" "$PROXY_USER")

  # Trivy's cache, home and temporary directory are the unprivileged user's, made by that user; the
  # empty Java index is copied into the cache, where Trivy opens it.
  REPO="$WORK/image"
  if [ -n "$SANDBOX_UID" ]; then
    chmod 0711 "$WORK"
    install -d -o "$SANDBOX_UID" -g "$SANDBOX_GID" -m 0700 "$REPO"
  else
    install -d -m 0700 "$REPO"
  fi
  if ! sandbox_op "$BASH" -c 'mkdir -p cache/java-db home tmp && cp -- "$1/trivy-java.db" "$1/metadata.json" cache/java-db/' bash "$trivy_dir/java-db"; then
    image_fail scanner "the scanner's working directory could not be prepared"
  fi

  NETWORK=false
  SETUP_CRED=""
  CHECKS_CRED=""
  MODE_ENV=("HOME=$REPO/home" "TMPDIR=$REPO/tmp")
  use_step_env checks
  if [ -n "$PROXY_ENDPOINT" ]; then
    proxy_url "$PROXY_USER" "$IMAGE_PULL_CRED"
    STEP_PROXY_ENV=("HTTP_PROXY=$REPLY" "HTTPS_PROXY=$REPLY" "http_proxy=$REPLY" "https_proxy=$REPLY"
      "NO_PROXY=localhost,127.0.0.1,::1" "no_proxy=localhost,127.0.0.1,::1")
  else
    STEP_PROXY_ENV=("${TASK_PROXY_ENV[@]}")
  fi
  if [ -n "$password" ]; then STEP_PROXY_ENV+=("TRIVY_USERNAME=$username" "TRIVY_PASSWORD=$password"); fi

  IMAGE_REASON=no_platform IMAGE_ERROR=""
  for platform in "${platforms[@]}"; do
    sandbox_op rm -f -- "$REPO/sbom.json"
    STEP_ARGV=("$trivy" image --image-src remote --format cyclonedx --offline-scan --skip-java-db-update
      --disable-telemetry --skip-version-check --timeout "$((wall_clock - 30))s" --max-image-size "$max_size"
      --platform "$platform" --cache-dir "$REPO/cache" --output "$REPO/sbom.json" -- "$ref")
    STEP_ERR_LOG="$OUT/trivy.err" run_step trivy "" "" no no
    STEP_ARGV=()
    rm -f "$OUT"/step-*.log
    if [ "$LAST_STATUS" = pass ]; then
      rm -f "$OUT/trivy.err"
      IMAGE_REASON=""
      break
    fi
    if [ ! -f "$OUT/trivy.err" ]; then
      # The clock ran out before the step could start.
      image_fail timeout "the scanner was cut off by the run's clock"
    fi
    image_scanner_failed
    case "$LAST_STATUS" in
      timeout) image_fail timeout "the scanner was cut off by the run's clock. $IMAGE_ERROR" ;;
      limit)
        if [ "$LAST_LIMIT" = memory ]; then image_fail memory "the scanner was killed, most likely for running out of memory. $IMAGE_ERROR"; fi
        image_fail scanner "the scanner wrote more than it may. $IMAGE_ERROR"
        ;;
    esac
    if [ "$LAST_RC" = 127 ]; then image_fail scanner "the scanner is not installed in this image"; fi
    [ "$IMAGE_REASON" = no_platform ] || break
  done
  if [ -n "$IMAGE_REASON" ]; then image_fail "$IMAGE_REASON" "$IMAGE_ERROR"; fi

  OP_STDOUT="$list" sandbox_op "$BASH" -c "$IMAGE_REDUCE_SCRIPT" bash "$REPO/sbom.json" "$IMAGE_SBOM_MAX_BYTES" "$max_packages" "$trivy_dir/packages.jq"
  rc=$?
  OP_STDOUT=/dev/null
  case "$rc" in
    0) ;;
    4) image_fail too_large "the scanner's list is over $IMAGE_SBOM_MAX_BYTES bytes" ;;
    124) image_fail timeout "the run's clock ran out while the list was being read" ;;
    137) image_fail memory "reading the list was killed, most likely for running out of memory" ;;
    *) image_fail scanner "the scanner left no list of packages that could be read" ;;
  esac

  jq -c --arg scanner "$IMAGE_SCANNER" --argjson version "$RUNNER_VERSION" '. + {runner: $version, scanner: $scanner}' \
    "$list" >"$OUT/image-result.json" || image_fail scanner "the list of packages could not be read"
  gzip -c -n "$OUT/image-result.json" >"$OUT/image-result.json.gz"
  if [ "$(wc -c <"$OUT/image-result.json")" -gt "$IMAGE_REPORT_MAX_BYTES" ] ||
    [ "$(wc -c <"$OUT/image-result.json.gz")" -gt "$IMAGE_WIRE_MAX_BYTES" ]; then
    image_fail too_large "the package list is over the $IMAGE_WIRE_MAX_BYTES bytes compressed, or $IMAGE_REPORT_MAX_BYTES plain, that the platform takes"
  fi
  image_upload
}

# ---------------------------------------------------------------------------
# The bootstrap: one GET of the one URL the task was started with. Everything the
# task needs comes back over HTTPS and nothing of it was in the RunTask request. The
# URL goes to curl through a file, like the result URL later. ?runner=3 tells the
# platform which runner this is, so a session is only ever given to one that knows
# what a session is.
# ---------------------------------------------------------------------------
if [ -n "$PROXY_ENDPOINT" ]; then
  # Until the bootstrap is claimed the only credential is the URL's own signature, good
  # for the platform host and nothing else.
  # The path names what is being started: `/verifier/<id>/..` a run, and `sessions/`, `scans/`,
  # `lockfiles/` or `images/` before the id a session, a scan, a lockfile run or an image scan. The
  # proxy user is `<kind>:<id>`.
  BOOTSTRAP_RE='/verifier/((sessions|scans|lockfiles|images)/)?([^/?#]+)/([^/?#]+)/bootstrap([?#].*)?$'
  if [[ "$BOOTSTRAP_URL" =~ $BOOTSTRAP_RE ]]; then
    case "${BASH_REMATCH[2]}" in
      sessions) pre_kind=session ;;
      scans) pre_kind=scan ;;
      lockfiles) pre_kind=lockfile ;;
      images) pre_kind=image ;;
      *) pre_kind=run ;;
    esac
    proxy_url "$pre_kind:${BASH_REMATCH[3]}" "${BASH_REMATCH[4]}"
    RUNNER_PROXY_URL=$REPLY
  else
    log "the bootstrap URL names no run, session, scan, lockfile run or image scan, so the proxy cannot be authenticated to"
    exit 1
  fi
fi
with_query "$BOOTSTRAP_URL" "runner=$RUNNER_VERSION"
if ! curl_config "$BOOTSTRAP_CONFIG" "$REPLY"; then exit 1; fi
unset BOOTSTRAP_URL

bootstrap_code=000
for attempt in 1 2 3; do
  bootstrap_code=$(curl -sS --config "$BOOTSTRAP_CONFIG" -o "$BOOTSTRAP_FILE" -w '%{http_code}' --max-time 60) || bootstrap_code=000
  case "$bootstrap_code" in
    2??) break ;;
    000 | 5??) sleep 2 ;;
    *) break ;;
  esac
done
chmod 0600 "$BOOTSTRAP_FILE" 2>/dev/null
# The signature is worth nothing once the bootstrap is claimed, and is not kept.
rm -f "$BOOTSTRAP_CONFIG"
RUNNER_PROXY_URL=""

# Without the bootstrap there is no result URL, so nothing can be reported: the
# platform ends the run at its deadline.
case "$bootstrap_code" in
  2??) ;;
  *)
    log "the bootstrap was refused or unreachable ($bootstrap_code); nothing can be reported"
    exit 1
    ;;
esac

if jq -e '(.session | type) == "object"' "$BOOTSTRAP_FILE" >/dev/null 2>&1; then
  session_main
  exit 0
fi

if jq -e '.mode == "scan"' "$BOOTSTRAP_FILE" >/dev/null 2>&1; then
  scan_main
  exit 0
fi

if jq -e '.mode == "lockfile"' "$BOOTSTRAP_FILE" >/dev/null 2>&1; then
  lockfile_main
  exit 0
fi

if jq -e '.mode == "image"' "$BOOTSTRAP_FILE" >/dev/null 2>&1; then
  image_main
  exit 0
fi

if ! jq -e '(.repo_url | type == "string") and (.result_url | type == "string") and (.steps | type == "array") and (.files | type == "array")' "$BOOTSTRAP_FILE" >/dev/null 2>&1; then
  log "the bootstrap is not what the contract says; nothing can be reported"
  exit 1
fi

read_proxy_credentials "$BOOTSTRAP_FILE"
if ! curl_config "$RESULT_CONFIG" "$(jq -r .result_url "$BOOTSTRAP_FILE")"; then exit 1; fi
REPO_URL=$(jq -r .repo_url "$BOOTSTRAP_FILE")
REPO_TOKEN=$(jq -r '.repo_token // ""' "$BOOTSTRAP_FILE")
BASE_SHA=$(jq -r '.base_sha // ""' "$BOOTSTRAP_FILE")
WALL_CLOCK_SECONDS=$(jq -r '.wall_clock_seconds // 900' "$BOOTSTRAP_FILE")
MAX_OUTPUT_BYTES=$(jq -r '.max_output_bytes // 1000000' "$BOOTSTRAP_FILE")
STEPS_JSON=$(jq -c .steps "$BOOTSTRAP_FILE")
# The platform's static analysis rules, file name to text, when the run has an analysis
# command. Anything that is not an object stays a string, which the check below refuses.
RULES_JSON=$(jq -c 'if (.analysis | type) == "object" then (.analysis.files // {}) elif .analysis == null then {} else "invalid" end' "$BOOTSTRAP_FILE")
NETWORK=$(jq -r 'if has("network") then (if .network == true then "true" else "false" end) else "legacy" end' "$BOOTSTRAP_FILE")
json_string "$BOOTSTRAP_FILE" '.setup_done_url'
SETUP_DONE_URL=$REPLY
jq -c '{files: .files}' "$BOOTSTRAP_FILE" >"$PATCH_FILE"
# The token has been read; the response that carried it is not kept.
rm -f "$BOOTSTRAP_FILE"

case "$WALL_CLOCK_SECONDS" in '' | *[!0-9]*) WALL_CLOCK_SECONDS=900 ;; esac
case "$MAX_OUTPUT_BYTES" in '' | *[!0-9]* | 0) MAX_OUTPUT_BYTES=1000000 ;; esac
# The upload needs its own thirty seconds at the end.
DEADLINE=$((WALL_CLOCK_SECONDS - 30))

# ---------------------------------------------------------------------------
# Checks on the input.
# ---------------------------------------------------------------------------
if [ -n "$RUNNER_ERROR" ]; then fail_run "$RUNNER_ERROR"; fi
if [ -z "$REPO_URL" ]; then fail_run "the bootstrap named no repository"; fi
if ! rules_valid; then fail_run "the bootstrap's rule pack is not what the contract says"; fi
# A run may name no commit (the repository's HEAD, as version 2 did); one it names is a commit id,
# never a value git could read as an option.
if [ -n "$BASE_SHA" ] && ! [[ "$BASE_SHA" =~ ^([0-9a-f]{40}|[0-9a-f]{64})$ ]]; then
  fail_run "the bootstrap's base_sha is not a commit id"
fi

if ! do_clone; then fail_run "the repository could not be cloned"; fi

# ---------------------------------------------------------------------------
# The patch: already in hand, from the bootstrap.
# ---------------------------------------------------------------------------
if ! jq -e '(.files | type == "array") and (.files | length > 0) and (.files | length <= 20)' "$PATCH_FILE" >/dev/null 2>&1; then
  fail_run "the patch is not a list of 1 to 20 files"
fi
FILE_COUNT=$(jq '.files | length' "$PATCH_FILE")

if ! jq -e 'type == "array"' <<<"$STEPS_JSON" >/dev/null 2>&1; then
  fail_run "the bootstrap's steps are not a list"
fi

write_rules

# setup: once, before anything is judged.
use_step_env setup
SETUP_OK=true
while IFS= read -r entry; do
  [ -n "$entry" ] || continue
  run_step "$(jq -r .name <<<"$entry")" "$(jq -r .cmd <<<"$entry")" "$(jq -r '.index // empty' <<<"$entry")"
  if [ "$LAST_STATUS" != pass ]; then SETUP_OK=false; fi
done < <(commands_of setup)

if [ "$SETUP_OK" != true ]; then
  # Nothing can be judged on a tree that does not build.
  BASELINE_GREEN=false
  finish
fi

# Setup is over: the platform revokes the setup credential, and hands over the one for the
# commands after it only when the repository's setting allows them the network. A platform
# that did not take the message leaves the setup credential live, so no command runs.
if ! setup_done; then fail_run "the platform did not accept the end of setup, so no further command was run"; fi
use_step_env checks

# baseline: the repository's own tests on the unmodified tree, reported as ONE
# step however many commands there are (the platform accepts 20 steps). The first
# red command decides and ends the run: the change cannot be judged.
BASELINE_GREEN=true
BASELINE_STATUS=pass
BASELINE_MS=0
BASELINE_TEXT=""
BASELINE_SEEN=false
BASELINE_INDEX=""
BASELINE_LIMIT=""
while IFS= read -r entry; do
  [ -n "$entry" ] || continue
  BASELINE_SEEN=true
  BASELINE_INDEX=$(jq -r '.index // empty' <<<"$entry")
  run_step baseline "$(jq -r .cmd <<<"$entry")" "$BASELINE_INDEX" no no
  BASELINE_MS=$((BASELINE_MS + LAST_DURATION))
  BASELINE_TEXT=$LAST_EXCERPT
  if [ "$LAST_STATUS" != pass ]; then
    BASELINE_GREEN=false
    BASELINE_STATUS=$LAST_STATUS
    BASELINE_LIMIT=$LAST_LIMIT
    break
  fi
done < <(commands_of test)
if [ "$BASELINE_SEEN" = true ]; then
  record baseline "$BASELINE_STATUS" "$BASELINE_MS" "$BASELINE_TEXT" "${LAST_RC:-0}" "$BASELINE_INDEX" "$BASELINE_LIMIT"
fi

if [ "$BASELINE_GREEN" != true ]; then
  finish
fi

# the new test, on the tree as it was.
NEW_TEST_ENTRY=$(commands_of new_test | head -n1)
NEW_TEST_CMD=""
NEW_TEST_INDEX=""
if [ -n "$NEW_TEST_ENTRY" ]; then
  NEW_TEST_CMD=$(jq -r '.cmd // empty' <<<"$NEW_TEST_ENTRY")
  NEW_TEST_INDEX=$(jq -r '.index // empty' <<<"$NEW_TEST_ENTRY")
fi
HAS_TEST_FILE=$(jq '[.files[] | select(.test == true)] | length' "$PATCH_FILE")
if [ -n "$NEW_TEST_CMD" ] && [ "$HAS_TEST_FILE" -gt 0 ]; then
  apply_or_end tests
  run_step new_test_fails_before "$NEW_TEST_CMD" "$NEW_TEST_INDEX" yes
  revert_written
else
  record new_test_fails_before skipped 0 "the proposal adds no test, or the profile has no command that runs only the new test"
fi

# the patch.
apply_or_end all

while IFS= read -r entry; do
  [ -n "$entry" ] || continue
  run_step "$(jq -r .name <<<"$entry")" "$(jq -r .cmd <<<"$entry")" "$(jq -r '.index // empty' <<<"$entry")"
done < <(commands_of check)

while IFS= read -r entry; do
  [ -n "$entry" ] || continue
  run_analysis_step "$(jq -r .name <<<"$entry")" "$(jq -r '.index // empty' <<<"$entry")" "$(jq -r .cmd <<<"$entry")"
done < <(commands_of analysis)

while IFS= read -r entry; do
  [ -n "$entry" ] || continue
  run_step "$(jq -r .name <<<"$entry")" "$(jq -r .cmd <<<"$entry")" "$(jq -r '.index // empty' <<<"$entry")"
done < <(commands_of test)

if [ -n "$NEW_TEST_CMD" ] && [ "$HAS_TEST_FILE" -gt 0 ]; then
  run_step new_test_passes_after "$NEW_TEST_CMD" "$NEW_TEST_INDEX"
else
  record new_test_passes_after skipped 0 "the proposal adds no test, or the profile has no command that runs only the new test"
fi

finish
