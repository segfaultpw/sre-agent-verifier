# Verifier runner contract

One verification is one container start. The container fetches what it needs from one
URL, clones a repository at a base commit, runs the repository's own commands before
and after a proposed patch, reports what happened to a one-time URL and exits. The same
image runs on SRE Agent's hosted verifier (an ephemeral container task) and on
infrastructure a customer owns; nothing in it is specific to one account.

A runner of version 3 can also serve a **session**: one container start, one clone and a
sequence of jobs for one fix, each reported on its own URL, until the platform ends the
session (see "Session mode (runner version 3)" below). A run is unchanged by that: a
version 3 runner given a run bootstrap does what a version 2 runner did, and a version 2
platform keeps working against a version 3 runner.

A runner of version 4 can also serve a **scan**: one container start, one clone of a
repository at a pinned commit, the platform's static analysis rules run over it by semgrep, and
the findings reported once (see "Scan mode (runner version 4)" below). Runs and sessions are
unchanged by that: a version 4 runner given a run or a session bootstrap does what a version 3
runner did. A scan runs none of the repository's commands.

A runner of version 5 can also serve a **lockfile run**: one container start, one clone of a
repository at a pinned commit, one package manager command that the runner chooses itself to move named
packages to named versions in a lockfile, and the lockfile and its manifest reported back (see "Lockfile
mode (runner versions 5 and 6)" below). Runs, sessions and scans are unchanged by that: a version 5 runner given
one of their bootstraps does what a version 4 runner did.

A runner of version 6 adds five lockfile kinds to the lockfile run: uv, Poetry, Pipenv, Cargo and Bundler
(see "The kinds of version 6"). Everything a version 5 runner was given still works with version 6 and starts
the same commands.

A runner of version 7 can also serve an **image scan**: one container start, no repository, one container
image pulled from its registry and the list of its packages reported once (see "Image mode (runner version
7)" below). Every earlier mode is unchanged by that: a version 7 runner given a run, session, scan or
lockfile bootstrap does what a version 6 runner did.

The platform starts the task, mints the token and URLs, serves the two URLs and judges
what a result may contain. This file is the other half: what the runner reads, what it
does and what it sends back.

## Environment the platform sets

Exactly one variable, as an ECS container override. A change here is a change to the
platform's task request and to the test that lists it, and it must never be a
credential: the RunTask request is returned by `ecs:DescribeTasks` and recorded in the
verifier account's CloudTrail.

| variable | meaning |
| --- | --- |
| `BOOTSTRAP_URL` | a signed, single-claim `GET` that expires in minutes (the startup margin, 300 seconds by default) |

The URL carries an HMAC signature over the run, its organization, its expiry and the
purpose. It answers once. A second claim, or a claim after the expiry, is refused, so
once the task has started (or the minutes have passed) the URL in the RunTask request is
worth nothing to anyone who reads it later. The task is given **no** platform secret and
**no** write credential, and its task role has no permissions.

The runner reads `BOOTSTRAP_URL`, writes it to a mode-600 file only root can open, unsets
it, and passes it to `curl` with `--config`, so it is on no command line. The same is true
of the result URL below.

## The bootstrap response

The runner fetches the bootstrap with the query parameter `runner=7` (its version) added to
the URL, every time. A version 2 platform ignores the parameter. A platform that can serve
sessions gives a session only to a request that carries `runner=3` or more, one that can
serve scans gives a scan only to a request that carries `runner=4` or more, and one that can serve
lockfile runs gives a lockfile run only to a request that carries `runner=5` or more, so a runner
that does not know what a session, a scan or a lockfile run is is never given one. A lockfile run of one of
the five kinds of version 6 is given only to a request that carries `runner=6` or more, and an image scan
only to a request that carries `runner=7` or more.

```json
{
  "repo_url": "https://github.com/<owner>/<repo>.git",
  "repo_token": "a read-only GitHub installation token for this one repository",
  "base_sha": "the commit to check out",
  "result_url": "a one-time PUT that takes the result JSON",
  "wall_clock_seconds": 900,
  "max_output_bytes": 1000000,
  "steps": [{"index": 0, "name": "tests", "kind": "test", "cmd": "mix test"}],
  "files": [{"path": "lib/a.ex", "content": "...", "test": false}],
  "analysis": {"rule_pack": "v1-3fa9c012", "files": {"missing-timeouts.yml": "rules: ..."}},
  "proxy": {"user": "run:<id>", "runner": "<secret>", "setup": "<secret>"},
  "setup_done_url": "a one-time PUT the runner makes once the last setup command has ended",
  "network": false
}
```

* `repo_token` is minted at the moment of the claim (`contents: read`, one repository,
  nothing else) and is stored nowhere on the platform.
* `steps` are the profile's commands in order, at most 12, each with its `index` in the
  run's own list. The new-test command has `{test_files}` already replaced by the quoted
  paths of the proposed files the runtime's own runner would collect; a new-test command
  with nothing to name is left out.
* `files` are the proposed files, at most 20; `test` marks test code (written before the
  unmodified-tree run so the new test has what it needs).
* `analysis` is present only when the run has an `analysis` command. `files` is the
  platform's static analysis rule pack, file name to text, and `rule_pack` its version
  (the rules travel with the platform's release and never with an image). The runner refuses a pack that is not an object of at most 20 files
  named `[a-z0-9][a-z0-9-]{0,60}.yml`, each a string of at most 20,000 bytes, with a
  runner error that names the rule pack, before it clones anything. It writes the files, as
  root and mode 0644, to a directory of its own (`$WORK/rules`) that no command can write to,
  and expands `{rules_dir}` in analysis commands to it. In an analysis command the platform
  has already replaced `{touched_files}` with the quoted paths of every file of the patch
  (a command that names them and has none is left out, as a `new_test` command is) and
  `{rule_pack}` with the version.
* `proxy`, `setup_done_url` and `network` are the network rule, below. A run bootstrap
  without them, as a version 2 platform sends it, gives every command the task definition's
  proxy variables, exactly as before.
* If the bootstrap is refused or unreachable there is no result URL, so nothing can be
  reported: the runner exits `1`. A hosted run ends at its deadline; a customer-run's job
  does not wait that long: the platform ends it as `error` / `start_failed` the moment its
  bootstrap URL expires, and the pull request says the verifier collected the job but its
  task never started.

Variables baked into the image or set by a test, never by the platform:
`VERIFIER_RUNTIME`, `VERIFIER_STEP_ENV_FILE` (default `/etc/verifier/step.env`),
`VERIFIER_WORKDIR` (default `/work`), `VERIFIER_SANDBOX_USER` (default `sandbox`) and
`VERIFIER_ALLOW_UNPRIVILEGED` (tests only). `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY`
(and lower-case forms) may come from the task definition; they are forwarded to the
commands, subject to the network rule below. `VERIFIER_PROXY_URL` is the one more variable
of the task definition (never of the RunTask request): on the hosted verifier it names the
egress proxy as `host:port` (an `http://` prefix is accepted) and switches the runner to
per-run proxy secrets; a value that is not a host and port ends the runner with exit `2`.
The runner reads no other environment variable.

## Command kinds

| kind | when it runs |
| --- | --- |
| `setup` | once, on the unmodified tree, before anything is judged |
| `test` | the repository's tests: first on the unmodified tree (the baseline), then again after the patch |
| `check` | formatter, linter, after the patch |
| `analysis` | static analysis on the files the patch touches, after the checks and before the tests (at most four). Its findings are evidence for the person reading the pull request and never a verdict: a nonzero exit is a `fail` step that the platform shows as "findings" and does not count against the change. Exit 127, the shell's "command not found", is reported `skipped`: the tool is not in this image, which is not a finding. Every image carries `semgrep` (see "Images"), on the PATH of the commands; a rule pack's rules are read from `{rules_dir}` |
| `new_test` | only the new test files: on the tree with only the patch's test files applied, expecting it to fail, then after the full patch, expecting it to pass |

Command names are `[a-z][a-z0-9_]{0,39}` and never `baseline`, `new_test_fails_before`,
`new_test_passes_after`, `clone` or `patch`: those are steps the runner reports itself.

## What the runner does

1. Refuses to run commands unless it can separate them from its own secrets: it must
   start as root (the images do) so it can run every command as the unprivileged
   `sandbox` user, or the test knob must be set. A sandbox user whose uid or primary group is 0
   is refused too: every command would run as root (or in root's group) and the uid-wide kill below would end the runner.
2. Fetches the bootstrap, once.
3. Clones: `git init`, `git fetch --depth 1 origin $BASE_SHA`, `git checkout`, into a
   root-owned staging directory nobody else can reach. The token (and, on the hosted
   verifier, the proxy and its secret) is given to that one command through git's
   environment configuration, so it is written to no file and no git config and is on no
   command line. The fetch is held to the run's clock; one the clock cuts off is a `clone` step with status
   `error` and the excerpt "the clone was cut off by the clock". The tree is then handed to the
   unprivileged user and moved into place with one rename: root never writes inside a
   directory that user can write. Step `clone`.
4. Checks every path in the patch again (no absolute path, no `..`, no `.git`, no doubled
   or trailing separator, no `{` or `}`, no line break, no symbolic link on the way), because the runner decides where it
   is written. At most 20 files. Every write to the tree from here on (the patch, taking it
   back) is made by the unprivileged user, from a copy of the content that only root can
   write, and every git command the runner runs on the tree (`git ls-files` to learn whether
   a path is tracked, `git checkout -- <path>` to take it back) runs the way a step runs,
   below.
5. Runs the `setup` commands. A failure ends the run with `baseline_green: false`. When
   the bootstrap carried a `setup_done_url`, the runner then `PUT`s `{}` to it, and the
   answer may carry `{"proxy": {"checks": "<secret>"}}` (the network rule, below).
6. Runs the `test` commands on the unmodified tree, reported as ONE step named
   `baseline`. The first failure sets `baseline_green: false` and ends the run: the change
   cannot be judged.
7. If the patch has a test file and the profile has a `new_test` command: writes only the
   test files, runs the command expecting it to **fail** (step `new_test_fails_before` is
   `pass` when it failed, `fail` when the new test passed on the unmodified tree, which
   proves nothing), and restores the tree. Otherwise the step is reported `skipped`.
8. Writes the whole patch, runs the `check` commands, the `analysis` commands, the `test`
   commands and, if it ran before, `new_test_passes_after`. The analysis commands are the
   only ones that read the rule pack, and they run like every command: as the unprivileged
   user, in a session of their own, with the rebuilt environment, killed with everything
   they started.
9. Uploads the result and exits `0`. A refused upload exits `1`. A missing
   `BOOTSTRAP_URL` exits `2`: nothing can be fetched. So does a runner that is root and finds
   a program it runs as root, or a directory it looks the program up in, owned by somebody but
   root or writable by group or other (see "What the runner executes"): it logs the place and
   starts nothing, because no result URL has been read yet.

The runner never reads another variable, never writes outside its workspace, never
pushes, comments or opens anything, and never makes a request other than the bootstrap
`GET`, the clone, the `PUT` of `setup_done_url` when there is one and the one `PUT` of the
result (and whatever the repository's own commands do). A session makes the requests listed
under "Session mode (runner version 3)" instead of the one `PUT`.

## What a command sees, and what it leaves behind

Each command is started as the unprivileged user, in **its own session**, with an
environment rebuilt from scratch: `PATH`, `HOME`, `LANG`, `CI=true`, `TERM`,
`GIT_TERMINAL_PROMPT`, the proxy variables, and the lines of the image's `step.env`. It
sees nothing the container was started with, and because the runner is root and the command
is not, it cannot read the runner's `/proc/<pid>/environ` either. The runner's own
directory is mode `0700`, and the files in it that hold a URL are mode `0600`.

When a command ends, **everything it started is ended with it**: the runner sends
`SIGTERM` and then `SIGKILL` to the command's process group (a `kill` to the negative group id), and then
`SIGKILL` to every process the unprivileged user still owns, which catches a daemon that
left the group with a session of its own, and waits until none is left. Nothing a command
leaves behind can keep running into the next step, hold the result open, read what the
runner holds or race the runner's own work. (When the runner is not root, as in the host
tests, the group is all there is and nothing else is signalled.)

The runner's own operations on the tree get the same treatment, because the repository's
commands can plant what they run: a `post-checkout` hook in `.git/hooks`, a `core.hooksPath`
or `core.fsmonitor` or a filter in `.git/config` or the home directory's `.gitconfig`, a FIFO
where a patched file goes. Each operation runs as the unprivileged user in its own session,
under the run's clock, with an environment of its own (`HOME` that does not exist,
`GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`), git itself started with
`-c core.hooksPath=/dev/null -c core.fsmonitor=false` (command-line settings outrank the
repository's own), and everything it started is ended when it returns. An operation the clock
cuts short is reported as a `timeout` of the runner's own `patch` step, which the platform
reads as a limit. The helper that sends the uid-wide `SIGKILL` runs with an empty
environment: `env -i` starts it, as root, before it becomes the unprivileged user.

### What the runner executes

The runner is root and the repository's commands are not, so a program the runner starts as
root must never be one the unprivileged user could have written or replaced. Two rules hold,
and the images and `verifier/test/contract.sh` prove both:

* **One fixed `PATH` for everything root runs.** The first statements of `run.sh` set
  `PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin` before any command runs
  and nothing sets it again. The image's `PATH` (a language toolchain's directories first) is
  kept aside and given to the repository's commands only, who run as the unprivileged user; the
  runner's own operations on the tree (which also run as that user) get the fixed one. The
  shell a command is started with is the runner's own bash by absolute path, not a name looked
  up.
* **Nothing root executes can be changed by anyone but root.** When the runner starts as root
  it checks, before it reads the bootstrap, that every directory of that `PATH`, every program
  it starts as root by name (the `ROOT_TOOLS` list in `run.sh`, with every link followed) and
  every directory above those is owned by root and writable by neither group nor other (a
  sticky or setgid bit does not excuse a group or other write bit). A failure is logged by
  path and the runner exits `2` before any command has run. Nothing of the repository has run at
  that point, so this is a check of the image, not a race.

The images keep their half of it: `verifier/harden-writable.sh` runs in every image and
removes the write bits of every directory outside the places below that the unprivileged user
could write (the Go image's GOPATH directory and the PHP image's web root, both mode `1777` in
their bases; `/run/lock` in every one), and `verifier/test/image_audit.sh` asks the kernel, as
the unprivileged user, what it can write in the built image: nothing on the runner's or the
image's `PATH`, nothing the runner executes or reads its configuration from, and nothing
outside its home, `/tmp`, `/var/tmp`, `/dev/shm` and `/dev/mqueue`. Go's `GOPATH` (and so
`go install`'s directory) is in the sandbox user's home, which root never puts on a `PATH`.

## Own limits (second line behind the platform's reaper)

* wall clock: `wall_clock_seconds` minus 30 seconds for the upload. A command that is still
  running when it runs out is ended the way every command is ended (group, then user), and
  its step is `timeout`; the cap holds whatever the command does with signals;
* output: each command's combined output is cut at `max_output_bytes`; such a step is
  `limit` with `limit: "output"`, which the platform reads as "output too large", not as a
  failing change;
* memory: a command killed with `SIGKILL` (exit 137) when the runner's own clock did not do
  it is `limit` with `limit: "memory"`: that is what the kernel's out-of-memory killer does
  to a step;
* result size: the excerpts are shortened so the whole result stays under the 64 KB the
  platform accepts.

## The result

```json
{
  "schema": 1,
  "baseline_green": true,
  "steps": [
    {"name": "tests", "status": "pass", "duration_ms": 1234, "excerpt": "...", "exit_code": 0, "index": 1}
  ],
  "runner": {"runtime": "elixir", "version": 7},
  "runner_error": "only when the run could not start"
}
```

`runner.version` is the runner's own version, whatever the mode: a run, a session job, a ready report, a
scan, a lockfile result and an image result all carry the version of the runner that wrote them (7 in this release; it was
3 when sessions were introduced, 4 when scans were and 5 when lockfile runs were). A lockfile or image result carries it as the bare number
(`"runner": 7`), the shape the platform's reader takes, not as this object.

Status is one of `pass`, `fail`, `error`, `timeout`, `limit`, `skipped`. A step of the
profile carries its `index` in the run's command list, and **never the command's text**:
the platform already holds the command (it came from the profile), shows it from its own
copy, and a result must not depend on how long a command is. At most 20 steps; the runner
adds `clone`, `baseline`, `new_test_fails_before` and `new_test_passes_after` to the
profile's commands (at most 12), so a full profile is 16 steps. The result is
**untrusted** and the runner never says whether it succeeded: the platform bounds it (64 KB,
20 steps, 4000 characters of excerpt, an index inside the run's list), redacts it and judges
it (`ResultValidator.outcome/2`). A run is `verified` only when the repository's own test
suite ran green on the unmodified tree (`baseline`) and again after the patch (every `test`
command, by index), nothing failed or hit a limit, and the new test failed before and
passed after. The runner's own `clone` step proves nothing, and a profile with no `test`
command is never `verified`: it ends `unverified` with the reason "no test suite
configured".

## The network rule and the proxy secrets

Whether a repository's commands may reach the network is a setting of the repository on the
platform (`check_network`, off unless an administrator turns it on). The runner does its
half of enforcing it by what it hands each command, in three phases:

| phase | commands | what they are given |
| --- | --- | --- |
| setup | `setup` | the network: the task definition's proxy variables, or on the hosted verifier the `setup` secret |
| checks | everything after setup: `check`, `analysis`, `test`, `new_test`, and the baseline of a run or of a session | the network only when the repository's setting allows it |

Setup ends at one point, the same in a run and in a session: after the last `setup` command and
before any other command (the baseline included), the runner `PUT`s `{}` to `setup_done_url` and
the platform revokes the `setup` secret there. A session's baseline therefore runs under the
`checks` rule, never under the `setup` secret.

**Hosted verifier** (`VERIFIER_PROXY_URL` set, and the bootstrap carries `proxy`). The task
can reach nothing but the egress proxy, and the proxy admits a request only with a secret the
platform lists as live for the host asked for. The secrets are per run or session, random,
and stored only as hashes on the platform:

* Before the bootstrap is claimed the runner authenticates to the proxy as `<kind>:<id>` (read from
  its own bootstrap URL) with the URL's `<signature>` segment as the secret. The path says the kind:
  `.../verifier/<id>/<signature>/bootstrap` is a `run`, and the same with `sessions/`, `scans/` or
  `lockfiles/` in front of the id is a `session`, a `scan` or a `lockfile` (`run:<id>`, `session:<id>`,
  `scan:<id>`, `lockfile:<id>`). A URL that has none of those shapes ends the runner with exit `1` before
  anything is sent. That credential reaches the platform host and nothing else.
* The bootstrap's `proxy` object holds `user`, `runner` and `setup`. The runner's own
  requests (the clone, every request to the platform) use `user` and `runner`, through
  `curl --config` and git's environment configuration, never on a command line and never in
  a command's environment.
* The proxy settings of a command reach it through a pipe its own shell reads and closes before
  it runs anything, never as an argument of `env`, `setpriv` or `bash`.
* `setup` commands get `HTTP_PROXY`, `HTTPS_PROXY` and the lower-case forms set to
  `http://<user>:<setup>@<host:port>` (percent-encoded), and `NO_PROXY` set to
  `localhost,127.0.0.1,::1` so a repository's tests still reach the services they start.
  The platform revokes the `setup` secret when `setup_done_url` is `PUT` (a run and a session
  alike), which happens before the baseline or any other later command runs, so a setup command
  that saves it to disk saves a secret that is dead before anything else runs. The runner cannot
  keep a setup command from writing what it was handed to a place a later command can read (both
  are the same unprivileged user); revoking it is the control, and the runner does not run another
  command when the platform did not take the message (a run ends with a `runner_error`, a session
  is reported on `ready_url` with one).
* Commands after setup get the same variables with the `checks` secret, which the platform
  hands over only in the answer to `setup_done_url`, and only when the repository's setting
  is on. Without it they get no proxy variable at all (not even `NO_PROXY`), and so no way to
  reach the network. A session bootstrap that carries `proxy` and no `setup_done_url` is
  refused (reported on `ready_url` as a `runner_error`) before anything is cloned.
* The proxy secret on the wire is HTTP Basic `Proxy-Authorization`, whose decoded value is
  `<kind>:<id>:<secret>` with `<kind>` `run`, `session`, `scan` or `lockfile`; the proxy splits at the last
  colon into the user `<kind>:<id>` and the secret. A secret therefore never contains a colon:
  every secret the platform mints (`runner`, `setup`, `checks`, and the bootstrap URL's
  signature) is URL-safe base64 without padding, the characters `A-Z a-z 0-9 - _`.
* Commands never reach the platform host, whatever the setting; only the runner's own
  requests do.

**Customer-run verifier** (no `VERIFIER_PROXY_URL`). The customer's network rules decide.
`setup` commands get the task definition's proxy variables. Commands after setup get them
only when the bootstrap says `"network": true`; a session bootstrap without the key means
`false`. The runner cannot stop a command that reaches the network some other way, and
promises nothing about it. A run bootstrap that has no `network` key at all (a version 2
platform) keeps the version 2 behaviour: every command gets the proxy variables.

## Session mode (runner version 3)

A session is one container start that serves several jobs for one fix. The platform runs the
repository's own commands for the fix agent while it works (`run_checks`): the fix is staged
in a job, the runner restores the tree, writes the job's files and runs the named commands.
The runner holds only the profile's commands: every job names commands by `index` and `kind` in
the session's snapshot, and the text the runner executes is the snapshot's, never a job's. A job
that names an index the snapshot does not hold, or a kind it does not hold for that index, is
refused; so is a job step that carries a `cmd` that is not the snapshot's text with the
placeholders below expanded. This amends "one run" above:
a session task serves one run of one organization and one repository, several jobs, and never
another run.

The session bootstrap carries `session` instead of `result_url` and `files`:

```json
{
  "session": {
    "ready_url": "one-time PUT for the clone, setup and baseline report",
    "setup_done_url": "one-time PUT the runner makes once the last setup command has ended",
    "next_url": "GET, valid until end_at, answers the next job",
    "end_at": "2026-10-21T12:30:00Z",
    "idle_seconds": 300,
    "job_seconds": 300,
    "setup_seconds": 600
  },
  "proxy": {"user": "session:<id>", "runner": "<secret>", "setup": "<secret>"},
  "network": false,
  "repo_url": "https://github.com/<owner>/<repo>.git",
  "repo_token": "a read-only GitHub installation token for this one repository",
  "base_sha": "the commit to check out",
  "steps": [{"index": 0, "name": "unit", "kind": "test", "cmd": "mix test"}],
  "analysis": {"rule_pack": "v1-3fa9c012", "files": {"missing-timeouts.yml": "rules: ..."}}
}
```

`repo_url`, `repo_token`, `base_sha`, `steps`, `analysis` and `max_output_bytes` are as in a run
bootstrap (`steps` is the session's whole command snapshot, at most 12; `analysis` and
`max_output_bytes` are optional). `base_sha` is required and is a commit id, 40 or 64 lower-case
hexadecimal characters (a run may omit it and get the repository's `HEAD`, as before; any other
value is refused with a `runner_error` before git sees it). `end_at` is an ISO 8601 UTC time, and
the three `_seconds` are whole numbers from 1 to 7200. A bootstrap that is not this shape is
reported on `ready_url` as a `runner_error` (when `ready_url` itself can be read) and the runner
exits `0`.

1. **Boot.** One clock, `setup_seconds`, for all of it. The runner clones `base_sha`, runs every
   `setup` command, `PUT`s `{}` to `setup_done_url` (the network rule, above), runs every `test`
   command on the unmodified tree (the session's baseline, under the `checks` rule) and `PUT`s
   the ready report to `ready_url`: the result schema (below) with the clone step,
   one step per `setup` command, and one step named `baseline` per `test` command, each with
   the `index` of its command. A red baseline does not end the session (the step says so and
   `baseline_green` is `false`); a failed `setup` command does: the runner reports it and
   exits `0`, and runs no job. A clone that fails is a `clone` step with status `error`, a
   `runner_error`, and the same exit.
2. **Setup done and the ready answer.** The answer to `setup_done_url` may carry
   `{"proxy": {"checks": "<secret>"}}` (the network rule); the answer to the ready report carries
   nothing the runner reads. A session whose `setup_done_url` the platform did not accept is
   reported on `ready_url` with a `runner_error` and no baseline, and the runner exits `0`. A
   ready report the platform answers `409` or `410` ends the runner with exit `0`; any other
   refusal with exit `1`. A one-time `PUT` (the ready report, setup done, a job result) is
   repeated after two seconds when it got no answer or a `5xx`, three attempts in all; a `409`
   that answers a repeat is taken as the first attempt having been stored (its answer was lost),
   and the platform must answer a second use of a one-time URL with `409`, whatever the body.
   A `409` on a first attempt is a refusal.
3. **Loop.** `GET next_url?after=<seq of the last job answered>` (`after=0` first), with a
   timeout of 40 seconds or the time left until `end_at`, whichever is less and at least one
   second (the platform holds a request up to 20 seconds):

   | next answers | the runner |
   | --- | --- |
   | `200` | runs the job |
   | `204` | asks again, after at least one second |
   | `410` | the session is over: exits `0` |
   | `404`, `429`, any `5xx`, no answer | waits 2, 4, 8 and then 20 seconds between attempts, and asks again |
   | any other answer | exits `1` |

   The runner makes no request after `end_at`, nor after `idle_seconds` without a job (counted
   from the ready report and from the end of each job), and exits `0` instead of waiting past
   either. A job it cannot report (no `seq`, no `result_url`, a `seq` not after the last one
   answered) is skipped and treated like a failed request.
4. **A job** is `{"seq": 3, "files": [{"path", "content", "test"}], "steps": [{"index",
   "kind", "cmd"}], "result_url": "one-time PUT"}`. `cmd` is optional; when a step carries it, it
   must be exactly the text the runner computes (below). Under the job clock (`job_seconds`, and
   never past `end_at`) the runner:
   * checks the job: at most 20 files (no path with a line break, `{` or `}`: a brace could spell a
     placeholder), at most 12 steps, every step an
     `index` and `kind` of the snapshot, `kind` one of `check`, `analysis`, `test`, `new_test`
     (`setup` is never rerun), and every `cmd` a string equal to the expansion of the snapshot's
     command. A refusal is a result with no steps and a `runner_error`, and the session goes on;
     the job's own text is never run, so a refusal is the only effect it can have;
   * restores the session to what the end of boot left, as the unprivileged user and with
     nothing it can write trusted (see "What the restore keeps" below): the whole git directory
     (configuration, hooks, index, objects, replace refs, alternates, grafts, `HEAD`) is put
     back from a copy taken right after the clone, the index is rebuilt and every tracked file
     is written again from the base commit, and every untracked path is removed except the
     paths `setup` left ignored, which the runner listed once, at ready, and matches by exact
     name (an ignore rule, attributes file or exclude file a job wrote decides nothing). A job
     therefore starts from the base commit plus its own files, whatever the previous job
     edited, committed, staged, ignored or left behind;
   * writes the job's files with the same path rules as a patch (no absolute path, no `..`,
     no `.git`, no symbolic link on the way);
   * runs the job's steps in kind order `check`, `analysis`, `test`, `new_test` (in the job's
     order within a kind), each as every command runs (unprivileged user, own session, rebuilt
     environment, ended with everything it started). The text is the snapshot's command with
     `{touched_files}` replaced by every file of the job and `{test_files}` by the files marked
     `test`, in the job's order, each path in single quotes with a single quote inside it
     written `'\''` and separated by one space, and `{rule_pack}` replaced by the bootstrap's
     `analysis.rule_pack`; every placeholder is replaced in one pass over the snapshot's text, so
     a replacement is never searched for placeholders again; a command that names a placeholder
     that would be empty is not run and is reported `skipped`. Each path reaches the command as one
     single-quoted word, whatever characters it holds (spaces, `$(...)`, `;`, `*`, quotes). The step is reported under the snapshot's `name` for that `index`,
     with the `index`; `analysis` steps expand `{rules_dir}` as in a run;
   * `PUT`s the result to `result_url`: the result schema with the runner's own `runner.version`
     (see "The result"), steps by `index`, no baseline, no URL and no secret. A result answered `410` ends the runner with
     exit `0`; any other refusal with exit `1`.
5. **The end.** The session ends, with the runner exiting `0`, when the platform says `410`, at
   `end_at`, after `idle_seconds` without a job, after a job in which a command was cut off by
   the job clock (a `timeout` step; the platform stops the task as well), and when the tree
   cannot be restored (the result then carries a `runner_error`). Whatever ends a session, no
   command is left running.

Every URL and secret of a session lives in a mode 0600 file only root can open, like a run's.
Nothing but the runner's own `curl` and `git` is ever handed one, and on no command line.

### What the restore keeps between two jobs

The restore is the only boundary between two jobs of one session, so it is stated exactly. Every
command, `setup` included, runs as the same unprivileged user, which owns everything the restore
reads back. Nothing a job writes is trusted: what is put back comes from copies the runner made
as root (a copy of the git directory right after the clone, the list of ignored paths and a
manifest of the places below, both at ready) in a directory the unprivileged user cannot write.

Gone before the next job:

* processes (every one the unprivileged user owns), SysV shared memory, semaphores and message
  queues;
* the git directory as the clone left it (a replace ref, `objects/info/alternates`,
  `info/grafts`, a commit, a stash, a branch, a hook, a configuration entry, a forged or deleted
  object, a `.git` that was replaced or locked);
* every tracked path (content, mode, type), every untracked path that is not one of the ignored
  paths below (nested repositories included), every `.gitattributes`, `.gitignore` or exclude
  rule a job wrote;
* in the unprivileged user's home, `TMPDIR` (`$WORK/tmp`, set for every command of a session),
  `/tmp`, `/var/tmp`, `/dev/shm`, `/run/lock` and `/dev/mqueue` (and the home of the sandbox user
  in the image): every file or directory the unprivileged user owns that was not there at ready
  or is not exactly as it was (path, type, mode, size, mtime and ctime, which a process cannot
  set). `/run/lock` is mode `1777` in a stock Debian or Ubuntu and `/dev/mqueue` is a mount the
  container runtime adds, so both are in the list although the images make the first unwritable.

Kept, on purpose, because they are the dependency and build caches that make a session fast:

* the paths `setup` and the baseline left ignored (`git ls-files --others --ignored
  --exclude-standard --directory`, taken at ready, matched by exact name), **and whatever a job
  writes inside them**: a later job reads a cache an earlier job changed. The platform's final
  verification is a fresh clone and never reads them;
* the files and directories in the home and temporary places above that setup or the baseline
  left and no job changed. A file a job changed or deleted is not brought back: a changed one is
  removed, a deleted one stays deleted (the next command refetches or rebuilds it).

**What persists, stated as a whole.** Two kinds of thing persist from one job to the next, and
both are listed above: the paths `setup` and the baseline left ignored (and whatever a job
writes inside them), and the files and directories `setup` or the baseline left in the home,
`TMPDIR`, `/tmp`, `/var/tmp`, `/dev/shm`, `/run/lock` and `/dev/mqueue` that no job changed.
Nothing else the unprivileged user can write persists unrestored, because the images leave it
nothing else to write: the work directory (mode `0711`), the rule pack, the runner's own files
and every other directory are root's and closed to group and other, which
`verifier/test/image_audit.sh` checks in every built image. A second mount an operator adds (a
volume, a `tmpfs`) is the operator's to account for. Separately from persistence, **root never
executes anything from a place the unprivileged user can write**, restored or not: see "What the
runner executes".

## Scan mode (runner version 4)

A scan reads one repository at one commit with the platform's static analysis rules and reports
what the rules match. It exists for repositories too large for the platform to read in
pieces: the platform starts the same image on the hosted verifier, as it starts a run.

**A scan runs none of the repository's commands.** No `setup`, `check`, `test`, `new_test` or
`analysis` command of a profile reaches this mode, a scan bootstrap that carries `steps` or
`files` has them ignored, and the only program started over the tree is semgrep, which parses
the files it is pointed at and runs none of them. It is started like every command is (the
unprivileged `sandbox` user, in its own session, with a rebuilt environment, ended with everything
it started) and is given **no proxy variable at all**: no network, whatever the task definition
sets. Nothing is written back to the repository: the runner makes no commit, no push and no
request but its own, and a scan that changed the work tree is not reported.

```json
{
  "mode": "scan",
  "repo_url": "https://github.com/<owner>/<repo>.git",
  "repo_token": "a read-only GitHub installation token for this one repository",
  "base_sha": "the commit to scan, 40 or 64 lower-case hexadecimal characters",
  "result_url": "a one-time PUT that takes the scan result",
  "setup_done_url": "a one-time PUT the runner makes once the clone has ended",
  "wall_clock_seconds": 1800,
  "analysis": {"rule_pack": "v1-3fa9c012", "files": {"missing-timeouts.yml": "rules: ..."}},
  "proxy": {"user": "run:<id>", "runner": "<secret>"}
}
```

* `mode` is `"scan"`. A bootstrap with no `mode`, or any other value, is a run (or a session)
  bootstrap as before.
* `base_sha` is required and is a commit id (a scan never reads "the repository's `HEAD`");
  `result_url` and `setup_done_url` are required, and `analysis.files` is the platform's rule
  pack: the same shape and limits as a run's (at most 20 files named `[a-z0-9][a-z0-9-]{0,60}.yml`,
  each a string of at most 20,000 bytes), and at least one file. A bootstrap that is not this
  shape is reported on `result_url` as a `runner_error` before anything is cloned, and the
  runner exits `0`. `max_output_bytes` is not read: semgrep's output has the caps below.
* `proxy` holds the runner's own credential, `user` and `runner`, and nothing else is used: a
  scan has no `setup` secret and never receives a `checks` secret (an answer to `setup_done_url`
  that carries one is ignored). On the hosted verifier a scan bootstrap without both is
  reported as a `runner_error` before anything is fetched. Without `VERIFIER_PROXY_URL` (a
  runner of your own) the task definition's network rules decide what the runner itself reaches,
  and semgrep gets none of it.

What the runner does, in this order:

1. The same start as a run: it must start as root with an unprivileged user, and refuses
   (`runner_error`, exit `0` once the result URL is known) otherwise.
2. Fetches the bootstrap once, with `runner=4`, and checks it (above).
3. Clones `base_sha` as a run does, into the root-owned staging directory, with the token given
   to that one command through git's environment, and hands the tree to the unprivileged user.
   A clone that fails is a `runner_error` ("the repository could not be cloned").
4. The token is gone from the runner's process after the clone. The runner then `PUT`s `{}` to
   `setup_done_url`, and **the platform revokes the clone token there**. A platform that does not
   take the message (any answer but a 2xx) gets a `runner_error` and **semgrep is not started**:
   the token may still be live.
5. Writes the rule pack, as root and mode 0644, to `$WORK/rules`, a directory the unprivileged
   user cannot write to.
6. Runs, in the clone's root, as the unprivileged user:

   ```
   semgrep scan --config <rules dir> --json --quiet --metrics=off --timeout 30 --max-target-bytes 1000000 \
     --disable-version-check --oss-only --no-rewrite-rule-ids .
   ```

   with git's system and global configuration off and its hooks and file system monitor
   switched off, under the run's clock (`wall_clock_seconds` minus 30 seconds for the upload).
   Standard output (semgrep's JSON, at most 64 MiB) and standard error (at most 100,000 bytes)
   are kept apart, so a line of progress is never in the JSON. Exit `0` and `1` are a scan; the
   clock, the output cap, the kernel's out-of-memory kill, exit `127` (the shell's "command not
   found": the tool is not in this image, the scan's counterpart of a `skipped` analysis step) and
   any other status are each a `runner_error` that says so, with the tail of standard error and
   the first errors semgrep put in its JSON (that is where it says why it refused a rule) for
   the last. semgrep's own ignore rules apply (its default list leaves out `test/`, `tests/`,
   `vendor/`, `node_modules/`, minified files and the like), and so do a repository's own
   `.semgrepignore` and `nosem` comments: they are the repository's choice of what its scan
   sees. A rule's `fix:` is never applied.
7. Checks the tree is the commit it cloned: the runner lists (as the unprivileged user) every
   modified, deleted and untracked path, ignored ones included, and a scan that left any is a
   `runner_error` with no findings.
8. Reads the lines each finding covers from the tree **as the unprivileged user**: a path that is
   not a plain file inside the tree (a symbolic link, anything that resolves elsewhere) gets an
   empty `text`, and root never opens a path the repository named.
9. `PUT`s the result to `result_url` once, and exits `0`; a refused upload exits `1`.

The result:

```json
{
  "schema": 1,
  "findings": [
    {"rule_id": "missing-timeouts", "path": "lib/client.py", "start_line": 41, "end_line": 41,
     "text": "    resp = requests.get(url)\n", "message": "this call has no timeout"}
  ],
  "files_scanned": 412,
  "truncated": false,
  "runner": {"runtime": "python", "version": 6},
  "runner_error": "only when the scan did not happen"
}
```

* `rule_id` is the `id` of the rule in the pack (the runner asks semgrep not to prefix it with the
  rules directory), at most 200 characters. `path` is relative to the clone (at most 1,024
  characters, never absolute, never with a `..` or `.git` part). `start_line` and `end_line` are
  semgrep's own, from 1.
* `text` is the matched source, from `start_line` through `end_line` (at most 50 lines of it),
  at most 2,000 characters, with control characters other than tab and line feed removed and bytes
  that are not UTF-8 replaced. `message` is the rule's message, at most 500 characters. Both are
  the repository's and the pack's text and **untrusted**: the platform redacts them, and checks the
  range against the file before it believes a finding.
* Findings are ordered by path, line and rule, and at most 1,000 are reported. `truncated` is
  `true` when more were found than that, or when semgrep reported that it gave up on a file or a
  rule (a timeout or running out of memory): the scan is then not the whole answer.
* **The report is at most 2,000,000 bytes**, which is what the platform's result endpoint takes
  (it refuses a larger body and ends the scan `failed`). The report is compact JSON, and the
  runner keeps the longest run of leading findings whose encoded size, counted in bytes (a
  character can be four), fits that bound less 4,096 bytes for the rest of the report; a cut is
  `truncated: true`. The largest possible finding is about 15 KB, so over a hundred always fit; ordinary
  source (about 3.5 KB a finding) fits about 570.
* `files_scanned` is the number of files semgrep read (its `paths.scanned`).
* `runner_error` is present exactly when the scan did not happen or its result cannot be trusted,
  and then `findings` is `[]`, `files_scanned` is `0` and `truncated` is `false`. **A report with a
  `runner_error` is never "nothing found."**
* The report holds no URL or token. `runner.version` is the runner's own (see "The result"); scan mode
  has been in the runner since version 4.

## Lockfile mode (runner versions 5 and 6)

A lockfile run moves named packages to named versions in one lockfile of one repository, and reports the
lockfile and the manifest next to it. It exists for a repository whose fixes run on the platform's own
runner, where nobody's fix agent is there to run a package manager: the platform asks, the runner runs the
tool, and the platform commits what comes back. The platform starts the same image on the hosted verifier
as it starts a run.

**The bootstrap names no command, and the runner never takes one from it.** It carries an ecosystem, a
lockfile, its manifest and a list of `{name, version}`. What runs is a command the runner chooses
itself from a table keyed by the lockfile's file name (below), with the names and versions handed to it as
separate arguments of an argument vector: never through a shell string, `eval`, `sh -c` or an unquoted
expansion. The names and versions come from a customer's lockfile through the platform, so every one is
checked against a strict pattern for its ecosystem **before anything is cloned or run**, and one that does
not match refuses the whole bootstrap (nothing is cleaned, nothing is skipped).

```json
{
  "mode": "lockfile",
  "repo_url": "https://github.com/<owner>/<repo>.git",
  "repo_token": "a read-only GitHub installation token for this one repository",
  "base_sha": "the commit to check out, 40 or 64 lower-case hexadecimal characters",
  "result_url": "a one-time PUT that takes the result, gzip-compressed",
  "setup_done_url": "a one-time PUT the runner makes once the clone has ended",
  "wall_clock_seconds": 600,
  "max_output_bytes": 1000000,
  "lockfile": {
    "ecosystem": "npm",
    "lockfile_path": "web/package-lock.json",
    "manifest_path": "web/package.json",
    "updates": [{"name": "left-pad", "version": "1.3.0"}],
    "accepts_workspace_file": true
  },
  "proxy": {"user": "lockfile:<id>", "runner": "<secret>", "setup": "<secret>"}
}
```

`lockfile.accepts_workspace_file` is optional. Only the JSON value `true` says that the platform takes
`pnpm-workspace.yaml` back as a third file (see "npm, Yarn and pnpm" and the result). Absent or anything
else, the result holds at most the lockfile and the manifest, as before.

* `mode` is `"lockfile"`. `base_sha`, `result_url` and `setup_done_url` are required, as for a scan.
  `wall_clock_seconds` is optional (600 by default; any number is read down to a whole number and moved to
  the nearer end of 60 to 3600, so `-5` is 60 and `1e300` is 3600) and `max_output_bytes` is
  optional (1,000,000 by default): the one clock and the one output cap of the tool. The clock is one for
  everything the runner does after the clone, the check of the result included (it keeps 30 seconds of it for
  the upload).
* `lockfile.ecosystem` is the OSV name, `npm`, `Go`, `Hex`, `Packagist`, `PyPI`, `crates.io` or `RubyGems`
  (compared without regard to case).
  `lockfile_path` is relative to the repository, at most 300 characters of `A-Z a-z 0-9 . _ @ + ~ / -`,
  never absolute, never starting with `-`, never with a `..`, `.` or `.git` part, a `//` or a trailing `/`.
  `manifest_path` must be the file the table names for that lockfile **in the same directory**. **Go is keyed by
  `go.mod`**: `lockfile_path` ends in `go.mod` and `manifest_path` is the `go.sum` beside it (the file the
  platform stores as the dependency file); a `go.sum` as the lockfile is refused. At most 50 `updates`, at
  least 1, no package twice. A version is sent without a leading `v` (for Go the runner adds the one the
  command wants; one that carries a `v` is read the same way).
* `proxy` holds all three of `user`, `runner` and `setup` on the hosted verifier, and a bootstrap without
  them is refused before anything is fetched. In a lockfile run the platform's answer to `setup_done_url`
  revokes **the clone token only**: the tool runs with the `setup` credential, so the platform keeps `setup`
  live until it has stored the result (or the run ends), and an answer's `checks` secret is never used.

What the runner does, in this order:

1. The same start as a run (root, the unprivileged `sandbox` user, `runner=7` on the bootstrap request), and
   the checks above on the bootstrap, on the paths and on every name and version. A refusal is a result
   with status `failed` and a `runner_error` that says what was refused, and the runner exits `0`.
2. Clones `base_sha` as a run does, hands the tree to the unprivileged user, and `PUT`s `{}` to
   `setup_done_url`. A platform that does not take the message gets a `runner_error` and **no command is
   run**: the token may still be live.
3. Checks that the lockfile, the manifest and the directory are plain files and directories inside the tree
   (no link on the way), and reads the two files as the unprivileged user (a file over 16,000,000 bytes is
   refused). Those copies are what "changed" is judged against afterwards.
4. Runs the command (the table), as every command runs: the unprivileged user, its own session, a rebuilt
   environment, in the lockfile's directory, under the run's clock, and ended with everything it started. It
   has the network of the `setup` phase (the task definition's proxy, or on the hosted verifier the `setup`
   credential, which reaches GitHub and that runtime's registries and never the platform). No other command of
   the repository runs, and a `steps` or `files` the bootstrap carries is ignored.
5. Judges the result: a nonzero exit, the clock, the output cap, the kernel's out-of-memory kill and exit
   `127` ("not installed in this image") are each a `failed` result that says so. The excerpt of a nonzero exit
   is `the command failed (exit N)`, the hint where the kind has one (below), `: ` and then the tail of the
   log, cut so that the whole stays within the excerpt's 2,000 characters. The hint is first because the
   platform shows the start of the text.
6. Checks the tree: git's index is rebuilt from `base_sha` (so a flag the tool set on the index, such as
   `assume-unchanged`, hides nothing) and `git status` must list nothing but the lockfile and the manifest (and the workspace file, when the run changed it as "npm, Yarn and pnpm" says). A
   tracked file that differs is a failure; so is an untracked file that is not ignored by the repository,
   **unless** it sits in a directory the tool is known to fill: `node_modules/`, `.pnpm-store/`,
   `.yarn/cache/`, `.yarn/unplugged/`, `.yarn/install-state.gz` and `.yarn/build-state.yml` (at any depth) for
   npm, Yarn and pnpm, and `deps/` and `_build/` beside the lockfile for Mix. Files the repository's own
   ignore rules cover are not listed by git and so are not looked at. **This is a sanity check, not a
   boundary.** The tool runs as the owner of `.git`, so one that rewrites git's own files (its config, its
   attributes, a `.gitignore` that ignores itself, a replaced object) can hide a change from it. What bounds
   the result is that nothing but the two named files (and that workspace file) is ever read back and returned, each only as a plain
   file inside the tree.
7. Reads the lockfile and the manifest again as the unprivileged user (a link, or anything that is not a
   plain file inside the tree, is refused, and root never opens a path the repository named), and checks
   that **the lockfile names every requested package at the requested version**, whatever the tool said (for
   Go the versions are read from `go.sum`). The names and versions the file lists are written once, in one
   pass of a program of the unprivileged user that the run's clock ends, and each requested package is one
   whole-line lookup in that list, so the check costs the same for 1 package as for 50 and for a 16,000,000
   byte file as for a small one; the clock is looked at before the list is built and before each lookup, and a
   check that outlasts it is a `failed` that says the clock ran out. One package that is not listed is a
   failure whose excerpt says which (for Mix it adds that the version constraint in `mix.exs` may not allow
   it). A file that changed and that the platform would refuse (empty, holding a NUL byte or not valid UTF-8) is
   a `failed` that says so, not sent.
8. Reports once and exits `0`; a refused upload exits `1`. An answer of 409, 413, 415 or 422 to the result is
   final and is not retried (the run has ended on the platform's side); a network error or a 5xx is retried
   twice more after two seconds each.

The command table, keyed by the lockfile's file name. `<dir>` is the lockfile's directory (when it is not the
root of the repository the command is started as `env --chdir=<dir> ...`), `<specs>` is `name@version` for
each update, and `--` ends the options wherever the tool has it:

| Lockfile | Ecosystem | Command (argument vector) |
| --- | --- | --- |
| `package-lock.json` | `npm` | a sequence, see "npm, Yarn and pnpm" below |
| `yarn.lock` (Yarn 1 and Berry) | `npm` | a sequence, see below |
| `pnpm-lock.yaml` | `npm` | a sequence, see below |
| `go.mod` (with the `go.sum` beside it) | `Go` | `go get -- <name>@v<version>...`, then `go mod tidy` |
| `mix.lock` | `Hex` | `mix deps.update -- <names>` (the version comes from the manifest's constraint) |
| `composer.lock` | `Packagist` | `composer update --no-scripts --no-plugins --no-install --no-interaction --no-progress --ignore-platform-reqs --with-dependencies --with <name>:<version>... -- <names>`, and where that is not enough a second one, see "Composer" below |

The Yarn flavour is read from the lockfile as cloned (`__metadata:` is Berry, `# yarn lockfile v1` is Yarn 1;
anything else is refused). Yarn 1 has no lockfile-only mode and installs into `node_modules/`, which step 6
allows. When a second command exists (Go) it runs only when the first passed.

#### Composer

`--with` is a temporary constraint: `composer.json` is never changed by a lockfile run. `--with-dependencies`
moves the dependencies of the named packages except those the project requires itself. When the command fails
and Composer's own hint names `--with-all-dependencies`, it is run once more with `--with-all-dependencies
--minimal-changes` instead of `--with-dependencies`: every dependency of the named packages may move, within
`composer.json`, and only where the lock cannot be kept. An `ok` result of that second run starts its
`excerpt` with what else moved.

* A version `composer.json` does not allow (`must be a subset of the constraint in your composer.json`) is a
  `failed` (`reason` `held_by_dependents`) that names the package and the manifest's constraint.
* A second run that cannot be resolved either is an ordinary `failed`; the excerpt starts with Composer's
  "Problem 1".
* After the command, the old and new lockfile are compared (`packages` and `packages-dev` together). A package
  whose version is now lower, or changed in a way that cannot be compared (a branch such as `dev-main` to
  anything else), is a `failed` (`held_by_dependents`). So is a removed package that `composer.json` or a
  package with an unchanged version still requires, by its name or one it replaces or provides (something else
  took its place). A package the new versions no longer require may be removed, and packages may be added.
* `COMPOSER_POLICY_ADVISORIES_BLOCK=0` turns off Composer's refusal to resolve to a version with a security
  advisory: a package the update unlocks whose versions in range are all flagged would otherwise stop the
  fix. The project's malware, abandoned and cooldown policies stay as they are.

#### npm, Yarn and pnpm

A vulnerable package is usually one that only another package asks for, and none of these tools moves such a
package to an exact version by naming it (`npm install` adds it to the project, pnpm 11 and later answers
`ERR_PNPM_UPDATE_VERSION_ON_INDIRECT_DEP`, `yarn up --recursive` takes no version). The runner reads which
requested packages the lockfile holds **older on the target's major** (the "old copies"; a copy on another major
is never a reason to move anything) and then, stopping at the first command that fails:

0. For pnpm and Yarn, when something is old, the `.npmrc` of the repository root and of the lockfile's directory
   are read. A registry they name that asks for a credential the sandbox has not got ends the run before any
   command (`runner_error`, `reason` `private_registry`, the registry's host and nothing else): GitHub Packages,
   or a host whose `_authToken`, `_auth` or `_password` line takes its value from the environment or is empty,
   and in both cases no line holds a literal value for that host; a `@scope:registry` counts only when the
   lockfile holds a package of that scope. npm is not stopped: it moves a lockfile without asking about the
   private packages already in it.

1. A package the manifest names (`dependencies`, `devDependencies`, `optionalDependencies` or
   `peerDependencies`) on the target's major is moved with the tool's own command, and the manifest's range
   follows: `npm install --package-lock-only --ignore-scripts --no-audit --no-fund -- <specs>`,
   `pnpm update --lockfile-only --ignore-scripts --ignore-pnpmfile -- <specs>`,
   `yarn upgrade --ignore-scripts --ignore-engines --non-interactive --no-progress -- <specs>` (Yarn 1), or
   `yarn up --mode=update-lockfile -- <name>@<operator><version>` (Berry, keeping the range's `^`, `~` or
   exact form). One the manifest names on another major is the project's own and is not moved.
2. What still holds an old copy is pinned for one install and then released: an override keyed
   `<name>@^<major>` (npm always: npm 10 ignores a selector with a range), or for pnpm
   `<name>@>=<major>.0.0 <<version>` when the lockfile already holds a copy above the version on the same line,
   so that a dependent asking for more is not taken back down (npm `overrides`; pnpm 10 and earlier `pnpm.overrides`; pnpm 11 and later
   `pnpm-workspace.yaml`, which the file is restored to or removed from afterwards, after reading the
   workspace's own overrides with `pnpm config get overrides --json`), a Yarn Berry `resolutions` entry for
   each descriptor that holds an old copy, or a Yarn 1 `resolutions` entry `**/<name>` (`**/<parent>/<name>`
   when the lockfile also holds another major or a copy above the version). The entries of one package are
   written together, replacing the project's own for it. The install is `npm install --package-lock-only ...`,
   `pnpm install --lockfile-only --ignore-scripts --ignore-pnpmfile --no-frozen-lockfile`,
   `yarn install --ignore-scripts --ignore-engines --non-interactive --no-progress` or
   `yarn install --mode=update-lockfile`. The manifest is then put back and installed again: where every
   dependent's range allows the version, the lockfile keeps it and the manifest is unchanged. Berry resolves a
   released descriptor to the newest version of its range, so it is set to the version asked for with
   `yarn set resolution <descriptor> npm:<version>`, unless the descriptor's range starts above it.
   pnpm keeps the version of a peer dependency it installed by itself whatever an override says, so for what
   is still old pnpm does the same two installs once more, with the package also named in `devDependencies` at
   the exact version for the first of them (a package the project already names is left as it is). The same
   line is written for the install of step 3. None of it stays in the manifest.
3. A package some dependent's range does not allow is left pinned: **the override or resolution stays in
   `package.json`**, naming exactly that package at that version. The result says so (`overrides`, and the
   first sentence of `excerpt`). pnpm 11 and later keeps overrides in `pnpm-workspace.yaml`: without
   `accepts_workspace_file` the run is `failed` (`reason` `workspace_file`) and says that a dependency's range
   does not allow the version. A `catalog:` dependency is never moved by step 1.

   **The workspace file** (pnpm, `accepts_workspace_file` true, and only `pnpm-workspace.yaml` in the
   lockfile's directory). It is changed for good in two cases: with pnpm 11 and later when step 2 left an old
   copy, and with any pnpm when one of those copies is taken from a catalog (`catalog:`). First, each entry of
   `catalog` and `catalogs.<name>` for a requested package that is a plain `X.Y.Z`, `~X.Y.Z` or `^X.Y.Z` lower
   than the version asked for on the same breaking line is raised to it, keeping its operator, quotes and
   comment; nothing else of the file is touched, and an entry written another way is left. Then the installs of
   step 2 run again. What pnpm 11 and later still holds old gets an entry in the `overrides:` block of that
   file (the block is made when there is none, the file too; the project's own entries for that package on
   that major are replaced; a block written on one line is a `failed`). For pnpm 10 and earlier what is left
   goes to `package.json` as above. The file is returned only when it differs from the commit.
4. Afterwards, in place of step 7's "the version asked for": no old copy of a requested package may remain, and
   each requested package is listed at the version asked for **or a higher one on the same breaking line** (the
   major; below 1.0 the minor too; below 0.1 only the exact version), as happens when another package in the
   list, or one already there, asks for more. A package an old copy of which was there and which no longer has any
   copy on that major (its dependent was updated away from it) passes too. Both are reported in `resolved` and in
   the excerpt. A copy on another major may disappear only when every package that used it is gone or still uses
   that major; a dependent that now resolves to another major is a `failed` that names it (and so is a copy
   whose users the lockfile does not tell). A package the lockfile holds only on other majors than the target's
   is a `failed` ("never moved to another major"). A failure names who asks for the version that stays, with
   their range where the lockfile records it (a package and its version, or the project file).

### The kinds of version 6

| Lockfile | Ecosystem | Manifest | Image |
| --- | --- | --- | --- |
| `uv.lock` | `PyPI` | `pyproject.toml` | `python` |
| `poetry.lock` | `PyPI` | `pyproject.toml` | `python` |
| `Pipfile.lock` | `PyPI` | `Pipfile` | `python` |
| `Cargo.lock` | `crates.io` | `Cargo.toml` | `rust` |
| `Gemfile.lock` | `RubyGems` | `Gemfile` | `ruby` |

**The manifest of these five is never returned.** It is read before anything runs, put back where a tool
rewrote it, and compared at the end: one that differs is a `failed` with "the manifest could not be put
back, so the result was not used". `files` holds at most the lockfile.

The command of a kind is a **list of steps**, each a command, or the manifest written or put back. A command
that fails ends the list (what would have been put back still is), and a nonzero exit is reported with the
same hint as a version that was not reached, before the log. Every tool is called by its absolute path:
`/opt/lock-tools/bin/{uv,poetry,pipenv}`, `/opt/rust/bin/cargo`, `/usr/local/bin/bundle`. `<specs>` is
`name==version` for each update. `<dir>` is used as above.

| Kind | Steps |
| --- | --- |
| uv | when the image's Python does not satisfy `requires-python`, `uv python install X.Y` (started in the unprivileged user's home); then `env UV_PYTHON_DOWNLOADS=never uv lock --no-build --upgrade-package name==version ...` |
| Poetry | `uv venv --python <python> <home>/lockenv` (started in the home, with no `--seed`: no pip is fetched); `poetry add --lock --no-interaction --no-plugins -- <specs>`; `pyproject.toml` put back; `poetry lock --no-interaction --no-plugins` |
| Pipenv | `uv venv` as for Poetry; `pipenv upgrade <specs>` for the packages in the `default` section of `Pipfile.lock`, `pipenv upgrade --dev <specs>` for those in `develop` (one in both is in both, one in neither is refused); `Pipfile` put back. Then the lock's `_meta` is replaced by the one it had (its hash is of the `Pipfile` as it was) |
| Cargo | for each update and each locked copy of the crate on the target's breaking line (same major, or for `0.x` the same minor) that is lower than the target, `cargo update --manifest-path <repository>/<dir>/Cargo.toml name@old --precise version`, started in the home and not in the repository |
| Bundler | `Gemfile` written with the constant snippet below appended; `bundle lock --update <names> --conservative`; `Gemfile` put back; `bundle lock`. Then the lock's `RUBY VERSION` and `BUNDLED WITH` sections are replaced by the ones it had |

The snippet is constant text. Names and versions reach it through the environment variable `LF_PINS`
(`name=version,name=version`):

```ruby
pins = ENV.fetch("LF_PINS").split(",").to_h { |pin| pin.split("=", 2) }
dependencies.reject! { |dependency| pins.key?(dependency.name) }
pins.each { |name, version| gem name, "= #{version}" }
```

`<python>` is, for Poetry, the first `X.Y` in the lock's `[metadata] python-versions`; for Pipenv
`_meta.requires.python_version`, else `python_full_version` cut to `X.Y`; with none (or `*`) the image's own
`/usr/local/bin/python3`. For uv it is the image's Python when that satisfies `requires-python` (read from
`uv.lock`, else `pyproject.toml`), else the lower bound `X.Y`. An `X.Y` that is not `3.<one or two digits>`
is refused with "the Python version this project asks for is not one this runner uses, so nothing was run".
A `poetry.lock` whose header does not say it was generated by Poetry 2 is refused with "this poetry.lock was
not written by Poetry 2, so it was left as it is".

The hint of a version that was not reached, and of a tool that exited nonzero:

* Mix: `; the version constraint in mix.exs may not allow it`
* uv, Pipenv: `; the version constraint in <manifest> may not allow it, or a package has no wheel`
* Poetry, Cargo, Bundler: `; the version constraint in <manifest> may not allow it`

A lockfile must name every package at the requested version (at least one entry of it: other entries may stay at
another version). For PyPI names are compared as PEP 503 does
and trailing `.0` parts of a version are ignored (`2.2` is `2.2.0`); a Pipenv package has to be at the version
in every section it was in. For `Gemfile.lock` only the `GEM` sections count, and a platform suffix is cut.

**The environment**, on top of the image's `step.env` (and winning over it):

| Kind | Variables |
| --- | --- |
| uv | `UV_PYTHON_INSTALL_MIRROR=https://github.com/astral-sh/python-build-standalone/releases/download`, `UV_PROJECT_ENVIRONMENT=<home>/uv-env`, `UV_PYTHON=<python>`, `UV_PYTHON_DOWNLOADS=never` (the lock command), `UV_KEYRING_PROVIDER=disabled`, `UV_NO_PROGRESS=1` |
| Poetry | `UV_PYTHON_INSTALL_MIRROR` as uv, `VIRTUAL_ENV=<home>/lockenv`, `POETRY_KEYRING_ENABLED=false`, `POETRY_NO_INTERACTION=1` |
| Pipenv | `UV_PYTHON_INSTALL_MIRROR`, `VIRTUAL_ENV`, `PIP_ONLY_BINARY=:all:`, `PIPENV_DONT_LOAD_ENV=1`, `PIPENV_IGNORE_VIRTUALENVS=0`, `PIPENV_YES=1`, `PIPENV_NOSPIN=1` |
| Cargo | `RUSTC=/opt/rust/bin/rustc`, `RUSTC_WRAPPER=`, `RUSTC_WORKSPACE_WRAPPER=` (and `CARGO_HOME` from the image) |
| Bundler | `BUNDLE_VERSION=system`, `BUNDLE_APP_CONFIG=<home>/bundle-config`, `BUNDLE_GEMFILE=Gemfile`, `BUNDLE_PLUGINS=false`, `BUNDLE_FROZEN=false`, `BUNDLE_DEPLOYMENT=false`, `LF_PINS` |

The Poetry and Pipenv entry points also set `PYTHONSAFEPATH=1` and `PYTHONNOUSERSITE=1`.

**Which of these can run code the repository chooses, said plainly.** "Code" here means a `Gemfile`, a
gemspec, or the build backend or `setup.py` of a package. All of it would run as the unprivileged user, with
no clone token and the `setup` credential only.

* **Bundler** evaluates the `Gemfile`, which is Ruby, and the gemspecs it names. That is the same standing as
  `mix.exs`. The repository's `.bundle/config` is not read and `plugin` lines install nothing.
* **Poetry can build a source distribution** to read its metadata: for any package it has to read that has
  neither a wheel nor metadata served by the index, the requested ones and transitive ones alike, and from a
  `[[tool.poetry.source]]` the repository chooses, and any directory, file or repository that a package's
  metadata names. That runs the package's build script. These sources are not
  refused. `--no-plugins` stops `requires-plugins`, and a dependency of the project itself named by a
  directory, a file or a repository is refused before Poetry starts.
* **uv**: nothing known after the refusals below. `--no-build` stops every source distribution, direct or
  transitive.
* **Pipenv**: nothing known after the refusals below, on one assumption. `PIP_ONLY_BINARY=:all:` stops source
  distributions from an index, direct or transitive, but not a directory, file or repository that a package's
  metadata names (`Requires-Dist: name @ file://...`), and Pipenv builds that. So the only index is PyPI, and
  the assumption is that **PyPI does not accept uploads whose metadata carries direct references**.
* **Cargo**: nothing known. `cargo update` reads the index and builds no crate.

"Nothing known" rests on the refusals and on tests with the real tools (`tests/test_lockfile_real_tools.py`),
not on a proof about the tools. The check that refuses only parses TOML and JSON, with the image's Python in
isolated mode, reads at most 2,000,000 bytes of a manifest and 16,000,000 of a lockfile, and refuses a file
it cannot read or parse ("the project's files could not be read, so nothing was run"). It refuses more than
the tools would build.

What is closed:

* uv runs a committed `.venv/bin/python` and a program named by `.python-version`: it is given its own
  project environment and a named Python.
* uv builds the project and its workspace members when it cannot read their metadata as written, whatever
  `--no-build` says: a `dynamic` field, a `[tool.poetry]` table with no `dependencies`, or one requirement or
  marker it cannot parse is enough. So the root and every member must state it plainly: a `[project]` table
  with a `name`, a `version` and a `dependencies` list, no `[tool.poetry]` table, and every requirement (in
  `dependencies`, `optional-dependencies`, `dependency-groups`, `dev-dependencies`,
  `constraint-dependencies` and `override-dependencies`) a plain name, extras, version specifiers and marker.
  A `dynamic` that lists `version`, `dependencies` or `optional-dependencies` is refused as one that computes
  them; any other `dynamic`, and everything else here, as one that does not state them plainly. A workspace
  root with no `[project]` table is refused too.
* Members are found with hidden directories included, and `exclude` is not applied: every directory a
  `members` pattern matches is checked. No symlink is followed: a symlinked directory that a pattern matches
  or that a `**` would walk is refused. So are a pattern with anything but letters, digits and `._@+~/*?-`, one
  that leads out of the repository, more than 200 matched directories and a walk of more than 100,000 entries
  (the members sentence below).
* uv takes in the workspace of a directory above the lockfile: a `pyproject.toml` with a
  `[tool.uv.workspace]` table anywhere between the lockfile's directory and the root of the repository is
  refused (the parent sentence below).
* A `[tool.uv.sources]` entry may hold only `index`, `workspace`, `marker`, `extra` and `group`. A `path`,
  `git`, `url` or `editable` source, and a `name @ reference` requirement, are refused (the local sentence
  below).
  uv 0.14.0 was seen to refuse to build a path or an editable source under `--no-build` by itself; the runner
  refuses them all the same.
* Poetry builds a dependency of the project named by a directory, a file or a repository: a `path`, `file`,
  `git` or `url` key, or a `name @ reference` requirement, is refused with the same sentence. A requirement or
  dependency name that is not a plain one is refused (the plain sentence below).
* Pipenv builds a dependency written as a path, a file or a repository, in a table or in the KEY
  (`"name @ file:///..."`, `"-e ./dir"`), and `PIP_ONLY_BINARY` does not stop it. A string value holding a
  reference is refused too. In every category of the
  `Pipfile` (every top-level table but `source`, `requires`, `scripts` and `pipenv`) a key must be a package
  name, a string value `*` or version specifiers, and a table may hold only `version`, `extras`, `markers`,
  `index` and the environment marker keys (`sys_platform`, `python_version` and the rest). The same two
  sentences are used.
* Pipenv takes packages only from `https://pypi.org/simple` (a trailing slash is the same). A `source` in the
  `Pipfile`, and `_meta.sources` in `Pipfile.lock` (which outranks the `Pipfile` for part of what Pipenv does),
  must be absent or a list of tables whose `url` is exactly that and whose `verify_ssl` is absent or `true`. A
  `file:` URL, another host, a `$VAR` or `${VAR}`, credentials in the URL or anything that is not such a list is
  refused (the index sentence below).
* Pipenv reads a `pylock.toml` or `pylock.<name>.toml` in the lockfile's directory before `Pipfile.lock` and
  takes its index from it, so such a file, or a `[pipenv] pylock_name`, is refused (the pylock sentence below).
* The host tests of the runner stand a loopback index in for PyPI through `VERIFIER_TEST_PIPENV_INDEX`, which
  is read only by an unprivileged test runner (`VERIFIER_ALLOW_UNPRIVILEGED=1`). A root runner never reads it,
  and neither the bootstrap nor the repository sets a variable of the runner.
* Pipenv loads a `.env` file, which can set `PYTHONPATH`: it is told not to.
* `cargo update` runs a `rustc` or a credential program a `.cargo/config.toml` names (setting `RUSTC` does
  not stop the second): it is started outside the repository, so no configuration of the repository is read.
  A repository that needs its own registry configuration therefore fails.

The refusal sentences, each the whole `runner_error` and `excerpt` (`STATIC` stands for "write name, version
and dependencies in [project], remove dynamic and [tool.poetry], or update this lockfile with your own
runner"):

* dynamic: "a project in this repository computes its version or dependencies when it is built, and reading it
  would run its code, so nothing was run; STATIC"
* static: "a project in this repository does not state its name, version and dependencies plainly, so reading
  it could run its code, and nothing was run; STATIC"
* local: "a dependency of this project is a directory, file or repository that would be built, which runs its
  code, so nothing was run; depend on a release from a package index, or update this lockfile with your own
  runner"
* plain: "a dependency of this project is not written as a plain package name and version, so nothing was run;
  write it as a name with version specifiers, or update this lockfile with your own runner"
* parent: "a directory above the lockfile is a uv workspace, which would read projects this runner has not
  checked, so nothing was run; remove that workspace table, or update this lockfile with your own runner"
* members: "the uv workspace members are written in a way this runner does not follow, so nothing was run;
  list at most 200 plain directories of the repository, none reached through a symlink, or update this
  lockfile with your own runner"
* index: "this project names another package index than https://pypi.org/simple, or turns its certificate
  check off, so nothing was run; a private index needs your own runner"
* pylock: "this project has a pylock.toml, which Pipenv would take its index from, so nothing was run; remove
  it, or update this lockfile with your own runner"

The failure text of a tool (the excerpt) is bounded but **untrusted**: it holds what the tool and the
repository's own names said. The platform escapes it wherever it shows it.

For every kind of version 6, "the lockfile names a package at the version asked for" means that one of its
entries for that package has that version, not that all of them do (a `package-lock.json` is judged the same
way). The check reads what the tool wrote, before any part of the old lockfile is put back into it.

**Patterns.** Checked in the runner, with bash's regular expressions in the C locale, before the clone. No
pattern admits a leading dash, a colon, a space, a quote, a `$`, a backtick, a backslash, a `..` segment, a
URL or a path where a name goes, and a value with a control character is refused whatever the ecosystem:

| | Name | Version |
| --- | --- | --- |
| npm, Yarn, pnpm | `^(@[A-Za-z0-9][A-Za-z0-9._~-]*/)?[A-Za-z0-9][A-Za-z0-9._~-]*$`, at most 214 characters | `^[0-9]+[.][0-9]+[.][0-9]+(-[0-9A-Za-z][0-9A-Za-z.-]*)?([+][0-9A-Za-z][0-9A-Za-z.-]*)?$`, at most 64 |
| Go | `^[A-Za-z0-9][A-Za-z0-9-]*([.][A-Za-z0-9-]+)+(/[A-Za-z0-9]([A-Za-z0-9._~-]*[A-Za-z0-9_~-])?)*$` (a dotted first element, as a module path has; no element ends in a dot, and no `..` anywhere, so `example.com/x...` is a package pattern and is refused), at most 214 | `^[0-9]+[.][0-9]+[.][0-9]+(-[0-9A-Za-z][0-9A-Za-z.-]*)?([+]incompatible)?$` (a single leading `v` is accepted and dropped; the command gets `v<version>`), at most 64 |
| Mix | `^[a-z][a-z0-9_]*$` | as npm |
| Composer | `^[a-z0-9]([a-z0-9._-]*[a-z0-9])?/[a-z0-9]([a-z0-9._-]*[a-z0-9])?$` | `^[0-9]+([.][0-9]+){1,3}(-[0-9A-Za-z][0-9A-Za-z.-]*)?([+][0-9A-Za-z][0-9A-Za-z.-]*)?$` (two to four numbers, as Composer versions have), at most 64 |
| uv, Poetry, Pipenv | `^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`, at most 214; two spellings of one name are one name | `^[0-9]+([.][0-9]+){0,4}([.]post[0-9]+)?$`, at most 64 |
| Cargo | `^[A-Za-z][A-Za-z0-9_-]*$`, at most 214 | as npm |
| Bundler | `^[A-Za-z0-9][A-Za-z0-9._-]*$`, at most 214 | `^[0-9]+([.][0-9]+){0,5}$`, at most 64 |

**Scripts are off, by flag and by environment.** Beside the flags above, every tool is given, after the image's
own `step.env` lines (so they win), `npm_config_ignore_scripts=true` for npm, Yarn and pnpm,
`npm_config_git=git` for npm (the program npm runs for a git dependency, which a project's `.npmrc` may name
itself), `npm_config_ignore_pnpmfile=true` (and the flag `--ignore-pnpmfile`) for pnpm,
`COREPACK_ENV_FILE=0` for pnpm and Yarn (Corepack reads no `.corepack.env` of the project),
`YARN_ENABLE_SCRIPTS=false`, `YARN_IGNORE_PATH=1` (the `yarnPath` of Yarn Berry and the `yarn-path` of
Yarn 1 in the repository are not run) and `YARN_ENABLE_IMMUTABLE_INSTALLS=false` for Yarn,
`npm_config_frozen_lockfile=false` for pnpm,
`GOTOOLCHAIN=local` (a `go.mod` that needs a newer Go fails instead of downloading one), `GOWORK=off` and
`GOFLAGS=-buildvcs=false -mod=mod` for Go, and `COMPOSER_NO_PLUGINS=1`, `COMPOSER_NO_INTERACTION=1` and
`COMPOSER_NO_AUDIT=1` and `COMPOSER_POLICY_ADVISORIES_BLOCK=0` for Composer. An environment variable outranks a project's own `.npmrc` or
`.yarnrc.yml`.

**Which of the version 5 tools can still run the repository's code, said plainly.** Mix and Composer read the
repository's `mix.exs` and `composer.json`, which is the repository's own code; Yarn Berry loads the
`plugins:` its `.yarnrc.yml` lists, which are repository JavaScript, and `YARN_IGNORE_PATH` covers `yarnPath`
only; a `package.json` can name the package manager Corepack fetches. The pins above close what could be
closed (the pnpmfile, npm's git program, `.corepack.env`, install scripts, Composer plugins), and the list
is not claimed to be complete. All of it runs as the unprivileged user, in the run's own session, with the
`setup` credential and no other, which is exactly what the setup commands of a run and a session already are
allowed, so a lockfile run gives repository code nothing it did not have: the clone token is gone from the
runner and revoked before the tool starts, and the runner's own credential, the result URL and the
end-of-clone URL are not in the tool's environment.

The result, `PUT` once to `result_url` as `Content-Type: application/json` with `Content-Encoding: gzip`
(compact JSON, compressed; a repeated upload follows the one-time rules of "Session mode"):

```json
{
  "schema": 1,
  "status": "ok",
  "files": [{"path": "web/package-lock.json", "content_base64": "..."}],
  "excerpt": "the tail of the tool's output",
  "runner": 6,
  "runner_error": "only when the runner could not do it",
  "overrides": [{"name": "left-pad", "version": "1.3.0"}],
  "resolved": [{"name": "vite", "asked": "8.2.5", "version": "8.2.6"}],
  "catalog": [{"catalog": "default", "name": "vite", "version": "8.2.5", "range": "~8.2.5"}],
  "reason": "only on some failed results"
}
```

`catalog` is present only on an `ok` result that changed catalog entries of `pnpm-workspace.yaml`: the catalog's
name (`default` for `catalog:`), the package, the version asked for and the range now written. With the
workspace file, `overrides` names the entries added to that file, which may then be returned without
`package.json`.

`reason` is optional, only on a `failed` result, and a reader may ignore it (the sentence says the same):
`private_registry` (a registry the sandbox has no credential for), `engine` (strict engines, another Node),
`workspace_file` (only a change of `pnpm-workspace.yaml` would do it) or `held_by_dependents` (something in the
project holds the old version: for Composer also a `composer.json` constraint that does not allow the version,
and a result that would lower or lose another package). Other failures carry none. For npm, Yarn and pnpm:

* A tool refused with a 401 or 403 by a registry that is not a public one: the excerpt is only "the registry
  <host> refused the request (401 or 403), and the sandbox has no credential for it, ..." (the log, which names
  the package, is not sent).
* `ERR_PNPM_UNSUPPORTED_ENGINE` or `EBADENGINE`: "this project requires Node <range> and the sandbox runs Node
  <major>, and strict engines are on (engine-strict), ...". An engine mismatch that the tool only warns about
  does not fail a run.
* Any other nonzero exit whose error line comes after the first 200 characters of the log has that line put
  right after "the command failed (exit N): ".

`resolved` is present only on an `ok` result of npm, Yarn or pnpm in which a requested package did not end
exactly at the version asked for: `version` is the higher version it is at, or `""` when the package no longer
has a copy on that major. A reader may ignore it; the `excerpt` says the same.

`overrides` is present only on an `ok` result of npm, Yarn or pnpm whose `package.json` now holds an override or
resolution (the packages it names). A reader may ignore it; the `excerpt` begins with the same sentence.

`runner` is the number of the runner's version, not the object the other modes send. The platform's reader
takes `schema` 1, one of the three `status` words and a `files` list of at most two entries whose `path` is
exactly one of the two paths the bootstrap named, each at most once; a platform that sends
`accepts_workspace_file` also takes, for a `pnpm-lock.yaml`, `pnpm-workspace.yaml` in the lockfile's directory
(at most three entries).

* `status` is `ok` (the lockfile names every requested package at its version, or for npm, Yarn and pnpm as step 4
  above allows, and at least one of the two files changed), `unchanged` (it already did and neither file
  changed: `files` is empty) or `failed`.
* `files` holds **only a file that changed**, at most the lockfile, the manifest and (only as said above) the
  workspace file, each at its given path,
  each non-empty UTF-8 text with no NUL byte and at most 16,000,000 bytes, base64 without line breaks. **It is
  `[]` unless `status` is `ok`**: a `failed` and an `unchanged` result never carry a file. For Go the two
  files are `go.mod` and `go.sum`.
* `excerpt` is the tail of the tool's output, after the sentence of step 5 for a nonzero exit (at most 2,000 characters, which is all the platform keeps, so
  the tail that says why is what arrives; control characters removed, with any
  credential the run holds replaced by `[credential]`), or for a refusal the sentence that says why.
* `runner_error` is present exactly when the runner could not do it or what the tool left cannot be
  trusted: a refused bootstrap, a clone that failed, a platform that did not take the end-of-clone message, a
  runner that is not root. A tool that ran and failed (a nonzero exit, a version the lockfile does not name,
  another file changed, a file over the bound, the clock, the output cap, a missing tool) is a `failed` with
  an `excerpt` and no `runner_error`. **A failed result is never "nothing to change."**
* The compressed body is at most 20,000,000 bytes. A result that would be larger is sent as a `failed` with no
  files and an excerpt that says so. The platform's endpoint takes that much (and 48,000,000 bytes inflated:
  the body of two files of 16,000,000 bytes inflates to about 43 MB).
* The result is sent once. An `ok` or `unchanged` result is sent after the platform has answered 200 to the
  end-of-clone message (one sent before it is refused 409); a `failed` result with no files may be sent before
  it, which is how a refusal made before anything is cloned is reported. The answers to it: 200 recorded; 404 a URL that is not the run's; 409 the URL was
  used, the run ended, was paused or excluded, or the message of the end of the clone was not received; 410 the
  URL expired; 413 over the size; 415 an encoding other than gzip or plain JSON; 422 not the shape above (the
  run ends on any 413, 415 or 422); 426 a runner older than 5 (6 for the five kinds of version 6). 409, 413, 415 and 422 are final for the runner.
* The result holds no token and no URL. `runner` is the runner's own version.

## Image mode (runner version 7)

An image scan lists the packages of one container image. It clones nothing and runs nothing of the image:
the runner starts Trivy, which pulls the image from its registry (no Docker, no daemon), and reports the
package names and versions, the distribution and the digest. It is served by the `scanner` image on the
hosted verifier. The platform matches the list against advisories; Trivy is given no vulnerability database.

The bootstrap, from `GET .../webhooks/verifier/images/<id>/<signature>/bootstrap?runner=7`:

```json
{
  "mode": "image",
  "result_url": "a one-time PUT that takes the result, gzip-compressed",
  "wall_clock_seconds": 600,
  "image": {
    "ref": "index.docker.io/library/python@sha256:<64 hexadecimal characters>",
    "platforms": ["linux/amd64", "linux/arm64"],
    "max_image_size": "10GB",
    "max_packages": 20000
  },
  "registry_auth": {"username": "AWS", "password": "<secret>"},
  "proxy": {"user": "image:<id>", "runner": "<secret>", "pull": "<secret>"}
}
```

Every field is checked before anything runs, and a bootstrap that fails is reported with the reason
`bootstrap`:

* `image.ref` matches `^[a-z0-9][A-Za-z0-9._:/@-]{0,511}$`, holds no `://`, and an `@` only as one
  `@sha256:<64 lower-case hexadecimal>` at its end. It is passed to Trivy after `--`.
* `image.platforms` is one or two of `linux/<arch>`; `image.max_image_size` is a number of `MB` or `GB`;
  `image.max_packages` is 1 to 20,000.
* `registry_auth` is `null` for an anonymous pull, or a user name and password with no control character.
* `wall_clock_seconds` is optional (600 by default, moved to the nearer end of 31 to 3600); the runner keeps
  30 seconds of it for the upload, and Trivy's own `--timeout` is the rest.
* `proxy` (hosted only): the proxy user before the bootstrap is `image:<id>` with the URL's signature.
  `runner` reaches the platform and is the runner's alone; `pull` is what Trivy is given, and the platform's
  proxy opens it to the image's registry and nothing else. A hosted bootstrap without both runs nothing.

Trivy runs as the unprivileged user, with its cache, home and temporary directory of that user's own, and
the empty Java index copied into the cache:

```
trivy image --image-src remote --format cyclonedx --offline-scan --skip-java-db-update --disable-telemetry \
  --skip-version-check --timeout <s>s --max-image-size <size> --platform <platform> --cache-dir <dir> \
  --output <file> -- <ref>
```

The platforms are tried in order, and the next one only when the registry says the image has no such
platform. An image with a single manifest is listed whatever platform is asked, which is what Trivy does.

**The registry password** reaches Trivy through its environment (`TRIVY_USERNAME`, `TRIVY_PASSWORD`),
handed to the process through a pipe as the proxy credential is. It is on no command line and in no file of
the runner's (the bootstrap response that carried it is removed before anything runs). Before any error text
is reported, the registry and proxy credentials are replaced by `[masked]`, as they are, as base64 (alone
and as a `user:password` pair) and percent-encoded.

**The result**, one `PUT` to `result_url` with `Content-Encoding: gzip` (sent again only on a network error
or a 5xx, as every result is):

```json
{"schema": 1, "status": "ok", "runner": 7, "scanner": "trivy 0.77.0",
 "digest": "sha256:...", "os": {"family": "debian", "version": "13.8"},
 "package_total": 2, "truncated": false,
 "packages": [{"purl": "pkg:deb/debian/bsdutils@2.41.5-0%2Bdeb13u1?arch=amd64&distro=debian-13.8&epoch=1",
               "name": "bsdutils", "source": "util-linux", "source_version": "2.41.5-0+deb13u1"},
              {"purl": "pkg:maven/com.google.code.gson/gson@2.15.0", "name": "com.google.code.gson:gson"}]}
```

`name` is the package's name exactly as the scanner read it, capitals kept: a purl writes Go and npm names
in lower case, so whoever compares names uses `name` and never rewrites it. A forwarder sends it too.
`source`, `source_version` (`[epoch:]version[-release]`) and `module` appear when the distribution names
them. `os` is `null` for an image with no known distribution, `digest` is `null` when the registry named
none, and an image with nothing recognisable is `ok` with no packages. Past `max_packages` the list is cut,
`package_total` still counts them all and `truncated` says so. Nothing else about the image is in the result:
no file path, licence, label, environment or layer. The filter is `verifier/trivy/packages.jq`.

A scan that could not be read is never `ok`:

```json
{"schema": 1, "status": "failed", "runner": 7, "scanner": "trivy 0.77.0",
 "reason": "denied", "runner_error": "at most 500 characters"}
```

| `reason` | when |
| --- | --- |
| `denied` | the registry refused the credential (401, 403, `UNAUTHORIZED`, `DENIED`) |
| `not_found` | no such repository or manifest |
| `rate_limited` | the registry's pull limit |
| `no_platform` | the image has neither platform |
| `too_large` | the image is over `max_image_size`, Trivy's list is over 100,000,000 bytes, or the result is over 2,000,000 bytes compressed or 8,000,000 plain (nothing of the list is then sent) |
| `timeout` | the run's clock or Trivy's own |
| `memory` | killed for memory (exit 137 or Go's own message) |
| `registry` | the registry, or the way to it (the proxy included), failed |
| `scanner` | anything else, a list that is missing or is not CycloneDX included |
| `bootstrap` | the bootstrap is not what this section says |

## Running it in your own account

The runner is the same image and the same contract. Only the starter differs: instead of
our ECS starting the task, a poller in your account does, and it learns what to start
from an outbound request. **The platform never connects to your account.**

An organization chooses `hosted` (our sandbox, metered) or `customer` (its own, not
metered against the sandbox allowance; model tokens still count) in Integrations. A
`customer` run is a verification run like any other, in `customer` mode: it is queued
instead of started, and it uses none of the hosted sandbox's places.

The poller calls `GET /api/verifier/queue` with an organization API key holding the one
scope `verifier:poll` (no person's token can carry it), reporting `poller_version` and,
as `images[<runtime>]`, the digest of the image it would start for each runtime. It is
handed at most one job:

```json
{
  "run_id": "…", "runtime": "node", "repository": "acme/api", "base_sha": "…",
  "size": {"cpu": 1024, "memory": 2048, "ephemeral_gib": 30},
  "wall_clock_seconds": 900, "max_output_bytes": 1000000,
  "bootstrap_url": "https://…/webhooks/verifier/<run>/<signature>/bootstrap",
  "bootstrap_expires_at": "…", "test_job": false
}
```

A job holds the same `bootstrap_url` a hosted task is started with, minted when the job is
collected, and nothing else that is a credential: no repository token, no result URL, no
patch. The poller starts the published image for the job's runtime with `BOOTSTRAP_URL` set
to it, as the one environment variable, sized by `size`. From there the runner does exactly
what it does anywhere: claim the bootstrap once, run, PUT the result. A job nobody collects
within 15 minutes ends `uncollected` and the pull request opens unverified, with a line
that says so.

A job may instead be the start of a session: it then carries `"kind": "session"` and its
`wall_clock_seconds` covers the whole session (1,800). The poller starts the image exactly the
same way, and the runner serves the session until the platform ends it or the session
bootstrap's `end_at` (which falls inside `wall_clock_seconds`). A poller is given a session only
when the platform knows that the image digest it reported for the runtime is one that serves
sessions (runner version 3); an older digest keeps being given runs. With no
`VERIFIER_PROXY_URL` the network rule is the customer's own (see above): the task definition's
proxy variables go to `setup` commands, and to the commands after setup only when the session
bootstrap says `"network": true`.

Answers: `200` with `data` (jobs) and `refused` (runtimes not given work, each with a
`code` and a sentence); `401`, `403 insufficient_scope`; `403 feature_not_available` and
`409 hosted_mode`, which a poller waits through; and `426` with `poller_outdated`,
`runner_outdated`, `runner_unknown` or `runner_unreported`, whose `message` says what to
upgrade to. A poller is judged against the list the platform ships
(published with each platform release): a digest is `current`, `supported`
(still given work) or `retired` (too old), and any digest that is not on the list is
unknown. Results are validated and judged by the platform exactly as for hosted runs.

The poller's key handling, since its copy of the key is the one moving part the rotation
touches: the organization's API key is read from Secrets Manager once per container and
cached; when the platform refuses the key itself (`401`, or a `403` other than the
platform's two back-off answers `feature_not_available` and `hosted_mode`), the poller
drops the cache, reads the secret again and retries the poll once with the fresh key, so a
rotation needs no redeploy. A key still refused after the retry raises, which fails the
invocation: a revoked key must surface as an error, never as a healthy quiet poller.
`403 insufficient_scope` raises too, for the same reason. The poller pins its images by
digest in its own configuration (the module's `images` variable). When a published digest
rotates, the customer updates that variable and applies; until then the platform answers
`426` with the sentence naming what to upgrade to.

The poller ships in the `verifier` module of
[terraform-sre-agent](https://github.com/segfaultpw/terraform-sre-agent) (an AWS Lambda
that only dispatches, so the 15-minute Lambda limit never applies to a run).

## Images

One per runtime: `elixir`, `node` (JavaScript and TypeScript), `python`, `go`, `java`,
`php`, `rust`, `ruby`, `scanner`. Each is built from `verifier/images/<runtime>/Dockerfile` with `verifier/` as the
context, from a base pinned by the digest of its multi-arch index (a tag its publisher
re-points, so the refresh below can move it), for both `amd64` and `arm64`, each on a native
runner, and published on its own: one runtime failing never stops another. The leg that builds an image contract-tests it, scans it
and pushes it (`.github/workflows/verifier-images.yml`); Dependabot proposes new base
digests, and the weekly rebuild re-resolves them itself (`verifier/refresh-bases.sh`).
The `node`, `python` and `java` images also raise the libraries their package manager bundles inside
itself (npm's `node_modules`, pip's `pip/_vendor`, Maven's `lib/`) to the releases the scan wants, because a
scan reads them as installed packages and no npm, pip or Maven release has the fixed ones yet
(`images/node/fix-npm-bundled.sh`, `images/python/fix-pip-vendored.sh` and
`images/java/fix-maven-bundled.sh`, with the floors written in each Dockerfile). Each step looks at
what the base carries first and, once the base is new enough, does nothing and fetches nothing. When it
has work to do, everything it fetches is pinned and checked: the node floors by the sha512 their tarball
must have, the java floors by the sha256 their jar must have (which must also be the checksum Maven
Central publishes beside it), and the python step's pip source by commit and its build tools and bundled
libraries by the hashes in `pip-fix-tools.lock` and `pip-vendored.lock`. A new java floor is one
`--min GROUP:ARTIFACT@VERSION=SHA256` line, whose digest is the `.sha256` file beside the jar on Maven
Central. What a repository can observe in the python
image: `pip freeze` still prints `pip==X` and `pip-compile` and `pip-sync` still run; the
rebuilt pip also replaces the wheel `python -m venv` seeds from (`ensurepip`'s bundled
wheel), so such a venv carries the fixed libraries too, while virtualenv, tox and uv do not
use that wheel.
The `rust` and `ruby` images serve lockfile runs only and carry no semgrep. `rust` holds `cargo`, `rustc`
and rustc's libraries under `/opt/rust`, copied from a pinned `rust` image (no rustup, whose `cargo` proxy
reads a repository's `rust-toolchain` file and downloads what it names). `ruby` is the official `ruby:3.4`
slim image and its Bundler. The `python` image also carries **uv, Poetry and Pipenv** under
`/opt/lock-tools`, off the `PATH`, so a repository's own `poetry` in a verification is never shadowed
(`images/python/install-lock-tools.sh`, hash-locked; "Bumping the lockfile tools" below).

The `scanner` image serves image scans only and carries no semgrep and no compiler. It holds **Trivy 0.77.0**
at `/opt/trivy/bin/trivy`, pinned by version and by the sha256 of each architecture's release archive
(`verifier/trivy/trivy.lock`; the build fails when the archive does not match), the filter
`/opt/trivy/packages.jq` and an **empty Java index** under `/opt/trivy/java-db` (`verifier/trivy/empty-java-db.sh`:
the schema and no rows, with a `NextUpdate` in 2099). Trivy only lists packages: it is given no `--scanners`
and downloads no vulnerability database. Without the Java index one JAR in an image ends the whole listing;
with the empty one a JAR is listed by the Maven coordinates it carries, and one that carries none is left out.
All of it is root's and closed to group and other.

Every other image also carries **semgrep**, the tool the scan mode runs and a profile's `analysis`
commands can use (`images/*/Dockerfile` runs `semgrep/install-semgrep.sh`, with the release and
the standalone Python written in each Dockerfile). Nothing is resolved or trusted by name at build time: the interpreter is
python-build-standalone's CPython 3.13 for glibc Linux, checked against the sha256 in
`semgrep/python-standalone.lock` before it is unpacked, and every Python package (semgrep's wheel
carries its `semgrep-core` engine) is installed from `semgrep/semgrep.lock` with
`--require-hashes --only-binary :all: --no-deps`, then compared with the lock (so nothing is
missing or extra). The Python lives under `/opt/semgrep`, away from the image's own Python (five of
the six images have none), pip is removed afterwards, everything is root's and closed to group and
other, and `/usr/local/bin/semgrep` is a root-owned wrapper that runs semgrep's entry point under
`python -I` with metrics and the version check off. Nothing is fetched when it runs; it parses
files and runs none of them. It adds about 450 MB to an image, nearly all of it `semgrep-core`.

`verifier/test/contract.sh` runs the contract against a local fixture repository inside an
image, including that a command sees none of the runner's variables and cannot read the
runner's `/proc/<pid>/environ`, that a daemon with its own session is dead when its step
ends, that no URL is on any command line, that the patch is written by the unprivileged
user and that the runner's own time cap holds. For session mode it also proves, with the
same uid separation: that a daemon a job started is dead before the next job; that the next
job's tree is the base commit as the unprivileged user restores it (an edited tracked file, an
untracked file, a staged file, a planted git configuration, hook and exclude file, a replace
ref and a job-made ignore rule gone; an ignored cache kept), and that what a job left in its
home, `/tmp`, `/var/tmp`, `/dev/shm`, `/run/lock` and in SysV shared memory is gone while what
setup left there unchanged stays; that the job clock holds against a command that ignores `SIGTERM`; that
`setup` never reruns and that a job naming an index outside the snapshot, or carrying a command text
that is not the snapshot's, is refused and its text never runs; that the
runner exits on `410` and when idle; that no URL or secret is on any command line (a scanner
running as root for the whole run looks) or in a command's environment; and, through a local
proxy that admits only the secrets the platform lists as live, that a job command opening a
connection to an allowed host fails after setup when the network rule is off and succeeds when it
is on, and that the secret a `setup` command saved is refused once setup is done, for the
baseline as for every later command. It also audits every image for places the unprivileged user
can write (`verifier/test/image_audit.sh`), plants, from a `setup` command, an executable named
like every program the runner starts in every directory that user can write (and puts a directory
it made first on the container's `PATH`), and proves that none of them runs as root through the
boot and two jobs; and it proves that the runner refuses to start when a program it runs as root,
a directory it looks that program up in, or a link on the way is group or other writable.
`tests/test_session.py` and `tests/test_session_network.py` run the session cases, and
`tests/test_root_path.py` the planted-program and ownership cases, and the
back-off table, against `run.sh` without Docker. For scan mode it runs the real semgrep in every
image, as the unprivileged user on a read-only tree with no network at all (it finds what a rule
says, and code planted in the tree, including modules named like the ones semgrep imports, is
never imported or run), checks the install (the pinned release, root's and unwritable, no pip,
no new `python3` on the PATH), runs a scan bootstrap end to end (the documented findings with
their lines, a rule with an autofix changing no file, the work tree exactly the pinned commit
afterwards, no URL or secret on any command line, the clone-over message stored before the
result) and shows that a rule pack semgrep refuses is a `runner_error`; `tests/test_scan.py`
drives the same runner code against a stand-in for semgrep, without Docker, for everything the
runner decides (the bootstrap checks, the order, what semgrep is and is not given, the caps and the
selection of findings, the failure reports, the hosted proxy credential). For lockfile mode it refuses
hostile package names and versions and runs a lockfile run that finds the package manager missing, in every
image, as root with the real uid separation; `tests/test_lockfile.py` drives the runner against a stand-in
for each package manager (the exact argument vector of every row of the table, the pattern of every name and
version, what the tool is and is not given, the tree check, the version check, the bounds, the result), and
`tests/test_lockfile_real_tools.py` runs the real npm, Yarn 1, pnpm, Go and Composer against a local registry,
repository or module proxy when the host has them. Mix and Yarn Berry are tested with the stand-in only. The kinds of version 6 are driven against
stand-ins in `tests/test_lockfile_kinds.py` and against the real tools and local registries in
`tests/test_lockfile_real_tools.py` when the host has them; `verifier/test/contract.sh` starts each of them
inside its image with a proxy that leads nowhere.

### Bumping semgrep, or the Python it runs on

`semgrep/semgrep.lock` and `semgrep/python-standalone.lock` are generated; the release and the
interpreter are written in each of the six Dockerfiles (`--python VERSION+TAG --semgrep VERSION`,
one line, which `tests/test_semgrep.py` requires to be the same in all six and to match both
locks). A bump is edits in the order below. `V` is the semgrep release, `P+T` the Python version
and python-build-standalone release.

1. Regenerate `semgrep.lock` for `V` with any CPython 3.13 on Linux (the hashes cover every file of
   every pin, so the machine does not matter; a different Python minor version needs the
   `python3.13` paths in `contract.sh` and the lock regenerated for it):

   ```bash
   cd verifier/semgrep
   python3.13 -m venv ~/.cache/semgrep-lock && ~/.cache/semgrep-lock/bin/pip install pip-tools
   printf 'semgrep==V\n' > ~/.cache/semgrep-lock/semgrep.in
   ~/.cache/semgrep-lock/bin/pip-compile --generate-hashes --strip-extras --allow-unsafe --no-header --quiet \
     -o ~/.cache/semgrep-lock/body.lock ~/.cache/semgrep-lock/semgrep.in
   { grep '^#' semgrep.lock; cat ~/.cache/semgrep-lock/body.lock; } > ~/.cache/semgrep-lock/new.lock
   mv ~/.cache/semgrep-lock/new.lock semgrep.lock
   ```

   Then apply the one override the lock carries (`mcp`, see "The one semgrep override: mcp" below):
   `pip-compile` writes semgrep's own `mcp==1.29.0` there, and the lock keeps the fixed release instead.

2. Check the wheels exist for both architectures (a package that has no `manylinux` wheel for
   CPython 3.13 on `aarch64` fails the arm64 leg only):

   ```bash
   for platform in manylinux_2_34_x86_64 manylinux_2_34_aarch64; do
     python3.13 -m pip download --require-hashes --only-binary :all: --no-deps -r semgrep.lock \
       -d ~/.cache/semgrep-wheels-$platform --platform "$platform" --platform manylinux_2_28_${platform#*_*_} \
       --platform manylinux2014_${platform#*_*_} --python-version 3.13 --implementation cp --abi cp313 --abi abi3 --abi none
   done
   ```

3. For a new interpreter: take both `install_only_stripped` lines of the release's `SHA256SUMS`
   (`https://github.com/astral-sh/python-build-standalone/releases/download/T/SHA256SUMS`, files
   `cpython-P+T-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz` and the `aarch64` one)
   into `python-standalone.lock`, in the file's `<sha256>  <file name>` form.
4. Set `--semgrep V` (and `--python P+T`) in all six Dockerfiles.
5. Run `python3 -I -m unittest discover -s tests`, `verifier/test/contract.sh RUNTIME` for every
   runtime, and the Trivy step as the workflow runs it. A pin Trivy reports as fixable HIGH or
   CRITICAL is raised in `semgrep.in` by constraint (`pip-compile` then keeps the rest).

### The one semgrep override: mcp

Every semgrep release (1.183.0 to 1.190.0 when this was written) requires `mcp==1.29.0`, which carries
CVE-2026-115563 and is fixed in 1.30.0, so the image scan gate (a fixable HIGH) refuses any image that
installs it. `semgrep.lock` therefore locks **`mcp==1.30.0`** with its own hashes, in the same form as every
other package, under a comment that says it is an override. The two releases ask for exactly the same
dependencies, and semgrep's `--version` and `scan` do not import `mcp` (only its `mcp` subcommand does,
which no image uses); `contract.sh` proves in every image that the pinned semgrep reports its version and
finds a rule's match. What this costs is a failing `pip check`, and it is allowed exactly once:
`install-semgrep.sh` accepts `pip check` output only when it is the single line
`semgrep V has requirement mcp==1.29.0, but you have mcp 1.30.0.` for the semgrep release being installed,
and fails the build on any other finding (another package, another mcp version, the override plus one more
line), and on a lock that does not pin `mcp==1.30.0`. `tests/test_semgrep.py` pins all of it.

When regenerating the lock for a new semgrep (step 1 above), replace the `mcp` entry `pip-compile` writes
with the override: take the hashes of the fixed release from
`curl -fsS https://pypi.org/pypi/mcp/1.30.0/json | jq -r '.urls[].digests.sha256' | sort`, keep the
`# via semgrep` line and the `OVERRIDE` comment block, and check that the fixed `mcp` asks for nothing the
lock lacks (`jq -r '.info.requires_dist[]'` on the same JSON). **Remove the override when** a semgrep
release allows an `mcp` that Trivy does not report: lock `mcp` as `pip-compile` resolves it, delete the
`OVERRIDE` comment, the `mcp_required`/`mcp_locked` block of `install-semgrep.sh` and the tests that name
it, and let `pip check` pass clean. Move the override to a newer fixed `mcp` the same way, by changing the
version in the lock, in `install-semgrep.sh` and in the tests, when Trivy reports a new CVE against 1.30.0.

### The shared static analysis corpus

The platform defines each of its built-in static classes twice, as a semgrep rule file and as an
Elixir matcher, and holds both to one corpus of small files: a `positive` set the class must flag
and a `negative` set it must not. The platform keeps it at
`apps/sre_core/priv/code_analysis/rules/<class>.yml` and
`apps/sre_core/priv/code_analysis/fixtures/<class>/{positive,negative}/`; this repository keeps a
committed copy at `verifier/test/corpus/` (`rules/` and `fixtures/` with the same layout), and
`verifier/test/contract.sh` runs semgrep over it inside every image, as the unprivileged user, with
no network: the class's rule must flag every positive fixture and none of the negative ones, so
the two engines cannot disagree silently. The copy is made by
`verifier/sync-fixtures.sh PLATFORM_REPOSITORY` (which refuses a corpus that is not well formed:
a class needs a rule and both fixture sets, no links, no file over 200 KB) and checked by
`verifier/sync-fixtures.sh --check PLATFORM_REPOSITORY`, which fails on any file added, removed or
changed on either side. The workflow runs the check when the repository variable
`PLATFORM_CORPUS_PATH` names a checkout of the platform repository on the runner, and skips it
otherwise (the platform repository is private); a platform without a corpus yet is reported as
such and is not a failure. The corpus is public, as this repository is: it holds no customer,
organization or account name.

### The one scanner exception: pip's `pkg_resources` (CVE-2025-47273)

The Trivy gate blocks every fixable HIGH or CRITICAL finding. One finding in the `python`
image cannot be fixed by raising a library, and is recorded as a scoped exception instead. (The
`node` and `scanner` images have the only others, the next two sections; no other image has any.)

| | |
| --- | --- |
| What the scan reports | `setuptools 70.3.0`, `CVE-2025-47273`, fixed in 78.1.1: a path traversal in setuptools' `PackageIndex` |
| Where it comes from | the `pkg:pypi/setuptools@70.3.0` entry of pip's own `pip/_vendor/bom.cdx.json`; there is no setuptools package in the image |
| What the image really holds | only `pip/_vendor/pkg_resources/__init__.py` (and its licence). `PackageIndex` lives in `setuptools/package_index.py`, which is absent |
| Why not drop or bump it | pip cannot use `pkg_resources` on Python 3.14, but pip-tools (`pip-compile`, `pip-sync`) and other tools import `pip._vendor.pkg_resources`, so a repository's baseline would fail in this image and pass in the stock one; pip's own `vendor.txt` pins setuptools 70.3.0 for it, and the latest setuptools (84.0.0) no longer ships `pkg_resources` at all |
| The exception | `verifier/images/python/pip-pkg-resources.openvex.json`: OpenVEX, `not_affected`, `vulnerable_code_not_present`, one statement, one CVE, one purl. The workflow's Trivy step passes every `verifier/images/<runtime>/*.openvex.json` with `--vex` |
| What pins its scope | `verifier/check-vex.sh`, which the publishing workflow runs before every scan, refuses any document that is not exactly this exception, and any document in the directory of a runtime that is allowed none; `tests/test_check_vex.py` holds the same rules, and `tests/test_images.py` fails if another OpenVEX document appears under `verifier/` |

Evidence (Trivy 0.58.1, the workflow's flags `--severity HIGH,CRITICAL --ignore-unfixed --exit-code 1`,
the python image built from this tree, 2026-10-07):

- with the document: `Total: 0 (HIGH: 0, CRITICAL: 0)`, exit 0;
- without it: exit 1, exactly one finding, `setuptools 70.3.0 CVE-2025-47273` (`pkg:pypi/setuptools@70.3.0`);
- on the image before this branch's fixes, the same document hid only that finding: msgpack 1.1.2
  and urllib3 2.7.0 (two CVEs) were still reported;
- in a `python -m venv` venv on the image, `pip-compile` compiles a requirement, and
  `pip-sync` installs it and then reports `Everything up-to-date`, both exit 0.

The exception is removed when pip vendors a fixed setuptools (or stops vendoring `pkg_resources`):
delete the document, and the Trivy step goes back to suppressing nothing.

### The second scanner exception: npm's bundled node-tar (21 CVEs, until 2027-01-18)

The `node` image's npm bundles node-tar, and `fix-npm-bundled.sh` raises it to 7.5.24, the floor the
Dockerfile names. The 21 advisories below are fixed only in node-tar 8, and no npm release
bundles or accepts node-tar 8 (the newest, npm 12.2.3, depends on `tar ^7.5.22`), so there is no
release to move to and the gate cannot be satisfied by a bump.

| | |
| --- | --- |
| What the scan reports | `pkg:npm/tar@7.5.24` at `/usr/local/lib/node_modules/npm/node_modules/tar`: CVE-2026-140118, CVE-2026-140119, CVE-2026-140229, CVE-2026-140230, CVE-2026-140231, CVE-2026-140234, CVE-2026-140235, CVE-2026-140236, CVE-2026-140238, CVE-2026-140239, CVE-2026-140240, CVE-2026-140241, CVE-2026-140244, CVE-2026-140245, CVE-2026-140246, CVE-2026-140247, CVE-2026-140248, CVE-2026-140249, CVE-2026-140250, CVE-2026-140251, CVE-2026-140252 (all HIGH, fixed in 8.0.0, one in 8.0.2) |
| What it is not | not a claim that the code is absent: it is present, which is why the justification is `inline_mitigations_already_exist` and not `vulnerable_code_not_present` |
| Why it is bounded | node-tar only unpacks the package tarballs npm itself fetches from the registry. npm runs only as the unprivileged `sandbox` user, inside a task of its own that is discarded when the run ends, with the repository's tree and the `setup` proxy credential for that runtime's registries and nothing else (no platform credential, no clone token, no cloud role). An archive that escapes its directory can reach what that user can already write |
| The exception | `verifier/images/node/npm-bundled-tar.openvex.json`: OpenVEX, one statement for each of the 21 CVEs, each `not_affected`, `inline_mitigations_already_exist`, the one purl `pkg:npm/tar@7.5.24`, each with the reasoning above in its `impact_statement` |
| What pins its scope | `verifier/check-vex.sh` refuses a document that is not exactly those 21 ids on that purl (one more, one fewer, one swapped, another version or package, another justification or status, an extra field), and refuses the document from **2027-01-19** on (30 days after 2026-12-19): the check fails the publishing workflow's Trivy step, so the exception ends unless someone renews it on purpose, after looking again for an npm that bundles a fixed node-tar. `tests/test_check_vex.py` holds all of it, and `tests/test_images.py` fails if a third OpenVEX document appears |

The exception is removed when an npm release bundles node-tar 8 (or a 7.x that fixes these): delete the
document and the `node` case of `check-vex.sh`, and raise the `--min tar@` floor of the node
Dockerfile. If the exception is still needed after its date, renew it by changing the date in
`check-vex.sh` and in the document's text together, and say why in the commit.

### The third scanner exception: the Go modules of Trivy (5 CVEs, until 2027-01-26)

The `scanner` image holds the Trivy 0.77.0 release binary, built with Go 1.27.4 and
`golang.org/x/net` 0.62.0. On 2026-12-27 it was the newest Trivy release, so there was no release
to move to.

| | |
| --- | --- |
| What the scan reports | at `opt/trivy/bin/trivy`: `pkg:golang/stdlib@v1.27.4` with CVE-2026-97044, CVE-2026-97048, CVE-2026-97049, CVE-2026-97050 and CVE-2026-97053 (fixed in Go 1.27.5), and `pkg:golang/golang.org/x/net@v0.62.0` with CVE-2026-97044 (fixed in 0.64.0); all HIGH |
| What it is not | not a claim that the code is absent: it is compiled into the binary, which is why the justification is `inline_mitigations_already_exist` |
| What bounds it | Trivy does read untrusted input (the registry's answers and the image's contents), so the exception is short. It runs as the unprivileged user, for one image in a task that is discarded after the run; nothing of the image is run; in the hosted sandbox its proxy credential opens the image's registry and nothing else |
| The exception | `verifier/images/scanner/trivy-modules.openvex.json`: OpenVEX, one statement for each of the 5 CVEs, on those two versions only |
| What pins its scope | `verifier/check-vex.sh` refuses a document that is not exactly this, and refuses the document from **2027-01-27** on (30 days after 2026-12-27). `tests/test_check_vex.py` holds it |

The exception is removed as soon as a Trivy release built with fixed modules exists: move the pin
(the version and checksums in `verifier/trivy/trivy.lock`), delete the document and the `scanner`
case of `check-vex.sh`.

### Bumping the lockfile tools

The three `images/python/lock-tools-{uv,poetry,pipenv}.lock` files pin uv, Poetry, Pipenv and everything they
need, each release file by sha256. To move one, resolve it again for the image's Python and both
architectures and replace the lines below the header comment:

```bash
echo 'poetry==<version>' | uv pip compile - --generate-hashes --universal --python-version 3.14 --no-header --no-annotate
```

Then run `tests/test_lockfile_real_tools.py` with that release on the `PATH` (each tool's behaviour is what
the refusals above were written from) and `verifier/test/contract.sh python`. The `rust` and `ruby` tools
move with their base images.

### Re-verify on a tool upgrade

The refusals of version 6 were written from what these releases do. Check each again, with the real tool
(`tests/test_lockfile_real_tools.py` and a probe), before a new release is pinned:

* **uv**: what makes it build a first-party project; that `--no-build` covers path, editable and flat-index
  sources; refusal of transitive URL references; workspace discovery (above and by member patterns, symlinks
  included); what `uv.toml` accepts; new `[tool.uv.sources]` keys.
* **Pipenv**: where sources come from (`Pipfile`, `Pipfile.lock`, `pylock.toml`), direct references,
  `VIRTUAL_ENV` precedence, `[requires]`, `pylock.toml`, working without pip in the venv.
* **Poetry**: `--no-plugins`, active venv precedence, working without pip.
* **Cargo**: configuration read from the start directory and not from `--manifest-path`; `RUSTC`.
* **Bundler**: `BUNDLE_VERSION=system`, `BUNDLE_APP_CONFIG`, `BUNDLE_PLUGINS=false`, the lock section layout.
* **The image's Python**: `tomllib`, and `os.scandir` with `fnmatch` for the member walk (it stands in for
  `glob(include_hidden=True)`, which follows symlinks).

### Bumping pip or Python in the python image

The python step pins pip by commit and every input by hash, so a base whose pip (or Python
minor version) is not the pinned one fails the python leg until the pins move. Nothing is
published for python meanwhile, the other runtimes are unaffected, and the failing step's own
message is in the CI log. The version is written in one place, the `--pip-source VERSION=COMMIT`
pair in `images/python/Dockerfile`, so a bump is that edit plus two regenerations, in this order
(`V` is the version the failing step names):

1. Pin the commit. `git ls-remote https://github.com/pypa/pip "refs/tags/$V^{}"` prints the commit
   of release `$V`. Review it, then replace the `--pip-source` pair in the Dockerfile with
   `--pip-source $V=<commit>`. `tests/test_images.py` accepts any single
   `--pip-source <version>=<40 hex>`, so nothing else names the version. If the new pip already
   carries a `--min` floor, delete that floor from the Dockerfile.
2. Regenerate `pip-vendored.lock` from that commit's `vendor.txt`, with each `--min` floor applied
   where `vendor.txt` is below it (the loop below applies urllib3 2.8.0 and msgpack 1.2.3, and
   builds msgpack from its sdist, as the Dockerfile says), keeping the comment header:

   ```bash
   cd verifier/images/python
   SHA=<the commit from step 1>
   SDISTS="msgpack"   # the Dockerfile's --build-from-sdist names
   curl -sf "https://raw.githubusercontent.com/pypa/pip/$SHA/src/pip/_vendor/vendor.txt" |
     sed -E 's/^(\s*)urllib3==.*/\1urllib3==2.8.0/; s/^msgpack==.*/msgpack==1.2.3/' > /tmp/vendor.txt
   { grep '^#' pip-vendored.lock
     sed -nE 's/^[[:space:]]*([A-Za-z0-9._-]+)==([^[:space:]#]+).*/\1 \2/p' /tmp/vendor.txt |
     while read -r name version; do
       sdist=false; case " $SDISTS " in *" $name "*) sdist=true ;; esac
       curl -sf "https://pypi.org/pypi/$name/$version/json" | jq -r --arg n "$name" --arg v "$version" --argjson sdist "$sdist" '
         [.urls[] | select(if $sdist then .packagetype == "sdist" else (.filename | endswith("-none-any.whl")) end) | .digests.sha256] | sort
         | "\($n)==\($v) \\\n" + (map("    --hash=sha256:" + .) | join(" \\\n"))'
     done; } > /tmp/pip-vendored.lock && mv /tmp/pip-vendored.lock pip-vendored.lock
   ```

3. Check `pip-fix-tools.lock`. Its `# pip-noxfile:` line must equal the `session.install("vendoring...")`
   requirement in that commit's `noxfile.py`, and it needs wheels for the base's Python. If either
   changed, regenerate it with the vendoring version the noxfile asks for and any setuptools of 78.1.1 or
   later, in the base image (Python 3.14 on Linux, pip-tools 7.6), and set the header line:

   ```bash
   printf 'vendoring==1.4.0\nsetuptools==84.0.0\n' > tools.in
   pip-compile --generate-hashes --strip-extras --allow-unsafe --no-header -o tools.lock tools.in
   { grep '^#' pip-fix-tools.lock
     awk '/^[A-Za-z]/ {skip = ($0 ~ /^pip==/)} NF && !/^#/ && !skip' tools.lock; } > /tmp/new.lock && mv /tmp/new.lock pip-fix-tools.lock
   ```

Then run `python3 -I -m unittest discover -s tests`, `verifier/test/contract.sh
python`, and the Trivy step as the workflow runs it. Both commands above were run against the pinned
pip 26.2.1 and reproduce the committed bodies of `pip-vendored.lock` and `pip-fix-tools.lock` byte for
byte (the 26.2.2 bump re-ran the first against that commit and left the second as it was, because the
`vendoring` requirement of its noxfile is unchanged). The node image needs no such procedure: a new floor is one `--min NAME@VERSION=sha512-...` line,
whose integrity is `npm view NAME@VERSION dist.integrity`.
