#!/usr/bin/env bash
# infragraph versus the AWS Emulator. See docs/emulator.md.
#   scripts/emulator_smoke.sh [--no-build] [--corpus DIR] [--fixture DIR]
# Exit: 0 all agree, 1 a disagreement, 2 the emulator could not be used, the run compared no finding or skipped a
# confirmed one, or a container it started could not be removed (named on stderr).
# Client calls run inside a container that shares the emulator's network (docker exec), so nothing depends on a
# published port being reachable from the host (colima, a remote daemon) and it behaves the same on Linux CI.
set -u
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# per-run names: a concurrent run never touches this run's containers, and this run removes only its own
EMU="ig-v8b-emu-$$"
CLI="ig-v8b-cli-$$"
IMAGE=ig-v8b-emu-img
CLI_IMAGE=public.ecr.aws/aws-cli/aws-cli:latest
PORT=9297
build=1; corpus=""; fixture="$here/tests/emulator/drift_fixture"
while [ $# -gt 0 ]; do
  case "$1" in
    --no-build) build=0 ;;
    --corpus) corpus="$2"; shift ;;
    --fixture) fixture="$2"; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done
command -v docker >/dev/null || { echo "docker not found" >&2; exit 2; }
work="$(mktemp -d /tmp/ig-emu.XXXXXX)"
mkdir "$work/bin"
cleanup() {
  local rc=$? c left=""
  for c in "$CLI" "$EMU"; do
    dk rm -f "$c" >/dev/null 2>"$work/rm.err" && continue
    grep -qi "no such container" "$work/rm.err" || left="$left $c"
  done
  if [ -n "$left" ]; then
    echo "containers still running:$left (remove with: docker rm -f$left)" >&2
    [ "$rc" = 0 ] && rc=2
  fi
  if [ -S "$work/cm" ]; then ssh -o ControlPath="$work/cm" -O exit ignored >/dev/null 2>&1; fi
  rm -rf "$work"
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# docker, retried only when the connection to a remote daemon dropped (never when docker itself said no)
dk() {
  local try rc err
  err="$work/dk.err"
  for try in 1 2 3 4 5 6; do
    docker "$@" 2>"$err"; rc=$?
    if [ $rc -ne 0 ] && grep -q "dial-stdio\|error during connect" "$err"; then sleep "$try"; continue; fi
    cat "$err" >&2; return $rc
  done
  cat "$err" >&2; return 255
}

# A daemon reached over ssh sees one connection per aws call: share a single one.
if docker context inspect --format '{{.Endpoints.docker.Host}}' 2>/dev/null | grep -q '^ssh://' || printf '%s' "${DOCKER_HOST:-}" | grep -q '^ssh://'; then
  real_ssh="$(command -v ssh)"
  printf '#!/bin/sh\nexec %s -o ControlMaster=auto -o ControlPath=%s/cm -o ControlPersist=300 "$@"\n' "$real_ssh" "$work" >"$work/bin/ssh"
  chmod +x "$work/bin/ssh"
fi
export PATH="$work/bin:$PATH"

if [ "$build" = 1 ]; then
  # --pull: the documented Dockerfile installs the latest LTS package, so the base and the package are always fresh
  dk build --pull -t "$IMAGE" "$here/scripts/emulator" >"$work/build.log" 2>&1 \
    || { tail -20 "$work/build.log" >&2; echo "image build failed" >&2; exit 2; }
fi
dk image inspect "$IMAGE" >/dev/null 2>&1 || { echo "image $IMAGE missing (run without --no-build)" >&2; exit 2; }

# telemetry off, 2 GiB, no request signing (the client uses the fixed dummy keys drift --emulator sends)
dk run -d --name "$EMU" --memory=2g "$IMAGE" --telemetry off --auth off --idle-timeout 3600 >/dev/null \
  || { echo "emulator did not start" >&2; exit 2; }
ready=0
for _ in $(seq 1 40); do
  if dk exec "$EMU" curl -s --cacert "/home/emulator/.aws/emulator/$PORT/ca.pem" "https://127.0.0.1:$PORT/__admin/health" 2>/dev/null | grep -q ok; then ready=1; break; fi
  sleep 1
done
[ "$ready" = 1 ] || { dk logs "$EMU" 2>&1 | tail -10 >&2; echo "emulator not healthy" >&2; exit 2; }
dk cp "$EMU:/home/emulator/.aws/emulator/$PORT/ca.pem" "$work/ca.pem" >/dev/null || { echo "no CA file" >&2; exit 2; }

dk run -d --name "$CLI" --network "container:$EMU" --entrypoint sleep "$CLI_IMAGE" infinity >/dev/null \
  || { echo "client container did not start" >&2; exit 2; }
dk cp "$work/ca.pem" "$CLI:/ca.pem" >/dev/null || { echo "CA copy failed" >&2; exit 2; }

# `aws` on PATH for the python side and for `drift --emulator`: runs the CLI inside the client container. Keys,
# endpoint and CA are fixed here; whatever the caller's environment says about AWS is ignored.
cat >"$work/bin/aws" <<SHIM
#!/bin/sh
err=\$(mktemp)
for try in 1 2 3 4 5 6; do
  docker exec -e AWS_ACCESS_KEY_ID=test -e AWS_SECRET_ACCESS_KEY=test -e AWS_REGION=us-east-1 \\
    -e AWS_ENDPOINT_URL=https://127.0.0.1:$PORT -e AWS_CA_BUNDLE=/ca.pem $CLI aws "\$@" 2>"\$err"
  rc=\$?
  if [ \$rc -ne 0 ] && grep -q "dial-stdio" "\$err"; then sleep \$try; continue; fi
  cat "\$err" >&2; rm -f "\$err"; exit \$rc
done
cat "\$err" >&2; rm -f "\$err"; exit 255
SHIM
chmod +x "$work/bin/aws"

cd "$here" || exit 2
corpus_args=()
[ -n "$corpus" ] && corpus_args=(--corpus "$corpus")  # default: tests/incidents and tests/emulator/cases
PYTHONDONTWRITEBYTECODE=1 uv run python -m infragraph_slicer.emulator_smoke \
  ${corpus_args[@]+"${corpus_args[@]}"} --fixture "$fixture" --endpoint "https://127.0.0.1:$PORT" --ca "$work/ca.pem"
rc=$?
exit $rc
