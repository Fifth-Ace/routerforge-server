#!/usr/bin/env bash
# Real installers, ONLY on an ephemeral GitHub-hosted CI machine.
set -Eeuo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${RUNNER_OS:-} == Linux ]]
cd "$(dirname "$0")/.."
app=/opt/routerforge-server
state=/var/lib/routerforge-server
for p in "$app" "$state" /usr/local/bin/rfs /usr/local/bin/vps-manager /etc/systemd/system/routerforge-monitor.service; do
  [[ ! -e "$p" && ! -L "$p" ]] || { echo "RELEASE_FIXTURE_COLLISION: $p"; exit 1; }
done
D=$(mktemp -d "${RUNNER_TEMP:?}/rfs-release.XXXXXXXX")
trap 'rm -rf -- "$D"' EXIT
old=$(git rev-parse 'v1.0.0^{commit}')
[[ "$old" == fa8906b6b5c9bba9456c4652ab05334ff258a1e4 ]]
new=$(git rev-parse HEAD)
mkdir "$D/old" "$D/mockbin"
git archive "$old" | tar -xf - -C "$D/old"
git archive --format=tar.gz --prefix="routerforge-server-$new/" "$new" > "$D/new.tar.gz"
# Exercise both actual bootstraps with a deterministic transport fixture.
# Only the two exact GitHub URLs are permitted; no real network is used here.
cat > "$D/mockbin/curl" <<'MOCK'
#!/usr/bin/env bash
set -Eeuo pipefail
url=; out=
while (($#)); do
  case "$1" in
    -o) out=$2; shift 2;;
    https://*) url=$1; shift;;
    *) shift;;
  esac
done
[[ -n "$out" ]]
case "$url" in
  https://api.github.com/repos/Fifth-Ace/routerforge-server/commits/main)
    printf '{"sha":"%s"}\n' "$RFS_FIXTURE_SHA" > "$out";;
  "https://codeload.github.com/Fifth-Ace/routerforge-server/tar.gz/$RFS_FIXTURE_SHA")
    cp "$RFS_FIXTURE_ARCHIVE" "$out";;
  *) printf 'UNEXPECTED_FIXTURE_URL: %s\n' "$url" >&2; exit 1;;
esac
MOCK
chmod 0755 "$D/mockbin/curl"
fixture_bootstrap(){
  sudo env PATH="$D/mockbin:/usr/sbin:/usr/bin:/sbin:/bin" RFS_FIXTURE_SHA="$new" RFS_FIXTURE_ARCHIVE="$D/new.tar.gz" bash "$@"
}
verify_new(){
  [[ $(sudo /usr/local/bin/rfs --version) == 1.1.0 ]]
  [[ $(sudo cat "$app/channel") == main && $(sudo cat "$app/revision") == "$new" ]]
  for f in manager.sh bootstrap.sh ui.sh locale.sh status.sh monitor.py proxy.py managed_proxy.py public_proxy.py proxy_rpc.py software_inventory.py migration.py routerforge-monitor.service monitor-control.sh; do
    sudo cmp -s "$f" "$app/$f"
  done
  sudo /usr/local/bin/rfs status --json > "$D/status.json"
  python3 -B -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["schemaVersion"]==1 and "metrics.system" in d["capabilities"]' "$D/status.json"
  [[ ! -e /etc/systemd/system/routerforge-monitor.service ]]
}
fixture_bootstrap bootstrap.sh --channel=main --lang=en --install
verify_new
[[ $(sudo cat "$app/language") == en ]]
echo 'RFS_CLEAN_INSTALL: PASS'
# Remove only the new fixture files on this disposable CI runner, not any existing installation.
sudo rm -f /usr/local/bin/rfs /usr/local/bin/vps-manager
sudo rm -rf -- "$app"
sudo env RFS_SOURCE_SHA="$old" RFS_SOURCE_CHANNEL=main RFS_LANG=ru bash "$D/old/install.sh"
[[ $(sudo /usr/local/bin/rfs --version) == 1.0.0 ]]
sudo install -d -m 0750 "$state/reports"
printf 'release-upgrade-fixture\n' | sudo tee "$state/reports/fixture.txt" >/dev/null
fixture_bootstrap "$D/old/bootstrap.sh" --channel=main --lang=en --update
verify_new
[[ $(sudo cat "$app/language") == ru ]]
[[ $(sudo cat "$state/reports/fixture.txt") == release-upgrade-fixture ]]
echo 'RFS_STABLE_UPGRADE_1.0.0_TO_1.1.0: PASS'
