#!/bin/bash
# Runs as root on the disposable baron-test-docker VM: a private Git server over SSH for Phase 4b tests.
# User "git" with git-shell (no interactive login). Keys are authorised per test with "restrict".
set -euo pipefail
id git >/dev/null 2>&1 || useradd -m -d /srv/git -s /usr/bin/git-shell git
install -d -o git -g git -m 0700 /srv/git/.ssh
install -o git -g git -m 0600 /dev/null /srv/git/.ssh/authorized_keys

mkrepo() { # name pkg_dir required_apps(json-ish) extra_branch(0/1)
  local name=$1 pkg=$2 req=$3 dev=$4 w
  rm -rf "/srv/git/$name.git"
  w=$(mktemp -d)
  cd "$w"
  git init -q -b main
  git config user.email t@example.invalid; git config user.name tester
  mkdir "$pkg"
  printf '__version__ = "0.0.1"\n' > "$pkg/__init__.py"
  printf 'app_name = "%s"\napp_title = "Test %s"\nrequired_apps = [%s]\n' "$pkg" "$pkg" "$req" > "$pkg/hooks.py"
  printf 'Test\n' > "$pkg/modules.txt"
  printf '[project]\nname = "%s"\nrequires-python = ">=3.14,<3.15"\n\n[tool.bench.frappe-dependencies]\nfrappe = ">=16.0.0,<17.0.0"\n' "$pkg" > pyproject.toml
  git add -A; git commit -qm "initial"
  printf '# v2\n' >> README.md; git add -A; git commit -qm "second on main"
  if [ "$dev" = 1 ]; then git checkout -qb dev; printf '# dev\n' >> README.md; git add -A; git commit -qm "dev only"; git checkout -q main; fi
  git clone -q --bare "$w" "/srv/git/$name.git"
  git -C "/srv/git/$name.git" config uploadpack.allowFilter true
  git -C "/srv/git/$name.git" config uploadpack.allowAnySHA1InWant true
  chown -R git:git "/srv/git/$name.git"
  cd /; rm -rf "$w"
}
mkrepo demo_app demo_app '"frappe"' 1
mkrepo wrong_pkg other_name '"frappe"' 0
mkrepo needs_erp needs_erp '"frappe", "frappe/erpnext"' 0
echo "git server ready: $(ls /srv/git | tr '\n' ' ')"
