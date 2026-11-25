#!/bin/bash
# Runs as root on the disposable baron-test-docker VM: a private Git server over SSH for Phase 4b tests.
# User "git" with git-shell (no interactive login). Keys are authorised per test with "restrict".
set -euo pipefail
id git >/dev/null 2>&1 || useradd -m -d /srv/git -s /usr/bin/git-shell git
install -d -o git -g git -m 0700 /srv/git/.ssh
install -o git -g git -m 0600 /dev/null /srv/git/.ssh/authorized_keys

mkrepo() { # name pkg_dir required_apps(json-ish) extra_branch(0/1) [frappe_dep] [requires_python] [buildable(0/1)]
  local name=$1 pkg=$2 req=$3 dev=$4 fdep=${5:->=16.0.0,<17.0.0} rpy=${6:->=3.14,<3.15} bld=${7:-0} w
  rm -rf "/srv/git/$name.git"
  w=$(mktemp -d)
  cd "$w"
  git init -q -b main
  git config user.email t@example.invalid; git config user.name tester
  mkdir "$pkg"
  printf '__version__ = "1.0.0"\n' > "$pkg/__init__.py"
  printf 'app_name = "%s"\napp_title = "Test %s"\nrequired_apps = [%s]\n' "$pkg" "$pkg" "$req" > "$pkg/hooks.py"
  printf 'Test\n' > "$pkg/modules.txt"
  printf '[project]\nname = "%s"\nrequires-python = "%s"\n\n[tool.bench.frappe-dependencies]\nfrappe = "%s"\n' "$pkg" "$rpy" "$fdep" > pyproject.toml
  if [ "$bld" = 1 ]; then # installable with pip (Phase 4d image builds)
    printf '[build-system]\nrequires = ["setuptools>=68"]\nbuild-backend = "setuptools.build_meta"\n\n[project]\nname = "%s"\nversion = "1.0.0"\nrequires-python = "%s"\n\n[tool.setuptools]\npackages = ["%s"]\n\n[tool.bench.frappe-dependencies]\nfrappe = "%s"\n' "$pkg" "$rpy" "$pkg" "$fdep" > pyproject.toml
    printf 'Baron Private\n' > "$pkg/modules.txt"; mkdir -p "$pkg/baron_private"; : > "$pkg/baron_private/__init__.py"
    # the hooks every real Frappe app has (Frappe reads them when it records installed versions)
    printf 'app_description = "Baron test app"\napp_publisher = "Baron Systems (test)"\napp_email = "test@example.invalid"\napp_license = "MIT"\n' >> "$pkg/hooks.py"
  fi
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
mkrepo future_app future_app '"frappe"' 0 '>=17.0.0,<18.0.0'
mkrepo py_old py_old '"frappe"' 0 '>=16.0.0,<17.0.0' '>=3.8,<3.12'
mkrepo cyc_a cyc_a '"frappe", "cyc_b"' 0
mkrepo cyc_b cyc_b '"frappe", "cyc_a"' 0
# Local stand-in for an ERP variant that needs a NEWER framework (package "erpnext", frappe >=16.60.0): no external repository.
mkrepo erp_upstream erpnext '"frappe"' 0 '>=16.60.0,<17.0.0'
mkrepo private_build private_build '"frappe"' 0 '>=16.0.0,<17.0.0' '>=3.14,<3.15' 1
echo "git server ready: $(ls /srv/git | tr '\n' ' ')"
