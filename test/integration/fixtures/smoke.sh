#!/bin/bash
# Phase 4d smoke test — runs as root on the disposable baron-test-build VM ONLY (test fixture, not product code).
# Usage: smoke.sh <image> <workdir-with-pdf.patch,version.patch,pdf_matrix.py>
# Everything runs on an INTERNAL Docker network (no internet). Sites share one volume so the overlay images (PDF patch,
# version patch — both kept separate from the framework repository) work on the same site and data.
# Prints "@@SMOKE key=value" lines and "@@PDF@@{json}"; removes everything it created at the end (also on failure).
set -uo pipefail
IMG=$1
W=$2
B="python -m frappe.utils.bench_helper frappe"
ROOTPW=smoke-root-pw-$RANDOM$RANDOM
N=baron-smoke
say() { echo "@@SMOKE $1=$2"; }
app() { docker exec -w /home/frappe/frappe-bench/sites "$@"; }

cleanup() {
  docker rm -f $N-app $N-pdf $N-ver $N-db $N-redis >/dev/null 2>&1
  docker network rm $N-int >/dev/null 2>&1
  docker volume rm $N-sites $N-db >/dev/null 2>&1
  docker image rm baron-test/pdf:smoke baron-test/ver:smoke mariadb:11.8 redis:7-alpine >/dev/null 2>&1
  rm -rf "$W"
}
trap cleanup EXIT

docker pull -q mariadb:11.8 >/dev/null && docker pull -q redis:7-alpine >/dev/null || { say error pull; exit 1; }
docker network create --internal $N-int >/dev/null
docker volume create $N-sites >/dev/null
docker run -d --name $N-db --network $N-int --network-alias db -v $N-db:/var/lib/mysql -e MARIADB_ROOT_PASSWORD=$ROOTPW mariadb:11.8 \
  --character-set-server=utf8mb4 --collation-server=utf8mb4_unicode_ci --skip-character-set-client-handshake >/dev/null
docker run -d --name $N-redis --network $N-int --network-alias redis redis:7-alpine >/dev/null
for i in $(seq 1 90); do docker exec $N-db mariadb -uroot -p$ROOTPW -e "select 1" >/dev/null 2>&1 && break; sleep 2; done

# ---- 1. the built image as is
docker run -d --name $N-app --network $N-int -v $N-sites:/home/frappe/frappe-bench/sites "$IMG" sleep infinity >/dev/null
say pid1 "$(docker exec $N-app cat /proc/1/comm)"
say user "$(docker exec $N-app id -u)"
docker exec $N-app python -c "import urllib.request as u; u.urlopen('https://pypi.org', timeout=5)" >/dev/null 2>&1; say internet $([ $? = 0 ] && echo yes || echo no)
app $N-app bash -c 'printf "%s" "{\"db_host\":\"db\",\"redis_cache\":\"redis://redis:6379\",\"redis_queue\":\"redis://redis:6379\",\"redis_socketio\":\"redis://redis:6379\"}" > common_site_config.json'
t=$(date +%s)
app $N-app $B new-site smoke.local --db-root-password $ROOTPW --admin-password admin-smoke-1 --mariadb-user-host-login-scope=% --install-app erpnext > /tmp/$N-newsite.log 2>&1
say newsite $?; say newsiteSeconds $(( $(date +%s) - t ))
tail -5 /tmp/$N-newsite.log | sed 's/^/  newsite| /'
say apps "$(app $N-app $B --site smoke.local list-apps 2>/dev/null | tr '\n' ' ')"
DB=$(app $N-app python -c "import json; print(json.load(open('smoke.local/site_config.json'))['db_name'])")
q() { docker exec $N-db mariadb -uroot -p$ROOTPW -N -e "$1" 2>&1; }
say dbCharset "$(q "select default_character_set_name from information_schema.schemata where schema_name='$DB'")"
say dbTables "$(q "select count(*) from information_schema.tables where table_schema='$DB'")"
say dbGrants "$(q "show grants for '$DB'@'%'" | grep -v USAGE | sed 's/IDENTIFIED BY.*//' | tr '\n' ' ')"
t=$(date +%s); app $N-app $B --site smoke.local migrate > /tmp/$N-migrate.log 2>&1; say migrate $?; say migrateSeconds $(( $(date +%s) - t ))
app $N-app $B --site smoke.local backup --with-files > /tmp/$N-backup.log 2>&1; say backup $?
F=$(app $N-app bash -c 'ls -t smoke.local/private/backups/*-database.sql.gz | head -1')
say backupFile "$F"
app $N-app $B new-site restore.local --db-root-password $ROOTPW --admin-password admin-smoke-2 --mariadb-user-host-login-scope=% >/dev/null 2>&1
app $N-app $B --site restore.local restore "/home/frappe/frappe-bench/sites/$F" --db-root-password $ROOTPW > /tmp/$N-restore.log 2>&1; say restore $?
tail -3 /tmp/$N-restore.log | sed 's/^/  restore| /'
say restoredApps "$(app $N-app $B --site restore.local list-apps 2>/dev/null | tr '\n' ' ')"
RDB=$(app $N-app python -c "import json; print(json.load(open('restore.local/site_config.json'))['db_name'])")
say restoredTables "$(q "select count(*) from information_schema.tables where table_schema='$RDB'")"
docker exec -d -w /home/frappe/frappe-bench/sites $N-app ../env/bin/gunicorn -b 127.0.0.1:8000 -w 2 --timeout 120 frappe.app:application --preload
sleep 10
say http "$(docker exec $N-app python -c "
import urllib.request as u
out = []
for p in ('/api/method/ping', '/login'):
    try:
        r = u.urlopen(u.Request('http://127.0.0.1:8000' + p, headers={'Host': 'smoke.local'}), timeout=60)
        out.append('%s:%d:%s' % (p, r.status, r.read(40).decode(errors='replace').replace(' ', '')[:20]))
    except Exception as e:
        out.append('%s:ERR:%s' % (p, e))
print(' '.join(out))")"
app $N-app $B --site smoke.local execute frappe.enqueue --args "[\"frappe.ping\"]" >/dev/null 2>&1
app $N-app timeout 300 $B worker --burst > /tmp/$N-worker.log 2>&1; say workerBurst $?
say assets "$(docker exec $N-app bash -c 'ls /home/frappe/frappe-bench/sites/assets/frappe/dist/css/*.css 2>/dev/null | wc -l')"
docker rm -f $N-app >/dev/null

# ---- 2. PDF overlay: the separate PDF patch applied on top of the built image (test only), same site, still offline
cat > "$W/Dockerfile.pdf" <<EOF
FROM $IMG
USER root
COPY pdf.patch /tmp/pdf.patch
RUN cd /home/frappe/frappe-bench/apps/frappe && git apply --check /tmp/pdf.patch && git apply /tmp/pdf.patch && rm /tmp/pdf.patch
USER frappe
EOF
docker build -q -t baron-test/pdf:smoke -f "$W/Dockerfile.pdf" "$W" >/dev/null 2>/tmp/$N-pdfbuild.log; say pdfOverlay $?
docker run -d --name $N-pdf --network $N-int -v $N-sites:/home/frappe/frappe-bench/sites baron-test/pdf:smoke sleep infinity >/dev/null
docker cp "$W/pdf_matrix.py" $N-pdf:/tmp/pdf_matrix.py
app $N-pdf timeout 1200 python /tmp/pdf_matrix.py smoke.local 2>/tmp/$N-pdf.err | grep '^@@PDF@@'
say pdfRc ${PIPESTATUS[0]}
tail -5 /tmp/$N-pdf.err | sed 's/^/  pdf| /'
sleep 2
# /proc directly (independent of procps): live Chromium processes and zombies left after the PDF run ended
say chromiumAfter "$(docker exec $N-pdf bash -c 'cat /proc/[0-9]*/comm 2>/dev/null | grep -c "^chrom" || true')"
say zombiesAfter "$(docker exec $N-pdf bash -c 'cat /proc/[0-9]*/stat 2>/dev/null | grep -c ") Z " || true')"
docker rm -f $N-pdf >/dev/null

# ---- 3. version overlay: the separate 16.23.0 → 16.19.0 metadata patch, migrate the same site (with the invoices)
cat > "$W/Dockerfile.ver" <<EOF
FROM $IMG
USER root
COPY version.patch /tmp/version.patch
RUN cd /home/frappe/frappe-bench/apps/frappe && git apply --check /tmp/version.patch && git apply /tmp/version.patch && rm /tmp/version.patch
USER frappe
EOF
docker build -q -t baron-test/ver:smoke -f "$W/Dockerfile.ver" "$W" >/dev/null 2>/tmp/$N-verbuild.log; say verOverlay $?
docker run -d --name $N-ver --network $N-int -v $N-sites:/home/frappe/frappe-bench/sites baron-test/ver:smoke sleep infinity >/dev/null
say verFrappe "$(app $N-ver python -c 'import frappe; print(frappe.__version__)')"
app $N-ver $B --site smoke.local migrate > /tmp/$N-vermigrate.log 2>&1; say verMigrate $?
tail -3 /tmp/$N-vermigrate.log | sed 's/^/  vermigrate| /'
# a backup made by 16.23.0 restored on 16.19.0: Frappe treats it as a downgrade (documented in the version patch)
app $N-ver $B --site restore.local restore "/home/frappe/frappe-bench/sites/$F" --db-root-password $ROOTPW </dev/null > /tmp/$N-verrestore.log 2>&1; say verRestoreNoForce $?
grep -iE "downgrade|abort" /tmp/$N-verrestore.log | head -2 | sed 's/^/  verrestore| /'
app $N-ver $B --site restore.local restore "/home/frappe/frappe-bench/sites/$F" --db-root-password $ROOTPW --force </dev/null > /tmp/$N-verrestore2.log 2>&1; say verRestoreForce $?
say verApps "$(app $N-ver $B --site smoke.local list-apps 2>/dev/null | tr '\n' ' ')"
say verData "$(app $N-ver python -c "
import frappe
frappe.init('smoke.local', sites_path='.'); frappe.connect()
import erpnext
print('invoices=%d erpnext=%s installed=%s' % (frappe.db.count('Sales Invoice', {'docstatus': 1}), erpnext.__version__, frappe.db.get_value('Installed Application', {'app_name': 'frappe'}, 'app_version')))")"
docker rm -f $N-ver >/dev/null
say done 1
