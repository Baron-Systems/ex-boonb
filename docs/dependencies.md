# ما تعتمد عليه الأداة — ومتى يلزم تحديثها

**كيف تحدّث هذه الأشياء خطوة بخطوة:** [update-process.md](update-process.md).

هذا الملف يجمع كل شيء خارجي تعتمد عليه **Baron Server Manager**. إذا تغيّر واحد منها بشكل يكسر التوافق، يلزم تعديل الأداة.

لكل بند تجد:
- **أين في الكود:** الملف الذي يلزم تعديله.
- **ما المثبّت الآن:** الإصدار الذي اختُبرت عليه الأداة.
- **متى يلزم تحديث:** ما الذي يكسر الأداة، وما الذي لا يكسرها.

**قاعدة عامة:** أي تعديل في `helper/baron-helper.py` يعني إصدار helper جديدًا، أي:
1. رفع `VERSION`.
2. إضافة sha النسخة السابقة إلى `KNOWN_HELPER_RELEASES` في `src/helper/scripts.ts`.
3. تشغيل `node scripts/gen-helper.mjs`.
4. بعد التثبيت: **Install / Upgrade Baron Helper** على كل سيرفر.

---

## 1. نسخة Frappe المخصّصة (الأهم)

الأداة لا تستخدم `bench`. هي تشغّل Frappe مباشرة بـ `python -m frappe.utils.bench_helper frappe …`. لذلك أي تغيير في هذه الأوامر أو في أسمائها يكسر الأداة.

| ما تعتمد عليه | أين في الكود | متى يلزم تحديث |
|---|---|---|
| المستودع والفرع الافتراضي: `github.com/Baron-Systems/frappe` فرع `version-16+` | `src/profiles/model.ts` (`DEFAULT_FRAMEWORK`) | إذا غيّرت اسم المستودع أو الفرع |
| `frappe.utils.bench_helper` (طريقة تشغيل كل الأوامر) | `helper/baron-helper.py` (عشرات المواضع) | إذا نُقلت أو غُيّر اسمها |
| الأوامر: `migrate` و `backup --with-files` و `install-app` و `uninstall-app --yes --no-backup` و `enable-scheduler` و `disable-scheduler` و `set-maintenance-mode on/off` و `clear-cache` و `clear-website-cache` و `set-config` و `build --app … --production` و `worker --queue short,default,long` و `schedule` | `helper/baron-helper.py` | إذا تغيّر اسم أمر أو خياراته |
| إنشاء الموقع: `frappe.installer._new_site(…, setup_db=False)` | `helper/baron-helper.py` (سكربت الإنشاء) | **حساس:** دالة داخلية تبدأ بـ `_`. أي تغيير في اسمها أو وسائطها يكسر New Site |
| الفحص: `frappe.init` و `frappe.connect` و `frappe.db.count` و `frappe.db.get_tables` و `frappe.get_installed_apps` و `frappe.utils.scheduler.is_scheduler_disabled` | `helper/baron-helper.py` (site-check) | إذا تغيّرت هذه الدوال |
| التشغيل: `gunicorn … frappe.app:application` و `node apps/frappe/socketio.js` | `helper/baron-helper.py` (قالب compose) | إذا تغيّر مكان التطبيق أو ملف socketio |
| ملفات الإعداد: `sites/apps.txt` و `common_site_config.json` (`db_host` و `redis_cache` و `redis_queue` و `redis_socketio` و `socketio_port`) | `helper/baron-helper.py` | إذا تغيّرت أسماء المفاتيح |
| بنية التطبيق: `apps/<app>/<app>/public` للـ assets، و `pip install -e`، و `package.json` و `yarn.lock` | `helper/baron-helper.py` (`APP_LAYER`) | إذا تغيّرت طريقة بناء الـ assets |
| شكل ملفات النسخة الاحتياطية (sql.gz و files tar) | `helper/baron-helper.py` (backup / restore) | إذا تغيّر شكل `backup` |
| رفع نسخة Frappe عادية: جدول `tabInstalled Application` (العمودان `app_name` و `app_version`) في dump الـ mariadb، و `encryption_key` في `site_config_backup.json` | `src/sites/frappeBackup.ts`، و `helper/baron-helper.py` (`_restore_encryption_key`) | إذا تغيّر اسم الجدول أو الأعمدة، أو شكل مفتاح التشفير |

**لا يلزم تحديث** عند commits عادية على فرع `version-16+` (إصلاحات وميزات) ما دامت الأوامر أعلاه بنفس الأسماء. مثال ذلك تحديث Frappe عبر Update Site أو Update App.

**إذا انتقلت لإصدار رئيسي جديد** (مثلًا 17):
1. جرّب أولًا على VM: `npm run test:vm4d` ثم `test:vm4e` ثم `test:vm6`.
2. إن تغيّرت نسخة Python أو Node المطلوبة، انظر القسم 2.

---

## 2. Python و Node وصورة البناء

| ما تعتمد عليه | المثبّت الآن | أين في الكود | متى يلزم تحديث |
|---|---|---|---|
| صورة Python الأساسية | `python:3.14-slim-trixie` (Debian 13) | `helper/baron-helper.py` (التحقق يرفض غيرها)، و `src/profiles/model.ts` (`DEFAULT_PYTHON`) | إذا احتاج Frappe Python أخرى (3.15 مثلًا)، أو انتهى دعم Debian trixie |
| Node | الإصدار الرئيسي 24، من tarball رسمي على nodejs.org مع SHASUMS256 | `src/profiles/model.ts` (`DEFAULT_NODE_MAJOR`)، و `src/profiles/builder.ts` | إذا احتاج Frappe Node أخرى |
| حزم Debian داخل الصورة: `git` و `build-essential` و `libmariadb-dev` و `mariadb-client` و `chromium` (لـ PDF) و خطوط noto و dejavu | `helper/baron-helper.py` (`TEMPLATE_V2` و `TEMPLATE_V3`) | إذا تغيّر اسم حزمة في Debian، أو صار PDF يحتاج أداة أخرى |
| BuildKit | `docker.io/moby/buildkit:buildx-stable-1` | `src/core/config/sources.ts`، والإعداد `baron.build.*` | نادرًا: إذا تغيّرت خيارات `--build-context` |
| قالب البناء | `baron-builder/3` (و `/2` للقديم) | `helper/baron-helper.py` (`TEMPLATE_VERSION`)، و `src/profiles/model.ts` (`BUILDER_VERSION`) | **عند أي تعديل على الـ Dockerfile:** يلزم إصدار قالب جديد (`/4`)، وتبقى القوالب القديمة تعمل |

**ملاحظة:** الصورة الأساسية مثبّتة بالـ digest (sha256)، فلا تتغيّر من نفسها. Add App و Update App يحتفظان بنفس الـ digest ونفس Node. التحديث لـ Python أو Node أحدث يكون بـ **New Revision** عادية على الـ Profile.

---

## 3. خدمات السيرفر (صور Docker)

كل الصور مثبّتة بالـ digest عند أول تثبيت، فلا تتغيّر وحدها.

| الخدمة | المثبّت الآن | أين في الكود | متى يلزم تحديث |
|---|---|---|---|
| MariaDB | `mariadb:11.8` | `helper/baron-helper.py` (`MARIADB_IMAGE`) | عند انتهاء دعم 11.8، أو إذا احتاج Frappe نسخة أحدث |
| Redis | `redis:7.4-alpine` | `helper/baron-helper.py` (`REDIS_IMAGE`) | عند انتهاء الدعم |
| Caddy (البروكسي و HTTPS) | `caddy:2.10-alpine` | `helper/baron-helper.py` (`CADDY_IMAGE`) | عند ثغرة أمنية أو تغيّر صيغة Caddyfile |
| cloudflared (Tunnel) | `cloudflare/cloudflared:2026.11.2` | `helper/baron-helper.py` (`CLOUDFLARED_IMAGE`) | **الأكثر تغيّرًا:** Cloudflare توقف الإصدارات القديمة بعد فترة. حدّثه مرة كل بضعة أشهر |

**تنبيه:** تغيير الرقم في الكود لا يغيّر السيرفرات الموجودة، لأن ملف compose يُكتب مرة واحدة. السيرفرات الجديدة فقط تأخذ الرقم الجديد.

---

## 4. نظام السيرفر

| ما تعتمد عليه | المثبّت الآن | أين في الكود | متى يلزم تحديث |
|---|---|---|---|
| Ubuntu | 22.04 و 24.04 فقط | `src/preflight/evaluate.ts` (`SUPPORTED_UBUNTU`) | عند صدور 26.04: أضفه بعد تجربة كاملة على VM |
| Docker Engine | 24 أو أحدث، من `download.docker.com` | `src/preflight/evaluate.ts` (`MIN_DOCKER_MAJOR`)، وسكربت Install Docker | إذا تغيّر مستودع Docker الرسمي أو خيارات `docker compose` |
| Docker Compose v2 و buildx | خيارات `ps --status` و `exec -T` و `--build-context` | `helper/baron-helper.py` | نادرًا |
| أدوات النظام: `python3` (3.10+) و `git` و `ssh` و `ssh-keygen` و `gpg` و `setfacl` و `systemd` (timers و `systemd-run`) و `sudo` و `ufw` | — | `helper/baron-helper.py` (المسارات `/usr/bin/…`) | إذا تغيّر مسار أداة في نسخة Ubuntu جديدة |

---

## 5. خدمات خارجية (APIs)

| الخدمة | ما تستخدمه الأداة | أين في الكود | متى يلزم تحديث |
|---|---|---|---|
| **GitHub API** (`api.github.com`) | `/user/repos` و `/repos/{owner}/{repo}` و `/commits/{branch}` و `/compare/{a}...{b}` | `src/github/github.ts` | إذا غيّر GitHub الـ API أو الصلاحيات (`repo`) |
| **Cloudflare API** (`api.cloudflare.com/client/v4`) | `/zones` و `/dns_records` و `/settings/ssl` و `/accounts/{id}/cfd_tunnel` | `src/dns/cloudflare.ts` | إذا غيّرت Cloudflare الـ API أو أسماء صلاحيات الـ token |
| Let's Encrypt | عبر Caddy تلقائيًا | — | لا شيء في الأداة: حدّث صورة Caddy فقط |
| مصادر البناء: `pypi.org` و `registry.npmjs.org` و `nodejs.org` و `deb.debian.org` و Docker Hub | تنزيل الحزم أثناء البناء | `src/core/config/sources.ts`، والإعدادات `baron.build.*` | إذا أردت mirror خاصًا: من الإعدادات، بلا تعديل كود |

---

## 6. VS Code

| ما تعتمد عليه | المثبّت الآن | أين في الكود | متى يلزم تحديث |
|---|---|---|---|
| VS Code | `^1.90.0` | `package.json` (`engines.vscode`) | إذا استخدمت ميزة أحدث من VS Code |
| تسجيل دخول GitHub داخل VS Code | `authentication.getSession('github', ['repo'])` | `src/extension.ts` | نادرًا |
| إضافة **Remote - SSH** من Microsoft | روابط `vscode-remote://ssh-remote+…` (Open Dev Site) | `src/commands/devCommands.ts` | إذا غيّرت Microsoft صيغة الرابط |
| OpenSSH على جهازك | `ssh` و `ssh-keyscan` و ControlMaster | `src/transport/` | نادرًا |
| أدوات التطوير: Node 22 (للتغليف، لأن `vsce` لا يعمل على Node 18)، و `@vscode/vsce` و TypeScript و esbuild | — | `package.json` (devDependencies) | عند تحديثها: شغّل lint والاختبارات ثم package |

---

## 7. ما الذي يتغيّر كثيرًا (ترتيب المتابعة)

| كل… | راجع |
|---|---|
| **كل تحديث كبير لـ Frappe** | القسم 1: أسماء الأوامر، و `_new_site`، و Python و Node المطلوبة |
| **كل 3–6 أشهر** | صورة cloudflared، وثغرات Caddy و MariaDB و Redis |
| **كل سنتين** (Ubuntu LTS جديد) | `SUPPORTED_UBUNTU` بعد تجربة على VM |
| **عند رسالة خطأ من GitHub أو Cloudflare** | القسم 5 |

---

## 8. بعد أي تعديل: كيف تتأكد أن شيئًا لم ينكسر

| ماذا عدّلت | شغّل |
|---|---|
| Frappe أو قالب البناء أو Python أو Node | `npm run test:vm4d` (بناء)، ثم `test:vm4e` (مواقع)، ثم `test:vm6` (تحديث) |
| صور MariaDB أو Redis أو Caddy | `test:vm4e` و `test:vm5` |
| cloudflared أو Cloudflare API | `test:vm8` (فيه اختبار Cloudflare، ويحتاج token تجريبي) |
| النسخ الاحتياطي | `test:vm7` و `test:vm9` |
| أي تعديل في الـ helper | `python3 test/helper/test_baron_helper.py` ثم `npm run test:unit` |
| قبل التسليم | الاختبار الحقيقي على سيرفر التجربة: `npm run test:realops` |
