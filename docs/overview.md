# Baron Server Manager — الدليل الشامل

> الإصدار 0.12.0 (Phase 9)، Baron Helper 1.9.0 (policy 10). كُتب في 2026-11-26.
> هذا الملف يشرح الأداة كاملة: كيف تعمل، وعلى ماذا تعتمد، وكيف يُنفَّذ كل أمر، وأين يُخزَّن كل شيء.
> التفاصيل الأعمق لكل جزء موجودة في ملفات `docs/` الأخرى (القائمة في آخر الملف).

---

## 1. ما هي الأداة

إضافة VS Code خاصة، تدير سيرفرات Ubuntu تعمل بـ Docker عن بعد عبر SSH، وتنشر عليها مواقع Frappe.

**ما تغطيه:**
- السيرفرات والاتصال بها.
- Docker والحاويات.
- بناء صور Frappe من مستودعاتك.
- إنشاء المواقع.
- الدومين و HTTPS.
- التحديث والرجوع.
- النسخ الاحتياطي والاستعادة.
- المراقبة والتنبيهات والسجلات.

**ما لا تعتمد عليه:**
- لا SaaS ولا خادم وسيط ولا rtCamp ولا Marketplace.
- كل ما تحتاجه: جهازك، و SSH، وسيرفرك.

---

## 2. الصورة الكبيرة

```
┌──────────────────────────── جهازك ────────────────────────────┐
│ VS Code + الإضافة                                              │
│   الواجهة: الشجرة، الأوامر، اللوحات، شريط الحالة               │
│   الخدمات: Server/Docker/Site/Backup/Monitor…                  │
│   بوابة الأمان: تعرض الأمر والأثر وتطلب موافقتك                │
│   ConnectionManager: يشغّل OpenSSH (ssh) الموجود على جهازك     │
└───────────────┬────────────────────────────────────────────────┘
                │ SSH (مفتاحك، host key موثّق، اتصال مشترك)
┌───────────────▼──────────── السيرفر ──────────────────────────┐
│ المستخدم baron (أو من تختاره)                                  │
│   sudo -n /opt/baron/bin/baron-helper <أمر ثابت> <وسائط>       │
│        ↓ (قاعدة sudoers واحدة، بلا كلمة مرور، لهذا الملف فقط)  │
│ baron-helper (Python، يملكه root)                              │
│   يتحقق من الأمر والوسائط → يشغّل docker/systemd/git…          │
│   يكتب سجل تدقيق root-only                                     │
│        ↓                                                       │
│ Docker: مواقع (compose)، MariaDB مشترك، Caddy، BuildKit        │
│ systemd: وحدات البناء والإنشاء والتحديث والنسخ المجدول         │
└────────────────────────────────────────────────────────────────┘
```

**المبدأ الأساسي: الإضافة لا ترسل أوامر حرة إلى السيرفر.**
- كل عملية معرّفة مسبقًا في "كتالوج" داخل الإضافة.
- كل ما يحتاج صلاحيات root يمر عبر أوامر baron-helper الثابتة فقط (50 أمرًا).

---

## 3. على ماذا تعتمد

### على جهازك
| المكوّن | الاستخدام |
|---|---|
| VS Code 1.90 أو أحدث | البيئة نفسها |
| OpenSSH client (`ssh`) | كل الاتصال. الإضافة لا تحتوي تشفيرًا خاصًا بها |
| ssh-agent أو ملف مفتاح، أو alias من `~/.ssh/config` | المصادقة |
| ProxyJump وإعدادات `~/.ssh/config` | تُحترم كما هي |
| **صفر مكتبات تشغيل** | الإضافة لا تستخدم إلا Node.js المدمج في VS Code و VS Code API |

### على السيرفر
| المكوّن | الاستخدام |
|---|---|
| Ubuntu 22.04 أو 24.04 | النظامان المختبران |
| Docker Engine مع compose plugin و buildx | يمكن تثبيته من الإضافة عبر **Install Docker…**، من مستودع Docker الرسمي |
| systemd و sudo و Python 3.10 أو أحدث | تشغيل baron-helper والوحدات |
| openssl و git و iptables | قراءة الشهادة، وجلب المصادر، وعزل شبكة البناء |
| مستخدم SSH غير root (افتراضيًا `baron`) | **Prepare Server for Baron…** يجهزه |

### الصور والمصادر الخارجية
كلها قابلة للتغيير من إعدادات `baron.sources.*`، فيمكن توجيهها إلى mirror أو Registry خاص تملكه.

| الصورة أو المصدر | لماذا |
|---|---|
| `python:3.14-slim-trixie` (Docker Official) | أساس صورة Frappe |
| Node من `nodejs.org/dist` | يُتحقق منه بـ SHA256 دائمًا |
| PyPI و npm و Debian mirror | تثبيت الحزم أثناء البناء |
| `moby/buildkit` | الـ builder المعزول |
| `mariadb:11.8` | قاعدة البيانات، مشتركة أو لكل موقع |
| `redis:7.4-alpine` | redis-cache و redis-queue لكل موقع |
| `caddy:2.10-alpine` | Reverse proxy و HTTPS |
| Let's Encrypt | الشهادات (أو CA داخلي للاختبار) |

- **تثبيت الإصدارات:** كل صورة تُثبَّت بالـ digest عند أول استخدام، فلا تتغير لاحقًا دون علمك.
- **المستودعات:** مستودعاتك الخاصة (frappe والتطبيقات) تُجلب بـ deploy keys تُولَّد على السيرفر نفسه.

---

## 4. نموذج الصلاحيات والأمان

1. **التحقق من السيرفر قبل أي اتصال:** بصمة host key تُقارن بقيمة من مصدر مستقل، مثل console المزوّد. البديل هو TOFU صريح يُعلَّم بأنه أضعف.
   - البصمة المعتمدة تُكتب في `known_hosts` خاص بـ Baron.
   - أي تغيّر لاحق في البصمة يوقف كل شيء.
2. **الاتصال:**
   - `ssh` مع `BatchMode=yes` و `StrictHostKeyChecking=yes`.
   - اتصال واحد مشترك (ControlMaster) لكل سيرفر.
3. **من يملك الصلاحية:** من يستطيع الدخول بـ SSH كمستخدم `baron` يستطيع استخدام الأوامر الثابتة، على نمط Remote-SSH. لكل مطوّر مفتاحه الخاص.
4. **baron-helper:** الطريق الوحيد إلى Docker. يملكه root، ويُشغَّل بقاعدة sudoers واحدة:
   ```
   baron ALL=(root) NOPASSWD: /opt/baron/bin/baron-helper
   ```
   - **جدول أوامر ثابت:** كل وسيط يُطابق قواعد صارمة.
   - **ما لا يسمح به:** لا `docker run` حر، ولا حاويات privileged، ولا تمرير لـ docker.sock، ولا أوامر shell.
   - **فحص ذاتي:** يتحقق من بصمته (sha256) قبل كل تنفيذ.
   - **بيئة نظيفة:** يشغّل Docker بمسار مطلق، وبيئة نظيفة خالية من بيانات الدخول.
5. **درجات الخطورة:** لكل عملية درجة: `read` أو `change` أو `destructive`.
   - **`read`:** تعمل مباشرة.
   - **`change`:** تعرض الأمر الفعلي والهدف والأثر، وتنتظر موافقتك.
   - **`destructive`:** تطلب إضافةً كتابة الاسم أو المعرّف.
6. **التدقيق في مكانين:**
   - على جهازك: `audit.jsonl`.
   - على السيرفر: `/var/log/baron/helper.jsonl`، ويملكه root.
   - لا تُكتب فيهما أسرار.
7. **الحاويات:**
   - المستخدم 1000 وليس root، مع `cap_drop: ALL` و `no-new-privileges`.
   - لا منافذ منشورة للخارج إلا 80/443 للـ proxy.
   - كل موقع ينشر الـ frontend على `127.0.0.1:18000+` فقط، ويُفتح من جهازك عبر SSH tunnel.
8. **وضع الاختبار:** الاختبارات لا تعمل إلا على سيرفر معلَّم `testTarget`. العمليات المغيّرة على سيرفر `production` مرفوضة أثناء الاختبارات.

---

## 5. كيف يُنفَّذ أي أمر (المسار الكامل)

مثال: **Restart Site** على الموقع `erp.example.com`.

1. **الواجهة:** تضغط الأمر من القائمة اليمنى للموقع في الشجرة.
2. **الأمر** (`src/commands/siteCommands.ts`): يحدد السيرفر والموقع، ويستدعي `SiteService`.
3. **الخدمة:** تختار العملية من الكتالوج (`src/ops/catalog.ts`)، وهي هنا `helper.site-restart` بدرجة `change`، ثم تتحقق من الوسائط بالقواعد نفسها التي تتحقق بها الأداة.
4. **بوابة الأمان:** تعرض نافذة فيها:
   ```
   sudo -n /opt/baron/bin/baron-helper site-restart erp.example.com
   ```
   مع الهدف والأثر. لا شيء يُنفَّذ قبل ضغطك **موافقة**. الموافقة تُسجَّل في `audit.jsonl`.
5. **الاتصال:** يشغّل `ssh` عبر الاتصال المشترك، والأمر بوسائط مقتبسة بأمان.
6. **على السيرفر:** sudo يشغّل baron-helper بلا كلمة مرور، فيقوم بما يلي:
   1. يتحقق من الأمر ومن قواعد كل وسيط.
   2. يتحقق من بصمته وإعداده.
   3. ينفذ `docker compose -p baron-erp-example-com restart`.
   4. يكتب سطرًا في سجل التدقيق.
   5. يرد بـ JSON.
7. **النتيجة:** تُحلَّل، والشجرة تتحدث، والأخطاء تظهر برسالة مفهومة.

### العمليات الطويلة
تشمل البناء، وإنشاء موقع، والتحديث، والرجوع، والاستعادة، والنسخ الاحتياطي.
- **التشغيل:** baron-helper يشغّلها كوحدة systemd مستقلة، مثل `baron-build-<hash>` و `baron-site-<slug>`، فتستمر حتى لو انقطع SSH أو أغلقت VS Code.
- **المتابعة:** الإضافة تتابع سجلها حيًّا، وتعيد المتابعة عند إعادة الاتصال.
- **مانع التعارض:** هذه الأوامر الداخلية (`build-run`، `site-run`، `backup-run`) مرفوضة إن جاءت عبر sudo، فلا يمكن تشغيلها يدويًا.
- **حماية من needrestart:** التحديثات التلقائية لـ Ubuntu لا تعيد تشغيلها، بفضل ملف استثناء needrestart.

---

## 6. الوظائف والأوامر، مرحلة بمرحلة

### Phase 1: الأساس
- **السيرفرات:** Add Server و Edit Server و Remove Server (من السجل المحلي فقط) و Import Servers from SSH Config.
- **الواجهة:** الشجرة، و Dashboard، وشريط الحالة الذي يعرض السيرفر النشط، و Show Logs (قناة Output).

### Phase 2: الاتصال والفحص (قراءة فقط)
- **Verify Host Key:** التحقق اليدوي من البصمة، أو TOFU.
- **الاتصال:** Connect و Test Connection و Disconnect.
- **Run Preflight:** فحص النظام والمعالج والذاكرة والقرص و Docker والمنافذ والتعارضات، ونتيجته Pass أو Warn أو Fail.

### Phase 3: Docker
- **المتابعة:** عرض حي للحاويات والصور والشبكات والـ volumes. يتحدث من Docker events، وبالاستطلاع كل `baron.monitor.intervalSec`.
- **الحاويات:** Start و Stop و Restart، و Logs (مستند قابل للبحث والفلترة والحفظ)، و Shell داخل الحاوية.
- **الحذف:** Remove للحاوية والصورة والشبكة والـ volume. لا `--force` أبدًا.
- **السيرفر:** Open Server Terminal، و Install Docker، و Show Server Jobs.

### Phase 4a: تهيئة السيرفر
**Prepare Server for Baron…:** يُدخل كلمة sudo مرة واحدة عبر stdin، ولا تُحفظ. ينشئ مستخدم `baron` وهيكل `/opt/baron`.

### Phase 4b: التطبيقات
- **السجل المحلي:** Add / Edit / Remove Application، و Export / Import.
- **Set Up Deploy Key:**
  - يولّد مفتاحًا **على السيرفر** للقراءة فقط.
  - تضيف أنت مفتاحه العام إلى المستودع.
  - المفتاح الخاص لا يغادر السيرفر.
- **إدارة المفتاح:** Rotate و Delete و Check Access.

### Phase 4c: Framework Profiles
**تعريف التركيبة:** وصف قابل لإعادة الاستخدام: frappe repo و branch، والتطبيقات، ونسخ Python و Node.

**البصمة:**
- كل revision يُثبّت الـ commits.
- الـ hash مبني على المحتوى، والصورة تُوسم بـ `baron/frappe:<hash12>`.

### Phase 4d.0: Baron Helper
**Install / Upgrade Baron Helper…:**
- ينسخ الأداة (مضغوطة) ويتحقق من sha256 بعد فك الضغط.
- يكتب قاعدة sudoers واحدة.
- يزيل المستخدم من مجموعة docker، لأن عضوية docker تعادل root.

**أوامر الفحص:** Check Docker Access، و Show Server Audit Log، و Remove.

### Phase 4d: بناء الصورة على السيرفر
**Build Image…:**
1. الأداة تجلب المصادر على السيرفر بالـ deploy keys.
2. تبني بـ BuildKit معزول على شبكة `baron-build`، يُسمح لها بالإنترنت فقط، وتُمنع عن الشبكات الخاصة والـ metadata والسيرفر نفسه.

**لا أسرار داخل البناء:** لا مفاتيح في Dockerfile أو build args أو context.

**الأوامر الأخرى:** Show Build Status، و Show Build Log، و Cancel، و Clear Build Cache.

### Phase 4e: المواقع
**New Site…:** تختار الاسم (وهو الدومين النهائي)، والصورة، والنمط، والحجم، وكلمة Administrator.

**النمط:**
- **Economy:** MariaDB مشترك `baron-mariadb`.
- **Isolated:** MariaDB خاص بالموقع.

**الحجم:**

| الحجم | gunicorn workers | الذاكرة التقديرية (Economy / Isolated) |
|---|---|---|
| Small | 2 | 1.1 / 1.5 GB |
| Medium | 4 | 1.6 / 2.1 GB |
| Large | 8 | 2.8 / 3.3 GB |

**ما ينشئه:**
- compose project `baron-<slug>` بالخدمات: backend و frontend (nginx) و websocket و worker و scheduler و redis-cache و redis-queue، و db في Isolated.
- شبكة `/27` خاصة بالموقع من `10.210.0.0/16`.

**قاعدة البيانات:**
- الأداة تنشئ قاعدة البيانات ومستخدمها.
- **كلمة root لـ MariaDB لا تدخل أي حاوية موقع.**
- كلمة Administrator تمر عبر stdin، ولا تُحفظ.

**الأوامر الأخرى:**
- **Open Site:** SSH tunnel إلى `127.0.0.1:<port>`.
- **التشغيل:** Start و Stop و Restart، و Status، و Creation Log.
- **Remove Site…:** يأخذ backup أولًا. حذف البيانات خيار منفصل بتأكيد.

### Phase 5: الدومين و HTTPS
**Set Domain (HTTPS)…:**
1. **فحص DNS:** **كل** سجلات A و AAAA يجب أن تشير إلى السيرفر.
2. **الـ proxy:** يُنشأ `baron-proxy` (Caddy على 80 و 443) عند أول استخدام.
3. **الإعداد:** ملف لكل موقع، ثم `caddy validate` ثم `reload`، ويُرجَع عنه عند الفشل.
4. **Frappe:** يُضبط `host_name`.

**الشهادة:** Let's Encrypt تلقائيًا، أو CA داخلي للاختبار. خيار `www` متاح.

**Remove Domain…:** يزيل الإعداد ويعيد التحميل.

**Cloudflare (اختياري):**
- **Connect Cloudflare…:** API token يُحفظ في keychain جهازك فقط.
- **بعدها Set Domain ينشئ سجلات DNS بنفسه:**
  - **الوضع:** رمادي (DNS only) افتراضيًا. البرتقالي بعد صدور الشهادة، وبشرط SSL "Full (strict)".
  - **قبل التنفيذ:** يعرض الخطة ويطلب تأكيدك. السجل المتعارض لا يُستبدل إلا بكتابة اسم الموقع.
  - **بعد Remove Domain:** يحذف فقط السجلات التي أنشأها.

**Cloudflare Tunnel (سيرفر خلف NAT أو بلا IP عام):**
- **على السيرفر:** حاوية `baron-tunnel` (cloudflared) تتصل للخارج بـ Cloudflare. لا منافذ ولا تعديل راوتر.
- **الحاوية:** تنضم لشبكة الموقع المنشور فقط.
- **HTTPS:** من Cloudflare.
- **مفتاح النفق:** يُرسل عبر stdin، ويُحفظ root-only في `/var/lib/baron/tunnel/token.env`.

### Phase 6: التحديثات
**Update Site…** إلى صورة أحدث:
1. Backup قبل التحديث.
2. إيقاف **كل** خدمات التطبيق.
3. `migrate` بالصورة الجديدة.
4. تحديث الـ assets.
5. التبديل إلى الصورة الجديدة.
6. فحص الصحة.

**عند الفشل:** يبقى الموقع **متوقفًا** في حالة `update-failed`. لا يعمل الكود القديم على قاعدة نصف مُرحّلة.

**Rollback Update…:** صريح، يعيد الـ backup والصورة السابقة.

**قيود ومكمّلات:**
- **لا Downgrade:** يوجد استثناء لتصحيح رقم الإصدار، لـ frappe فقط، بعبارة مكتوبة `version label correction`.
- **Change Size…:** يغيّر حجم الموقع.
- **Remove Unused Images…:** الصور المستخدمة أو اللازمة للرجوع محمية.

### Phase 7: النسخ الاحتياطي والاستعادة
**Backup Now:**
- ينسخ قاعدة البيانات والملفات العامة والخاصة.
- يكتب manifest فيه sha256 لكل ملف، ونسخ التطبيقات، والصورة.

**Schedule Backups…:**
- systemd timer يومي على السيرفر، افتراضيًا 02:00، ويعمل دون VS Code.
- يحتفظ بـ 7 يومية و 4 أسبوعية، والحذف للنسخ المجدولة فقط.

**أوامر النسخ:**
- **Verify:** يتحقق من checksums، وصلاحية gzip و tar.
- **Download:** إلى `~/BaronBackups`، مع التحقق.
- **Upload:** على أجزاء إلى منطقة مؤقتة، ولا يُقبل إلا بعد التحقق.
- **Delete Backup:** النسخة التي يحتاجها Rollback محمية.

**Restore Backup…:**
1. Backup قبل الاستعادة.
2. إعادة إنشاء القاعدة.
3. الاستيراد **بصلاحيات الموقع فقط**.
4. إعادة الملفات.
5. `migrate`.

**ما يُرفض في الاستعادة:**
- نسخة من كود أحدث.
- نسخة فيها تطبيقات غير موجودة في الموقع.

### Phase 8: المراقبة والتنبيهات والسجلات
**Open Monitor:** لوحة لكل سيرفر تتحدث كل 10 ثوانٍ وهي ظاهرة فقط. تعرض:
- المعالج والذاكرة والقرص ومدة التشغيل.
- لكل موقع: الموارد، وإعادات التشغيل، والقتل لنفاد الذاكرة (OOM)، والنسخ، والشهادة.

**Show Alerts:** فحص كل دقيقة لكل سيرفر متصل.
- **أين تظهر:** ⚠ في الشجرة، وعدّاد في شريط الحالة، وإشعار مرة واحدة عند ظهور المشكلة.
- **حدودها:** داخل VS Code فقط.

**السجلات:**
- **Site Logs (all services)…:** كل خدمات الموقع أو واحدة، بمدة، أو متابعة حية.
- **Frappe Log Files…:** ملفات سجل Frappe من الـ volume، دون اتباع أي رابط.

التفاصيل في `docs/monitoring.md`.

### Phase 9: النسخ الخارجية، ومركز النسخ، والصيانة
**سيرفر النسخ (Backup Server):** سيرفر Ubuntu في مكان آخر، عليه Baron Helper، ولا يحتاج Docker.
- **Prepare Backup Server…:** ينشئ حساب `baron-vault` (دخول بمفتاح فقط، بلا كلمة مرور) ومجلد `/var/lib/baron/vault`.
- **مفتاح النسخ:** يُنشأ مرة واحدة ويُعرض عليك لتحفظه. يبقى في keychain جهازك وعلى سيرفرات المواقع، و**لا يصل أبدًا إلى سيرفر النسخ**. إن ضاع لا يمكن فك النسخ الخارجية.

**Enable Offsite Backups…** على كل سيرفر مواقع، بتأكيد واحد:
1. سيرفر المواقع ينشئ مفتاح SSH خاصًا به.
2. سيرفر النسخ يقبله **لأمر واحد فقط**: استلام نسخة جديدة. لا قراءة، ولا حذف، ولا كتابة فوق نسخة، ولا shell.
3. سيرفر المواقع يحفظ بصمة سيرفر النسخ التي تحققت منها أنت، ومفتاح النسخ.

**الإرسال:**
- بعد كل نسخة، تُشفَّر الملفات بـ gpg (AES-256) وتُرسل، حتى وجهازك مطفأ.
- الفشل لا يُفشل النسخة المحلية: يظهر تنبيه، وتُرسل كل النسخ المعلّقة في المرة القادمة أو بـ **Send Backups Offsite Now**.
- **الاحتفاظ على سيرفر النسخ:** آخر 30 يومًا و12 شهرًا لكل موقع، ولا تُحذف أبدًا أحدث نسخة.

**Open Backup Center:** لوحة واحدة لكل المواقع على كل السيرفرات: أحدث نسخة، والجدولة، وأحدث نسخة خارجية، والمشاكل، وأزرار التنفيذ.

**Restore from Offsite Backup…:**
- النسخة المشفرة تمر عبر جهازك إلى السيرفر الهدف، وتُفك هناك، ثم الاستعادة الآمنة العادية.
- **إذا ضاع السيرفر الأصلي:** Recreate Profile from Offsite Backup، ثم Build Image، ثم New Site، ثم Restore.

**Restore Drill…:** يثبت أن النسخة تُستعاد فعلًا.
1. ينشئ موقعًا مؤقتًا على نفس السيرفر.
2. يستعيد فيه النسخة ويفحصه.
3. يحذفه كليًا.
- الموقع الحقيقي لا يُلمس.

**الصيانة (قائمة الموقع):**
- Clear Cache، و Maintenance Mode، و Scheduler On/Off، و Check Site.
- Migrate، و Install App، و Remove App: كلها بنسخة احتياطية قبلها، وعند الفشل يتوقف الموقع وتُذكر النسخة التي تُستعاد.

**Update Sites in Bulk…:** كل مواقع Profile معيّن على سيرفر أو أكثر، موقعًا بعد موقع بالتحديث الآمن، بتأكيد واحد. **أول فشل يوقف كل شيء**.

التفاصيل في `docs/offsite-backups.md`.

---

## 7. أين يُخزَّن كل شيء

### على جهازك
مجلد التخزين الخاص بالإضافة في VS Code (globalStorage)، أي `~/.config/Code/User/globalStorage/baron-systems.baron-server-manager/`:

| الملف | المحتوى | فيه أسرار؟ |
|---|---|---|
| `servers.json` | السيرفرات: الاسم، و host، والمنفذ، والمستخدم، و**مسار** المفتاح، والبيئة، والوسوم، وبصمة host key | لا |
| `known_hosts` | بصمات السيرفرات الموثّقة (خاص بـ Baron، منفصل عن `~/.ssh/known_hosts`) | لا |
| `apps.json` | سجل التطبيقات: الاسم، و repo، و branch | لا |
| `audit.jsonl` | سجل تدقيق محلي: كل عملية مغيّرة وموافقتك | لا |
| `jobs.json` | المهام الجارية على السيرفرات، لإعادة متابعتها | لا |
| `preflight/` | آخر نتيجة Preflight لكل سيرفر | لا |

**باقي ما على جهازك:**
- **SecretStorage**، أي keychain النظام (libsecret)، تحت المفتاح `baron.server.*`: الأسرار الاختيارية فقط، مثل passphrase إن احتجت.
- **socket الاتصال المشترك:** `/tmp/baron-<uid>/` بصلاحية 0700.
- **النسخ المنزّلة:** `~/BaronBackups/<server>/<site>/<backup>/`، ويمكن تغييرها من `baron.localBackupDir`.
- **السجلات المفتوحة:** مستندات افتراضية في الذاكرة. الحفظ يتم بأمرك فقط.
- **بيانات المراقبة:** في الذاكرة فقط (30 دقيقة)، ولا تُحفظ.

### على السيرفر

| المسار | المالك | المحتوى |
|---|---|---|
| `/opt/baron/bin/baron-helper` | root 0755 | الأداة نفسها |
| `/etc/baron/helper.json` | root 0644 | معرّف السيرفر والمستخدم، بلا أسرار |
| `/etc/baron/docker-config/` | root 0700 | فارغ دائمًا، فلا بيانات دخول لأي Registry |
| `/etc/sudoers.d/baron-helper` | root 0440 | قاعدة sudo الوحيدة |
| `/etc/needrestart/conf.d/baron.conf` | root | منع needrestart من قطع وحدات Baron |
| `/var/log/baron/helper.jsonl` | root 0600 | سجل تدقيق كل استدعاء للأداة (مع logrotate) |
| `/run/baron-helper/` | root 0700 | ملفات مؤقتة أثناء التشغيل |
| `/opt/baron/state/state.json` | baron | حالة Baron العامة (Phase 4a) |
| `/opt/baron/profiles/<id>/` | baron | الـ Framework Profiles ونسخها (revisions) |
| `/opt/baron/secrets/deploy/` | baron 0700 | **مفاتيح deploy الخاصة** (قراءة فقط على المستودعات) |
| `/opt/baron/secrets/git_known_hosts` | baron | بصمات خوادم Git |
| `/var/lib/baron/build/<hash12>/` | root | مصادر البناء وسجله وحالته |
| `/var/lib/baron/buildx/` | root | إعداد الـ builder |
| `/var/lib/baron/state.json` | root 0600 | توزيع الشبكات (`/27`) والمنافذ على المواقع |
| `/var/lib/baron/sites/<slug>/` | root | `site.json` (الحالة)، و `compose.yaml`، و `nginx.conf`، وسجلات الإنشاء والتحديث والنسخ، و `secrets/` في Isolated |
| `/var/lib/baron/mariadb/` | root | compose الـ MariaDB المشترك، و `secrets/root_password` (0600) |
| `/var/lib/baron/tunnel/` | root 0700 | compose الـ cloudflared، و `token.env` (0600) لمفتاح النفق |
| `/var/lib/baron/proxy/` | root | compose الـ Caddy، و `Caddyfile`، و `sites/*.caddy` |
| `/var/lib/baron/backups/<slug>/<UTC>-<kind>/` | root 0700/0600 | النسخ الاحتياطية مع `manifest.json` |
| `/var/lib/baron/uploads/` | root | منطقة الرفع المؤقتة (تُحذف بعد 24 ساعة إن انقطعت) |
| `/etc/systemd/system/baron-site-<slug>-backup.{service,timer}` | root | النسخ المجدول |
| `/var/lib/baron/offsite/` | root 0700 | سيرفر المواقع: مفتاح SSH للنسخ الخارجية، وبصمة سيرفر النسخ، و `passphrase` (مفتاح النسخ، 0600)، والسجل |
| `/var/lib/baron/vault/<server>/<site>/<backup>/` | root 0700 | سيرفر النسخ: ملفات `*.gpg` و `meta.json` |
| `/etc/baron/vault.json` | root 0600 | سيرفر النسخ: السيرفرات المسموح لها ومفاتيحها العامة، والاحتفاظ |
| `/var/lib/baron/vault-home/.ssh/authorized_keys` | root 0644 | سيرفر النسخ: مفاتيح سيرفرات المواقع، كل واحد مقيَّد بأمر الاستلام |
| `/etc/sudoers.d/baron-vault` | root 0440 | سيرفر النسخ: يسمح لحساب `baron-vault` بـ `vault-receive` فقط |

### داخل Docker
- **المشاريع:**
  - `baron-<slug>`: موقع واحد، وحاوياته `baron-<slug>-<service>-1`.
  - `baron-mariadb`: قاعدة البيانات المشتركة.
  - `baron-proxy`: الـ Caddy.
- **الـ volumes لكل موقع:**
  - `baron-<slug>_sites`: ملفات Frappe، و `site_config.json`، والملفات المرفوعة.
  - `baron-<slug>_logs`.
  - `baron-<slug>_redis-queue`.
  - `_db` في Isolated.
- **الوسوم:** `com.baronsystems.managed=true`، و `com.baronsystems.site=<site>`، و `com.baronsystems.role`.
- **الصور:** `baron/frappe:<hash12>`، والصور الأساسية مثبّتة بالـ digest.

### الأسرار: أين كل واحد

| السر | أين | من يراه |
|---|---|---|
| مفتاحك الخاص لـ SSH | جهازك (ssh-agent أو ملف) | أنت فقط. الإضافة تحفظ **المسار** فقط |
| كلمة sudo عند التهيئة | لا تُحفظ. تمر مرة عبر stdin | — |
| كلمة Administrator للموقع | لا تُحفظ. تمر عبر stdin إلى ملف مؤقت root-only يُحذف | — |
| كلمة root لـ MariaDB | `/var/lib/baron/mariadb/secrets/root_password` (0600 root) | root فقط، ولا تدخل حاوية موقع |
| كلمة قاعدة بيانات الموقع | `site_config.json` داخل volume الموقع | الموقع نفسه (Frappe يحتاجها) |
| مفاتيح deploy | `/opt/baron/secrets/deploy/` (0700) | مستخدم baron، وتُستخدم للجلب فقط |
| أسرار اختيارية | SecretStorage على جهازك | أنت |
| Cloudflare API token | SecretStorage على جهازك (`baron.cloudflare.apiToken`)، ولا يصل إلى أي سيرفر | أنت |
| مفتاح Cloudflare Tunnel (connector) | `/var/lib/baron/tunnel/token.env` (0600 root) | root فقط |
| مفتاح النسخ الخارجية (backup key) | keychain جهازك، و `/var/lib/baron/offsite/passphrase` على سيرفرات المواقع (0600 root) | أنت، و root على سيرفرات المواقع. **ليس سيرفر النسخ** |
| مفتاح SSH لسيرفر المواقع نحو سيرفر النسخ | `/var/lib/baron/offsite/id_ed25519` (0600 root) | root فقط، وهو يستطيع **إضافة** نسخ فقط |

---

## 8. الشبكات والمنافذ

| الشيء | القيمة |
|---|---|
| شبكة كل موقع | `/27` من `10.210.0.0/16` (`baron.network.subnetPool`)، تُسجَّل لتجنب نفاد نطاقات Docker |
| شبكة البناء | `baron-build` على `10.210.255.0/24`، إنترنت فقط، وقواعد iptables تمنع الشبكات الخاصة والسيرفر |
| منفذ كل موقع | `127.0.0.1:18000–18999` على السيرفر فقط، ويُفتح من جهازك بـ SSH tunnel |
| الـ proxy | 80/443 للعالم، ومتصل بشبكة كل موقع له دومين فقط |
| MariaDB و Redis | غير منشورين إطلاقًا |

---

## 9. الاختبارات

| المستوى | ما يختبره | العدد الحالي |
|---|---|---|
| أداة Python | baron-helper بـ docker وهمي، دون root | 66 |
| Unit | المنطق والقواعد والواجهات (mocha) | 593 |
| Integration محلي | الإضافة داخل VS Code حقيقي، مع sshd محلي | 40 |
| VM حقيقية | 11 مجموعة على آلات KVM يمكن رميها، من لقطة نظيفة كل مرة | انظر أدناه |

**آلات الاختبار:**
- `baron-test-docker` و `baron-test-clean` و `baron-test-2204`.
- `baron-test-build`: 8 GB و 4 CPU و 80 GB.

**قواعد الاختبار:**
- **لا اختبار على سيرفرات الإنتاج أبدًا.**
- كل مرحلة تُختبر بمجموعتها، و vm4d0 كلما تغيّرت الأداة.
- الانحدار الكامل (`test/vm/full-regression.sh`) عند المعالم فقط.

**إثبات أن ما سُلّم هو ما اختُبر:** مع كل تسليم:
1. commit و تاغ.
2. VSIX مع SHA256.
3. إعادة بناء من التاغ في مجلد نظيف، ومقارنة الـ hash.

---

## 10. الحدود والنقاط المفتوحة

1. **Let's Encrypt الحقيقي:** يُختبر لأول مرة في الاختبار الحقيقي (`test:real`) على سيرفرك التجريبي.
2. **التنبيهات تعمل فقط وVS Code مفتوح ومتصل.** التنبيه دون VS Code (بريد أو webhook) خارج النطاق عن قصد.
3. **Cloudflare:** منفذ ومختبر بـ API وهمي (unit و vm5). الاختبار الحقيقي (`npm run test:real`) على سيرفرك التجريبي ودومينك جاهز، وينتظر بياناتك وموافقتك. هذا الاختبار نفسه يغطي Let's Encrypt الحقيقي أيضًا.
4. **ترقيعة PDF وتصحيح رقم الإصدار (16.23.0 → 16.19.0):** ملاحظة جانبية، تطبقهما أنت بعد المشروع. الأداة جاهزة لها بفضل استثناء تصحيح الرقم.
5. **الانحدار الكامل:** أُجِّل بموافقتك إلى 1.0.0 (يشمل vm9).
6. **الاستعادة من سيرفر النسخ** تمر عبر جهازك: أبطأ للمواقع الكبيرة جدًا، والنقل المباشر بين السيرفرات غير موجود عن قصد.
7. **S3 (R2 أو Garage):** غير مدعوم في هذه المرحلة؛ سيرفر النسخ عبر SSH يكفي.

---

## 11. التوثيق التفصيلي

| الملف | الموضوع |
|---|---|
| `docs/baron-helper.md` | الأداة: كل الأوامر الـ 72، والقواعد، والملفات، ونموذج التهديد |
| `docs/image-build.md` | بناء الصور، والشبكة المعزولة، والمصادر |
| `docs/sites.md` | المواقع، والأنماط، والأحجام، والتحديث، والرجوع |
| `docs/domains.md` | الدومين، و DNS، و Caddy، و HTTPS |
| `docs/backups.md` | النسخ، والجدولة، والتحقق، والاستعادة |
| `docs/monitoring.md` | المراقبة والتنبيهات والسجلات |
| `docs/offsite-backups.md` | سيرفر النسخ، والنسخ الخارجية المشفرة، ومركز النسخ، وتجربة الاستعادة، والصيانة، والتحديث الجماعي |
| `README.md` | التثبيت، والإعدادات، وتشغيل الاختبارات |
| `CHANGELOG.md` | ما تغيّر في كل إصدار |
