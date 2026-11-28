# Baron Server Manager

إضافة VS Code خاصة لإدارة سيرفرات VPS تعمل بـ Docker ونشر مواقع Frappe عليها عبر SSH.
لا تعتمد على أي خدمة خارجية أو SaaS أو rtCamp، وليست منشورة على Marketplace.

> **الحالة الحالية: الإصدار 1.0.0، كل المراحل.** الإضافة تتصل بالسيرفرات عبر SSH بعد التحقق من مفتاحها، وتعرض Docker حيًّا،
> وتدير الحاويات والموارد. **كل عملية تغيّر السيرفر** تعرض الأمر والهدف ودرجة الخطورة والأثر، ولا تُنفَّذ إلا بموافقتك الصريحة.

> **دليل المستخدم:** الملف `docs/user-manual.md` في المستودع: كل زر، من التثبيت إلى نشر تطبيقك على الإنتاج، مع أسئلة شائعة.

## ما يعمل الآن

| الميزة | التفاصيل |
|---|---|
| أيقونة Activity Bar | لوحة **Baron Server Manager** وفيها عرض **Servers** |
| Tree View | السيرفر ← Overview / Sites / Infrastructure (Containers, Databases, Redis, Networks, Volumes, Reverse Proxy). الأقسام غير المتاحة بعد تظهر كـ «Not connected» مع المرحلة التي ستعمل فيها |
| إضافة سيرفر | نموذج من 8 خطوات مع تحقق فوري: الاسم، Host/IP، المنفذ، المستخدم، المصادقة (ssh-agent / ملف مفتاح / alias)، البيئة، علامة test target، tags |
| تعديل وحذف | من الأيقونات بجانب السيرفر، أو القائمة اليمنى، أو Command Palette. الحذف يطلب تأكيدًا ويحذف أسرار السيرفر من SecretStorage |
| السيرفر النشط | في Status Bar. النقر عليه يفتح قائمة الاختيار، ويُحفظ لكل workspace |
| Dashboard | Webview بلا JavaScript مع CSP صارم، ويتبع ثيم VS Code الفاتح والداكن |
| Logs | قناة Output باسم «Baron Server Manager»، وتُخفى الأسرار منها تلقائيًا |

### Phase 2: الاتصال والتحقق والفحص

| الميزة | التفاصيل |
|---|---|
| استيراد من `~/.ssh/config` | يعرض كل Host محدد (بدون wildcards)، ويحل قيمه الفعلية عبر `ssh -G` بدون اتصال. يتخطى المدخلات غير الصالحة (مثل `1692.168.1.201`) والمكررة والمسجلة مسبقًا. السيرفرات المستوردة تبدأ `unverified` |
| التحقق من Host Key | يجلب مفاتيح السيرفر **دون تسجيل دخول** (طريقة المصادقة `none`)، ثم: **(1)** مطابقة بصمة SHA256 تقرؤها من console المزوّد (الموصى به)، أو **(2)** سجلات SSHFP موقّعة بـ DNSSEC (لأسماء النطاقات فقط)، أو **(3)** Trust-on-first-use صريح (يتطلب كتابة اسم السيرفر للإنتاج). لا يُثبَّت أي مفتاح دون قرارك |
| مفتاح متغيّر | يُحظر كل اتصال، ويظهر تحذير MITM. **TOFU غير متاح** لمفتاح متغيّر؛ التحقق اليدوي فقط. رفض التحذير يُبقي البصمة القديمة |
| الاتصال | OpenSSH الأصلي مع اتصال مشترك (ControlMaster): Connect، Test Connection، Disconnect. الحالة تظهر في الشجرة وفي Status Bar |
| Preflight (للقراءة فقط) | النظام، المعالج، الذاكرة، Swap، الأقراص، Docker و Compose (الإصدار والوصول و storage driver و cgroup)، الحاويات والشبكات والـ Volumes، المنافذ المستمعة، تعارض 80/443، Reverse Proxy وقواعد البيانات و Redis الموجودة، Frappe/bench موجود، مزامنة الوقت، صلاحيات المستخدم |
| تقرير Preflight | Webview بلا scripts: نتيجة كل فحص (pass/warn/fail/info) مع التوضيح، والحقائق المجمعة. أقسام Overview و Infrastructure في الشجرة تُملأ من آخر فحص |

### Phase 3: إدارة Docker

| الميزة | التفاصيل |
|---|---|
| عرض حي | Containers (مجمّعة حسب موقع Baron أو مشروع Compose)، و Images، و Networks، و Volumes، مع CPU والذاكرة لكل حاوية. التحديث عبر `docker events` وتحديث دوري (`baron.monitor.intervalSec`)، ويعمل تلقائيًا عند الاتصال (`baron.docker.liveUpdates`) |
| Start / Stop / Restart | قبل التنفيذ يظهر: السيرفر وبيئته، الهدف، **الأمر الحرفي**، درجة الخطورة، و**الأثر المتوقع**: الحاويات الأخرى في نفس المشروع، والمواقع أو المشاريع الأخرى المتأثرة عبر الشبكات المشتركة، و restart policy |
| حماية الخدمات المشتركة | إذا كانت الحاوية مستخدمة من مشاريع أو مواقع أخرى (مثل MariaDB مشترك) تُصنَّف **SHARED** وتُعرض أسماء المتأثرين، ويلزم كتابة اسم الحاوية للتأكيد |
| الحذف | Container، و Image، و Network، و Volume: **ممنوع** إن كان المورد مستخدمًا أو تديره Baron أو كان شبكة افتراضية، أو كانت الحاوية تعمل؛ يظهر سبب المنع دون أي نافذة تأكيد. الموارد غير المستخدمة تتطلب كتابة اسمها. لا يُستخدم `--force` إطلاقًا |
| Logs | مستند للقراءة فقط مع متابعة حية، واختيار عدد الأسطر والفترة الزمنية. البحث بـ Ctrl+F، والفلترة بنص أو `!نص` للاستبعاد أو `/regex/`، والنسخ، والحفظ في ملف. **الأسرار تُخفى** في العرض والحفظ. إيقاف المتابعة يوقف العملية على السيرفر فورًا |
| Terminal | Terminal للسيرفر أو للحاوية بنفس خيارات SSH المثبتة. قبل الفتح يظهر نطاق الاتصال، وتحذير بأن ما تكتبه لا تراجعه Baron. سيرفرات الإنتاج تظهر باللون الأحمر ووسم `[PROD]` |
| تثبيت Docker | فحص متطلبات للقراءة فقط، ثم **خطة كاملة** بالسكربت الحرفي، ثم اختيار مجموعة docker وطريقة sudo (كلمة المرور تُستخدم مرة واحدة ولا تُحفظ)، ثم تأكيد بكتابة اسم السيرفر. التنفيذ كـ Job منفصل على السيرفر يستمر إن انقطع SSH، مع متابعة السجل (`Show Server Jobs`). **لا يعيد تثبيت Docker الموجود، ولا يحذف أي حزم**، ويتحقق من بصمة مفتاح Docker قبل إضافة المستودع |
| سجل التدقيق | كل قرار يُسجَّل محليًا في `audit.jsonl` (`Show Audit Log`): موافقة، رفض، منع، نجاح، فشل |

### Phase 4a: تهيئة السيرفر لـ Baron

`Prepare Server for Baron…` ينشئ الهيكل التالي بعد عرض الخطة وموافقتك (sudo مرة واحدة):

```
/opt/baron                 root:root 0755
/opt/baron/jobs            root:root 0755   Jobs تعمل كـ root (مثل تثبيت Docker)
/opt/baron/state           user      0750   state.json (+ .lock و .bak)
/opt/baron/profiles        user      0750
/opt/baron/sites           user      0750
/opt/baron/secrets(/deploy) user     0700
```

- `state.json` هو مرجع الحالة على السيرفر (المعرّف، والـ revision، وهدف MariaDB، وتخصيصات الشبكات والمنافذ).
- كل تعديل compare-and-swap تحت `flock`، مع رفض الكتابة المتزامنة المتعارضة.

### Phase 4b: Applications (التطبيقات)

عرض مستقل في شريط Baron لتسجيل تطبيقاتك مرة واحدة واستخدامها في أي Profile أو موقع. **إطار Frappe ليس هنا**؛ يُحدد في Framework Profile.

| الإجراء | التفاصيل |
|---|---|
| Add / Edit / Remove | الاسم (حزمة Python)، والمستودع، والفرع، و commit مثبّت اختياري، و public أو private. الخاص يتطلب رابط SSH |
| Set Up Deploy Key on Server | التحقق من مفتاح خادم Git، ثم إنشاء مفتاح ed25519 **على السيرفر**. يظهر المفتاح العام لإضافته كـ Deploy Key **read-only** |
| Check Access on Server | للقراءة فقط: الوصول، والفرع، والـ commit وانتماؤه للفرع، وهوية التطبيق من بنيته، والبيانات الوصفية للتوافق |
| Rotate / Delete Deploy Key | تدوير مع الاحتفاظ بنسخة retired، وحذف بـ `shred`، وكلاهما بتأكيد |
| Export / Import | ملف JSON بلا أسرار، والاستيراد لا يكتب فوق تطبيق موجود |
| القالب الافتراضي | **Baron ERP — Trade** (`Baron-Systems/erp` · `trade`، الحزمة `erpnext`) فقط. لا يوجد أي تطبيق خارجي كقالب أو اعتمادية افتراضية، وأي مستودع آخر يُضاف يدويًا (Blank). Baron ERP اختياري ولا يُضاف تلقائيًا لأي Profile أو موقع |
| Variants | أكثر من متغير لنفس التطبيق، مثل `erpnext — Trade` ومتغير آخر تضيفه يدويًا. لكل متغير هويته ومستودعه ومفتاحه، والـ Profile يقبل متغيرًا واحدًا لكل تطبيق |

### Phase 4c: Framework Profiles

تحت كل سيرفر: **Framework Profiles**.

| الإجراء | التفاصيل |
|---|---|
| New Framework Profile… | الاسم، ثم الإطار (الافتراضي `Baron-Systems/frappe` · `version-16+`)، ثم التطبيقات من السجل مع إصدار كل منها. Baron يحسم كل commit، ويثبّت digest الصورة الأساسية وSHA256 حزمة Node، ويفحص التوافق، ثم يعرض المستند الكامل ويطلب موافقتك |
| Show / Validate | العرض وفحص السلامة والـ drift، للقراءة فقط |
| New Profile Revision… | مراجعة جديدة صريحة مع عرض الفرق. المراجعات السابقة لا تتغير أبدًا |

### Phase 4d.0: Baron Helper (وصول Docker بأقل صلاحيات)

- **الوصول إلى Docker عبر الأداة فقط:** حساب Baron لا يملك وصولًا مباشرًا إلى Docker. كل عملية تمر عبر `/opt/baron/bin/baron-helper`، وهي قائمة محددة من العمليات بوسائط مفحوصة.
- **الوصول مثل Remote-SSH (0.5.2):** أي مبرمج يدخل حساب السيرفر بمفتاح SSH الخاص به يدير Docker عبر الأداة، بلا تسجيل ولا مفاتيح إضافية. كل تغيير يُؤكَّد في الإضافة ويُسجَّل.
- **السيرفر بدون أداة متحققة:** Docker للقراءة فقط، وتظهر حالته في Overview تحت "Docker access".
- **الأوامر:** `Install / Upgrade Baron Helper…` و `Check Docker Access` و `Show Server Audit Log` و `Remove Baron Helper…`.
- المرجع الكامل في الملف `docs/baron-helper.md` في المستودع.

### Phase 4d: بناء صورة Frappe على السيرفر

- **مصدر البناء:** Profile محفوظ (المراجعة الأخيرة أو مراجعة محددة) ← `Build Image…` من القائمة اليمنى للـ Profile.
- **ما يفعله السيرفر عبر الأداة:**
  - يتحقق من المراجعة.
  - يجلب الـ commits المثبتة (مع deploy key للتطبيقات الخاصة).
  - يولّد الـ Dockerfile من قالبه الخاص.
  - يبني `baron/frappe:<hash12>` على builder مخصص وشبكة بناء مقيّدة.
  - يتحقق من الصورة ويكتب manifest.
- **إعادة الاستخدام:** إن وُجدت الصورة نفسها تُستخدم فورًا.
- **أثناء البناء:** يعمل في وحدة systemd على السيرفر، فإغلاق VS Code أو انقطاع SSH لا يوقفه. السجل الحي في قناة Output باسم «Baron Build».
- **الأوامر:** `Build Image…` و `Show Image / Build Status` و `Show Build Log` و `Cancel Image Build…` و `Clear Build Cache…` (بتأكيد مكتوب).
- **الصورة:**
  - Python 3.14 داخل الصورة، بلا `bench` CLI.
  - Chromium من Debian مع خطوط عربية، بلا wkhtmltopdf.
  - مستخدم غير root، و `tini` كـ PID 1.
  - بلا compilers.
- **شبكة البناء:** الإنترنت العام فقط. العناوين الخاصة و metadata السحابة والسيرفر نفسه ممنوعة، وكذلك IPv6.
- التفاصيل في الملفين `docs/image-build.md` و `docs/baron-helper.md` في المستودع.

### Phase 4e: إنشاء المواقع

- **New Site…** تحت **Sites** في السيرفر. الخطوات:
  1. اختيار صورة مبنية.
  2. الاسم، وهو **الدومين النهائي** ولا يمكن تغييره لاحقًا.
  3. النمط: **Economy** (MariaDB مشترك، وقاعدة ومستخدم لكل موقع) أو **Isolated** (MariaDB خاص بالموقع).
  4. الحجم: Small / Medium / Large.
  5. التطبيقات.
  6. كلمة مرور Administrator، تُستخدم مرة واحدة ولا تُخزَّن.
- **مكوّنات الموقع:** كل موقع Compose project مستقل، فيه backend و frontend (nginx) و websocket و worker و scheduler واثنتان من Redis.
  - شبكة خاصة بالموقع.
  - حدود ذاكرة لكل حاوية.
  - يعود الموقع للعمل تلقائيًا بعد إعادة تشغيل السيرفر.
- **Open Site:** يفتح الموقع في متصفحك عبر نفق SSH. لا شيء مكشوف للإنترنت قبل Phase 5 (الدومين و HTTPS).
- **أوامر أخرى:** Start / Stop / Restart، و Status، و Creation Log.
- **Remove Site…:**
  - يأخذ backup كاملًا أولًا ويحتفظ به.
  - حذف البيانات تأكيد ثانٍ منفصل.
- التفاصيل في الملف `docs/sites.md` في المستودع.

### Phase 5: الدومين و HTTPS

- **Set Domain (HTTPS)…** على الموقع الجاهز:
  - الدومين، وهو اسم الموقع، ومعه `www` اختياريًا.
  - الشهادة: **Let's Encrypt**، أو **شهادة داخلية** للاختبار والشبكات الخاصة.
- **قبل Let's Encrypt:** يتحقق Baron أن DNS يشير إلى السيرفر. إن لم يكن، يعرض السجلات المطلوبة ولا يغيّر شيئًا.
- **الـ Proxy:** حاوية Caddy واحدة للسيرفر، هي الوحيدة على المنفذين 80 و 443.
  - إن كان المنفذان مستخدمين، يرفض Baron ويذكر من يستخدمهما، ولا يوقف أي خدمة.
  - إن كان ufw يمنعهما، يحذّر فقط.
- **Remove Domain…** يرجع الموقع إلى النفق فقط.
- التفاصيل في الملف `docs/domains.md` في المستودع.

### Phase 6: التحديثات

- **Update Site…:** اختر صورة أحدث، وهي مراجعة Profile جديدة مبنية. خطوات التحديث:
  1. backup كامل أولًا.
  2. إيقاف الموقع كله.
  3. `migrate` بالصورة الجديدة.
  4. assets جديدة، ثم تشغيل وفحص.
- **إن فشل `migrate`:** يبقى الموقع متوقفًا مع الخطأ، ولا يعمل الكود القديم على قاعدة نصف محدّثة.
- **Rollback Update…:** يستعيد backup ما قبل التحديث والصورة السابقة، بتأكيد مكتوب.
- **النسخة الأقدم:** التحديث إليها مرفوض.
- **Change Size…** يغيّر حجم الموقع، و **Remove Unused Images…** يحذف الصور التي لا تُستخدم. صورة الرجوع محمية.
- التفاصيل في الملف `docs/sites.md` في المستودع.

### Phase 7: النسخ الاحتياطي والاستعادة

- **تحت كل موقع قسم Backups:** فيه Backup Now، و Schedule Backups… (يومي على السيرفر، افتراضيًا 02:00، مع الاحتفاظ بـ 7 يومية و 4 أسبوعية)، و Verify، و Download، و Upload، و Restore….
- **الـ manifest:** لكل نسخة manifest فيه sha256 لكل ملف.
- **الاحتفاظ:** لا يحذف إلا النسخ المجدولة.
- **الاستعادة:**
  - backup تلقائي قبلها.
  - الاستيراد بصلاحيات الموقع فقط.
  - نسخة من كود أحدث تُرفض.
  - تجاوز تصحيح رقم الإصدار بتأكيد مكتوب.
- التفاصيل في الملف `docs/backups.md` في المستودع.

### Phase 8: المراقبة والتنبيهات والسجلات

- **Open Monitor:** لوحة لكل سيرفر تعرض:
  - المعالج والذاكرة والقرص ومدة التشغيل.
  - لكل موقع: المعالج، والذاكرة مقارنة بحدود الحجم، وإعادات التشغيل، والقتل لنفاد الذاكرة، وآخر نسخة، والشهادة.
  - رسمًا لآخر 30 دقيقة.
  - تتحدث كل 10 ثوانٍ وهي ظاهرة فقط.
- **التنبيهات:** فحص كل دقيقة لكل سيرفر متصل. تظهر ⚠ في الشجرة وعدّاد في شريط الحالة وإشعار مرة واحدة عند ظهور المشكلة.
  - **ما تغطيه:** القرص، والذاكرة، وخدمة متوقفة، وإعادة تشغيل، والمواقع الفاشلة، والشهادة، والنسخ الاحتياطي، و MariaDB والـ proxy المشتركين.
  - **حدودها:** تعمل داخل VS Code فقط، ولا يُثبَّت شيء على السيرفر.
- **السجلات:**
  - **Site Logs:** كل خدمات الموقع أو خدمة واحدة، بمدة أو متابعة حية.
  - **Framework Log Files:** ملفات سجل Frappe، بلا اتباع أي رابط داخل الـ volume.
- التفاصيل في الملف `docs/monitoring.md` في المستودع.

### Phase 9: النسخ الخارجية، ومركز النسخ، والصيانة

- **سيرفر النسخ:** Prepare Backup Server… على سيرفر Ubuntu في مكان آخر، ولا يحتاج Docker.
  - **مفتاح النسخ:** يُنشأ مرة واحدة ويُعرض عليك لتحفظه. لا يصل أبدًا إلى سيرفر النسخ.
- **Enable Offsite Backups…:** بعد كل نسخة تُشفَّر الملفات (gpg، AES-256) وتُرسل.
  - مفتاح سيرفر المواقع **يستطيع الإضافة فقط**: لا قراءة، ولا حذف، ولا كتابة فوق نسخة، ولا shell.
  - الفشل لا يُفشل النسخة المحلية، ويُرسل لاحقًا مع تنبيه.
  - الاحتفاظ: 30 يومًا و12 شهرًا.
- **Open Backup Center:** كل المواقع على كل السيرفرات، المحلية والخارجية، مع الأزرار.
- **Restore from Offsite Backup…:** إلى نفس الموقع أو سيرفر جديد (مع Recreate Profile from Offsite Backup…).
- **Restore Drill…:** موقع مؤقت تُستعاد فيه النسخة ويُفحص ثم يُحذف كليًا.
- **الصيانة:** Clear Cache، و Maintenance Mode، و Scheduler، و Check Site، و Migrate، و Install / Remove App، كلها بنسخة قبلها.
- **Update Sites in Bulk…:** موقعًا بعد موقع، وأول فشل يوقف الباقي.
- التفاصيل في الملف `docs/offsite-backups.md` في المستودع.

### Phase 10: التطوير والنشر

- **New App (GitHub)…:** هيكل تطبيق Frappe، ومستودع جديد على GitHub، وأول push، والإضافة إلى قائمة التطبيقات. يتم بتسجيل دخولك إلى GitHub في VS Code.
- **Make Dev Site… / Open Dev Site in VS Code / Build Assets:** كود قابل للتعديل على سيرفر التجربة، بنفس الـ commit الذي في الصورة، مع إعادة تحميل عند الحفظ و `developer_mode`.
- **Clone to Staging…:** نسخة من الإنتاج، والإيميلات والمهام المجدولة معطّلة دائمًا.
- **Deploy to Staging…:** الـ commit الجديد ثم revision ثم بناء ثم تحديث Staging، بتأكيد واحد.
- **Promote to Production… / Copy Image to Server…:** نفس الصورة بالضبط إلى الإنتاج، ثم التحديث الآمن موقعًا بعد موقع.
- التفاصيل في الملف `docs/development.md` في المستودع.

### الأوامر (`Ctrl+Shift+P` ← `Baron:`)

`New App (GitHub)…` · `Make Dev Site…` · `Open Dev Site in VS Code` · `Build Assets (dev apps)` · `Clone to Staging…` · `Staging Mode On / Off…` · `Deploy to Staging…` · `Promote to Production…` · `Copy Image to Server…` · `Open Backup Center` · `Prepare Backup Server…` · `Show / Enter Backup Key…` · `Offsite Retention…` · `Enable / Disable Offsite Backups…` · `Test Offsite Connection` · `Send Backups Offsite Now` · `Show Offsite Status` · `Restore / Verify / Download / Delete Offsite Backup…` · `Recreate Profile from Offsite Backup…` · `Restore Drill…` · `Clear Cache` · `Maintenance Mode On / Off` · `Scheduler On / Off` · `Check Site` · `Migrate…` · `Install App…` · `Remove App…` · `Update Sites in Bulk…` · `Connect Cloudflare…` · `Disconnect Cloudflare…` · `Open Monitor` · `Show Alerts` · `Site Logs (all services)…` · `Framework Log Files…` · `New Site…` · `Open Site` · `Set Domain (HTTPS)…` · `Remove Domain…` · `Update Site…` · `Rollback Update…` · `Change Size…` · `Remove Unused Images…` · `Backup Now` · `Schedule Backups…` · `Verify / Download / Upload / Restore Backup` · `Show Site Status` · `Show Site Creation Log` · `Start / Stop / Restart Site` · `Remove Site…` · `Build Image…` · `Show Image / Build Status` · `Show Build Log` · `Cancel Image Build…` · `Clear Build Cache…` · `Add Server` · `Import Servers from SSH Config` · `Edit Server` · `Remove Server` · `Verify Host Key` · `Connect` · `Test Connection` · `Disconnect` · `Run Preflight (read-only)` · `Show Preflight Report` · `Refresh Docker` · `Toggle Live Docker Updates` · `Open Server Terminal…` · `Install Docker…` · `Show Server Jobs` · `Show Audit Log` · `Select Active Server` · `Refresh` · `Open Dashboard` · `Show Logs`

أوامر الحاويات والموارد (Start، Stop، Restart، Logs، Shell، Remove) تظهر في القائمة اليمنى لكل عنصر في الشجرة حسب حالته. أوامر الـ Log (Filter، Stop، Save) تظهر في شريط عنوان مستند الـ Log.

### الإعدادات

| المفتاح | الافتراضي | الاستخدام |
|---|---|---|
| `baron.localBackupDir` | `~/BaronBackups` | تنزيل النسخ الاحتياطية (Phase 7) |
| `baron.appsDir` | `~/BaronApps` | أين يُنشئ New App مجلد التطبيق على جهازك (Phase 10) |
| `baron.monitor.intervalSec` | `30` | تحديث Docker (قسم Containers) أثناء الاتصال |
| `baron.monitor.dashboardSec` | `10` | تحديث لوحة المراقبة وهي ظاهرة (Phase 8) |
| `baron.alerts.enabled` | `true` | الفحص كل دقيقة والتنبيهات (Phase 8) |
| `baron.alerts.diskPercent` / `memPercent` | `85` / `90` | حدود القرص والذاكرة |
| `baron.alerts.certDays` / `backupHours` | `14` / `48` | انتهاء الشهادة، وعمر أحدث نسخة مجدولة |
| `baron.network.subnetPool` | `10.210.0.0/16` | النطاق الذي تُقتطع منه subnets شبكات المواقع (Phase 4)، ويجب أن يكون نطاقًا خاصًا |
| `baron.log.level` | `info` | `debug` / `info` / `warn` / `error` |
| `baron.ssh.path` | `ssh` | مسار OpenSSH client (`ssh` أو مسار مطلق لملف اسمه `ssh`) |
| `baron.ssh.connectTimeoutSec` | `10` | مهلة الاتصال |
| `baron.ssh.controlPersistSec` | `600` | مدة بقاء الاتصال المشترك بعد آخر استخدام |
| `baron.preflight.minRamGB` / `recommendedRamGB` | `4` / `8` | حدود الذاكرة: أقل من الأول = fail (يمكن تجاوزه لاحقًا)، وأقل من الثاني = warn. أرقام مبدئية تُعاير بالقياس في Phase 4 |
| `baron.preflight.minDiskGB` / `recommendedDiskGB` | `20` / `40` | المساحة الحرة على القرص الذي يحمل بيانات Docker |
| `baron.preflight.minCpuCores` | `2` | أقل من ذلك = warn |
| `baron.sources.imageRegistry` | `docker.io/library` | مصدر الصور الأساسية (`host[:port][/path]`). يمكن توجيهه إلى mirror أو Registry خاص تملكه |
| `baron.sources.nodeDistUrl` | `https://nodejs.org/dist` | مصدر Node (نفس بنية nodejs.org/dist)، مع التحقق بـ SHA256 دائمًا |
| `baron.sources.pypiIndexUrl` | `https://pypi.org/simple` | فهرس Python للبناء (يُستخدم من Phase 4d) |
| `baron.sources.npmRegistry` | `https://registry.npmjs.org` | مستودع npm للبناء (يُستخدم من Phase 4d) |
| `baron.sources.debianMirror` | `https://deb.debian.org/debian` | mirror لـ Debian داخل الصورة (التحديثات الأمنية من `<mirror>-security`) |
| `baron.acme.email` | (فارغ) | بريد Let's Encrypt لتنبيهات انتهاء الشهادات (اختياري) |
| `baron.sources.buildkitImage` | `docker.io/moby/buildkit:buildx-stable-1` | صورة BuildKit للـ builder المخصص (digest يُثبّت عند الإنشاء) |

إعدادات `baron.sources.*`:
- على مستوى التطبيق فقط، فلا يستطيع أي workspace أو مستودع تغيير مصادر البناء.
- `https` فقط، وبلا بيانات دخول.
- القيمة غير الصالحة **خطأ صريح**، ولا يحدث رجوع صامت إلى Docker Hub.
- هوية الـ Profile مبنية على المحتوى (digest وSHA256)، فالـ mirror الأمين يعطي نفس الـ hash.
- Baron لا يخزّن بيانات دخول أي Registry.
- المصدر الخاص على عنوان داخلي (مثل `10.x` أو `192.168.x`) مسموح للبناء على ذلك العنوان والمنفذ فقط. لا يُقبل مصدر يشير إلى loopback أو metadata أو السيرفر نفسه.

## الأمان والتخزين

- **سجل السيرفرات:** `servers.json` في مجلد globalStorage الخاص بالإضافة.
  - صلاحياته `0600`، والكتابة ذرّية (ملف مؤقت ثم rename)، ومعه schema version.
  - يحتوي **بيانات اتصال فقط**. حقل المفتاح **مسار** فقط، والنموذج يرفض لصق محتوى المفتاح.
  - أي حقول غير معروفة تُحذف عند التحميل.
  - إذا كان الملف تالفًا يُنقل جانبًا باسم `servers.json.corrupt-<time>` ولا يُحذف.
- **الأسرار:** VS Code SecretStorage (keychain نظام التشغيل) بمفاتيح `baron.server.<id>.<kind>`. كل سر يُقرأ أو يُكتب يُضاف إلى قائمة الإخفاء في السجلات.
- **مفتاح السيرفر (host key):**
  - كل سيرفر يبدأ بحالة `unverified`، ولا يمكن الاتصال به قبل التحقق.
  - البصمة المعتمدة تُحفظ مع المفتاح العام، ويُعاد حساب البصمة من المفتاح عند كل تحميل.
  - الاتصالات تثق **فقط** بملف `known_hosts` خاص بـ Baron (`StrictHostKeyChecking=yes`، `GlobalKnownHostsFile=/dev/null`، `HostKeyAlias=baron-<id>`).
  - تغيير Host أو Port أو alias يلغي البصمة المثبتة.
- **خيارات SSH المفروضة من سطر الأوامر** (تتقدم على `~/.ssh/config`): `BatchMode`، لا كلمات مرور، `ForwardAgent=no`، `ClearAllForwardings=yes`، `PermitLocalCommand=no`، `UpdateHostKeys=no`. ومقبس الاتصال المشترك في مجلد `0700` يملكه المستخدم، وإلا يُعطَّل الاتصال المشترك.
- **كتالوج العمليات:** كل أمر بعيد جزء من كتالوج ثابت (`src/ops/catalog.ts`)، ولكل عملية درجة خطورة `read` أو `change` أو `destructive`.
  - السكربتات ثابتة. المعاملات **لا تُدمج في نص السكربت**، بل تُمرَّر كوسائط مفحوصة بأنماط صارمة ومقتبسة (`bash -s -- '…'`)، ويوضع `--` قبل الهدف في كل أوامر docker.
  - أي سكربت معدّل أو غير مسجل يُرفض.
  - اختبار وحدة يفشل إن احتوت عملية `read` على أمر مغيّر.
- **الموافقة:** العمليات `change` و `destructive` لا تُنفَّذ إلا بـ **Approval**.
  - يصدرها فقط الـ SafetyGate بعد نافذة التأكيد.
  - صالحة لمرة واحدة، لعملية وسيرفر ووسائط محددة بالضبط، وتنتهي خلال 10 دقائق.
  - الكتابة اليدوية لاسم الهدف مطلوبة للعمليات المدمّرة، والأثر المشترك، وأي تغيير على سيرفر production.
- **العمليات الطويلة:** تُنفَّذ كـ Job في `/opt/baron/jobs/<id>/`.
  - المجلد يملكه root، فلا يستطيع مستخدم SSH تبديل السكربت قبل تنفيذه كـ root.
  - ملفات الحالة والمخرجات قابلة للقراءة للمتابعة دون sudo.
- **البث الحي** (logs و events): watchdog على السيرفر يوقف العملية عند انقطاع الاتصال أو الإيقاف، فلا تبقى عمليات يتيمة.
- **Passphrase:** المفاتيح المحمية بكلمة مرور تُضاف إلى ssh-agent (`ssh-add`)؛ Baron لا يطلب كلمات مرور.
- **سيرفرات الإنتاج:** لا يمكن تعليم سيرفر `production` كـ test target.

## البناء والتثبيت

المتطلبات: Node.js 20 أو أحدث (مجرَّب على 22).

```bash
npm install
npm run package                      # typecheck + production bundle + VSIX
code --install-extension baron-server-manager-0.4.0-4c.vsix
```

## التطوير والاختبار

```bash
npm run build          # bundle إلى dist/
npm run watch
npm run typecheck
npm run lint
npm run test:unit      # Mocha، بدون VS Code
npm run test:integration
npm test               # الاثنان
```

اختبارات التكامل تشغّل نسخة VS Code معزولة:
- تُنزَّل مرة واحدة إلى `.vscode-test/`.
- `user-data-dir` و `extensions-dir` مؤقتان.
- `--password-store=basic`.

بهذا لا تلمس الاختبارات ملفك الشخصي ولا الـ keychain ولا سجل سيرفراتك الحقيقي.
لاستخدام نسخة VS Code مثبتة بدل التنزيل: `BARON_VSCODE_PATH=/path/to/code npm run test:integration`.

**قاعدة ثابتة:** اختبارات التكامل تشغّل الإضافة بـ `BARON_TEST_MODE=1`، فترفض أي سيرفر غير معلَّم `testTarget`.

اختبارات Phase 2 و 3 تعمل ضد `sshd` مؤقت وغير مميز على `127.0.0.1` بمنفذ عشوائي ومفاتيح تُولَّد وتُحذف تلقائيًا. اختبارات Phase 3 تضع **`docker` وهميًا** (`test/integration/fixtures/fake-docker.cjs`) في PATH لهذا الـ sshd فقط. هذا الـ docker يحاكي MariaDB مشتركًا بين موقعين، وحاوية متوقفة، وموارد غير مستخدمة، و `events` و `logs -f` و `stats`. لا يُلمس Docker حقيقي ولا سيرفر حقيقي.

### اختبارات VM حقيقية (Docker حقيقي)

```bash
test/vm/baron-vms.sh create     # مرة واحدة: آلتا Ubuntu 24.04 (Docker / نظيفة) مع لقطة clean
test/vm/baron-vms.sh reset      # إعادة الآلتين إلى الحالة النظيفة
npm run test:vm                 # 17 اختبارًا: Docker حقيقي، وتثبيت Docker، والأمان
npm run test:vm4a               # 13 اختبارًا: تهيئة السيرفر وحالة Baron (الآلة النظيفة)
npm run test:vm4b               # 14 اختبارًا: Deploy Keys و git.check (خادم Git خاص على الآلة الأولى)
npm run test:vm4c               # Framework Profiles (الآلة الأولى: Docker + خادم Git)
npm run test:vm4d0              # Baron Helper (الآلة الأولى، و 22.04 إن وُجدت)
test/vm/baron-vms.sh create-build && test/vm/baron-vms.sh reset baron-test-build
npm run test:vm4d               # بناء الصور: آلة البناء baron-test-build (8 GB / 4 CPU / 80 GB)
npm run test:vm4e               # المواقع: على آلة البناء (تبني صورة ثم تنشئ المواقع)
npm run test:vm5                # الدومين و HTTPS: على آلة البناء (شهادة داخلية)
npm run test:vm6                # التحديثات: ثلاث صور، تحديث، فشل، Rollback، الحجم، الصور
npm run test:vm7                # النسخ الاحتياطي: يدوي، مجدول، تنزيل/رفع، تحقق، استعادة
npm run test:vm8                # المراقبة: اللقطة، التنبيهات (خدمة متوقفة، إعادة تشغيل، قرص ممتلئ)، السجلات
npm run test:vm10               # نسخ الصورة، و Staging، وموقع التطوير، و Deploy، و Promote (الإنتاج على آلة أخرى)
npm run test:vm9                # النسخ الخارجية (سيرفر نسخ بلا Docker)، تجربة الاستعادة، الاستعادة من الخارج، الصيانة، التطبيقات
test/vm/baron-vms.sh destroy    # حذف الآلتين (يطلب تأكيدًا)
```

- السكربت لا يلمس إلا الآلتين `baron-test-docker` و `baron-test-clean`.
- المفاتيح وكلمة sudo في `~/.local/share/baron-test-vms`.
- بصمة host key لكل آلة تُولَّد مسبقًا وتُحقن عبر cloud-init، فتكون مرجعًا مستقلًا للتحقق.
- ملاحظات آخر تشغيل في `test/vm/last-run-notes.txt`.

## هيكل المشروع

```
src/
  extension.ts                 تفعيل الإضافة وربط المكونات وتسجيل الأوامر
  commands/serverCommands.ts   إضافة/تعديل/حذف/اختيار السيرفر
  commands/connectionCommands.ts  استيراد، تحقق، اتصال، اختبار، فصل، Preflight
  transport/
    ssh/sshArgs.ts             بناء وسائط OpenSSH (pinned / capture / SSHFP / control)
    ssh/hostKeys.ts            البصمات، known_hosts الخاص، تحليل SSHFP
    ssh/sshConfig.ts           قراءة ~/.ssh/config وتحليل ssh -G
    ssh/process.ts             تشغيل العمليات (بدون shell، مهلة، إلغاء، بث، حد للمخرجات)
    ssh/classify.ts            تصنيف أخطاء SSH لرسائل مفهومة
    ConnectionManager.ts       الاتصالات وحالتها وقائمة العمليات المسموحة
    HostKeyService.ts          جلب المفاتيح والتحقق منها وتثبيتها
  preflight/                   سكربت الفحص، التحليل، التقييم، التخزين المؤقت
  profiles/                    Framework Profiles: النموذج، والتوافق، والإصدارات، والـ hash، وسكربتات السيرفر
  apps/                        سجل التطبيقات، وDeploy Keys، ومفاتيح خوادم Git، وgit.check
  baron/                       هيكل /opt/baron، وحالة السيرفر، والتهيئة، والتحديث الذري
  ops/catalog.ts               كتالوج العمليات البعيدة (read / change / destructive)
  ops/approval.ts  ops/safety.ts  الموافقات أحادية الاستخدام، SafetyGate، سجل التدقيق
  docker/                      المخزون الحي، تحليل الأثر، التحكم، فحص وتثبيت Docker
  logs/                        مستندات Logs الحية (متابعة، فلترة، حفظ)
  terminal/terminals.ts        Terminal للسيرفر أو الحاوية
  jobs/JobMonitor.ts           متابعة الـ Jobs على السيرفر
  core/
    errors.ts                  BaronError بأنواع (Validation, Storage, NotFound, Connection, HostKey, …)
    redactor.ts  logger.ts     إخفاء الأسرار والسجل
    validation.ts              التحقق من المدخلات (host, port, user, key path, tags)
    model/server.ts            نموذج السيرفر (schema v1)
    config/serverStore.ts      سجل السيرفرات (ذرّي، 0600، migrations)
    config/secrets.ts          غلاف SecretStorage
    config/settings.ts         إعدادات baron.*
    commands/registry.ts       تغليف موحد للأوامر (أخطاء، سجل، إلغاء)
  ui/
    prompter.ts                طبقة التفاعل (قابلة للاستبدال في الاختبارات)
    serverForm.ts              نموذج السيرفر متعدد الخطوات
    statusBar.ts               السيرفر النشط وحالة اتصاله
    hostKeyFlow.ts  importFlow.ts  تدفقات التحقق والاستيراد
    tree/                      Tree View
    webview/                   Dashboard وتقرير Preflight
media/                         الأيقونة و CSS الـ Dashboard
test/unit/                     اختبارات الوحدة
test/integration/              اختبارات التكامل داخل VS Code
```

## المراحل

انظر ملف `CHANGELOG.md` لما تم تنفيذه وما تبقى.
