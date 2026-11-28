# دليل المستخدم — Baron Server Manager 1.0.0

دليل عملي من التثبيت إلى نشر تطبيقك على الإنتاج: ماذا تضغط، وأين، وماذا يحدث بعدها.

**طرق الوصول إلى الأوامر:**
- **من الشجرة:** كل الأوامر في الشجرة على اليسار، داخل أيقونة **Baron** في الشريط الجانبي.
- **من القائمة:** كليك يمين على أي عنصر يعرض أوامره.
- **من لوحة الأوامر:** `Ctrl+Shift+P` ثم اكتب `Baron:` لتظهر كل الأوامر بأسمائها.
- **الأيقونات الصغيرة:** الأيقونات بجانب العنصر (inline) هي أكثر الأوامر استخدامًا لذلك العنصر.

**قاعدة عامة في كل الإضافة:**
- **الأوامر التي تغيّر شيئًا:** تعرض الخطة وتطلب تأكيدك قبل التنفيذ.
- **الأوامر الخطيرة** (حذف، استعادة، نشر للإنتاج): تطلب **كتابة اسم الموقع أو عبارة محددة**.
- **أوامر القراءة:** لا تطلب تأكيدًا.

---

## المحتويات

1. [التثبيت](#1-التثبيت)
2. [شكل الشاشة](#2-شكل-الشاشة)
3. [إضافة سيرفر والاتصال به](#3-إضافة-سيرفر-والاتصال-به)
4. [تجهيز السيرفر: Docker و Prepare و Helper](#4-تجهيز-السيرفر)
5. [التطبيقات (Applications)](#5-التطبيقات-applications)
6. [Framework Profile وبناء الصورة](#6-framework-profile-وبناء-الصورة)
7. [إنشاء موقع وإدارته](#7-إنشاء-موقع-وإدارته)
8. [الدومين و HTTPS و Cloudflare](#8-الدومين-و-https-و-cloudflare)
9. [التحديث والرجوع وتغيير الحجم](#9-التحديث-والرجوع-وتغيير-الحجم)
10. [النسخ الاحتياطي والاستعادة](#10-النسخ-الاحتياطي-والاستعادة)
11. [سيرفر النسخ الخارجي (Offsite)](#11-سيرفر-النسخ-الخارجي-offsite)
12. [مركز النسخ (Backup Center)](#12-مركز-النسخ-backup-center)
13. [الصيانة](#13-الصيانة)
14. [المراقبة والتنبيهات والسجلات](#14-المراقبة-والتنبيهات-والسجلات)
15. [Docker مباشرة: حاويات، صور، شبكات](#15-docker-مباشرة)
16. [التطوير والنشر: من الفكرة إلى الإنتاج](#16-التطوير-والنشر)
17. [الإعدادات](#17-الإعدادات)
18. [أسئلة شائعة](#18-أسئلة-شائعة)
19. [مشاكل شائعة وحلولها](#19-مشاكل-شائعة-وحلولها)
20. [مرجع سريع: كل زر وأين تجده](#20-مرجع-سريع)

---

## 1. التثبيت

**المطلوب على جهازك:**
- VS Code.
- OpenSSH: موجود في Ubuntu افتراضيًا.
- مفتاح SSH يدخل به إلى السيرفر.
- إضافة **Remote - SSH** من Microsoft: لموقع التطوير فقط.

**المطلوب على السيرفر:**
- Ubuntu 22.04 أو 24.04.
- مستخدم يدخل بمفتاح SSH، وله صلاحية `sudo`.

**التثبيت:**

```
code --install-extension baron-server-manager-1.0.0.vsix
```

أو من VS Code: Extensions ← `...` ← **Install from VSIX…** ← اختر الملف. بعدها تظهر أيقونة **Baron** في الشريط الجانبي.

**التحديث من نسخة سابقة:** ثبّت الملف الجديد بنفس الطريقة، وتبقى سيرفراتك وإعداداتك كما هي. بعدها على كل سيرفر: **Install / Upgrade Baron Helper…** لتحديث الأداة على السيرفر (انظر القسم 4).

---

## 2. شكل الشاشة

```
BARON
├─ SERVERS                          [+ Add] [Import] [⟳] [Dashboard] [Backup Center]
│  └─ 🖥 اسم السيرفر  (● متصل / ○ غير متصل / ⚠ تنبيه)
│     ├─ Overview                   معلومات السيرفر
│     ├─ Framework Profiles         التركيبات + أزرار البناء
│     ├─ Sites                      المواقع
│     │  └─ 🌐 erp.example.com
│     │     ├─ Containers
│     │     └─ Backups
│     │        └─ 20261127-020000-scheduled
│     ├─ Infrastructure             Docker: حاويات، صور، شبكات، volumes
│     └─ Offsite                    حالة النسخ الخارجية
│  └─ Backup Storage                سيرفرات النسخ (إن وُجدت)
└─ APPLICATIONS                     [New App] [+ Add] [Import] [Export]
   └─ 📦 erpnext
      └─ وصول كل سيرفر (مفتاح / عام)
```

**شريط الحالة (أسفل VS Code):**
- يعرض السيرفر النشط وعدد التنبيهات.
- الضغط عليه يغيّر السيرفر النشط (**Select Active Server**).

**قناة Output:** **Baron: Show Logs** يفتح سجل الإضافة. أي عملية طويلة تكتب فيه ما تفعله.

---

## 3. إضافة سيرفر والاتصال به

### 3.1 Add Server (زر `+` أعلى SERVERS)

خطوات متتالية:

| الحقل | مثال | ملاحظة |
|---|---|---|
| Name | `Production 1` | اسم تراه أنت فقط |
| Host | `203.0.113.10` | IP أو اسم |
| Port | `22` | |
| Username | `baron` | المستخدم الذي تدخل به |
| Identity file | `~/.ssh/id_ed25519` | **مسار** المفتاح فقط، والمفتاح نفسه لا يُنسخ |
| Environment | `production` / `staging` / `test` | **مهم:** يحدد ما يُسمح به (انظر أدناه) |

**تأثير Environment:**
- **production:** المواقع الحقيقية. التطوير و Staging **ممنوعان** عليه، والتأكيدات أشد.
- **staging / test:** للتجربة. عليه فقط تعمل Make Dev Site و Clone to Staging.

**طريقة بديلة:** **Import Servers from SSH Config** (الزر بجانب `+`) يقرأ `~/.ssh/config`، فتختار منه السيرفرات بدل كتابتها.

### 3.2 Verify Host Key (أيقونة بجانب السيرفر الجديد)

أول خطوة إجبارية قبل أي اتصال: التحقق من بصمة السيرفر، حتى لا تتصل بسيرفر مزيّف.

| الطريقة | متى |
|---|---|
| **Manual** (الأفضل) | تحصل على البصمة من لوحة مزوّد السيرفر (console) بالأمر `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`، وتلصقها |
| **SSHFP** | إن كان عندك سجلات DNS SSHFP موقّعة |
| **TOFU** | تقبل البصمة كما تظهر. أضعف، للسيرفرات التجريبية فقط |

**إذا تغيّرت البصمة لاحقًا:** يوقف Baron كل شيء ولا يتصل.

### 3.3 Connect / Test Connection / Disconnect

- **Connect** (أيقونة ▶): يفتح اتصالًا دائمًا ومشتركًا. يصبح السيرفر ● أخضر وتمتلئ الشجرة.
- **Test Connection:** يجرب الاتصال ويعرض النتيجة، دون أن يبقى متصلًا.
- **Disconnect:** يقطع الاتصال.

### 3.4 Run Preflight (أيقونة الفحص)

فحص **للقراءة فقط** يجمع:
- النظام والمعالج والذاكرة والقرص.
- وجود Docker و Compose.
- المنافذ 80 و 443 ومن يستخدمها، والتعارضات.

النتيجة: ✔ Pass أو ⚠ Warn أو ✖ Fail لكل بند. **Show Preflight Report** يعيد عرض آخر تقرير.

### 3.5 Edit Server / Remove Server

- **Edit Server:** يغيّر أي حقل، مثل Environment أو SSH config alias.
- **Remove Server:** يحذف السيرفر **من قائمتك فقط**، ولا يلمس السيرفر نفسه.

---

## 4. تجهيز السيرفر

الترتيب لسيرفر جديد: **Install Docker** (إن لم يكن موجودًا) ← **Prepare Server** ← **Install Baron Helper**. كلها في كليك يمين على السيرفر.

### 4.1 Install Docker…

ينصب Docker الرسمي من مستودع Docker. يطلب كلمة sudo مرة واحدة، وتُرسل عبر stdin ولا تُحفظ.

### 4.2 Prepare Server for Baron…

يجهز المجلدات وملف الحالة على السيرفر. يطلب كلمة sudo مرة واحدة.

**Show Baron State:** يعرض ما يعرفه Baron عن هذا السيرفر.

### 4.3 Install / Upgrade Baron Helper…

**Baron Helper** أداة صغيرة يملكها root على السيرفر. كل تغيير يمر عبرها بأوامر محددة مسبقًا فقط، فلا يحتاج مستخدمك صلاحية Docker الكاملة.

**أثناء التثبيت:**
- يطلب كلمة sudo، ثم تأكيدًا، ثم كتابة اسم السيرفر.
- ينسخ الأداة ويتحقق من بصمتها (sha256).
- يضيف قاعدة sudo واحدة لها.
- يزيل مستخدمك من مجموعة `docker`، لأن تلك العضوية تعادل صلاحية root.

**بعد كل تحديث للإضافة:** اضغط هذا الزر مرة أخرى على كل سيرفر لتحديث الأداة.

**أوامر أخرى للأداة:**
- **Check Docker Access:** يتحقق أن الأداة تعمل وأن نسختها صحيحة.
- **Show Server Audit Log:** كل أمر نُفّذ على السيرفر، ومتى، وبواسطة من.
- **Remove Baron Helper…:** يزيلها (خطير، يطلب كتابة الاسم).

---

## 5. التطبيقات (Applications)

قسم **APPLICATIONS** أسفل الشجرة هو قائمة تطبيقات Frappe التي تستخدمها، مثل erpnext و hrms وتطبيقاتك الخاصة.

### 5.1 Add Application… (زر `+`)

تدخل:
- الاسم.
- رابط المستودع (https أو ssh).
- الفرع الافتراضي.
- نوع الوصول:
  - **Public:** مستودع عام.
  - **Deploy key:** مستودع خاص.

### 5.2 المستودعات الخاصة: Set Up Deploy Key on Server…

على التطبيق ← كليك يمين ← **Set Up Deploy Key on Server…** ← اختر السيرفر:
1. يولّد السيرفر مفتاحًا للقراءة فقط. **المفتاح الخاص لا يغادر السيرفر.**
2. يعرض لك المفتاح العام، وتنسخه بـ **Copy Public Key**.
3. في GitHub: المستودع ← Settings ← Deploy keys ← Add ← الصق المفتاح، **بدون** صلاحية كتابة.
4. اضغط **Check Access on Server…** للتأكد أن السيرفر يقرأ المستودع.

**إدارة المفتاح:**
- **Rotate Deploy Key…:** يستبدل المفتاح بمفتاح جديد، ثم تضيف الجديد في GitHub.
- **Delete Deploy Key…:** يحذفه من السيرفر.

### 5.3 أوامر أخرى

- **Edit Application…:** تعديل التطبيق.
- **Remove from Registry…:** حذفه من القائمة فقط.
- **Export / Import Applications…:** تنقل القائمة إلى جهاز آخر أو لزميل. لا تحتوي أي مفاتيح.
- **New App (GitHub)…:** ينشئ تطبيقًا جديدًا من الصفر. انظر القسم 16.

---

## 6. Framework Profile وبناء الصورة

**Framework Profile** هو "وصفة" الموقع، وتحدد:
- مستودع Frappe وفرعه.
- التطبيقات وفروعها.
- نسخ Python و Node.

**الـ Revision:** كل حفظ للوصفة يثبّت commit محددًا لكل مستودع، فالبناء نفسه يعطي نفس الكود دائمًا.

### 6.0 سيرفر البناء (Build Server) — من 1.1.0

**أنت تختار سيرفرًا واحدًا للبناء.** عليه تُحفظ كل الـ Profiles، وعليه تُبنى كل الصور. السيرفرات الأخرى تأخذ الصور منه بالنقل، ولا تبني شيئًا.

- **الاختيار:** كليك يمين على السيرفر ← **Set as Build Server**. أو تسألك الإضافة أول مرة تحتاج فيها بناء.
- **يظهر بجانبه:** `★ build server`.
- **التغيير:** متى شئت، بنفس الزر على سيرفر آخر.
- **الأفضل:** سيرفر تجربة. البناء يأخذ معالجًا وذاكرة وحوالي 15 GB من القرص، فلا تثقل به سيرفرات الإنتاج.
- **قسم Framework Profiles:** صار قسمًا مستقلًا في الشريط الجانبي (تحت Applications)، ويعرض Profiles سيرفر البناء لكل السيرفرات.
- **Profiles قديمة على سيرفر آخر** (من قبل 1.1.0): تظهر تحته باسم **Framework Profiles (local)**. انقلها بكليك يمين على السيرفر ← **Move Profiles to Build Server…**. تُنسخ كما هي، ولا يُحذف شيء.
- **النقل التلقائي:** في **New Site** و **Update Site** تظهر صور سيرفر البناء أيضًا، مكتوب بجانبها "copied when used". إن اخترت واحدة، تُنقل للسيرفر أولًا (تأكيد واحد للنقل)، ثم يكمل العمل كالعادة.
- **البناء أسرع:** كل تطبيق في طبقة مستقلة. إذا تغيّر تطبيق واحد، يُعاد بناؤه هو وما بعده فقط، والباقي يؤخذ من الـ cache.

### 6.1 New Framework Profile…

قسم **Framework Profiles** ← زر `+` (أو السيرفر ← Framework Profiles قبل اختيار سيرفر البناء):
1. الاسم، مثل `erp`.
2. نسخة Frappe: **head** (آخر commit في الفرع) أو commit محدد.
3. اختر التطبيقات من القائمة (pick many).
4. تأكيد.

### 6.2 أوامر الـ Profile (كليك يمين عليه)

- **Show Framework Profile:** يعرض المحتوى والـ commits.
- **Validate Framework Profile:** يتحقق أن كل المستودعات والـ commits موجودة ويمكن الوصول إليها من السيرفر.
- **New Profile Revision…:** نسخة جديدة من الوصفة: تطبيق جديد، أو أحدث commit، أو فرع آخر.

### 6.3 Build Image… (أيقونة البناء على الـ Profile)

يبني صورة Docker على السيرفر نفسه، ولا يحتاج Registry.

**المدة:** 15 إلى 40 دقيقة حسب السيرفر.

**ما يحدث:**
1. جلب المصادر على السيرفر.
2. بناء معزول: الإنترنت العام فقط، وممنوع الوصول للشبكات الخاصة.
3. فحص الصورة.

**البناء يستمر لو أغلقت VS Code.** عند الرجوع تتابع من حيث وصل.

**أوامر أخرى أثناء البناء وبعده:**
- **Show Image / Build Status:** الحالة الحالية.
- **Show Build Log:** السجل الحي.
- **Cancel Image Build…:** إلغاء.
- **Clear Build Cache…** (على السيرفر): يحرر مساحة القرص، ولا يحذف الصور.

**اسم الصورة:** `baron/frappe:<12 حرف>`، وهي البصمة.

---

## 7. إنشاء موقع وإدارته

### 7.1 New Site… (زر `+` على Sites)

| الخطوة | الخيارات |
|---|---|
| اسم الموقع | الدومين النهائي، مثل `erp.example.com` |
| الصورة | من الصور المبنية |
| النمط | **Economy:** قاعدة بيانات MariaDB مشتركة، أوفر · **Isolated:** قاعدة بيانات خاصة بالموقع، عزل كامل |
| الحجم | **Small** (≈1.1 GB) · **Medium** (≈1.6 GB) · **Large** (≈2.8 GB) |
| كلمة مرور Administrator | مرتين. تُستخدم مرة واحدة ولا تُحفظ |
| تأكيد | |

**المدة:** 3 إلى 10 دقائق. **Show Site Creation Log** يعرض السجل.

**الـ Scheduler:** من 1.0.0 يعمل تلقائيًا في كل موقع جديد. **المواقع التي أنشأتها قبل 1.0.0: اضغط على كل واحد Scheduler On مرة واحدة** (القسم 13).

### 7.2 Open Site (أيقونة 🌐)

- **بدون دومين:** يفتح الموقع في المتصفح عبر نفق SSH على `127.0.0.1:<port>`. الموقع **غير منشور للعالم**.
- **مع دومين:** يفتح الدومين.

الدخول باسم `Administrator` وكلمة المرور التي اخترتها.

### 7.3 التشغيل

- **Start Site / Stop Site / Restart Site.**
- **Show Site Status:** الحالة والصورة والحجم والدومين.
- **Containers** (تحت الموقع): حاويات الموقع: backend و frontend و websocket و worker و scheduler و redis، و db في Isolated.

### 7.4 Remove Site… (خطير)

1. اختر:
   - **Keep data:** يحذف الحاويات ويُبقي البيانات.
   - **Delete:** يحذف كل شيء.
2. اكتب `delete <اسم الموقع>`.
3. يُؤخذ **backup تلقائي قبل الحذف** دائمًا، ويبقى في Backups.

---

## 8. الدومين و HTTPS و Cloudflare

### 8.1 Set Domain (HTTPS)…

**قبل:** اجعل سجل DNS (A) للدومين يشير إلى IP السيرفر.

**الخطوات:**
1. يفحص DNS: **كل** السجلات يجب أن تشير للسيرفر.
2. خيار إضافة `www`.
3. نوع الشهادة:
   - **Let's Encrypt:** حقيقية.
   - **Internal CA:** للتجربة.
4. تأكيد.

**ما ينشئه:** proxy واحد (Caddy) على 80 و 443 لكل السيرفر. الشهادة تُجدَّد تلقائيًا.

**Remove Domain…:** يزيل الدومين، ويبقى الموقع متاحًا عبر Open Site.

### 8.2 Cloudflare (اختياري)

**Connect Cloudflare…:** من `Ctrl+Shift+P`. تلصق API token من Cloudflare، ويُحفظ في keychain جهازك فقط.

**بعدها Set Domain ينشئ سجلات DNS بنفسه:**
- **الوضع الافتراضي:** رمادي (DNS only).
- **الوضع البرتقالي:** فقط بعد صدور الشهادة، وبشرط SSL "Full (strict)".
- **السجل المتعارض:** لا يُستبدل إلا بكتابة اسم الموقع.
- **عند Remove Domain:** يحذف فقط ما أنشأه.

**Cloudflare Tunnel:** لسيرفر خلف راوتر أو بلا IP عام. لا تحتاج فتح منافذ؛ حاوية `cloudflared` تتصل للخارج. تختاره أثناء Set Domain عندما يكون Cloudflare متصلًا.

**Disconnect Cloudflare…:** يحذف الـ token من جهازك.

---

## 9. التحديث والرجوع وتغيير الحجم

### 9.1 Update Site…

يحدّث الموقع إلى صورة أحدث: ابنِ revision جديدة أولًا (6.2 ثم 6.3)، ثم كليك يمين على الموقع ← **Update Site…** ← اختر الصورة ← تأكيد.

**ما يحدث بالترتيب:**
1. backup.
2. إيقاف الموقع.
3. `migrate` بالصورة الجديدة.
4. assets.
5. تشغيل.
6. فحص.

**إن فشل:** يبقى الموقع **متوقفًا** (`update-failed`)، فلا يعمل الكود القديم على قاعدة بيانات نصف محدّثة.

**الرجوع لنسخة أقدم ممنوع (No downgrade).**

### 9.2 Rollback Update…

يرجع للصورة السابقة ويستعيد الـ backup الذي أُخذ قبل التحديث. يظهر فقط إن كان هناك تحديث سابق.

### 9.3 Change Size…

يغيّر حجم الموقع (Small ↔ Medium ↔ Large)، مع إعادة تشغيل.

### 9.4 Remove Unused Images… (على Sites)

يحذف الصور غير المستخدمة. الصور التي يستخدمها موقع أو يحتاجها Rollback **محمية**.

### 9.5 Update Sites in Bulk… (على السيرفر)

يحدّث كل مواقع Profile معيّن، على سيرفر أو أكثر، موقعًا بعد موقع، بتأكيد واحد. **أول فشل يوقف الباقي.**

---

## 10. النسخ الاحتياطي والاستعادة

**المكان:** تحت كل موقع: **Backups**.

### 10.1 أوامر على Backups

| الزر | ماذا يفعل |
|---|---|
| **Backup Now** | نسخة فورية: قاعدة البيانات والملفات العامة والخاصة، مع بصمة sha256 لكل ملف |
| **Schedule Backups…** | نسخ يومي تلقائي على السيرفر (افتراضيًا 02:00)، يعمل والجهاز مطفأ. يحتفظ بـ 7 يومية و 4 أسبوعية |
| **Show Backups** | قائمة كل النسخ وتفاصيلها |
| **Upload Backup…** | ترفع نسخة من جهازك، تُقبل فقط بعد التحقق |
| **Restore Drill…** | تجربة استعادة على موقع مؤقت يُحذف بعدها. الموقع الحقيقي لا يُلمس |
| **Send Backups Offsite Now** | يرسل النسخ المعلّقة لسيرفر النسخ (القسم 11) |
| **Open Backup Center** | لوحة كل النسخ (القسم 12) |

### 10.2 أوامر على نسخة واحدة

| الزر | ماذا يفعل |
|---|---|
| **Verify Backup** | يتحقق من البصمات وسلامة الملفات |
| **Download Backup** | ينزّلها إلى `~/BaronBackups` على جهازك، مع التحقق |
| **Restore Backup…** | **خطير:** يستبدل بيانات الموقع بهذه النسخة. يأخذ backup قبلها، ويطلب كتابة الاسم |
| **Restore Drill…** | تجربة هذه النسخة بالذات |
| **Delete Backup…** | حذف. النسخة التي يحتاجها Rollback محمية |

**ما ترفضه الاستعادة:**
- نسخة من كود أحدث من الموقع.
- نسخة فيها تطبيقات غير مثبتة في الموقع.

**أنواع النسخ:** تظهر في الاسم: `manual` و `scheduled` و `pre-update` و `pre-remove` و `pre-restore` و `pre-maint` و `uploaded`.

---

## 11. سيرفر النسخ الخارجي (Offsite)

**الهدف:** لو احترق سيرفر المواقع، تبقى نسخة مشفرة في مكان آخر.

### 11.1 تجهيز سيرفر النسخ (مرة واحدة)

1. **Add Server** لسيرفر Ubuntu آخر (لا يحتاج Docker) ← Verify Host Key ← Connect ← Install Baron Helper.
2. كليك يمين عليه ← **Prepare Backup Server…**:
   - ينشئ حساب `baron-vault` محدود جدًا.
   - **يعرض مفتاح النسخ (Backup Key) مرة واحدة: احفظه في مكان آمن، مثل مدير كلمات المرور أو ورقة.**
   - **بدون هذا المفتاح لا يمكن فك أي نسخة خارجية.**
3. يظهر السيرفر تحت **Backup Storage** في الشجرة.

**أوامر سيرفر النسخ:**
- **Show Backup Key…:** يعرض المفتاح مرة أخرى، بتأكيد.
- **Enter Backup Key…:** تُدخل المفتاح على جهاز جديد.
- **Offsite Retention…:** مدة الاحتفاظ. الافتراضي 30 يومًا و12 شهرًا، وأحدث نسخة لا تُحذف أبدًا.
- **Refresh Backup Storage.**

### 11.2 تفعيل الإرسال من سيرفر المواقع

كليك يمين على سيرفر المواقع ← **Enable Offsite Backups…** ← اختر سيرفر النسخ ← تأكيد واحد.

**بعدها:** كل نسخة تُشفّر (AES-256) وتُرسل تلقائيًا، حتى وجهازك مطفأ. سيرفر النسخ **لا يستطيع فكها** ولا حذفها ولا الكتابة فوقها.

**أوامر الإرسال:**
- **Test Offsite Connection:** يجرب الاتصال بسيرفر النسخ.
- **Send Backups Offsite Now:** يرسل المعلّق فورًا.
- **Show Offsite Status:** آخر إرسال وأي أخطاء.
- **Disable Offsite Backups…:** يوقف الإرسال.

### 11.3 الاستعادة من النسخة الخارجية (على سيرفر النسخ)

- **Restore from Offsite Backup…:** تختار النسخة ثم الموقع الهدف. تمر عبر جهازك، وتُفك على السيرفر الهدف، ثم استعادة آمنة.
- **Verify Offsite Backup…:** يتحقق من النسخة على سيرفر النسخ.
- **Download Offsite Backup…:** ينزّلها مشفرة إلى جهازك.
- **Delete Offsite Backup…:** حذف (خطير).
- **Recreate Profile from Offsite Backup…:** لو ضاع السيرفر الأصلي كليًا.

**الكارثة الكاملة (ضاع السيرفر):**
1. سيرفر جديد: Add ← Verify ← Connect ← Docker ← Prepare ← Helper.
2. **Recreate Profile from Offsite Backup…**
3. **Build Image…**
4. **New Site…** بنفس الاسم.
5. **Restore from Offsite Backup…**

---

## 12. مركز النسخ (Backup Center)

**المكان:** زر **Backup Center** أعلى SERVERS، أو من أي سيرفر أو Backups.

**ما يعرضه، لكل المواقع على كل السيرفرات في جدول واحد:**
- أحدث نسخة وعمرها.
- هل الجدولة مفعّلة.
- أحدث نسخة خارجية.
- المشاكل باللون الأحمر.

**الأزرار داخله:** Backup Now، وتفعيل الجدولة، والإرسال الخارجي، و Restore Drill. كلها تعمل بنفس التأكيدات.

**Refresh Backup Center:** يحدّث المحتوى.

---

## 13. الصيانة

**المكان:** كليك يمين على موقع جاهز.

| الزر | ماذا يفعل | متى تستخدمه |
|---|---|---|
| **Clear Cache** | يمسح الـ cache | بعد تعديل إعدادات ولم تظهر |
| **Maintenance Mode On** | الزوار يرون صفحة "تحت الصيانة" (503) | قبل عمل يدوي حساس |
| **Maintenance Mode Off** | يرجع الموقع للعمل | |
| **Scheduler On** | تشغيل المهام المجدولة (إيميلات، تقارير، تنظيف) | **مرة واحدة لكل موقع أنشأته قبل 1.0.0** |
| **Scheduler Off** | إيقافها | نادرًا |
| **Migrate…** | تشغيل migrate (مع backup قبله) | بعد مشكلة في الـ patches |
| **Check Site** | فحص: يرد؟ الـ scheduler يعمل؟ الصيانة؟ | للتأكد السريع |
| **Install App…** | تثبيت تطبيق **موجود في صورة الموقع** (مع backup قبله) | بعد إضافة تطبيق للـ Profile وتحديث الموقع |
| **Remove App…** | إزالة تطبيق من الموقع (مع backup قبله) | |
| **Add App to Site…** (1.1.0) | **كل الخطوات بضغطة:** تختار تطبيقًا من Applications، والإضافة تعمل revision جديدة، ثم تبني على سيرفر البناء، ثم تنقل الصورة، ثم تحدّث الموقع، ثم تثبّت التطبيق | لإضافة تطبيق ليس في صورة الموقع |

**Add App to Site… بالتفصيل:**
- تأكيد واحد للعملية كلها، وتُعرض الخطة قبله.
- باقي التطبيقات وصورة الأساس تبقى كما هي، فيتغيّر فقط التطبيق الجديد.
- backup قبل التحديث، وقبل التثبيت.
- المواقع الأخرى التي تستعمل نفس الـ Profile لا تتغيّر.
- إن كان التطبيق موجودًا في الصورة أصلًا، يُثبَّت فقط، بلا بناء ولا تحديث.

**إن فشل Migrate أو Install أو Remove:** يتوقف الموقع، ويُذكر لك اسم النسخة التي تستعيدها.

**لتثبيت تطبيق جديد غير موجود في الصورة:**
1. **New Profile Revision…** وأضف التطبيق.
2. **Build Image…**
3. **Update Site…**
4. **Install App…**

---

## 14. المراقبة والتنبيهات والسجلات

### 14.1 Open Monitor (على السيرفر المتصل)

لوحة تتحدث كل 10 ثوانٍ، وتعرض:
- **السيرفر:** المعالج والذاكرة والقرص ومدة التشغيل.
- **لكل موقع:** الاستهلاك، وإعادات التشغيل، ونفاد الذاكرة، وآخر نسخة، وانتهاء الشهادة.

### 14.2 Show Alerts

**ما يُفحص (كل دقيقة لكل سيرفر متصل):**
- القرص فوق 85%، والذاكرة فوق 90%.
- موقع في حالة فشل (مثل `update-failed`)، أو خدمة من خدماته متوقفة.
- خدمة قُتلت لنفاد الذاكرة (الحل: Change Size)، أو أُعيد تشغيلها منذ آخر فحص.
- شهادة HTTPS تنتهي خلال 14 يومًا أو انتهت.
- فشل آخر نسخة احتياطية، أو أحدث نسخة أقدم من 48 ساعة (للمواقع المجدولة).
- فشل الإرسال الخارجي، أو النسخة الخارجية قديمة.

**أين يظهر التنبيه:** ⚠ في الشجرة، وعدّاد في شريط الحالة، وإشعار مرة واحدة.

**الحدود قابلة للتعديل:** في الإعدادات (القسم 17).

### 14.3 السجلات

- **Site Logs (all services)…:** سجلات كل خدمات الموقع أو واحدة، آخر مدة أو متابعة حية.
- **Framework Log Files…:** ملفات سجل Frappe (`frappe.log` و `web.error.log` …).
- **Container Logs:** سجل حاوية واحدة.

**أوامر داخل السجل المفتوح:**
- **Filter Log:** فلترة بكلمة.
- **Stop Following Log:** إيقاف المتابعة.
- **Save Log As…:** حفظه في ملف.

### 14.4 سجلات أخرى

- **Show Server Jobs:** العمليات الطويلة الجارية على السيرفر.
- **Show Audit Log:** سجل ما فعلته الإضافة من جهازك.
- **Show Server Audit Log:** سجل الأوامر على السيرفر (من كل المطورين).
- **Open Dashboard:** لوحة عامة لكل السيرفرات.

---

## 15. Docker مباشرة

**المكان:** السيرفر ← **Infrastructure**: حاويات وصور وشبكات و volumes، بتحديث حي.

**أزرار القسم:**
- **Refresh Docker:** تحديث.
- **Toggle Live Docker Updates:** تشغيل أو إيقاف التحديث الحي.

**الحاويات:**
- Start و Stop و Restart.
- **Container Logs.**
- **Open Container Shell…:** طرفية داخل الحاوية.
- **Remove Container…:** فقط للحاويات المتوقفة التي **لا يديرها Baron**.

**الصور والشبكات والـ volumes:**
- **Remove Image… / Remove Network… / Remove Volume…:** فقط غير المستخدمة.

**Open Server Terminal…:** طرفية SSH على السيرفر.

**نصيحة:** لإدارة المواقع استخدم أزرار الموقع (القسم 7) وليس الحاويات مباشرة.

---

## 16. التطوير والنشر

الطريق الكامل لتطبيقك، من فكرة إلى الإنتاج:

```
New App ──► Dev Site (تعديل، commit، push) ──► Deploy to Staging ──► مراجعة ──► Promote to Production
                                                   ▲
                    Clone to Staging (نسخة من الإنتاج، الإيميلات معطلة) ─┘
```

### 16.0 الطريق الأسهل: Update App… (1.1.0)

**عدّلت تطبيقك ورفعته على GitHub؟** كليك يمين على التطبيق في **Applications** ← **Update App…**:

1. يجلب آخر commit من الفرع.
2. يجد **كل المواقع التي فيها هذا التطبيق، على كل السيرفرات**، فتختار منها (الافتراضي: كلها).
3. يبني **مرة واحدة** على سيرفر البناء. لا يتغيّر إلا commit هذا التطبيق، وصورة الأساس تبقى، فالبناء سريع.
4. يحدّث **مواقع test و staging أولًا**.
5. **⏸ يتوقف ويسألك:** "افتح مواقع التجربة وجرّبها". اكتب `production` للمتابعة، أو Esc للتوقف، فلا تُلمس مواقع الإنتاج.
6. يحدّث **مواقع الإنتاج** واحدًا بعد الآخر. **أول فشل يوقف الباقي**، والموقع الفاشل يبقى متوقفًا ومعه **Rollback Update…**.
7. في النهاية: تقرير بكل موقع (✔ أو ✖ أو لم يبدأ).

**ملاحظات:**
- كل موقع يأخذ **أحدث revision** من الـ Profile الخاص به، مع الـ commit الجديد.
- لا يوجد موقع تجربة؟ تأكيد واحد قبل البدء، ثم الإنتاج مباشرة.
- **Deploy to Staging** و **Promote** (أدناه) باقيان لمن يريد التحكم خطوة بخطوة.

**تحتاج:**
- **ثلاثة أنواع من السيرفرات:**
  - سيرفر Environment = `test` أو `staging`: للتطوير و Staging، ويمكن أن يكون نفس السيرفر.
  - سيرفر `production`.
- **حساب GitHub:** سجّل دخولك في VS Code من أيقونة **Accounts** أسفل اليسار ← Sign in with GitHub. لا تحتاج `gh` ولا token.
- **إضافة Remote - SSH.**

### 16.1 New App (GitHub)… (زر في أعلى APPLICATIONS)

**الحقول:**
- اسم التطبيق (حروف صغيرة و `_`، مثل `baron_crm`).
- العنوان والوصف.
- الناشر والإيميل.
- الرخصة.
- المالك (حسابك أو منظمة).
- خاص أو عام.

**ما يحدث:**
1. يُنشأ هيكل تطبيق Frappe 16 في `~/BaronApps/<name>`.
2. يُنشأ مستودع **فارغ** على GitHub. يُرفض إن كان الاسم موجودًا.
3. يُرفع أول commit (فرع `main`).
4. يُضاف التطبيق إلى APPLICATIONS. **إن كان خاصًا:** اعمل **Set Up Deploy Key on Server…** على كل سيرفر سيبنيه (القسم 5.2).

**بعدها:**
1. **New Profile Revision…:** أضف التطبيق.
2. **Build Image…**
3. **Update Site…** أو موقع جديد.
4. **Install App…**

### 16.2 Make Dev Site… (على موقع في سيرفر test/staging)

1. اختر التطبيقات التي ستعدّلها.
2. تأكيد.

**النتيجة:**
- **مكان الكود:** يُنسخ كود هذه التطبيقات **من صورة الموقع نفسها**، بنفس الـ commit ومع تاريخ git، إلى `~/baron-dev/<site>/<app>` على السيرفر.
- **ربطه بالموقع:** النسخة مربوطة بحاويات الموقع.
- **تعديل Python:** يُطبَّق فور الحفظ (reload).
- **`developer_mode` مفعّل:** تعديل DocType من الواجهة يُكتب في الكود.

**أوامر موقع التطوير:**
- **Open Dev Site in VS Code:** يفتح المجلد عبر Remote-SSH في نافذة جديدة. عدّل، ثم **commit و push من VS Code** بحسابك.
  - إن كان السيرفر على منفذ أو مفتاح مختلف: أضف Host في `~/.ssh/config` وضعه في Edit Server ← SSH config alias.
- **Build Assets (dev apps):** بعد تعديل JS أو CSS.

**حذف الموقع لا يحذف `~/baron-dev/<site>`**، فقد يكون فيه شغل لم يُرفع.

### 16.3 Clone to Staging… (على موقع الإنتاج عادة)

تختار سيرفر staging أو test واسم موقع جديد، مثل `staging.erp.example.com`، ثم تكتب الاسم للتأكيد. ما يحدث:
1. backup للأصل. **الأصل لا يتغير أبدًا.**
2. نقل الصورة إن لم تكن هناك.
3. إنشاء الموقع (Economy، Small).
4. **قبل وصول أي بيانات:** تعطيل الإيميلات (`mute_emails`) والـ scheduler، حتى لا يرسل Staging إيميلات لعملائك.
5. استعادة البيانات فيه.

المستخدمون وكلمات المرور نفس الأصل.

**تبديل وضع Staging:**
- **Staging Mode Off…:** يعيد الإيميلات والـ scheduler (بتأكيد مكتوب).
- **Staging Mode On:** يعطلها من جديد.

### 16.4 Deploy to Staging… (على موقع Staging)

1. اختر التطبيق الذي تغيّر (أو frappe).
2. يعرض لك الـ commits الجديدة منذ النسخة الحالية (من GitHub).
3. تأكيد واحد ← revision جديدة للـ Profile ← بناء الصورة ← تحديث Staging الآمن.

**إن فشل:** **Rollback Update…** متاح.

راجع الموقع وجرّبه.

### 16.5 Promote to Production… (على موقع Staging بعد المراجعة)

1. اختر سيرفر الإنتاج ومواقعه.
2. اكتب التأكيد.
3. **نفس الصورة بالضبط** تُنقل للإنتاج:
   - تُصدَّر من Staging، وتمر عبر جهازك، وتُرفع للإنتاج.
   - قبل تحميلها يُتحقق من البصمة ومحتواها.
4. كل موقع إنتاج يُحدَّث بالتحديث الآمن، موقعًا بعد موقع. **أول فشل يوقف الباقي.**

**لماذا نفس الصورة؟** إعادة البناء قد تجلب نسخ مكتبات مختلفة، أما نقل الصورة فيضمن أن ما جرّبته هو ما يعمل في الإنتاج.

### 16.6 Copy Image to Server…

ينقل صورة فقط دون تحديث مواقع، مثلًا لتجهيز سيرفر إنتاج جديد دون بناء عليه.

### 16.7 الدورة اليومية باختصار

1. **Open Dev Site in VS Code** ← عدّل ← commit ← push.
2. على Staging: **Deploy to Staging…** ← اختر تطبيقك.
3. جرّب Staging.
4. على Staging: **Promote to Production…**

---

## 17. الإعدادات

**المكان:** `File ← Preferences ← Settings` ← ابحث عن `baron`.

| الإعداد | الافتراضي | ماذا يغير |
|---|---|---|
| `baron.localBackupDir` | `~/BaronBackups` | مكان تنزيل النسخ |
| `baron.appsDir` | `~/BaronApps` | مكان التطبيقات الجديدة (New App) |
| `baron.monitor.intervalSec` | 30 | فترة تحديث الشجرة |
| `baron.monitor.dashboardSec` | 10 | تحديث لوحة المراقبة |
| `baron.alerts.enabled` | true | تشغيل التنبيهات |
| `baron.alerts.diskPercent` / `memPercent` | 85 / 90 | حدود القرص والذاكرة |
| `baron.alerts.certDays` | 14 | تنبيه انتهاء الشهادة |
| `baron.alerts.backupHours` | 48 | تنبيه غياب النسخ |
| `baron.acme.email` | | إيميل Let's Encrypt |
| `baron.network.subnetPool` | `10.210.0.0/16` | نطاق شبكات المواقع |
| `baron.infra.mariadbVersion` | 11.8 | نسخة MariaDB المشتركة |
| `baron.sources.*` | المصادر الرسمية | مرايا للبناء (registry و pypi و npm و node و debian) |
| `baron.preflight.*` | 4/8 GB RAM، 20/40 GB قرص، 2 معالج | حدود الفحص (RAM و Disk و CPU) |
| `baron.ssh.*` | `ssh`، مهلة 10 ث | مسار ssh والمهلات |
| `baron.docker.liveUpdates` | true | التحديث الحي للشجرة |
| `baron.log.level` | info | تفاصيل سجل الإضافة |

---

## 18. أسئلة شائعة

### هل يظهر تأكيد قبل الحذف والإجراءات الخطيرة؟

نعم، والتأكيد أشد كلما كان الإجراء أخطر:

| نوع الإجراء | أمثلة | التأكيد |
|---|---|---|
| **قراءة** | عرض، سجلات، فحص | بدون تأكيد |
| **تغيير** | تشغيل، إيقاف، Backup، صيانة | نافذة تأكيد: نعم أو لا |
| **خطير** | حذف موقع، استعادة نسخة، Promote للإنتاج، حذف نسخة، إزالة Helper | نافذة تشرح ما سيحدث، ثم **تكتب اسم الموقع بيدك** |

**أشياء محمية لا تُحذف أصلًا،** حتى لو طلبت:
- صورة يستخدمها موقع.
- النسخة التي يحتاجها الرجوع عن آخر تحديث (Rollback).
- أحدث نسخة على سيرفر النسخ الخارجي.

### أين أكتب التأكيد؟ مثال حذف موقع خطوة بخطوة

كل الخطوات تظهر **أعلى نافذة VS Code في الوسط**، في نفس مكان `Ctrl+Shift+P`. لا تحتاج أن تفتح شيئًا بنفسك.

كليك يمين على الموقع `erp.example.com` ← **Remove Site…**

**الخطوة 1: قائمة اختيار:**

```
┌ Remove Site — erp.example.com ─────────────────────────────┐
│ ▸ Remove the site, keep its data           recommended     │
│     Backup first; containers and network removed;          │
│     volumes and database kept.                             │
│   Remove the site AND DELETE its data      cannot be undone│
│     Backup first; then volumes, database and database      │
│     user are deleted.                                      │
└────────────────────────────────────────────────────────────┘
```

اختر بالأسهم أو بالماوس.

**الخطوة 2، فقط إذا اخترت الحذف الكامل: مربع كتابة:**

```
┌ Delete the data of erp.example.com ────────────────────────┐
│ [                                                        ] │
│ Second confirmation: type "delete erp.example.com"         │
│ to delete its volumes and database.                        │
└────────────────────────────────────────────────────────────┘
```

اكتب فيه بالضبط: `delete erp.example.com`

**الخطوة 3: نافذة تأكيد** في وسط الشاشة، فيها شرح ما سيُحذف وزر **Delete**.

**الخطوة 4: مربع كتابة أخير:** يطلب اسم الموقع وحده: `erp.example.com`.

بعدها فقط يبدأ التنفيذ: نسخة احتياطية أولًا، ثم الحذف.

**إذا أخطأت في الكتابة:**
- يظهر تحت المربع باللون الأحمر `Type exactly: delete erp.example.com`، ولا يقبل Enter حتى تكتبه صحيحًا.
- **للإلغاء في أي خطوة:** اضغط **Esc**، أو **Cancel** في نافذة التأكيد، ولا يُنفَّذ شيء.

### بعد إعادة تشغيل السيرفر، هل يرجع كل شيء وحده؟

نعم. كل حاويات Baron تعود تلقائيًا بعد إعادة التشغيل (`restart: unless-stopped`)، وهذا يشمل:
- كل المواقع وخدماتها: backend و frontend و websocket و worker و scheduler و redis.
- قاعدة البيانات المشتركة MariaDB، وقاعدة كل موقع Isolated.
- الـ Proxy (Caddy)، أي الدومينات و HTTPS.
- نفق Cloudflare إن كنت تستخدمه.
- **النسخ الاحتياطي المجدول:** مؤقّت systemd. إذا كان السيرفر مطفأً وقت النسخ (02:00)، **يأخذ النسخة فور تشغيله**.

**هذا مُختبر:** اختبار يعيد تشغيل السيرفر فعلًا، ثم يتأكد أن الموقع يرد.

**استثناء مقصود:** الموقع الذي أوقفته أنت بزر **Stop Site** يبقى متوقفًا بعد إعادة التشغيل، لأنك أنت من أوقفه. تشغّله بـ **Start Site**.

### هل يجب أن يبقى VS Code مفتوحًا أثناء البناء أو التحديث أو النسخ؟

لا.
- **بناء الصورة، وإنشاء موقع، والتحديث، والاستعادة، والصيانة:** كلها تعمل على السيرفر نفسه. إن أغلقت VS Code أو انقطع الإنترنت تكمل وحدها، وعند الرجوع تتابع من حيث وصلت.
- **النسخ المجدولة والإرسال لسيرفر النسخ:** تعمل والجهاز مطفأ.

**الاستثناءات:** نقل صورة إلى سيرفر آخر (Promote و Copy Image)، والاستعادة من سيرفر النسخ الخارجي، يمرّان عبر جهازك، فيجب أن يبقى مفتوحًا حتى ينتهي النقل.

### هل يستطيع أكثر من شخص إدارة نفس السيرفر؟

نعم.
- كل مطوّر يضيف السيرفر في VS Code عنده بمفتاح SSH الخاص به.
- حالة المواقع محفوظة **على السيرفر**، لا على جهازك، فيرى الجميع نفس المواقع.
- الأداة تمنع عمليتين متعارضتين على نفس الموقع في نفس الوقت.
- **Show Server Audit Log** يعرض من فعل ماذا ومتى.

### هل أستطيع الإدارة من جهاز آخر؟

نعم:
1. ثبّت الإضافة على الجهاز الجديد.
2. أضف السيرفر: Add Server ← Verify Host Key ← Connect. ستظهر كل المواقع.
3. **Applications:** Export من الجهاز القديم، ثم Import في الجديد.
4. **إن كنت تستخدم سيرفر نسخ خارجي:** **Enter Backup Key…** بالمفتاح الذي حفظته.
5. **Cloudflare:** Connect Cloudflare مرة أخرى.
6. **سيرفر البناء:** اختياره محفوظ على جهازك فقط. على الجهاز الجديد اختره مرة أخرى بـ **Set as Build Server** (نفس السيرفر)، فتظهر نفس الـ Profiles.

### أين تُحفظ كلمات المرور والمفاتيح؟

- **كلمة مرور Administrator:** تُستخدم عند إنشاء الموقع فقط، ولا تُحفظ في أي مكان.
- **كلمة sudo:** تُستخدم في الأمر نفسه فقط، ولا تُحفظ.
- **Cloudflare token ومفتاح النسخ:** في keychain جهازك (SecretStorage)، لا في ملفات.
- **مفاتيح المستودعات الخاصة (Deploy keys):** على السيرفر فقط، root-only، ولا تدخل أي صورة.
- **GitHub:** تسجيل دخول VS Code نفسه، ولا يُحفظ أي token في ملف.

### إذا فشل تحديث الموقع، هل يضيع شيء؟

لا.
- **قبل كل تحديث:** نسخة احتياطية تلقائية.
- **إن فشل:** يبقى الموقع **متوقفًا** حتى لا يعمل كود قديم على قاعدة بيانات نصف محدّثة. التنبيه يظهر في الشجرة.
- **Rollback Update…** يرجعه كما كان: الصورة السابقة والبيانات قبل التحديث.

### هل يمكن التراجع عن استعادة نسخة؟

نعم. قبل كل استعادة تؤخذ نسخة اسمها `…-pre-restore`. استعدها إذا أردت الرجوع.

### هل حذف السيرفر من القائمة يحذف شيئًا على السيرفر؟

لا. **Remove Server** يحذفه من قائمتك فقط، والمواقع تبقى تعمل. تعيده متى شئت بـ Add Server.

### هل يمكن أن يلمس التطوير أو Staging موقع الإنتاج بالخطأ؟

لا:
- **Make Dev Site و Clone to Staging:** يُرفضان على أي سيرفر Environment = `production`.
- **Clone to Staging:** يأخذ من الإنتاج نسخة احتياطية فقط، ولا يغيّر الأصل.
- **Staging:** الإيميلات والمهام المجدولة معطلة فيه **قبل وصول البيانات**، فلا يرسل لعملائك شيئًا.
- **الشيء الوحيد الذي يغيّر الإنتاج:** **Promote to Production**، ويطلب كتابة التأكيد.

### القرص امتلأ، ماذا أحذف؟

1. **Remove Unused Images…** (على Sites): الصور القديمة غير المستخدمة.
2. **Clear Build Cache…** (على السيرفر): ملفات البناء المؤقتة، وقد تكون عدة GB.
3. **Show Backups:** احذف النسخ اليدوية القديمة التي لا تحتاجها. النسخ المجدولة تُحذف وحدها حسب الجدول.

التنبيه يظهر عند 85% قبل أن يمتلئ.

### كيف أعرف ماذا حدث على السيرفر؟

- **Show Logs:** سجل الإضافة على جهازك.
- **Show Audit Log:** كل أمر من جهازك.
- **Show Server Audit Log:** كل أمر على السيرفر، من كل المطورين.
- **Show Server Jobs:** العمليات الجارية الآن.
- **Show Site Creation Log / Show Build Log:** تفاصيل إنشاء موقع أو بناء صورة.

### هل تتصل الإضافة بأي خدمة خارجية؟

فقط بما تطلبه أنت:
- سيرفراتك عبر SSH.
- GitHub عند New App أو Deploy.
- Cloudflare إن ربطته.
- على السيرفر أثناء البناء: مصادر الكود والحزم (GitHub و PyPI و npm و Node و Docker Hub)، ويمكن تغييرها لمرايا في الإعدادات.

لا يوجد أي خادم وسيط ولا SaaS.

### المواقع التي أنشأتها قبل 1.0.0: هل أحتاج فعل شيء؟

نعم، مرة واحدة لكل موقع: **Scheduler On**، ثم **Check Site** للتأكد. قبل 1.0.0 كانت المواقع تُنشأ والمهام المجدولة متوقفة.

### لماذا سيرفر بناء واحد؟ (1.1.0)

- **تبني مرة واحدة:** 3 سيرفرات لا تعني 3 عمليات بناء.
- **النسخة نفسها في كل مكان:** ما جرّبته على سيرفر التجربة هو بالضبط ما يصل إلى الإنتاج، لأن الصورة تُنقل ولا يُعاد بناؤها.
- **سيرفرات الإنتاج لا تتعب بالبناء،** ولا تحتاج مفاتيح GitHub.

### هل أستطيع تغيير سيرفر البناء؟

نعم، بـ **Set as Build Server** على سيرفر آخر:
- الصور الموجودة على كل سيرفر تبقى، والمواقع تعمل كما هي.
- الـ Profiles تبقى على السيرفر القديم. انقلها للجديد بـ **Move Profiles to Build Server…** (كليك يمين على السيرفر القديم).
- أول بناء على السيرفر الجديد يكون كاملًا (حوالي 10 دقائق)، لأن الـ cache على السيرفر القديم.

### تحديث تطبيق واحد: كم يأخذ البناء؟

- **أول بناء:** كامل (حوالي 10 دقائق).
- **بعده،** إذا تغيّر تطبيق واحد: يُبنى هو وما بعده فقط، والباقي من الـ cache.
- **إذا ضغطت Clear Build Cache:** البناء التالي كامل.

### Update App توقف وسألني: ماذا أفعل؟

هذا مقصود. مواقع التجربة تحدّثت، ومواقع الإنتاج لم تُلمس بعد.
- افتح مواقع التجربة وجرّب.
- **كل شيء سليم؟** اكتب `production` واضغط Enter.
- **وجدت مشكلة؟** اضغط Esc، فتبقى مواقع الإنتاج على النسخة القديمة. أصلح التطبيق، ثم Update App من جديد.

---

## 19. مشاكل شائعة وحلولها

| المشكلة | الحل |
|---|---|
| السيرفر ✖ أحمر لا يتصل | **Test Connection** وانظر الرسالة. تأكد من المفتاح والمنفذ. إن قال "host key changed" فالسيرفر تغيّر: تحقق من السبب قبل أي شيء |
| "Changes require a verified Baron Helper" | **Install / Upgrade Baron Helper…** |
| بعد تحديث الإضافة الأوامر ترفض | **Install / Upgrade Baron Helper…** على كل سيرفر |
| فشل Build Image | **Show Build Log**. غالبًا مستودع خاص بلا deploy key **على سيرفر البناء** ← **Check Access on Server…** |
| "The profile … is not on the Build Server" | الموقع من Profile قديم على سيرفره: **Move Profiles to Build Server…** على ذلك السيرفر |
| الإيميلات المجدولة لا تُرسل | **Check Site**، وإن كان scheduler off: **Scheduler On** |
| Set Domain يرفض: DNS | سجل A لا يشير للسيرفر، أو يوجد سجل AAAA قديم. صحح DNS وانتظر |
| الموقع `update-failed` | **Rollback Update…**، أو أصلح الصورة ثم Update مرة أخرى |
| تنبيه "no backup" | **Schedule Backups…** على الموقع |
| فشل الإرسال الخارجي | **Test Offsite Connection**، ثم **Send Backups Offsite Now** |
| ضاع مفتاح النسخ | النسخ الخارجية القديمة لا تُفك. جهّز سيرفر نسخ جديد واحفظ المفتاح |
| Make Dev Site غير ظاهر أو مرفوض | السيرفر production. التطوير على test أو staging فقط |
| Open Dev Site لا يفتح | ثبّت Remote - SSH، وإن كان منفذ أو مفتاح خاص استخدم SSH config alias |

**للمساعدة دائمًا:** **Show Logs** (سجل الإضافة) و **Show Server Audit Log** (ما حدث على السيرفر).

---

## 20. مرجع سريع

### أعلى SERVERS
Add Server · Import Servers from SSH Config · Refresh · Open Dashboard · Open Backup Center · Show Logs

### كليك يمين على سيرفر
| المجموعة | الأزرار |
|---|---|
| الاتصال | Verify Host Key · Connect · Test Connection · Disconnect |
| الفحص | Run Preflight · Show Preflight Report · Open Dashboard · Open Monitor |
| الإدارة | Edit Server · Remove Server |
| الأدوات | Prepare Server for Baron · Show Baron State · Install / Upgrade Baron Helper · Check Docker Access · Show Server Audit Log · Open Server Terminal · Install Docker · Show Server Jobs · Show Audit Log · Clear Build Cache · Set as Build Server · Move Profiles to Build Server |
| النسخ | Open Backup Center · Enable / Disable Offsite Backups · Show Offsite Status · Test Offsite Connection · Send Backups Offsite Now · Prepare Backup Server |
| أخرى | Update Sites in Bulk · Remove Baron Helper |

### Framework Profiles (قسم مستقل من 1.1.0: Profiles سيرفر البناء)
- **بلا سيرفر بناء:** زر **Choose Build Server**.
- **على القسم:** New Framework Profile · Refresh Framework Profiles.
- **على Profile:** Show · Validate · New Profile Revision · Build Image · Show Image / Build Status · Show Build Log · Cancel Image Build.

### Applications
- **على تطبيق:** … · **Update App…** (1.1.0: آخر commit على كل المواقع، التجربة أولًا ثم توقف قبل الإنتاج).

### Sites
- **على القسم:** New Site · Refresh Sites · Remove Unused Images.
- **على موقع:**

| المجموعة | الأزرار |
|---|---|
| عام | Open Site · Show Site Status · Show Site Creation Log · Site Logs · Framework Log Files |
| التشغيل | Start · Stop · Restart |
| الدومين | Set Domain (HTTPS) · Remove Domain |
| التحديث | Update Site · Rollback Update · Change Size |
| الصيانة | Clear Cache · Maintenance Mode On/Off · Scheduler On/Off · Migrate · Check Site |
| التطبيقات | Add App to Site · Install App · Remove App |
| التطوير | Make Dev Site · Open Dev Site in VS Code · Build Assets |
| Staging | Clone to Staging · Staging Mode On/Off · Deploy to Staging · Promote to Production · Copy Image to Server |
| خطير | Remove Site |

### Backups
- **على القسم:** Backup Now · Schedule Backups · Show Backups · Upload Backup · Restore Drill · Send Backups Offsite Now · Open Backup Center.
- **على نسخة:** Verify · Download · Restore · Restore Drill · Delete.

### Backup Storage (سيرفر النسخ)
- **الاتصال:** Connect · Disconnect · Test Connection.
- **الـ Helper:** Install / Upgrade Baron Helper · Check · Audit.
- **سيرفر النسخ:** Prepare Backup Server · Refresh · Offsite Retention · Show / Enter Backup Key · Open Backup Center.
- **النسخ الخارجية:** Restore · Verify · Download · Recreate Profile · Delete (from Offsite Backup).
- **السيرفر:** Edit Server · Remove Server.

### Infrastructure
- **على القسم:** Refresh Docker · Toggle Live Docker Updates · Install Docker · Show Server Jobs.
- **حاوية:** Start · Stop · Restart · Container Logs · Open Container Shell · Remove Container.
- **صورة / شبكة / volume غير مستخدمة:** Remove.

### APPLICATIONS
- **أعلى القسم:** New App (GitHub) · Add Application · Import · Export.
- **على تطبيق:** Edit · Check Access on Server · Set Up Deploy Key on Server · Remove from Registry.
- **على وصول سيرفر:** Check Access · Set Up Deploy Key · Copy Public Key · Rotate Deploy Key · Delete Deploy Key.

### من لوحة الأوامر فقط
Select Active Server · Connect / Disconnect Cloudflare · Show Alerts · Filter Log · Stop Following Log · Save Log As · Refresh Backups · Refresh Backup Center · Restore from Offsite Backup (أيضًا من سيرفر النسخ).

---

## ملحق: من الصفر إلى أول موقع على الإنترنت (قائمة مختصرة)

1. ☐ Install VSIX.
2. ☐ Add Server (Environment = production).
3. ☐ Verify Host Key (Manual).
4. ☐ Connect.
5. ☐ Run Preflight.
6. ☐ Install Docker (إن لزم).
7. ☐ Prepare Server for Baron.
8. ☐ Install Baron Helper.
9. ☐ Applications: Add Application لكل تطبيق، و Set Up Deploy Key للخاصة.
10. ☐ New Framework Profile.
11. ☐ Build Image.
12. ☐ New Site.
13. ☐ Open Site، وادخل كـ Administrator.
14. ☐ Set Domain (HTTPS).
15. ☐ Schedule Backups.
16. ☐ (اختياري) Prepare Backup Server ← احفظ المفتاح ← Enable Offsite Backups.
17. ☐ Restore Drill: تأكد أن النسخ تعمل.
