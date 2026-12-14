<div dir="rtl" lang="ar">

# NexWarden

**فرضُ سياسات الشبكة على مستوى العملية في لينكس: تعرّف على البرامج التي تتصل بالشبكة ووجهاتها، ثم اسمح لها بذلك وحدها.**

[![CI](https://github.com/NexKernelSecurity/NexWarden/actions/workflows/ci.yml/badge.svg)](https://github.com/NexKernelSecurity/NexWarden/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/NexKernelSecurity/NexWarden?sort=semver)](https://github.com/NexKernelSecurity/NexWarden/releases/latest)
[![License](https://img.shields.io/badge/license-Apache--2.0%20%28eBPF%3A%20GPL--2.0%20OR%20MIT%29-blue)](#الترخيص)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/NexKernelSecurity/NexWarden/badge)](https://securityscorecards.dev/viewer/?uri=github.com/NexKernelSecurity/NexWarden)

[English](../../README.md) · [البدء](getting-started.md) · [المفاهيم](concepts.md) · [التوثيق الكامل (بالإنجليزية)](https://nexkernelsecurity.github.io/NexWarden/)

يربط NexWarden كلَّ اتصال شبكي على مضيف لينكس بالعملية (process) التي أنشأته:
مسار الملف التنفيذي (executable)، وبصمة SHA-256 للملف الثنائي (binary)،
والعملية الأم (parent)، والمستخدم، ووحدة systemd ‏(systemd unit)، والحاوية
(container). يتعلّم ما يفعله كل برنامج في العادة، ويكتب منه سياسة سماح
(allow-policy)، ثم يفرضها داخل نواة النظام (kernel) باستخدام eBPF. فإذا كان
خادم الويب لا يتصل إلا بقاعدة بياناته، فلن يستطيع الاتصال إلا بها، حتى بعد
اختراقه.

## لماذا NexWarden؟

صُمّمت معظم أدوات الأمان المبنية على eBPF لبيئة Kubernetes، ومعظمها يكتشف
التهديدات (detection) بدلًا من أن يمنعها. فأداة [Falco](https://falco.org) تُطلق
التنبيهات؛ وأداة [Tetragon](https://tetragon.io) تفرض سياسات تتبّع (tracing
policies) تُكتب يدويًا وتُدار في الغالب كموارد Kubernetes. أما جدران الحماية على
المضيف مثل nftables فتفرض القواعد، لكنها ترى العناوين والمنافذ (ports)، لا البرامج.

يسدّ NexWarden الفجوة بينها:

- **منعٌ لكل برنامج على حدة.** أي استدعاء `connect()` أو `sendto()` لا تسمح به
  السياسة يفشل داخل النواة برمز الخطأ `EPERM` قبل أن تغادر أي حزمة. والقرار مبني
  على هوية البرنامج، لا على عنوانه فقط.
- **لينكس العادي أولًا.** ملف تنفيذي ثابت (static) واحد ووحدة systemd، على
  الخوادم، وبوابات الحافة (edge gateways)، ومضيفات القفز (jump hosts) وواجهات
  التشغيل (HMI) في بيئات التقنيات التشغيلية وأنظمة التحكم الصناعي (OT/ICS)، بدءًا
  من نواة لينكس 5.15. يدعم Kubernetes عبر مخطط Helm ‏(Helm chart)، لكنه لا يحتاجه.
- **لا أحد يكتب السياسات يدويًا.** في وضع التعلّم (learn mode) يسجّل الوكيل
  (agent) التدفقات (flows) لكل برنامج. ثم يحوّل الأمر `nexwarden policy generate`
  أسبوعًا منها إلى سياسة صغيرة مشروحة بالتعليقات؛ ويعيد الأمر `policy diff` تشغيل
  السجل التاريخي عليها؛ ويسجّل وضع التدقيق (audit mode) ما كان وضع الفرض (enforce
  mode) سيمنعه. وبعدها فقط تبدأ بالفرض.
- **آمن للمضيفات الحساسة.** يبدأ في وضع التعلّم ولا يمنع شيئًا حتى يختار المشغّل
  (operator) وضع الفرض. وعند توقف الوكيل تنفصل برامجه عن النواة، أي أنه يفشل
  مفتوحًا (fail-open). وتحديثات السياسة ذرّية (atomic) ويمكن التراجع عنها.
- **البروتوكولات الصناعية.** حُرّاس (guards) لبروتوكولات Modbus/TCP وDNP3
  وS7comm وOPC UA وEtherNet/IP وBACnet وIEC 60870-5-104 وMQTT، وقوائم سماح لرموز
  دوال Modbus ‏(function codes) تُفحص داخل النواة، وجردٌ سلبي (passive) لأصول
  التقنيات التشغيلية.

## البدء السريع: من التثبيت إلى أول اتصال ممنوع في 5 دقائق

استخدم **آلة افتراضية للاختبار** (test VM): في الخطوة 4 يُقيَّد كل برنامج
استخدمته في الخطوة 2 بما فعله حينها فقط. تحتاج إلى نواة لينكس 5.15 أو أحدث مع BTF
(تحقّق بالأمر `ls /sys/kernel/btf/vmlinux`)، على Debian أو Ubuntu أو RHEL أو Rocky
أو Alma أو Fedora أو SUSE، بمعمارية x86_64 أو aarch64.

**1. التثبيت** (يتحقق السكربت من توقيع (signature) الإصدار ومن مجموعه الاختباري
(checksum) قبل التثبيت؛ ويبدأ الوكيل في وضع التعلّم ولا يمنع شيئًا):

</div>

```sh
curl -sSfLO https://raw.githubusercontent.com/NexKernelSecurity/NexWarden/main/install.sh
less install.sh
sudo sh install.sh
sudo nexwarden doctor
```

<div dir="rtl" lang="ar">

**2. أعطِه شيئًا ليتعلّمه.** في نافذة طرفية (terminal) ثانية، شغّل مفسّر Python
التفاعلي (REPL) ليمثّل "تطبيقك"، واتركه مفتوحًا:

</div>

```console
$ python3 -q
>>> import socket
>>> socket.create_connection(("example.com", 80)).close()
```

<div dir="rtl" lang="ar">

**3. ولّد سياسة** مما رآه الوكيل (انتظر بضع ثوانٍ بعد الخطوة 2):

</div>

```sh
sudo nexwarden procs                                   # الهويات التي رُصدت حتى الآن
sudo nexwarden policy generate --since-days 1 --default-action allow -o policy.yaml
less policy.yaml                                       # قاعدة مشروحة لكل برنامج
sudo nexwarden policy diff policy.yaml --days 1        # "nothing would be blocked"
```

<div dir="rtl" lang="ar">

الخيار `--default-action allow` يترك البرامج التي لم تُرصد دون قيود. ومن دونه تمنعها
السياسة المولّدة، وهذا ما تريده على مضيف تعلّم الوكيلُ سلوكه طوال أسبوع، لا بعد
دقيقة واحدة.

**4. الفرض:**

</div>

```sh
sudo nexwarden policy apply policy.yaml
sudo nexwarden mode enforce
```

<div dir="rtl" lang="ar">

**5. شاهِده يمنع.** عُد إلى مفسّر Python: الاتصال الذي تعلّمه الوكيل ما زال يعمل،
أما الوجهة الجديدة فترفضها النواة:

</div>

```console
>>> socket.create_connection(("example.com", 80)).close()
>>> socket.create_connection(("1.1.1.1", 80))
PermissionError: [Errno 1] Operation not permitted
```

```sh
sudo nexwarden events --verdict deny --recent 5        # من مُنع، وإلى أين، وبأي قاعدة
sudo nexwarden mode learn                              # العودة إلى عدم منع أي شيء
```

<div dir="rtl" lang="ar">

على مضيف حقيقي: دع الوكيل يتعلّم أسبوعًا أو أكثر، وراجع السياسة المولّدة، وشغّله
في وضع التدقيق قبل الفرض. يشرح [دليل البدء](getting-started.md) ذلك خطوة بخطوة.

## الميزات

| المجال | ما تحصل عليه |
|---|---|
| الإسناد (Attribution) | ربط كل اتصال TCP وUDP وICMP، صادرًا (outbound) أو واردًا (inbound)، بالملف التنفيذي وبصمة SHA-256 والعملية الأم والمستخدم ومجموعة التحكم (cgroup) وصورة الحاوية (container image) ووحدة systemd. وتُعلَّم الملفات التنفيذية المحذوفة وتلك المحمّلة في الذاكرة (memfd). |
| السياسة | ملفات YAML ‏(`nexwarden/v1`) بمحدِّدات (selectors) على الملف التنفيذي والبصمة والوحدة والمستخدم والصورة؛ ونظراء (peers) بصيغة CIDR أو أسماء DNS؛ ومنافذ ونطاقات؛ وحزم قواعد (rule packs) وتضمينات (includes)؛ ومخطط JSON ‏(JSON Schema)؛ وتحقق صارم يحدد `file:line:column`؛ وفحص جودة (lint)؛ وتواقيع minisign. |
| التعلّم | تجميع التدفقات لكل هوية؛ والأمر `policy generate` مع نطاقات المنافذ ودمج العناوين في بادئات (prefixes) وأسماء DNS؛ والأمر `policy diff` الذي يعيد تشغيل السجل على السياسة. |
| الأوضاع (Modes) | `learn` (التسجيل)، و`audit` (تسجيل ما كان سيُمنع)، و`enforce` (المنع)، مع تشغيل تجريبي (dry run). تبديل ذرّي للسياسة والوضع، وسجل إصدارات، وتراجع (rollback). |
| OT/ICS | حُرّاس لثمانية بروتوكولات صناعية، وقوائم سماح لرموز دوال Modbus/TCP لكل عملية ولكل وحدة تحكم منطقية قابلة للبرمجة (PLC)، وجرد سلبي للأصول، وقواعد موثّقة لكل حالة فشل: مفتوحًا أو مغلقًا (fail-open / fail-closed). |
| الاكتشاف | تنبيهات مدمجة في كل الأوضاع: أول اتصال صادر لبرامج الخوادم، والمقابس الخام (raw sockets)، واستخدام ptrace و`process_vm_writev` على عمليات متصلة بالشبكة، وشبكات io_uring، والملفات التنفيذية المحذوفة، ومطابقات معلومات التهديدات (threat intelligence)، ومحاولات العبث (tampering). |
| التصدير | أسطر JSON، وsyslog ‏(RFC 5424 وCEF)، وWazuh، وElasticsearch/OpenSearch، وSplunk HEC، وOpenTelemetry، وwebhooks موقّعة؛ وطوابير لكل وجهة مع تخزين مؤقت على القرص (spool)؛ ومقاييس Prometheus ولوحة Grafana. |
| الحماية الذاتية | وحدة systemd مُحصَّنة، والتخلي عن الصلاحيات (capabilities) غير اللازمة بعد الإقلاع، وكشف العبث بالبرامج والخرائط (maps) والتثبيتات (pins)، وحارس اختياري عبر BPF LSM. |
| التشغيل | الأمر `nexwarden doctor`، وواجهة gRPC عبر مقبس يونكس (unix socket) مع صلاحيات بحسب المجموعة وسجل تدقيق (audit log)، وإعادة تحميل دون توقف، ومراقب (watchdog). |
| سلسلة التوريد (Supply chain) | ملفات ثنائية ثابتة مبنية على musl، وحزم ‎.deb و‎.rpm، وصورة حاوية، ومخطط Helm؛ وبناء قابل لإعادة الإنتاج (reproducible)، وقوائم مكونات البرمجيات (SBOM)، وتواقيع cosign، وإثبات منشأ (provenance) بمستوى SLSA 3. |
| الأنوية | نواة 5.15 LTS وما بعدها مع BTF، مُختبرة آليًا على 5.15 و6.1 و6.6 و6.12 والإصدار المستقر، وعلى Ubuntu 22.04 و24.04 وDebian 12 وRocky 9 ([النتائج](../COMPATIBILITY.md)). |

## مقارنة مع أدوات أخرى

كل هذه الأدوات جيدة وتحل مشكلات مختلفة، ويمكن الجمع بين عدد منها وNexWarden.
يعكس هذا الجدول قراءتنا لتوثيقها في ديسمبر 2026؛ والتصحيحات مُرحَّب بها في
البلاغات (issues) أو طلبات الدمج (pull requests).

| | NexWarden | Falco | Tetragon | OpenSnitch | nftables |
|---|---|---|---|---|---|
| الغرض الأساسي | قوائم سماح شبكية لكل برنامج | اكتشاف التهديدات أثناء التشغيل | المراقبة الأمنية والفرض أثناء التشغيل | جدار حماية تفاعلي للتطبيقات | ترشيح الحزم (packet filtering) |
| يمنع حركة المرور | نعم (`connect`/`sendto` تُرجع `EPERM`) | لا؛ يُطلق التنبيهات (والاستجابة عبر أدوات منفصلة مثل Falco Talon) | نعم (بإرسال إشارة للعملية أو بتغيير القيمة المُرجعة لاستدعاء مُعترَض) | نعم | نعم |
| يقرّر بحسب هوية البرنامج | الملف التنفيذي، SHA-256، الوحدة، المستخدم، الصورة | يمكن للقواعد مطابقة حقول العملية (للاكتشاف) | محدِّدات في السياسة على الملف الثنائي ومساحة الأسماء (namespace) والوسوم (labels) | مسار الملف التنفيذي وغيره، لكل قاعدة | لا (مطابقة uid وgid وcgroup، دون الملف التنفيذي) |
| يكتب السياسات نيابةً عنك | نعم: وضع التعلّم، و`policy generate`، و`policy diff` | لا | لا | قواعد تُنشأ من مطالبات تفاعلية | لا |
| Kubernetes | اختياري (مخطط Helm) | اختياري | مصمَّم أولًا لـ Kubernetes؛ ويعمل أيضًا على لينكس العادي | لا | لا |
| الخوادم دون واجهة رسومية ومضيفات OT | مصمَّم لها | نعم | نعم | لسطح المكتب غالبًا (مطالبات رسومية) | نعم |
| البروتوكولات الصناعية | حُرّاس لثمانية بروتوكولات، ورموز دوال Modbus | عبر قواعد مخصّصة | عبر سياسات مخصّصة | لا | المنافذ فقط |
| النطاق خارج الشبكة | الشبكة، مع الأحداث الأمنية المتعلقة بها | واسع (الملفات، العمليات، استدعاءات النظام، سجلات التدقيق) | واسع (العمليات، الملفات، الشبكة، استدعاءات النظام) | الشبكة | الشبكة |
| الترخيص | Apache-2.0؛ وبرامج eBPF ‏GPL-2.0 أو MIT | Apache-2.0 | Apache-2.0 | GPL-3.0 | GPL-2.0 |

باختصار: استخدم Falco أو Tetragon للاكتشاف الواسع ولأمان Kubernetes الأصيل،
وnftables لمحيط الشبكة على المضيف، وNexWarden عندما تريد أن يقتصر كل برنامج على
مضيف لينكس على الاتصالات التي يحتاجها، بسياسة يتعلّمها الوكيل بدلًا من أن تُكتب
يدويًا.

## التوثيق

[موقع التوثيق](https://nexkernelsecurity.github.io/NexWarden/) (بالإنجليزية) يجمع كل ما يلي في مكان واحد.

- [المفاهيم](concepts.md): الهويات، والأوضاع، والسياسات
- [التثبيت](../INSTALL.md) و[التحقق من الإصدارات](../VERIFY.md)
- [السياسات](../POLICY.md): الصيغة، والدلالات، والانتقال من التعلّم إلى الفرض
- [دليل OT/ICS](../OT-SAFETY.md) و[مختبر OT](../../examples/ot-lab/README.md)
- [واجهة الأوامر (CLI)](../CLI.md)، و[الإعدادات](../CONFIG.md)، و[الأحداث](../EVENTS.md)، و[التصدير والمقاييس](../EXPORT.md)
- [البنية المعمارية](../ARCHITECTURE.md)، و[نموذج التهديدات](../THREAT-MODEL.md)، و[الصلاحيات](../PRIVILEGES.md)
- [الأداء](../PERFORMANCE.md)، و[توافق الأنوية](../COMPATIBILITY.md)، و[الاختبار](../TESTING.md)
- [أمثلة على السياسات](../../examples/policies/README.md) لكل من nginx وPostgreSQL وsshd وتطبيق ويب بلغة Python

## المجتمع

- الأسئلة والمساعدة: [SUPPORT.md](../../SUPPORT.md)
- المساهمة: [CONTRIBUTING.md](../../CONTRIBUTING.md)؛ وابحث عن [المهام المناسبة للمبتدئين](https://github.com/NexKernelSecurity/NexWarden/labels/good%20first%20issue) (good first issue)
- الثغرات الأمنية: أبلِغ عنها بشكل خاص، كما في [SECURITY.md](../../SECURITY.md)
- [خارطة الطريق](../../ROADMAP.md)، و[الحوكمة](../../GOVERNANCE.md)، و[مدونة السلوك](../../CODE_OF_CONDUCT.md)، و[سجل التغييرات](../../CHANGELOG.md)

## الترخيص

حِزم مساحة المستخدم (userspace crates) مرخّصة بموجب [رخصة Apache 2.0](../../LICENSE-APACHE).
أما برامج eBPF ‏(`nexwarden-ebpf`) فمرخّصة ترخيصًا مزدوجًا: [GPL-2.0-only](../../LICENSE-GPL2)
أو [MIT](../../LICENSE-MIT)، كما تشترط النواة للدوال المساعدة (helpers) التي تستخدمها.

---

من تطوير [NEXKERNEL](https://nexkernel.com)، شركة أردنية في الأمن السيبراني والذكاء
الاصطناعي تركّز على أمن التقنيات التشغيلية وأنظمة التحكم الصناعي (OT/ICS).

</div>
