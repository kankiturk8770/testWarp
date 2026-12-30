# Kanki Warp — راهنمای Claude

کلاینت شخصی اندروید برای Cloudflare WARP (Kotlin + Compose، پکیج `cafe.kankipro.warp`). هسته‌ی خودمان در `core/` (Go ← `libkanki.so`).
**از 0.17.1 فقط هسته‌ی خودمان:** Aether (با hev خودش)، Psiphon و موتور قدیمی گیمر (`amneziawg-android`، `GameEngine`، `libam-go.so`، hev آن) کامل حذف شدند. از 0.19.0 حالت گیمر/عادی نیست: یک مسیر اتصال با پنج دکمه (`AWG`، `WG`، `M-H3`، `M-H2`، `Z-Core`) روی `libkanki.so` (`WarpService`). مسیر کامل اتصال و نقشه‌ی فایل‌ها در `README.md`.

## قانون‌ها
- **قبل از هر کار، آخرین نسخه را پیدا کن** (`git fetch` همه‌ی برنچ‌ها، `versionName` هر کدام و بالای `CHANGES.md`؛ آخرین نسخه ممکن است روی main نباشد). کار را روی همان بساز و نسخه را از همان بالا ببر.
  قبل از فرستادن لینک APK، نسخه‌ی داخل اسم فایل Release را با آخرین نسخه چک کن. (۲۰۲۶-۱۲-۰۳ کار روی 0.10.4 ساخته شد و 0.11.0 فرستاده شد، با این‌که آخرین نسخه 0.15.1 بود.)
- برنامه برای پخش است. کلید امضا (`app/kankiwarp.jks`) فعلاً داخل ریپوست؛ قبل از عمومی شدن ریپو باید به GitHub Secrets برود.
- **هیچ اطلاعات شخصی صاحب پروژه در ریپو ننویس** (ایمیل، اسم تیم Zero Trust، آی‌پی اینترنت خودش، توکن‌ها). در گزارش‌ها کلی بنویس: «تیم صاحب پروژه».
- هسته‌ی مستقل خودمان در راه است (`PLAN-CORE.md`): از Aether و RIX هیچ کدی کپی نمی‌شود؛ فقط کتابخانه‌های MIT/Apache/BSD با ذکر اسم در `NOTICE`.
- CI بررسی می‌کند `libkanki.so` و `libkwarp.so` در APK باشند و `libaether.so`/`libpsiphon.so`/`libam-go.so`/`libwg-go.so`/`libhev-socks5-tunnel.so` نباشند.
- «وصل» فقط بعد از جواب واقعی `Probe.trace`. عددهای ترافیک روی flow جدا (`Engine.traffic`) تا کل صفحه هر ثانیه دوباره کشیده نشود.
- متن‌ها فارسی؛ `T.*` جهت راست‌به‌چپ دارد، آی‌پی و آدرس با `TextDirection.Ltr`.

- **ظاهر (از 0.23.0، متن خود صاحب پروژه):** رنگ، فونت و حرکت فقط از `ui/Theme.kt` (`K`، `T`، `Motion`)؛ دکمه، کلید، کارت و فیلد فقط از `ui/Kit.kt`؛ هر شیت فقط با `KSheet` (`ui/Sheet.kt`، روی نوار پایین).
  صفحه‌ی اتصال بین حالت‌ها نباید یک پیکسل جابه‌جا شود (`SteadyTest`). «کشور دلخواه» یک شیت است (`ExitSheet`). کار بی‌برگشت با `ConfirmDialog`. تنظیم تازه ← زیر یک `SettingsPage` و در `holds` آن (برای جستجو).
  پاراگراف‌ها خودشان راست‌به‌چپ‌اند؛ `rtl(...)` را داخل متن فارسی نگذار (ترتیب کلمه‌ها به هم می‌ریزد)، فقط تکه‌ی لاتین با `ltr(...)`.

## تست
- هسته: `cd core && go test ./...` (سرتاسری با سرورهای محلی WireGuard و MASQUE).
- انتقال «کشور دلخواه» با کتابخانه‌ی QUIC خود کلادفلر (در CI نیست): `cd core/quichegate && cargo build --release`، بعد `cd core && KANKI_QGATE=<مسیر کامل quichegate/target/release/quichegate> go test -run Quiche .` (نسخه‌ی دیگر quiche ← `Cargo.toml`). هر تغییر در `move.go` باید این را هم سبز نگه دارد.
- `gradle :app:testDebugUnitTest` (تست‌های `core` و عکس صفحه‌ها `ShotsTest` در `app/build/shots`، Robolectric).
- ساخت کامل با هسته فقط در CI.
- هر تغییر: `versionCode`/`versionName` در `app/build.gradle.kts` بالا برود و یک بخش بالای `CHANGES.md`.

## زبان (قانون قطعی صاحب پروژه)
**همیشه و همه‌ی جواب‌ها به فارسی**، حتی گزارش وضعیت کوتاه و وسط کار (۲۰۲۶-۱۱-۰۷ چند جواب انگلیسی داده شد و صاحب پروژه ناراحت شد).
فقط اسم فایل، کد، دستور و اسم پروتکل‌ها انگلیسی می‌ماند. صاحب پروژه دارد برنامه‌نویسی یاد می‌گیرد: جواب‌ها کوتاه و ساده.

## جلسه‌ی بعد: گزارش گوشی 0.15.0 (اول این را بخوان)
صاحب پروژه 0.15.0 را نصب می‌کند و متن «گزارش» (دکمه‌ی کپی) یا عکس را می‌فرستد. هر خط را با این جدول بسنج و همان‌جا درست کن:
| خط گزارش | یعنی | کار |
|---|---|---|
| `kanki core loaded 0.15.0` | هسته‌ی ما بار شد (مورد ۱ `PLAN-CORE.md` حل) | برو سراغ خط‌های اتصال |
| `kanki core NOT loaded: <دلیل>` | هیچ هسته‌ای نیست، اتصال نمی‌شود | دلیل از `bridge.c` (`load_kanki`: `dlopen` و `KSYM`) می‌آید؛ اسم نماد ← نسخه‌ی `.so`، `TLS`/`TPREL` ← Go، `libkwarp.so` ← خود پل |
| هیچ خط `kanki` | `Engine.announceCore` صدا نخورده | از `Engine.prepareAll` (در `MainActivity.onCreate`) |
| `kanki import: N account(s)` | اکانت‌های Aether منتقل شد | — |
| `kanki scan wg/h2/h3: …` | اسکن هسته جواب نداد؛ اسکن قدیمی Kotlin رفت | `core/scan.go` |
| `kanki {…}` | پیکربندی‌ای که به هسته رفت (بی `tun_fd`) | کلیدها در `core/session.go` `Config` |
| `verified via … colo` و `✓ connected: …` | وصل شد | — |
| `game (kanki): verified …` | گیمر روی هسته‌ی ما وصل شد | — |
| `scan: … (kanki)` | شهرسنجی اسکن گیمر با `kanki_probe` | `core/scan.go` `ProbeThrough` |
| خطای فارسی کوتاه روی صفحه | از `core/errors_fa.go` | متن انگلیسی کامل در گزارش است |
| `kanki {… "helper":{"mode":…,"config":"***"}}` | «کشور دلخواه» روشن است | `core/handoff.go` |
| `own country: packets go directly…` / `… on the own line, and part of the answers come through the config` | انتقال گرفت / گرفت ولی نصفه (`both`) | نصفه زیاد بود ← `linger` و `half` در `move.go` |
| `handoff: moved to your own line in N ms; so far A by it, B by the config` | منتقل شد (از 0.23.3 فقط با عوض کردن سوکت) | بعدش باید `tunnel up` بیاید |
| `handoff: no large packet came back on the direct socket, only small ones: …` | انتقال خراب، بعد از ~۱ ثانیه رها شد و اتصال تازه می‌آید | یکی دو بار طبیعی؛ هر شش بار ← `live` و `moveHasty` در `move.go` |
| `handoff: N s after the move: A packets (a large) by your own line, B packets (b large) by the config` | شمارش دو راه، ۵ و ۳۰ ثانیه بعد، و موقع شکست | **b بزرگ** ← دروازه هنوز از کانفیگ می‌فرستد؛ **هر دو صفر** ← جواب گم می‌شود |
| `handoff: the config is off` | ثابت شد دروازه فقط از خط گوشی می‌فرستد (حداقل ۱۲ ثانیه بعد از انتقال) | طبیعی |
| `handoff: the gateway still sends by the config, which stays on` | کانفیگ باید روشن بماند | اگر همیشه این بود: کلادفلر اتصال را کامل منتقل نمی‌کند |
| `handoff: nothing came back on the direct socket` / `… went silent after the first answer` | این سوکت نگرفت؛ بعدی | هر دو سوکت و همه‌ی اتصال‌ها ← خط کاربر UDP را بسته (`nothing came back by it`) |
| `inner wireguard: packets of up to N bytes come through` / `nothing came back in 1.8 s; with packets of up to N bytes now` | WireGuard داخلی اندازه‌اش را پیدا کرد | N کوچک (۴۲۰) ← سرعت کم؛ مسیر `h2` برای آن پروتکل بهتر است |
| `own country: no device of its own for the first tunnel` | `masque3.json` و `masque2.json` ساخته نشده | API کلادفلر؛ خط `prepare own country` |
| `nat64: no answer from anywhere: the outer tunnel carries nothing` | تقصیر تونل بیرونی Gool است، نه دروازه‌ی کشور | طبیعی اگر بعدش وصل شد؛ `nat64Now` |
| `ERR HANDOFF_FAILED` | خط کاربر به مرکز دیگری می‌رسد یا UDP بسته است | «خودکار»/«کل مسیر»؛ `move` در `handoff.go` |
| `… address already in use` | فقط 0.21.x و قبل (پورت 1819 ثابت بود) | از 0.22.0 پورت تصادفی است؛ نباید بیاید |
| `own country: way «move» failed (…); now «whole»` | در «خودکار» انتقال M-H3 نگرفت، کل مسیر از کانفیگ | طبیعی؛ `core/ways.go` |
| `cause: <علت>: …` (انگلیسی، از هسته) و `علت: …` با خط‌های ✓ و ✗ (فارسی) | علت اصلی شکست و هر چه اندازه گرفته شد (از 0.23.4) | اول این را بخوان؛ `core/why.go`، `Cause.kt` |
| `cause: other_site: … sites (config, own line): 188.114.97 ARN, FRA; …` | هیچ بازه‌ای کانفیگ و خط را به یک مرکز نمی‌برد (بی `sites`: فقط یک بازه بود) | از سمت ما راهی نیست؛ کانفیگی که به یکی از مرکزهای خط برسد |
| `cause: same_site: … both ways meet at X, tried there too` | مرکز مشترک پیدا شد و آن‌جا هم نشست قبول نشد | با `the device's id in every packet` ← فرض «مرکز و سرور یکی» غلط است؛ با `without the device's id` ← دروازه شناسه نمی‌خواهد |
| `wireguard: which Cloudflare site do the config and your own line both reach? N address ranges` و بعد `wireguard: sites in N ms (config, own line): …; they meet at X by A and B` / `they meet nowhere` | مرکز هر بازه از دو راه (`-` ← بی‌جواب) | `core/sites.go`؛ بعدش باید `trying A …, the data to B` و `on your own line in …` بیاید |
| `wireguard: the gateway answers no handshake with the device's id in it` | دروازه به دست‌دادن با `client_id` جواب نمی‌دهد؛ یک روز بی آن | روی تیم طبیعی است (0.9.2)؛ `wg/id` در `memory.json` |
| `wireguard: it works only through the config, which stays on` | «خودکار»: همان پروتکل روی کانفیگ ماند | طبیعی |
| `wireguard: your own line shakes hands with … in N ms` / `… has no WireGuard answer from …` | خط سالم است و نشست قبول نشده / خط WireGuard را می‌بندد | `lineReaches` در `configwg.go` |
| `wireguard: on your own line in N ms: … A came by it, B by the config` | AWG/WG از کانفیگ جدا شد (**روش تازه‌ی 0.23.3 کار کرد**) | بعدش `the config is off` |
| `wireguard: the gateway did not follow to your own line: … 0 packets … came by it` | کلادفلر داده‌ی خط کاربر را قبول نکرد (گوشی 0.23.3 و 0.23.4: ۱۹ از ۱۹؛ مرکز خط آن موقع با یک سایت سنجیده می‌شد، نه با همان بازه) | بعدش جستجوی مرکز مشترک؛ `configwg.go` |
| `wireguard: the config is off (…); it comes on for a moment every two minutes` | طبیعی؛ برای کلید تازه | `configBind.rest` |
| `wireguard: the config did not come on for a handshake: …` | سرور کانفیگ وقت کلید تازه جواب نداد | تکرار شد ← تونل بعد از ۳ دقیقه می‌میرد و از نو وصل می‌شود |
| `ERR HELPER_NO_UDP` | کانفیگ UDP رد نمی‌کند (http، یا سرور بسته) | طبیعی؛ علتش روی صفحه است |
| `ERR HANDOFF_TCP` | M-H2 در «فقط دست‌دادن»: TCP وسط راه از کانفیگ جدا نمی‌شود | طبیعی؛ «خودکار» یا «کل مسیر» |
| `the first tunnel dropped during the handshake (…)` | دروازه تونل اول را وسط دست‌دادن بست | اگر با Z-Core باز آمد: تونل اول با کدام اکانت است؟ `runWay` |
| `Cloudflare no longer knows the device in …: making a new one` | دستگاه شخصی در کلادفلر حذف شده | طبیعی؛ `Kanki.renew` |
| `… is silent to the phone` | گوشی فرستاد و ۸ ثانیه جواب نیامد | طبیعی اگر کم باشد؛ `quiet` در `alive.go` |
| `route: N KB went by the phone's own line, N times blocked` | «مسیر سایت‌ها» روشن است | سایت باز نشد ← اول آن را خاموش کن؛ `route.go` |
| `handoff: packets of up to N bytes come through on your own line` | دروازه بعد از انتقال بسته‌ی بزرگ UDP نمی‌فرستد؛ همه‌چیز داخلش کوچک شد | طبیعی (N معمولاً ۱۱۵۰)؛ `core/room.go` |
| `handoff: how large a packet fits … is not known` | پینگ جواب نداد؛ همان اندازه‌ی کوچک می‌ماند | طبیعی |
| `helper: … the handshake goes through it as plain UDP` | کانفیگ WireGuard: TCP به دروازه‌ها نمی‌رسد، UDP امتحان می‌شود | طبیعی؛ `bareBoot` در `handoff.go` |
| `helper: no gateway answered UDP through it either` | آن سرور WARP را کامل می‌بندد | کانفیگ دیگری لازم است |
| `it answers there but carries no traffic (… the config's X, yours Y)` | انتقال گرفت ولی ترافیک نه | مرکز X و Y؛ `movedReady` در `handoff.go` |
| `… is silent after the phone slept; again` | گوشی خوابیده بود، همان دروازه دوباره وصل می‌شود | طبیعی؛ `alive.go` |
| `ERR HELPER_FAILED` / `HELPER_NO_CLOUDFLARE` | سرور کانفیگ جواب نداد / به WARP راه ندارد | `helper_dial.go` / کانفیگ Worker است یا سرورش آدرس‌های WARP را می‌بندد |
چیزهای مشکوک برای چک: پینگ گیمر حالا از راه پورت SOCKS هسته اندازه گرفته می‌شود (نه DNS)؛ اگر عدد عجیب بود ← `Probe.traceOnce`.
تنظیمات تازه‌ای که شاید اتصال را خراب کنند (اول خاموش کن): پروکسی بیرونی، کشور خروج، «همین پوشش برای ساخت اکانت»، DoH.
APK هر برنچ: Releases با تگ `build-<برنچ>` (0.15.0: `build-ccr-d9459cd4-eydiqt`، 0.15.1: `build-ccr-4a8e7d75-b26941`).

## گزارش کارها
- 2026-12-30 — نسخه‌ی 0.23.5 (برنچ `claude/ecstatic-albattani-s611fk`، روی 0.23.4): گزارش گوشی 0.23.4 (ترکیه، وای‌فای، سوئد vless+reality و هلند hysteria2):
  **روی گوشی تأیید شد:** M-H3، M-H3·Z، Gool، MiM ۵ از ۵ بار اول منتقل شد. **نگرفت:** AWG و WG (با و بی Z)، ۱۷ دروازه از ۱۷ صفر جواب از خط گوشی (کانفیگ ARN، LHR یا AMS؛ خط FRA).
  **امتحان `client_id` در 0.23.4 غلط بود:** فقط در داده بود نه در دست‌دادن. نوشته‌ی کلادفلر (`warp-technical-challenges`، `unimog`): شناسه سرور داخل یک مرکز را تعیین می‌کند؛ درباره‌ی رفتن نشست WireGuard از مرکزی به مرکز دیگر هیچ سندی نیست.
  Go: `sites.go` (`commonSites`، `siteRanges`، `wgSite`، `meet`، `SiteRow`)، `wgProfile.id`/`withIDs`، `idWait`، `configBind.ep` = خط داده، `keepWG` (`lines`، `met`، `looked`، `settle`)، `memory.Sites`، `memLast.Line`، `Why.WithID/Sites/Met`. تست: `sites_test.go` (`world`: چند مرکز، هفت سرور در هر کدام).
  Kotlin: `Why.Site`، `Cause.sites`، `SiteRow` در `CauseSheet.kt`، مرحله‌ی `sites`، `Kanki.localTime` (ساعت هسته UTC است و در اپ به ساعت گوشی می‌رود).
  **قانون:** شناسه یا در همه‌ی بسته‌های یک تونل هست یا در هیچ‌کدام؛ `wgSite` بی شناسه می‌پرسد. **نامعلوم:** در مرکز مشترک نشست قبول می‌شود یا نه (خط‌های `they meet at` و `on your own line in`). کانفیگ آلمان بهترین امتحان است، چون خط به FRA می‌رسد. **روی گوشی هنوز نه.**
- 2026-12-30 — نسخه‌ی 0.23.4 (برنچ `claude/ecstatic-albattani-s611fk`، روی 0.23.3): گزارش گوشی 0.23.3 (ترکیه، وای‌فای، کانفیگ سوئد، «فقط دست‌دادن») و متن خود صاحب پروژه:
  «هرکدوم مستقل هستن؛ وصل نشدن دلیل اصلیش باید خیلی متخصصانه نمایش داده بشه یا لاگ بشه؛ همه پروتکل‌ها رو خودم دستی تست می‌کنم». **قانون قطعی:** با کشور دلخواه هیچ پروتکلی جای پروتکل دیگر نمی‌آید و هیچ متنی «برو پروتکل دیگر» نمی‌گوید؛ هر شکست علت خودش را دارد.
  **روی گوشی تأیید شد (0.23.3):** M-H3 (خودش، Z، لایه‌ی بیرونی Gool و MiM) ۱۰ از ۱۰ بار اول منتقل شد (~۰.۷ ثانیه، پینگ ۹۵ تا ۱۶۹ms). **AWG نه:** ۵۵ و ۸۰ بسته از خط گوشی، صفر جواب، دو دروازه از دو (کانفیگ ARN، خط FRA)؛ همان تونل روی کانفیگ فوری کار کرد.
  Go: `why.go` (`Why`، علت‌ها، `explain`، `lineShake`)، `Status.why` (وسط اتصال هم، `sofar`)، `configBind.id` و `apartReady` (دو بار: ساده، با `client_id`)، `lineReaches`، `helperLink.opened` (سرور ساکت ≠ دروازه‌ی ساکت).
  Kotlin: `Cause.kt` (`Why`، `Check`، `Cause.of`)، `ui/CauseSheet.kt`، `Err.why`، `ConnState.cause`، `Engine.noteError(cause=)`؛ `ExitMemory`، `throughCountry`، `ExitLine.instead`، `Err.OF_THE_CONFIG` حذف شد. ارتفاع وضعیت ۱۱۲dp.
  **علت تازه در هسته** ← ثابت در `why.go` و متنش در `Cause.kt` (`CauseTest` فهرست را از خود `why.go` می‌خواند و بی متن قرمز می‌شود).
  **نامعلوم:** با `client_id` یا با کانفیگی که به همان مرکز خط می‌رسد (مثلاً FRA)، AWG/WG روی خط خود گوشی می‌ماند یا نه. بی کشور «پروتکل جایگزین» (`autoFallback`، پیش‌فرض روشن) سر جایش است. **روی گوشی هنوز نه.**
- 2026-12-29 — نسخه‌ی 0.23.3 (برنچ `claude/ecstatic-albattani-s611fk`، روی 0.23.2): گزارش گوشی 0.23.2 (ترکیه، وای‌فای) و متن خود صاحب پروژه:
  «قاطی پاتی نکن؛ امنزیا، وایرگارد، مسکیو ۲ و ۳ همه جدا با کانفیگ»، «کانفیگ فقط برای اتصال اولیه باید باشد، نه کلی». **قانون:** با کشور دلخواه هیچ پروتکلی داخل پروتکل دیگر نرود (`under` حذف شد و برنگردد).
  **روی گوشی تأیید شد (0.23.2):** هر ده حالت با سوئد وصل شد (پینگ ۱۱۳ تا ۲۶۳ms)، ولی انتقال اول ۱۱ بار از ۱۲ خراب (۱۳ تا ۳۸ ثانیه تا اتصال).
  **علت از روی شمارش (همه‌ی انتقال‌های 0.23.1 و 0.23.2):** PATH_CHALLENGE ما: ۱ از ۱۴ گرفت؛ عوض کردن سوکت بی سؤال: ۱۱ از ۱۳. بعد از عوض کردن: ۱۸ از ۱۸ که پینگ بزرگشان برگشت گرفتند، از ۱۳ تا که فقط جواب کوچک داشتند ۲ تا.
  Go: `configwg.go` (`configBind`: دست‌دادن همیشه از کانفیگ، داده بعد از `leave` از خط خود؛ `rest` کانفیگ را بعد از ۳ ثانیه بی‌کاری می‌بندد؛ `leaveConfig`)، `helper_udp.go` (`DialUDP`)، `ways.go` فقط `move`/`whole`، `memKey` با اثر انگشت کانفیگ، `take` ساده، `settle` با پینگ، `errMoveSmall`/`moveHasty`، `HelperReport.UDP`.
  Kotlin (**جانشین M-H3 در 0.23.4 کامل حذف شد؛ برنگردد**): `Options.throughCountry`، `ExitMemory`، `ExitLine.after`/`instead`، `Kanki.exitAccount`، `ExitTest.udp`، `Err.OF_THE_CONFIG`.
  **نامعلوم:** کلادفلر بعد از دست‌دادن WireGuard از راه کانفیگ، داده را از خط کاربر (مرکز دیگر) قبول می‌کند یا نه؛ سندی نیست. خط `wireguard: on your own line in …` یا `… did not follow …` می‌گوید. اگر نکرد، راهی جز M-H3 نیست.
  **دانستنی:** Xray در hysteria2 تکه‌ی اول بسته‌ی دوتکه را در بافر بعدی می‌خواند (خراب برمی‌گردد)، پس تا وقتی کانفیگ راه است بسته‌ها کوچک‌اند (`hy2Room`). quiche محلی رفتار دروازه‌ی واقعی را کامل نشان نمی‌دهد؛ هر روش تازه را با شمارش گزارش گوشی بسنج. **روی گوشی هنوز نه.**
- 2026-12-29 — نسخه‌ی 0.23.2 (برنچ `claude/ecstatic-albattani-s611fk`، روی 0.23.1): گزارش گوشی 0.23.1 (ترکیه، وای‌فای)، «همه‌چیز را اعلا درست کن».
  **رد شد:** علت 0.23.1 («یک دستگاه در دو تونل»). از ~۲۸ انتقال ۱۱ خوب، ۹ شکست با ۲۶ تا ۶۱ بسته از خط گوشی و ۱۰ بسته (یک پنجره‌ی ازدحام) از کانفیگ: دروازه ACK را از راه تازه و داده را از راه قبلی می‌فرستد. رفتار دقیق سرور معلوم نیست؛ quiche ساده (۰.۲۲، ۰.۲۴.۶، ۰.۳۰.۲) این را خودش نمی‌کند.
  Go: `move.go` (`ownLine`، `switchConn` با `readToo`، `movedFrom.take`، `unlock`، `moveProof`، `linger`/`burst`)، `room.go` (`wgReady`، `largeUDP`)، `errLineMute`، `autoMoves`/`moveHalves`، تونل اول تازه برای هر تلاش. Kotlin: `path = "both"`.
  **هنوز نامعلوم:** چرا داخل تونل منتقل‌شده هیچ UDP بزرگ جواب نمی‌گیرد (Gool و MiM بی انتقال سالم‌اند)؛ WireGuard با ۱۰۰۰ بایت رد می‌شود (گزارش 0.23.2)، ۱۲۱۶ نه.
  **در 0.23.3 حذف شد:** پرسیدن از دروازه و `unlock`. **قانون:** راه قبلی فقط بعد از اثبات (`burst`) بسته شود، نه با ساکت بودن. **روی گوشی هنوز نه.**
- 2026-12-29 — نسخه‌ی 0.23.1 (برنچ `claude/ecstatic-albattani-s611fk`، روی 0.23.0): گزارش گوشی 0.23.0 (ترکیه، وای‌فای).
  **روی گوشی تأیید شد:** بی کشور AWG، WG، M-H3، M-H2 (هر چهار با و بی Z) و MiM؛ با سوئد M-H2، M-H2·Z، M-H3·Z. **نگرفت:** AWG (با و بی Z)، WG·Z، Gool و M-H3 با سوئد (۷ از ۱۰ تونل منتقل‌شده بعد از یک جواب کوچک ساکت)، و Gool با NAT64 US.
  **علت محتمل (در 0.23.2 رد شد):** یک دستگاه WARP در دو تونل هم‌زمان، یا تونلی که بی خداحافظی مانده؛ سندی از کلادفلر پیدا نشد. **علت 0.22.1 (اندازه‌ی بسته) رد شد:** پینگ ۱۲۸۰ بایتی از سه تونل منتقل‌شده کامل برگشت؛ خرابی WG آن نسخه به احتمال زیاد ضریب ۱۶ بود.
  Go: `firstAcc`/`personalFirst` (`masque3.json`)، `under` با `masque2.json`، `waysOf` بی `team`، `movedFrom` (`leave`/`close`/`settled`/`watch`)، `moveHold`/`moveSilent`، `nat64Now`/`Session.mute`، تونل‌ها با `context.WithoutCancel` تا `Close` زنده‌اند. Kotlin: `Kanki.MASQUE3`، `exitOuter`/`exitAccounts`، `prepareAll`.
  **قانون:** هیچ دو تونل یک اتصال با یک دستگاه؛ هر تونل خداحافظی می‌کند، داخلی قبل از بیرونی (`TestEveryTunnelSaysGoodbye`). مدل سرور تست: `shareTheWayBack` در `e2e_test.go`.
  کلید امضا: صاحب پروژه گفت بعداً تصمیم می‌گیرد؛ تا خودش نگفته دست نزن. **روی گوشی هنوز نه.**
- 2026-12-29 — نسخه‌ی 0.23.0 (برنچ `claude/ecstatic-albattani-s611fk`، روی 0.22.1): بازسازی کامل ظاهر طبق متن صاحب پروژه («Obsidian Tactical Glass»، فقط UI). `core/` و کد `cafe.kankipro.warp.core` دست نخورد.
  تازه: `Kit.kt`، `Sheet.kt` (`SheetHost`/`SheetLayer`/`KSheet`)، `LogScreen.kt`، `Aura`، `Status` با ارتفاع ثابت، `Stepper`، `ExitSheet`، `PoolSheet`، `SettingsPage`/`searchPage`، `antiDefaults`، `exitSummary`.
  **جایگزین قانون‌های قدیمی:** `PORTAL` ۱۸۸، `SHEET_HEIGHT` ۰.۶۸، `glass()`/`GlassCard`/`Ambient`/`SettingsFolds` دیگر نیست. ارقام UI همچنان انگلیسی.
  تست: `SteadyTest` (جای هر چیز در شش حالت و پنج اندازه یکی است؛ جز با فونت بزرگ، هیچ متنی بریده نیست)، `UiRulesTest`. **دانستنی:** `TextLayoutResult.hasVisualOverflow` در Robolectric همیشه درست نیست؛ `whole()` را ببین.
  **روی گوشی هنوز نه.**
- 2026-12-29 — نسخه‌ی 0.22.1 (برنچ `claude/ecstatic-albattani-s611fk`، روی 0.22.0): گزارش گوشی 0.22.0 (ترکیه، وای‌فای).
  **روی گوشی تأیید شد:** M-H3 + سوئد (۱۰۹ms)، M-H2 + سوئد داخل M-H3 (۱۴۰ms)، M-H2 Z-Core + سوئد و هلند (hysteria2)، و همه‌ی پروتکل‌ها بی کشور (MiM و Gool+NAT64 هم).
  **نگرفت:** AWG/WG + کشور (دست می‌داد، ترافیک نه)، MiM + کشور (QUIC داخلی بی‌جواب)، کانفیگ WireGuard ترکیه (TCP 4443/8095 رد، 443/8443 گواهی خودش).
  **علت محتمل (روی گوشی اثبات نشده، خط `packets of up to` می‌گوید):** دروازه بعد از جابه‌جایی فقط بسته‌ی ۱۲۰۰ بایتی QUIC می‌فرستد. رفع: `room.go` (`insideWG`، `measure`، `tooBig`)، `outerRoom` همیشه بعد از انتقال، داخلی M-H3/MiM روی H2، `bareBoot`/`openBare`/`gatewayOverUDP`.
  **قانون:** هر تونلی که داخل تونل انتقال‌یافته می‌رود باید اندازه‌اش را از `s.outerRoom` بگیرد؛ اندازه‌ی WireGuard همیشه ضریب ۱۶.
- 2026-12-29 — نسخه‌ی 0.22.0 (برنچ `claude/ecstatic-albattani-s611fk`، روی 0.21.1): خواسته‌ی صاحب پروژه: انتخاب کشور با کانفیگ روی **همه‌ی** پروتکل‌ها، قابلیت‌های جامانده‌ی Aether (فقط ایده)، امنیت قوی‌تر، «کارایی مارو دست نزن».
  **گزارش گوشی 0.21.1:** M-H3 شخصی + کشور گرفت (انتقال ~۶۷۶ms) با این‌که مرکز کانفیگ و خط فرق داشت (پس «فقط با یک colo» غلط بود)؛ Z-Core M-H3 + کشور هیچ‌وقت نه (تونل اول دقیقاً بعد ۸ ثانیه می‌افتاد).
  **علت محتمل Z (اثبات نشده، گزارش بعدی می‌گوید):** یک دستگاه تیم در دو تونل. Go: `ways.go` (`waysOf`/`runWays`/`under`)، `route.go` (آی‌پی ساختگی `198.18.0.0/15`، `RouteDNS`)، `quiet`، `Status.way/outer/socks/bad_account/side/blocked`، `HelperCfg.outer`، `Config.routes/socks_pass`.
  Kotlin: `Options.exitUnder`/`routeSets`/`routeDirect`/`routeBlock`، `Kanki.exitAccounts`/`renew`/`socksPass`، `Routes.kt`، `ui/RoutesCard.kt`؛ `EXIT_TRANSPORTS`، `withExit`، `withTransport` و `Options.port` حذف شد.
  **دانستنی:** `GOTOOLCHAIN=go1.26.12` (همان `go.mod`؛ 1.27.x کرش `x/net/http2`). `Kanki.forLog` باید رمز SOCKS و سایت‌های کاربر را پنهان کند. **ریپو الان عمومی (public) است و کلید امضا داخلش**؛ به صاحب پروژه گفته شد، تصمیم با خودش.
  عمداً نه: `--gateway`، `--mark`، سرویس SOCKS برای بیرون، Tor/Psiphon، R8، رمز کردن فایل اکانت‌ها (در حافظه‌ی خصوصی برنامه‌اند). **روی گوشی هنوز نه.**
- 2026-12-29 — نسخه‌ی 0.21.1 (برنچ `claude/ecstatic-albattani-s611fk`): گزارش گوشی 0.21.0 (ترکیه، وای‌فای).
  **روی گوشی تأیید شد:** M-H2، M-H3، AWG، WG، MiM، Z-Core، Gool با NAT64 US (خروج ORD)، و انتقال «کشور دلخواه» با vless+reality سوئد در ۶۸۸ms (با این‌که کانفیگ ARN و خط IST بود).
  **سه خرابی و رفع:** ۱) `connect-ip-go` در خواندن جواب CONNECT به ctx توجه نمی‌کند ← جلسه‌ی گیرکرده و پورت 1819 اشغال ← `context.AfterFunc(rctx, CloseWithError)`، `masqueTunnel.cut`/`closeGrace`، `Session.free`.
  ۲) انتقال با یک DNS کوچک قبول می‌شد ← `movedReady` (HTTPS با بسته‌ی کامل، بعد `room` ۱۱۵۰، بعد `errNoMove`)؛ علت دقیق روی گوشی (بسته‌ی بزرگ یا مرگ مسیر) **هنوز معلوم نیست**، گزارش بعدی می‌گوید.
  ۳) خواب گوشی: ساعت Go در خواب می‌ایستد ← `alive.go` (`sleptSoFar` = BOOTTIME − MONOTONIC، `pulse`، `ping` هر تونل)، `Session.ask` از هاپ داخلی به بیرونی.
  **قانون:** هر انتظار تازه در هسته باید با ctx تمام شود (`stuck_test.go`)؛ `ip.WritePacket` بسته را عوض می‌کند (TTL)، پس هر بار کپی بده.
- 2026-12-28 — نسخه‌ی 0.21.0 (برنچ `claude/ecstatic-albattani-s611fk`، روی 0.20.1): خواسته‌ی صاحب پروژه: قابلیت‌های Aether 2.5.0، و `--handshake-via` **بی Psiphon** با کانفیگ خود کاربر برای هر کشور.
  Go: `helper*.go` (`ParseHelper`؛ پروتکل‌ها از روی توضیح عمومی نوشته شد، نه از Xray/sing-box)، `handoff.go` (`helperPlan`: H2 داخل کانفیگ ← دست‌دادن QUIC ← `move` به سوکت مستقیم)، `helper_check.go` (`kanki_helper`، در `bridge.c` اختیاری)،
  `opener.go` (STUN)، `flow.go` (چرخش SNI، حافظه در `memory.json` `flows`)، `nat64.go` (Gool)، `ScanReq.enough`، `innerWait`. `Status`: `stage`، `path` (`direct`/`helper`)، `helper_colo`، `nat64`.
  Kotlin: `ExitConfig.kt` (`ExitStore` رمزشده، `ExitConfigs`، `ExitMode`، `Nat64`، `ExitLine`)، `ui/ExitCountry.kt`، `Options.exitOn`/`withExit`/`withTransport`، `Kanki.exitPeers` (بی پروب)، `Kanki.forLog` (متن کانفیگ هرگز در گزارش نیاید)، `Err.hint`.
  **دانستنی:** (انتقال با colo متفاوت هم گرفت، 0.21.1)؛ کانفیگ پشت کلادفلر (Worker) به WARP راه ندارد. Go 1.27.5 در `x/net/http2` کرش می‌کند ← `GOTOOLCHAIN=go1.26.3` (همان `go.mod`).
  تست انواع کانفیگ: `KANKI_XRAY=<xray> go test -run Xray`. عمداً نه: `199.x` در استخرها، روتینگ Tor/Psiphon (نداریم). **روی گوشی و با WARP واقعی هنوز نه.**
- 2026-12-06 — نسخه‌ی 0.20.1 (همان برنچ `ccr-e5ed97ee-a03gy4`): `hopTrace` (`hopBudget` ۶s، `hopTry` ۴s)، `Status.Warp`، `ScanReq.give_up`؛ MASQUE هیچ پورتی را با کشف پورت حذف نمی‌کند
  (`EndpointPools.scanParts`، `H3_HEAD_TAILS` ۱۶، `H3_GIVE_UP` ۶۰)، `Scanner.masqueStage2Rate` (≤ ۱۲)، `Kanki.persian` ← `Gool`/`MiM`/`M-H3`/`M-H2`، `Category.tag` فقط برای لاگ (**کلیدهای ذخیره عوض نشود**)،
  `✓ connected: …`. UI: `StatsBar` به‌جای `InfoGrid`، `PORTAL` ۱۸۸ ثابت، «تست پینگ» فقط در شیت، `SHEET_HEIGHT` ۰.۶۸ با ×، Bidi (منوی ⋮، فرمت ZIP، DNS دلخواه، خط‌های گزارش با FSI). **به `AwgMemory` دست نزن** (Lite در اکانت شخصی عمدی است). روی گوشی هنوز نه.
- 2026-12-06 — نسخه‌ی 0.20.0 (همان برنچ `ccr-e5ed97ee-a03gy4`، روی بازسازی ریشه‌ای): «تست پینگ» (`LivePing`: `plan`/`needsReserve`/`pace`، `EndpointStore.refreshPings`، `LivePing.tunnel`؛ `IpTest.start` اول `LivePing.cancel`)
  و ظاهر Kanki Glass (`K.edge`، `glass()`، `GlassCard`، `Ambient`، `Capsule`، `PingButton`، `GlassChip`، `SettingsFolds.active` تک‌باز، چهار کارت تنظیمات). **قانون:** ارقام UI انگلیسی (`fa` فقط `toString`)؛ متن فارسی+لاتین با `ltr`/`rtl` یا `TextDirection.Content`؛
  برچسب‌ها فنی (`Kanki.persian` ← `AWG · Full`/`AWG · Lite`/`WG`). تست: ۱۹۰ سبز + Go `-race`. روی گوشی هنوز نه.
- 2026-12-06 — بازسازی ریشه‌ای روی 0.19.0 (برنچ `ccr-e5ed97ee-a03gy4`، **بی bump نسخه، به main نرفته، ریلیز نشده**، به خواست صاحب پروژه):
  اسکن کامل در Go (`Kanki.batch` یک تماس برای هر دسته، `kanki_scan_progress`، `Scanner.rounds`)، کشف پورت (`EndpointPools.discoveryTargets`) و بودجه‌ی `FULL_WG_BUDGET`/`QUICK_WG_BUDGET`،
  `Category.Z_H2`، `Kanki.instantTargets`، `SecretBox` (Keystore؛ در تست `SecretBox.key`)، `JoinDialog`، `WarpService.startOf` (Always-on)، `CrashLog.flush` (نوشتن در نخ جدا).
  **قانون:** `WgHello`/`Crypto`/`H2Scan` دیگر نیست؛ پروب‌ها فقط در هسته. تست: ۱۷۹ سبز + Go `-race`. **بعدی:** بازطراحی UI/UX (پرامپت بعدی صاحب پروژه).
- 2026-12-06 — نسخه‌ی 0.19.0 (روی 0.18.5 برنچ `ccr-7c39899c-zhm1cl`، برنچ کاری `ccr-74642214-afwfky`؛ صاحب پروژه برنچ `ccr-0f2692c1-dh3wr8` را گفته بود که 0.18.4 است):
  دوگانگی عادی/گیمر کامل حذف (`ConnState.z`، `ErrScope(transport, z)`، یک `ACTION_START` با `EXTRA_RESTART`، `Options.z`/`zRoute`، `Z_TRANSPORTS`، مهاجرت `gamer`/`gameZ` در `Options.fromJson`).
  UI: `ui/Home.kt` (`TopBar`، `ProtoBar`، چیپ کشورها با `IpTest.topCountries`)، `ServerSheet` تازه با `AddCustom` (`CustomServer`، `EndpointStore.custom_`)، `IpTestScreen` با هفت دکمه و `RangeBody` (`EndpointStore.ranges_`، فقط رنج‌های روشن به `coreScan`)، `K.z`/`K.zLight`.
  اسکنر: مرحله‌ی ۲ MASQUE = `Kanki.handshake` (Go: `ScanReq.only/tries/wait_ms/quiet`، `masqueOnce`)، `Scanner.Adapt` با `drown` ۰.۹ ← `CRUISE_RATE_PER_S` ۱۴ و `heavy` ۰.۶، `EndpointStore.split` پرافت‌ها را ته مخزن نگه می‌دارد.
  DNS: `Options.dnsBypass` (پیش‌فرض خاموش = تونل کامل)، `DnsRouting.plan(p, bypass)`. تست: `ReleaseNineteenTest`، ۱۷۶ سبز + Go. روی گوشی هنوز نه.
- 2026-12-04 — نسخه‌ی 0.18.5 (روی 0.18.4 برنچ `ccr-0f2692c1-dh3wr8`، برنچ کاری `ccr-7c39899c-zhm1cl`): `EndpointPools` استخر WG شخصی = ۱۲ رنج /24 (`PERSONAL_WG_RANGES`) × ۵۴ پورت
  (`WG_PORTS`، اول `WG_PRIORITY` هفت‌تایی)؛ `ZT_WG` همان ۵۴ با `quickPorts` چهارتایی (`Pool.quickPorts`)؛ `scanTargets`: چند /24 ← `wideWg` (کامل هر آی‌پی ×۲ پورت ≈ ۶۱۰۰، سریع ≈ ۳۷۰)،
  تک /24 WG کامل = ۲۵۴×۵۴. Go `ScanPrefixesWG`/`ScanPortsWG` همان و H2 دیگر به 443 محدود نیست. `Scanner.Adapt` + `Pacer(adapt=)` (AIMD بین ۸ و ۴۰ در ثانیه، `report` در `stage1`/`roundRobin`).
  `MasqueShare` (JSON v2rayNG با نویسنده‌ی خودمان `Json` چون `org.json` اسلش را escape می‌کند؛ `friendText`/`parseFriend` با برچسب `#kanki-h2-normal`)، `MasqueConfigSheet` و دکمه‌ی «کپی کانفیگ» در `ServerRow` (فقط تست آی‌پی، نه `ServerSheet` گیمر)،
  `ImportSheet` دسته را از برچسب دوست می‌گیرد. `LogFile` + دکمه‌ی «ارسال فایل گزارش (.txt)» در `LogScreen`. تست: `ReleaseEighteenFiveTest`، ۱۷۱ تست اپ سبز + Go. روی گوشی هنوز نه.
- 2026-12-04 — نسخه‌ی 0.18.4 (روی 0.18.3 برنچ `ccr-deae6d08-s38v1x`، روی برنچ `ccr-0f2692c1-dh3wr8` ساخته شد): شکن حرفه‌ای (`185.51.200.1`، `178.22.122.101`)؛
  `SplitTunnel.kt` (و `Cidr`، `excludeRoute`، `Options.dnsDirect`) حذف ← `DnsRouting` (تونل کامل، با DNS تحریمی IPv6/DoH خاموش، خط `dns mode: …`)؛
  `EndpointPools` چهار استخر (`PERSONAL_WG`، `PERSONAL_MASQUE`، `ZT_WG`، `ZT_MASQUE`؛ `199.x` و `masque199Verified` و پورت‌های انیکست حذف؛ H2 هم هفت پورت، `H2Scan.handshake` پورت می‌گیرد)؛
  `WgScan.PREFIXES`/`H2Scan.PREFIXES`/`IpTest.randomTargets` حذف، `coreScan` استخر را به هسته می‌دهد، `core/scan.go` پیش‌فرض همان استخرها و هدف بیرون از استخر رد.
  `ConfExport.render` (Amnezia با S1/S2 بی I؛ WG خالص)، اسم `<CC>-[Z-]<WG|Amnezia>-<N>.conf`، شیت با فرمت و DNS. تست: ۱۶۱ سبز + Go.
- 2026-12-03 — نسخه‌ی 0.18.3 (برنچ `ccr-deae6d08-s38v1x`، fast-forward از 0.18.2 `ccr-754bcae0-kz0kvo`). `core/` و `bridge.c` دست نخورد. Split-Tunnel DNS رفع تحریم:
  `core/SplitTunnel.kt` (`Cidr`، `SplitTunnelRoutes.plan`/`complement`/`logLine`، `PrivateDns`)، `Options.dnsDirect` (پیش‌فرض روشن)، `Kanki.split` (`dnsFor` از آن؛ با split: `"ip": "v4"` و بی `doh`)،
  `WarpService.openKankiTun` (API 33+ `excludeRoute`، پایین‌تر بلوک‌های مکمل؛ بی IPv6؛ خط `dns split-tunnel: …`)، `DnsCard` (سوییچ و هشدار Private DNS). **دانستنی:** وقتی VPN هیچ آدرس/روت IPv6 ندارد اندروید
  IPv6 را می‌بندد (نشت نمی‌کند). `private_dns_mode` خالی از اندروید ۹ یعنی «خودکار». تست: ۱۶۳ سبز + Go. **روی گوشی هنوز نه** (باید در ایران با PUBG امتحان شود).
- 2026-12-03 — نسخه‌ی 0.18.2 (برنچ `ccr-754bcae0-kz0kvo`، fast-forward از 0.18.1 `ccr-0bbecefb-ficg6l`). `core/` و `bridge.c` دست نخورد. اسکنر: مرحله‌ی ۰/`narrow`/`budget` حذف ← `EndpointPools.scanTargets` (کامل = کل استخر روی همه‌ی پورت‌ها، انیکست هر آدرس یک بار با پورت‌های به نوبت)؛
  `Scanner.Pacer` (۲۸/s)، `stage1` با ۲۴ کارگر و `PROBE_TIMEOUT_MS` ۲۵۰۰، `Scanner.roundRobin` (۳ دور، ≥۲s برای هر IP:Port) به‌جای `stage2`؛ `MAX_LOSS` ۳۴؛ `RANK`: تایید هسته اول؛ `EndpointStore.split` برتر را از مخزن تا ۵۰ پر می‌کند (`samples` 1)؛
  `IpTest.stop` (ذخیره‌ی نیمه‌کاره)، `ScanEta` (درصد و زمان مانده)، `ListShare` (فایل `.txt`)، `IpTest.stripComments`/`foreign`، `addUnmeasured(front)`. UI: `ScanProgress`، `ImportSheet` (OpenDocument)، `TxtExportSheet`.
  تست: ۱۴۷ سبز. **دانستنی:** وقتی بیشتر استخر ساکت است، سرعت با ۲۴ هم‌زمان × ۲.۵s حدود ۱۰ پروب در ثانیه است (زمان مانده همین را نشان می‌دهد). Robolectric `-i7` می‌خواهد (14 و 15) با `mvn dependency:get`. **روی گوشی هنوز نه.**
- 2026-12-03 — نسخه‌ی 0.18.1 (همان برنچ `ccr-0bbecefb-ficg6l`): **کرش «فعال‌سازی مسیر Z» روی گوشی.** علت: Access توکن را رد کرد ← `RegisterTeam` بی خطای MASQUE برگشت ←
  `deviceReply` روی `*Account` nil ← panic Go در cgo = مرگ پروسه. رفع: `safely`/`quietly` دور هر export، `kanki_crash_file`، `jniText`، `jni_safe` در `bridge.c`، `ZeroTrust.Registrar` (درز تست)
  + `guard`/`try`/`CoroutineExceptionHandler`، `CrashLog` (`files/log/kanki.log`، `crash.txt`، `go-crash.txt`). **قانون:** هر export تازه در `core/lib` حتماً پشت `safely`؛ هر نماد تازه‌ی
  اختیاری در `bridge.c` با `dlsym` بی `KSYM`. جواب‌های واقعی هسته برای تست اپ: `KANKI_FIXTURES=… go test -run TestWriteAppFixtures ./lib` ← `app/src/test/resources/zcore/`. تست: Go + ۱۲۸ سبز.
- 2026-12-03 — نسخه‌ی 0.18.0 (برنچ `ccr-0bbecefb-ficg6l` از 0.17.1): Zero Trust با Service Token در هسته (`core/team.go`: `TeamTokenFromService`، `RegisterTeam`؛ `kanki_register` kind `team`)، هر دو دستگاه تیم
  (`team-<t>.json` و `team-<t>-masque.json`)، کد `KZ1-`، `ZDialog`، `Config.masque_account` (گیمر Z H3 قبلاً `masque.json` شخصی می‌رفت)، `core/errcode.go` + `Err`/`ErrScope` (خطای کوتاه فقط روی همان حالت/پروتکل/مسیر)،
  `IpTest.autoFill` (لیست خالی گیمر = اسکن سریع استخر خودش، نه `Kanki.peers`)، `IpTest.counts`، `Kanki.dohFor` (DoH فقط با DNS کلادفلر)، `ConfExport` (ZIP)، `ImportSheet`، `SettingsFolds`.
  **دانستنی:** Access با توکن نامعتبر 302 به `/cdn-cgi/access/login/…?meta=<JWT>` می‌دهد و در meta `service_token_status:false`؛ تیم ناشناخته 404. Psiphon از 0.17.0 نیست. تست: Go + ۱۱۴ سبز. روی گوشی هنوز نه.
- 2026-12-03 — نسخه‌ی 0.17.1 (برنچ `ccr-b7213118-fl4isz` از main 0.17.0): به خواست صاحب پروژه موتور قدیمی گیمر حذف شد: `GameEngine.kt`، وابستگی `com.zaneschepke:amneziawg-android`
  (و با آن `hevtunnel`)، `Engine.gameOnCore`، `Native.kankiLoaded`؛ `MainActivity` همیشه `WarpService.startGame`/`stop`، `bringUpGame` اول چک می‌کند هسته بار شده. کد مرده: `Probe.direct`/`dnsPing`،
  `WgScan.raw`، `Scanner.tcpConnect`، `Colos.germanyFirst`/`turkey`، `EndpointStore.backupReserve`/`listBytes`، `Engine.coreVersion`، `Kanki.cancelScan`، `Ic.star`. تست: ۸۹ سبز (`onlyOurCoreIsLeft` نبودن کلاس‌های قدیمی را چک می‌کند).
- 2026-12-03 — همان 0.17.0، پیش از بیلد: به خواست صاحب پروژه **Aether (و hev خودش) و Psiphon کامل حذف شد**: `bridge.c` فقط `load_kanki` و لوله‌ی stderr (`start_log` حالا در `kankiLoad`)،
  `Native` بی `ensure`/`core*`/`job*`/`hev*`، `Engine` بی `startCore`/`poll`/`hev`/`clearCoreEnv`/`registerSet`، `WarpService.bringUp` فقط `tryKanki` (هسته بار نشد = خطای روشن)،
  `Transport.PSIPHON`، `Options.toArgs`/`Scan`/`psiphonRegion` حذف (تنظیمات قدیمی با PSIPHON ← Amnezia)، Zero Trust فقط با `Kanki.register`، CI بی Rust/hev/Psiphon.
  مجوز (`LICENSE`، AGPL) دست نخورد؛ عوض کردنش تصمیم صاحب پروژه است. تست: ۸۹ سبز.
- 2026-12-03 — نسخه‌ی 0.17.0 «فاز ۳» (روی 0.16.0، همان برنچ `ccr-0a752a6c-9fqwzo`، فقط CI، به main نرفته). `core/` و `bridge.c` دست نخورد.
  چه شد: `Category` هفت‌تایی (`NORMAL_WG/H3/H2`، `GAME_NORMAL_WG/H3`، `GAME_Z_WG/H3`؛ کلیدهای 0.16.0 با `migrateLegacy` منتقل)؛ `EndpointStore` دو لایه (`TOP` ۵۰ + `reserve_` تا ۳۰۰۰، `backup_`/`backup_reserve_`، `sel_`، `promote`/`demote`/`drop`)؛
  `Failover` (راه رفتن روی انتخابی ← برتر ← مخزن، دسته‌های ۱۶تایی با `probeLive`) در `Kanki.peers` و `WarpService.bringUpGame`؛ **علت قاطی شدن دروازه:** `memory.json` هسته یک «آخرین دروازه» برای هر `transport` دارد،
  مشترک گیمر و عادی ← `gameConfig` حالا `"remember": false`. **علت افت دروغین:** سرور WireGuard دست‌دادن‌های نزدیک یک کلید و TAI64N تکراری را دور می‌ریزد ← `Scanner.wgHandshake` (سوکت تازه، `WgHello.nextSender`،
  `stamp`، فاصله‌ی سراسری) و `PACING_MS` ۳۰۰. `AwgMemory` (سطح Amnezia برای هر شبکه، گیمر/عادی جدا)، `Options.tunMtu` ≥۱۲۸۰، `NetWatch`/`NetSwitch` در `startKankiWatch`، `ZeroTrust.masqueFile` (Z H3 بی گواهی تیم = خطا).
  UI: `ServerSheet`، `SettingsScreen` (۵ کارت تاشو)، `IpTestScreen` با مخزن، نوار مهندسی در `LogScreen`. تست: ۹۲ سبز (`PhaseThreeTest`، `NarrowShotsTest` ۳۲۰dp). **دانستنی محیط:** Robolectric دو فایل می‌خواهد
  (`android-all-instrumented` 14 و 15) با `mvn dependency:get`. **روی گوشی هنوز نه:** اتصال از مخزن، `NetWatch`، افت واقعی بعد از رفع.
- 2026-12-03 — نسخه‌ی 0.16.0 «فاز ۲» (روی 0.15.2، برنچ `ccr-0a752a6c-9fqwzo`، فقط CI، به main نرفته؛ صاحب پروژه: «ادغام نکن، جلسه‌ی بعد ادامه»). `core/` و `bridge.c` دست نخورد.
  چه شد: `IpTest` حالا موتور واحد اسکن (`ScanJob`: route/proto/disguise/gamer/fast؛ مرحله‌ی ۰ `EndpointPools.discoveryTargets`/`narrow`، `budget` کامل = /24 کامل،
  `Scanner.shortlist` ۶۰، `KEEP` ۴۰، `toVerify`+`Kanki.probe` ۵/۸، `withCities`)؛ `GameEngine.startScan`/`locate`/`ScanState` و بایگانی قدیمی `IpTest.Found` حذف؛
  `Hit.verified`/`tag` (۷ ستون در `EndpointStore`، خط‌های قدیمی هم خوانده می‌شود)؛ `Category.GAME_H3`؛ `Options.gameZ`؛ `WarpService.bringUpGame` لیست `GAME_Z` را برای اکانت تیم و
  `GAME_H3` را برای H3 می‌خواند. UI: `IpTestScreen` از نو، `Home`/`GamerPanel`/`ProtocolGrid` از نو، `Theme` رنگ‌های تازه. خط گزارش: `scan <job>: stage 0 open ports …; tested …; stage 1
  answered …; stage 2 healthy …; verified by our core …`. تست: ۷۱ سبز (`PhaseTwoTest`). محیط ابری: Android SDK در `/root/sdk` و Robolectric با `mvn dependency:get` نصب شد.
  **عمداً نه:** اسکن Z برای Masque H3 (اکانت MASQUE تیم وجود ندارد). **مانده:** همان موارد ۱ و ۵ 0.15.2 (`NetWatch`، `199.x`)؛ روی گوشی هنوز نه.
- 2026-12-03 — نسخه‌ی 0.15.2 (برنچ `ccr-f814898a-nx6bj7`، فقط CI، به main نرفته؛ صاحب پروژه گفت ادغام نکن، جلسه‌ی بعد ادامه): کار «فاز ۱» که اول اشتباهی روی 0.10.4
  ساخته شد (0.11.0، صاحب پروژه تستش کرد) حالا روی 0.15.1. چه شد: `EndpointPools` (بازه‌ی هر پروتکل/اکانت، `stratified` با دروازه‌ی اکانت اول)، `Scanner` (رتبه: افت صفر،
  بعد RTT، بعد jitter؛ مرحله‌ی ۱ با ۴۰۰ms و ۴۰ کارگر، مرحله‌ی ۲ پنج نمونه)، `EndpointStore` (۴۰ تا برای هر دسته و wifi/mobile، `backup_`، `restoreBackup`/`clearCategory`/`clearBackup`،
  کلیدهای قدیمی `game:` منتقل)، `DnsStore`/`DnsCard` (enum قدیمی `Dns` حذف، `dnsId`)، `Options.mtuFor`، گیمر `MASQUE_H3` در `WarpService.bringUpGame` (هر اکانت فقط بازه‌ی خودش)،
  `Kanki.peers` فیلتر بازه (`162.159.199.2` حذف شد). تست: ۶۴ تست سبز. **مانده برای جلسه‌ی بعد:** ۱) `NetWatch` (عوض شدن وای‌فای↔همراه) هنوز به حلقه‌های `startKankiWatch`/`startWatch`
  وصل نیست؛ ۲) مرحله‌های داخلی `IpTest` (wireguard/h2/h3) هنوز وقت و تعداد کارگر خودشان را دارند، `Scanner.stage1/stage2` فقط در تست؛ ۳) شهر MASQUE در تست آی‌پی با `Kanki.probe`؛
  ۴) لیست Zero Trust گیمر (`GAME_Z`) هنوز پر نمی‌شود؛ ۵) گیمر H3 و بازه‌ی سخت MASQUE (فقط `198.x`) روی گوشی امتحان نشده (0.6.1 از `199.x` هم وصل شده بود).
- 2026-12-03 — **تأیید روی گوشی (ترکیه، 0.15.1): همه به‌جز Psiphon روی هسته‌ی ما وصل شد، گیمر دیگر کرش نمی‌کند.** Amnezia فقط «junk» (پوشش کامل روی
  `162.159.193.1:2408` جواب نداد) ۹۶ms؛ WireGuard ۹۱ms؛ H2 ۹۵ms؛ H3 ۹۲ms؛ گیمر Zero Trust با **پوشش کامل** روی `162.159.193.10:2408` ۸۳–۱۱۵ms؛ Gool (VIE) و MIM (FCO)
  وصل ولی هاپ داخلی ~۲۰ ثانیه. خروج تقریباً همیشه FRA. Psiphon (هنوز Aether): `lookup s3.amazonaws.com … connection refused` (DNS).
  **برنامه‌ی 0.16.0 (صاحب پروژه هنوز «برو» نگفته؛ جلسه‌ی بعد):** ۱) Amnezia: اول «full» روی ۴–۵ دروازه، بعد junk؛ «plain» فقط بیرون حالت ایران.
  ۲) قانون کشور خروج از colo (IST←TR، FRA←DE)، نه `loc` (`loc` کشور خود کاربر است، پس «TR» همیشه رد می‌شد). ۳) ECH و QUIC v2 پیش‌فرض خاموش (روی هیچ دروازه‌ای جواب نداد، هر بار ~۴s).
  ۴) بازه‌ی هر اکانت جدا (از حافظه، با راهنمای Zero Trust کلادفلر چک شود): شخصی WG `162.159.192.x`، MASQUE `162.159.198.x`؛ تیم WG `162.159.193.x`، MASQUE `162.159.197.x`
  (گزارش هم‌خوان است: `197.x` به اکانت شخصی «unknown certificate» داد). ۵) علت ۲۰ ثانیه‌ی هاپ داخلی Gool/MIM.
  **Psiphon مستقل (بعداً، صاحب پروژه برنامه می‌چیند):** `libpsiphon.so` جدا بماند (GPLv3)، هسته‌ی ما اجرایش کند با فایل تنظیمات خودمان (PropagationChannelId، SponsorId،
  RemoteServerListURLs؛ ببین الان از کجا می‌آید: فورک `shirokhorshid` یا Aether) و DNS مشخص؛ TUN ← SOCKS آن.
- 2026-12-03 — نسخه‌ی 0.15.1: گزارش گوشی 0.15.0 (ترکیه): هسته‌ی ما بار شد، ولی حالت عادی هیچ پروتکلی وصل نشد و گیمر با زدن اتصال برنامه را بست.
  علت‌ها: ۱) **کرش گیمر:** `MainActivity.startGame` اول `GameEngine.disconnect` را صدا می‌زد ← `GoBackend` ← `libam-go.so` بار می‌شد؛ دو Go runtime (آن و `libkanki.so`)
  در یک پروسه = بسته شدن برنامه. رفع: `GameEngine.backend` با `Native.kankiLoaded` هرگز بار نمی‌شود، جایگزین موتور قدیمی در `bringUpGame` برداشته شد (حالا خطا).
  **قانون:** وقتی هسته‌ی ما بار شده، هیچ کتابخانه‌ی Go دیگری بار نکن. ۲) **H2:** `http://1.1.1.1/cdn-cgi/trace` حالا 301 می‌دهد ← «check page answered 301» با این‌که تونل کار می‌کرد.
  رفع: `verify.go` اول HTTPS (گواهی واقعی، `verifyRoots`) و 3xx هم یعنی جواب. ۳) **H3:** اسکن (v1 بی ECH) دروازه پیدا کرد ولی اتصال با QUIC v2 + ECH روی همه `context deadline exceeded`.
  رفع: ECH/v2 نصف وقت (`halfLeft`)، بعد v1 ساده. ۴) H2 با ECH و «gateway key does not match» حالا یک بار بی ECH. **نامعلوم:** «tls: unknown certificate» روی `162.159.197.x`
  (دروازه گواهی دستگاه را رد می‌کند؛ شاید بازه‌ی Zero Trust) و WireGuard (کاربر بعد ۵ ثانیه پروتکل را عوض کرد، پس معلوم نشد). تست: Go + `verify_test.go`، ۴۷ Kotlin. روی گوشی هنوز نه.
- 2026-12-03 — نسخه‌ی 0.15.0: خواسته‌ی صاحب پروژه: «همه‌ی موارد `PLAN-CORE.md`». چه شد: uTLS مثل Chrome (`tlsfp.go`)، تکه کردن رکورد TLS، ECH روی H3 و API،
  سطح‌های آشغال با شکل IKEv2 و نردبان «auto» با حافظه (`memory.json`)، اسکن در هسته (`kanki_scan`)، سنجش با trace و سلامت و کشور خروج، Happy Eyeballs، پروکسی بالادستی،
  DoH داخل TUN، آدرس API تازه `api.devices.cloudflare.com`، وارد کردن اکانت‌های Aether (`kanki_import`)، خطای فارسی (`error_fa`)، `kanki_probe` (شهرسنجی بی VPN)،
  گیمر روی هسته‌ی ما (`WarpService.bringUpGame`، نشد ← `GameEngine` قبلی)، `soname` در CI، خط «kanki core loaded / NOT loaded» در گزارش. تست: Go سرتاسری + ۴۷ Kotlin.
  **دانستنی:** برنامه خودش بیرون VPN است (`addDisallowedApplication`)؛ پینگ داخل تونل فقط از راه پورت SOCKS هسته. RTT trace حالا یک رفت‌وبرگشت است. روی گوشی هنوز نه.
- 2026-12-02 — نسخه‌ی 0.14.0: خواسته‌ی صاحب پروژه: هسته‌ی مستقل خودمان «۰ تا ۱۰۰»، تمیز، امن، سریع، بی‌کپی از Aether/RIX، همه‌ی پروتکل‌ها.
  چه شد: `core/` (Go، `libkanki.so`): اکانت (API واقعی کلادفلر این‌جا تست شد)، WireGuard/Amnezia (`amneziawg-go`؛ تگ‌های I فقط b/t/r)،
  MASQUE H3/H2 (`quic-go` **ثابت v0.60.0**، نسخه‌ی بالاتر `connect-ip-go` را می‌شکند)، Gool، MIM، تکه کردن، ECH، آشغال، QUIC v2، حالت مستقیم TUN بی hev.
  Kotlin: `Kanki.kt`، `WarpService.tryKanki` (TUN با آدرس خود اکانت)، `bridge.c` با `load_kanki` جدا (بی آن Aether می‌ماند). CI: `go test` و ساخت با NDK
  (`max-page-size=16384`). **دانستنی‌ها:** کپسول DATAGRAM در HTTP/2 کلادفلر بسته‌ی خالی است (بی context id)؛ دروازه شناسه‌ی اتصال QUIC ۲۰ بایتی می‌خواهد؛
  `kanki_start` همیشه مالک `fd` است (حتی وقتی شکست بخورد). این‌جا MASQUE واقعی نمی‌شود (TLS پروکسی، UDP بسته). تست: Go سرتاسری + ۴۵ تست Kotlin. روی گوشی هنوز نه.
  **دانستنی محیط:** SDK با `dl.google.com` نصب می‌شود (`local.properties` با `sdk.dir`)؛ فایل Robolectric را با `mvn dependency:get` بگیر.
- 2026-11-09 — نسخه‌ی 0.13.0: خواسته‌ی صاحب پروژه: وارد کردن آی‌پی‌های اسکن‌شده‌ی کانال‌های تلگرام (آی‌پی:پورت، «قاطی نکن»)، «حالت ایران» به تنظیمات، تنظیمات ضد فیلتر و مرتب.
  چه شد: `IpTest.parseList` (فقط آی‌پی:پورت؛ آی‌پی خالی فقط برای H2 ← 443) و `start(given=)`؛ `ImportDialog`/`ImportButton`/`ChannelBadge`. `Options`: `Frag`
  (`--fragment-size/delay`؛ ایران بی‌انتخاب = 40/10)، `Noize` (جای `--noize` خود ترنسپورت را می‌گیرد)، `Sni` (`--masque-sni`)، `ech` (`--ech auto`)، `quicV2`
  (`--no-quic-v2`)؛ گیمر: `GameJunk` (Jc/Jmin/Jmax در `WarpWg.config`) و `gameMtu`. همه‌ی پرچم‌ها در `cli.rs` همان `AETHER_REF` چک شد. تنظیمات: `Group`/`Hint`.
  **دانستنی تست:** دیالوگ با `GraphicsMode.NATIVE` در Robolectric هیچ‌وقت idle نمی‌شود؛ `DialogProbeTest` بی‌عکس. تست: ۲۴ + ۱۴ عکس + ۲. روی گوشی هنوز نه.
- 2026-11-09 — نسخه‌ی 0.12.0: صاحب پروژه با عکس 0.11.0: فهرست‌ها «افتضاح»، تا ته باید اسکرول کرد، آی‌پی‌های دو اسکن قاطی، فقط HTTP/2 برای عادی.
  خواسته‌ها (همه انجام شد): دو صفحه‌ی جدا (`Segments`)؛ طلایی = `LazyRow` + فلش برای کل فهرست؛ «همه‌ی کارکن‌ها» (`IpTest.working`، هر پینگی) پشت فلش با
  چیپ کشورها (`CountryBrowser`)؛ عادی با تیک پروتکل‌ها (`Kind` = GAMING/AMNEZIA/WIREGUARD/H2/H3، هر کدام کارت خودش)؛ `H3Scan` (بسته‌ی QUIC با نسخه‌ی
  ناشناخته ← Version Negotiation؛ **روی گوشی امتحان نشده**، این‌جا UDP بسته است)؛ دیالوگ هر آی‌پی (وصل گیمر / آی‌پی ثابت هر پروتکل / کپی)؛ صفحه‌ی اتصال:
  رادار و `PinScan` حذف، مداد `PinDialog` (دستی، «خودکار» = بی‌پین). **علت «ضربدر دوباره اسکن کرد»:** ✕ ۱۸dp کنار دکمه‌ی رادار بود و جای لمس ۴۸dp روی هم می‌افتاد.
  **از سورس هسته:** Gool جدید = WireGuard داخل MASQUE، آی‌پی ثابتش `--peer` (هاپ MASQUE)؛ `--wg-peer` با `--gool` Gool کلاسیک را روشن می‌کند! MIM = `--mim-outer`.
  شهر MASQUE از شهر همان /24 در بایگانی همین شبکه (`knownColos`)؛ شهرسنجی WireGuard فقط برای /24های ناشناخته. Psiphon آی‌پی کلادفلر ندارد. تست: ۲۲ + ۱۳ عکس.
- 2026-11-09 — نسخه‌ی 0.11.0: صفحه‌ی «تست آی‌پی» ساخته شد (خواسته‌ی پایین). `core/IpTest.kt` (`randomTargets`، `golden`، `byCountry`، بایگانی
  `files/iptest/archive.csv` با `merge`)، `ui/IpTestScreen.kt`، `Tab.IPTEST`؛ `WgScan.probe(gapMs)` برای فاصله‌ی تصادفی؛ `GameEngine.locate` حالا `internal` با `onStep`.
  گیمینگ: ۷۰۰ گره در گروه‌های ۵۰، TCP برای ۱۵۰ بی‌جواب، ۸۰ بهترین × ۶ نمونه، شهر برای هر /24. عادی: ۲۴۰ آی‌پی TLS، ۸ هم‌زمان، ۲۴ بهترین × ۴.
  انتخاب گیمینگ ← `GameEngine.pick` + `connect`؛ انتخاب عادی ← آی‌پی ثابت MASQUE·H2. **عمداً نه (صاحب پروژه تأیید کرد):** جایگزین خودکار اتصال عادی از بایگانی؛ اسکن عادی و گیمینگ همین‌طور بمانند.
  تست: ۲۰ تست + ۱۱ عکس (`8-iptest`). روی گوشی هنوز نه.
- 2026-11-09 — خواسته‌ی صاحب پروژه برای صفحه‌ی «تست آی‌پی»:
  - یک تب تازه پایین صفحه (`Tab` در `ui/Screens.kt`) به اسم «تست آی‌پی» با **دو دکمه‌ی جدا**: «اسکن گیمینگ» (بازه‌های WireGuard، `WgScan.PREFIXES`)
    و «اسکن کاربر عادی» (بازه‌های MASQUE، `H2Scan.PREFIXES`)، چون هر پروتکل بازه‌ی خودش را دارد.
  - هر بار **بازه و آی‌پی تصادفی** (نه پشت‌سرهم، نه همیشه همان‌ها)، تعداد کارگر محدود و فاصله‌ی تصادفی (jitter) بین درخواست‌ها تا فیلترینگ گیر ندهد.
  - دو مرحله: ۱) زنده بودن سریع (پورت اصلی پروتکل، و TCP روی 443/80 تا معلوم شود خود آی‌پی زنده است)؛ ۲) پینگ دقیق و افت بسته.
  - **همه‌ی جواب‌دهنده‌ها ذخیره** (بایگانی ماندگار، برای شرایط خیلی سخت)؛ جدا «فهرست طلایی گیمینگ»: افت صفر/کم، بعد پینگ کم.
  - نتیجه‌ی گیمینگ: کشور به کشور با پرچم، **همه** (۱۰۰ تا هم شد همه)، پینگ تا ۱۵۰–۲۰۰ms هم قبول؛ کاربر یکی را انتخاب می‌کند و حالت گیمر با آن وصل می‌شود.
  - کاربر عادی: روال فعلی بماند (خودش دروازه پیدا می‌کند، نشد پروتکل بعدی)؛ آی‌پی‌های پیدا شده در اسکن (و گیمینگ) فقط کمک/جایگزین اتصال عادی‌اند.
  - جواب سؤالش: MASQUE برای بازی خوب نیست (H2 روی TCP: گیر کردن پشت بسته‌ی گم‌شده؛ H3 بهتر ولی سربار QUIC + مسیر hev/SOCKS)؛ برای بازی WireGuard/Amnezia مستقیم.
  - **دانستنی محیط ابری:** تست TCP این‌جا قابل اعتماد نیست؛ پروکسی سرور ابری اتصال TCP را جعلی «باز» نشان می‌دهد (`203.0.113.7:443` که آدرس آزمایشی است «open» شد).
    پس مرحله‌ی TCP فقط روی گوشی سنجیده می‌شود. مرحله‌ی گیمینگ نباید فقط به TCP تکیه کند: سند درست همان دست‌دادن واقعی WireGuard (`WgScan.probe`) است.
  - جلسه‌ی بعدی روی محیط `testWarp` (SDK و Robolectric خودکار نصب می‌شود؛ اگر شروع نشد `dl.google.com` را به آدرس‌های مجاز اضافه کن).
- 2026-11-08 — نسخه‌ی 0.10.4: صاحب پروژه: «از آن همه فقط ۴ تا پیدا کرد». علت: `keep` اسکن ۱۰/۱۶ و `CountryColumn` ۴ (کشورهای دیگر ۲). حالا سریع ۸۰۰/۳۰/۳، کامل ۲۰۰۰/۶۰/۶،
  ستون ۸ و کشور دیگر ۴، خط `scan: N gateways answered; M kept`. شهرسنجی هنوز یک بار برای هر /24 (پس زمان کم می‌ماند). **دانستنی:** چند کشور پیدا شود دست مسیر شبکه است، نه برنامه.
- 2026-11-08 — عکس گوشی بعد از 0.10.3 (ساعت ۱۷:۵۶ ترکیه): «Amnezia · پوشش کامل (امضای I1–I4 + آشغال) · Zero Trust (تیم)»، استانبول ۱۰۷ms، دروازه
  `162.159.193.10:2408`، ترافیک رد می‌شود. در 0.10.3 این برچسب فقط با `ztDisguise` می‌آید، پس **دروازه‌ی تیم پوشش Amnezia را می‌پذیرد**. تأیید با گزارش: `zt check amnezia: … answer 92 bytes, head 02000000, valid true` و `verified 162.159.193.10:2408 … IST`.
- 2026-11-08 — نسخه‌ی 0.10.3: صاحب پروژه: «من Amnezia را می‌خواهم، نه WireGuard ساده». **قانون:** دکمه‌ی موتور گیمر تصمیم می‌گیرد: Amnezia ← تیم فقط با `ztDisguise`،
  وگرنه WARP شخصی با پوشش؛ WireGuard ← تیم ساده. نتیجه‌ی `zt check amnezia` روی گوشی هنوز نیامده.
- 2026-11-08 — نسخه‌ی 0.10.2: صاحب پروژه پرسید چرا Zero Trust «WireGuard» است وقتی Amnezia را زده؛ جواب: در 0.10.0 برای تیم پوشش عمداً خاموش شد و برچسب «Amnezia» غلط بود
  (0.10.1 درستش کرد). پوشش روی دروازه‌ی تیم هیچ‌وقت امتحان نشده بود ← `zt check amnezia` (`WgScan.raw` با `config(gw, true)`)؛ اگر `valid true`، تیم با پوشش (`ztDisguise`).
- 2026-11-08 — **تأیید روی گوشی (ترکیه، 0.10.0): Zero Trust گیمر کار کرد.** دروازه `162.159.193.10:2408`، خروج `104.28.249.207` استانبول، پینگ ۸۵–۱۰۳ms،
  دانلود تا ۱۶۹ KB/s. پس: سرآیند ساده (بی `client_id`)، بی‌پوشش Amnezia، دروازه‌ی خود تیم. (WARP شخصی همان شبکه: FRA ۷۳ms.) نسخه‌ی 0.10.1 فقط برچسب
  «وصل با» را برای Zero Trust درست کرد («WireGuard ساده · Zero Trust …» به‌جای «Amnezia · پوشش کامل»).
- 2026-11-08 — نسخه‌ی 0.10.0: نتیجه‌ی 0.9.2 روی گوشی: `zt check with id: sent 016baad3, no answer`؛ `plain: sent 01000000, answer 92 bytes, head 02000000, valid true`.
  یعنی دروازه‌ی تیم دست‌دادن با `client_id` را نادیده می‌گیرد و جوابش بایت‌های ۱..۳ صفر دارد. رفع: `WarpWg.stamped = false`، برای تیم بی‌پوشش Amnezia، دروازه‌ی تیم اول.
  خواسته‌ی صاحب پروژه: اکانت همه‌ی پروتکل‌ها همان اول (`Engine.prepareAll`: WireGuard، MASQUE، Gool، MIM جدا جدا، فقط وقتی هسته آزاد است: بیکار یا گیمر وصل؛ از
  `MainActivity.onCreate` و بعد از اتصال گیمر). رنج‌هایی که فرستاد: هفت بازه‌ی WARP از قبل در اسکن بود؛ پورت‌های 443 و 8443 اضافه شد. **عمداً نه:** `104.16.0.0/16` و
  `172.64.0.0/13` آی‌پی‌های CDN سایت‌های کلادفلرند، نه دروازه‌ی WARP؛ به دست‌دادن WireGuard یا MASQUE جواب نمی‌دهند (فقط برای کانفیگ‌های V2Ray پشت CDN). تست: ۱۷ + ۱۰.
- 2026-11-08 — نسخه‌ی 0.9.2: گزارش گوشی 0.9.1: `device id in the headers: true` ولی `162.159.193.10` روی 2408/500/1701/4500 و دو دروازه‌ی اسکن «did not pass»؛ WARP شخصی FRA وصل.
  به‌جای حدس سوم: `WgScan.raw` (یک دست‌دادن، اندازه و ۴ بایت اول جواب، درستی رمز) و دو خط `game: zt check with id / plain` در گزارش. **بعدی بسته به نتیجه:** اگر جواب
  بایت‌های ۱..۳ صفر دارد، AmneziaWG نمی‌تواند (H2 جور نمی‌شود) ← Zero Trust از راه هسته‌ی Aether (`--team`، خودش `strip_client_id` دارد)؛ اگر جواب نیامد، مشکل جای دیگری است.
- 2026-11-08 — نسخه‌ی 0.9.1: **Zero Trust روی گوشی ثبت شد** (تیم صاحب پروژه، `identity-team-…toml` با
  `assigned_endpoint = 162.159.193.10` و ipv4 `100.96.0.2`). ولی گیمر: ۴ دروازه‌ی اسکن «did not pass» و یک بار «وصل» با ۰ B/s و آی‌پی خروجی خود اینترنت گوشی (نه
  کلادفلر). علت (از سورس هسته `wireguard.rs` `inject_client_id`/`strip_client_id`): Zero Trust `client_id` را در بایت‌های ۱..۳ هر بسته می‌خواهد. رفع: `WarpWg.team`/`stamped`،
  H1..H4 = `header(n)` (little-endian = `[نوع، c0، c1، c2]`)، بی‌پوشش هم `Jc=1` تا موتور H را بخواند؛ `ownGateways()` اول. **ریسک:** اگر جواب کلادفلر بایت‌ها را صفر
  بفرستد، AmneziaWG با H2/H4 جور نمی‌شود و باز WARP شخصی می‌آید (افت‌پذیر، بی‌خطر). WARP شخصی گیمر: FRA ۷۳ms، خوب. تست: ۱۷ تست. روی گوشی هنوز نه.
- 2026-11-08 — نسخه‌ی 0.9.0: صاحب پروژه: Zero Trust بدون اسم تیم و ایمیل، فقط کدی که خودش از Zero Trust می‌گیرد؛ گیمر همه‌ی کشورها با پرچم (اول ترکیه و آلمان،
  دوستونه؛ MXP میلان بود و پینگ عالی داشت)؛ اسکن سریع‌تر. چه شد: `ZeroTrust.join`/`parse` (تیم از لینک یا `iss` توکن، بعد `--team`+`--access-token`)،
  لینک `com.cloudflare.warp://` در مانیفست ← `MainActivity.zeroTrustLink`؛ تابع‌های کد ایمیل هسته از پل JNI برداشته شد. `Colos.COUNTRY` (حدود ۵۰ کشور)،
  `otherCountries`، `startScan(fast)` (۶۰۰/۱۰/۴)، `locate` یک بار برای هر /24. تست: ۱۶ تست + ۱۰ عکس. روی گوشی هنوز نه. **نامعلوم:** اینکه توکن ثبت‌نام WARP
  کلادفلر حتماً `iss` تیم را دارد (اگر نه، کل لینک را باید گذاشت).
- 2026-11-08 — نسخه‌ی 0.8.0: Zero Trust در تنظیمات گیمر (خواست صاحب پروژه: کد، ثبت، حذف هر وقت، اگر کار نکرد WARP مثل قبل). چه شد: سه تابع تیم هسته
  (`aether_team_code_request`، `_code_submit`، `_session_free`) در `bridge.c` (اختیاری: هسته‌ی بی آن‌ها هم بار می‌شود) و `Native`، `ZeroTrust.kt` (کد ایمیل،
  بعد `Engine.registerSet(... "wg", --team, --access-token)` که `identity-team-<تیم>.toml` می‌سازد؛ توکن فقط در حافظه‌ی هسته)، `GameEngine.connect` اول تیم بعد WARP،
  `ui/ZeroTrustCard.kt`. CI 0.7.0 قرمز شد چون سورس Psiphon داخل پروژه بود و `setup-gradle` wrapper نمونه‌هایش را رد کرد ← حالا در `$RUNNER_TEMP`.
  **دانستنی:** اسکن گیمر هنوز با اکانت شخصی است (دروازه‌ها برای هر دو یکی‌اند). تست: ۱۵ تست + ۱۰ عکس. روی گوشی هنوز نه.
- 2026-11-08 — نسخه‌ی 0.7.0: صاحب پروژه خواست Psiphon برای کاربر عادی در «شرایط خیلی خیلی سخت» (گیمر روی WARP می‌ماند). چه شد: `Transport.PSIPHON`
  (`--psiphon-only`)، `Engine.startCore` با `--psiphon-bin` (`nativeLibraryDir/libpsiphon.so`) و `--psiphon-dir`، `Options.psiphonRegion`، مرحله‌ی چهارم
  `Options.IRAN`، وقت ۱۲۰ ثانیه، ساخت در CI (فورک `CluvexStudio/psiphon-tunnel-core`، برنچ `shirokhorshid`، همان commit اسکریپت Aether؛ Go استاتیک
  `GOOS=linux CGO_ENABLED=0` که روی اندروید اجرا می‌شود). تست: ۱۴ تست. روی گوشی هنوز نه. **بعدی:** Zero Trust در تنظیمات گیمر.
- 2026-11-08 — نسخه‌ی 0.6.1: گوشی (ترکیه): اسکن گیمر فقط فرانکفورت (۷۵ms، افت ۰)، ترکیه «پیدا نشد»؛ ولی MASQUE حالت عادی از `162.159.198/199.x:443` به
  استانبول (۸۶–۹۲ms). **دانستنی:** هر پروتکل بازه‌ی خودش و مسیر خودش را دارد. رفع: بازه‌های MASQUE در `WgScan.PREFIXES`، دور دوم از هر بازه یکی
  (`perRange`)، ۲۰۰۰ گره. وصل = سبز (`K.ok`)؛ گیمر وصل: آیکن دسته، گرادیان فیروزه‌ای به سبز، «حالت بازی فعال». معلوم نیست کلادفلر روی بازه‌های MASQUE
  WireGuard جواب بدهد؛ اسکن روی گوشی می‌گوید.
- 2026-11-08 — نسخه‌ی 0.6.0: خواست صاحب پروژه: اسکن گیمر شهر را تشخیص دهد (آلمان، مخصوصاً فرانکفورت، و ترکیه) و جدا نشان دهد؛ ظاهر کل برنامه از نو
  (توضیح‌ها کم، دکمه‌ها کوچک، دوستونه، آیکن به‌جای ایموجی، «ایران» یک تیک با توضیح بازشونده، رنگ آبی‌سیاه AMOLED، دکمه‌ی اتصال پیشرفته‌تر، اسم مراحل)؛
  DNS AdGuard. **چه شد:** `GameEngine.locate` (بالا آوردن موتور روی هر گره، `Probe.direct` برای colo، `Probe.dnsPing`)، `Colos` (DE/TR، نام فارسی شهرها)،
  `Hit.colo` (ذخیره ۵ ستونه)، `Dns`، `Ic` (آیکن‌های مسیر)، `Portal` و `Screens` از نو. **دانستنی:** WARP حدود ۷ بازه × ۲۵۴ × ۵۴ پورت ≈ ۹۶ هزار ترکیب؛
  اسکن ۱۵۰۰ تا با فاصله‌ی ۱۲ms. «فقط بازی‌ها از VPN» (IncludedApplications) شدنی است؛ صاحب پروژه فعلاً نخواست. تست: ۱۳ تست، عکس صفحه‌ها. روی گوشی هنوز نه.
- 2026-11-08 — **تأیید روی گوشی (ترکیه، 0.5.0):** Amnezia گیمر «✓ وصل با: Amnezia · پوشش کامل (امضای I1–I4 + آشغال)»، دروازه `188.114.97.3:1002`،
  خروج MXP، پینگ ۸۰ms. پس رفع H1–H4 (0.4.2) و شکل I1–I4 (0.4.4) درست بود. در ایران هنوز تست نشده.
- 2026-11-08 — نسخه‌ی 0.5.0: صاحب پروژه: «یه جوری بکن که تو ایران وصل بشه، پینگ بالا پایین نره». تست از ترکیه ممکن نیست. از کد RIX (`OptionsScreen.presets`):
  پیش‌تنظیم «ایران» = MASQUE_H2، THOROUGH، fragment 40/10، autoFallback؛ توضیحش: «HTTP/2 روی 443 پایدارترین در ایران، WireGuard ساده معمولاً بسته».
  `Options.iran` + `Options.IRAN` (H2 ← Amnezia ← Gool) + کلید سبز در `TransportPicker`؛ وقت ۹۰/۵۰ ثانیه. **قول ۱۰۰٪ داده نشد**؛ فقط تست در ایران می‌گوید.
- 2026-11-08 — نسخه‌ی 0.4.4: صاحب پروژه پرسید I5 پینگ را بالا می‌برد؟ (نه: فقط موقع دست‌دادن) و خواست برای ایران اضافه شود. سورس `wgtunnel/amneziawg-go`
  (همان که در `amneziawg-android` 2.3.7 جایگزین شده) خوانده شد: `device/obf.go` فقط `b`(هگز زوج)، `t`، `r`/`rc`/`rd` (یک عدد)، `d`/`ds`/`dz`؛ بازه و `<c>` نه.
  شکل I1–I3 نسخه‌ی 0.4.0 درست بود؛ کرش آن نسخه به احتمال زیاد از H خالی و فعال‌سازی ناموفق پشت‌سرهم روی ۴ دروازه بود. حالا `WarpWg.SIGNATURES` (I1–I4)
  + Jc + H1–H4، و تست `signaturePacketsUseOnlyTagsTheEngineReads`. قانون قبلی «I نگذار» با این تست جایگزین شد. **Amnezia حالت عادی** (هسته‌ی Aether):
  همان ایده (I1–I5 + آشغال، پروفایل aggressive) ولی بدون S و H عوض‌شده چون سرور کلادفلر است؛ نزدیک AmneziaVPN 1.5 نه کامل. روی گوشی هنوز نه.
- 2026-11-08 — نسخه‌ی 0.4.3: صاحب پروژه گیج شد چون لاگ Amnezia را «wireguard» می‌گفت و گیمر با WireGuard ساده می‌نوشت «verified via Amnezia».
  حالا `ConnState.actual` و خط «✓ وصل با: …»: عادی از `Engine.wgProfile` (خط `profile 'X' passed`، `actualOf`)، گیمر از `GameEngine.took`. تست: ۱۱ تست.
- 2026-11-08 — نسخه‌ی 0.4.2: گزارش گوشی: Amnezia گیمر «engine refused the config (full): GO_ACTIVATION_ERROR_CODE» و بعد «took the config plain WireGuard»؛
  پس پوشش Amnezia روشن نبود (Amnezia حالت عادی، هسته‌ی Aether، درست کار کرد: `aggressive passed`). **علت از سورس:** موتور `amneziawg-android`
  2.3.7 کانفیگ را با `wgtunnel/wireproxy-awg` می‌خواند؛ `CreateIPCRequest` با هر کلید Amnezia همیشه `h1..h4` را می‌فرستد (خالی اگر نباشند) و
  `amneziawg-go` (`newMagicHeader`) رشته‌ی خالی را رد می‌کند. **رفع:** `H1..H4 = 1..4` همراه Jc. **قانون:** با Jc/S همیشه H1–H4 هم بنویس.
  (کد Go در محیط ابری اجرا نشد؛ فقط خوانده شد.) روی گوشی هنوز نه.
- 2026-11-08 — نسخه‌ی 0.4.1: ویدیوی صاحب پروژه: اسکن گیمر درست شد (۶ دروازه، ۱۱۰–۱۴۶ms، افت ۰)؛ WireGuard گیمینگ وصل (TR · MXP، پینگ ۱۸۰)؛
  Amnezia گیمینگ «وصل نشد» بی‌علت و بعد بسته شدن کامل برنامه. علت محتمل: I1–I3 در `WarpWg.config` (کرش Go در موتور، با try/catch گرفته نمی‌شود).
  رفع: فقط Jc/Jmin/Jmax؛ `GameEngine.up` سه مرحله (کامل، بی I، ساده) با `reason()` از `BackendException`؛ `Probe.dnsPing`. **قانون:** در موتور
  `amneziawg-android` گوشی I1–I5 نگذار مگر روی گوشی امتحان شده. روی گوشی هنوز نه.
- 2026-11-08 — نسخه‌ی 0.4.0: صاحب پروژه با عکس و ویدیو: اسکن گیمر «۴۷۰ از ۵۰۰، ۱۲ جواب» و بعد «هیچ دروازه‌ای»؛ آی‌پی ثابت گذاشته شد ولی اتصال از
  `162.159.195.1:500` رفت؛ «آزمایش تونل بار ۱، ۲، ۳» کند؛ و بازطراحی ظاهر. **علت اسکن:** دست‌دادن‌های هم‌زمان با یک TAI64N؛ سرور WireGuard
  جز اولی را تکراری دور می‌ریزد. **رفع:** `WgHello.stamp` (زمان یکنواخت با گام نانوثانیه)، `WgScan.probe` (یک سوکت، ۱۲ms فاصله، تطبیق با
  `answerFor`). **آی‌پی ثابت:** هسته با `--wg-peer`/`--peer` هرگز اسکن نمی‌کند (`run_wireguard` خوانده شد)؛ دروازه‌ی روی صفحه از خط مانده‌ی
  هسته‌ی قبلی بود: `startCore` اول لاگ مانده را می‌خواند، دروازه = پین، `--no-quick-reconnect`، مرحله‌ی دروازه فقط با `tunnelReady`.
  گیمر: تا ۴ دروازه پشت‌سرهم (`GameEngine.connect`)، `Hit.gameReady`. Amnezia بدون `--no-profile-retry`. ظاهر: `Portal` (تنفس و بی‌چرخش)،
  `Pipeline`، `ModeSwitch` لغزنده، `InfoGrid`، `ActiveCard`، `Badge`، کارت اکانت (`Engine.accountInfo`)، `highlight` لاگ. تست: ۱۰ تست، ۹ عکس.
  روی گوشی هنوز نه.
- 2026-11-07 — نسخه‌ی 0.3.0: صاحب پروژه از ترکیه: Amnezia پینگ خوب، WireGuard و MASQUE وصل، MASQUE در MASQUE نه (بررسی نشد). خواست: دو حالت
  «کاربر عادی / کاربر گیمر»؛ گیمر = Amnezia و WireGuard مستقیم + اسکن بهترین مسیر (ترکیه و آلمان)؛ عادی = اسکن «آی‌پی سفید» برای هر پروتکل.
  چه شد: `GameEngine` (موتور `amneziawg-android` 2.3.7، همان اپ کانکی؛ پشتیبانی Jc، S1–S4، H1–H4، I1–I5 چک شد)، `WarpWg` (اکانت WireGuard
  هسته ← کانفیگ AWG)، `WgScan` (دست‌دادن واقعی با `WgHello`/`KCrypto` کپی از اپ کانکی)، `H2Scan` (TLS روی 443)، `PinScan`، `Options.pins`
  (`--wg-peer`/`--peer`)، `ModeSwitch`/`GamerPanel`. **دانستنی:** آی‌پی‌های وارپ انیکست‌اند؛ اسکن کشور را انتخاب نمی‌کند، بهترین مسیر شبکه را
  پیدا می‌کند و محل خروج بعد از اتصال نوشته می‌شود. سرآیند WireGuard ساده می‌ماند (H1–H4 = 1–4)؛ `client_id` در `WarpWg.header` فقط برای تست بعدی.
  تست: کامپایل، ۸ تست منطق، عکس ۷ صفحه. روی گوشی هنوز نه. **مانده:** MASQUE·HTTP/3 آی‌پی سفید ندارد (هسته اسکن خودش را دارد).
- 2026-11-07 — نسخه‌ی 0.2.0: صاحب پروژه خواست Amnezia مستقل، اول فهرست؛ WireGuard و MASQUE و بقیه بمانند. (از ترکیه تست می‌کند.)
  هسته پوشش AmneziaWG 1.5 دارد (`aethernoize`: I1–I5، Jc/Jmin/Jmax) که سرور WireGuard معمولی کلادفلر نادیده می‌گیرد؛ S1/S2 و H1–H4
  نه (سرور کلادفلر نمی‌فهمد). `Transport.AMNEZIA` = `--wg --noize aggressive --no-profile-retry`، همان اکانت WireGuard. تست: کامپایل، ۵ تست.
  **دانستنی:** KCP، HQ، KANKI MIX، microtun، OpenVPN و بقیه بدون سرور خودمان با WARP نمی‌شوند (سرور کلادفلر فقط WireGuard و MASQUE
  می‌فهمد). راه‌های دیگر بدون سرور خودمان: Worker روی اکانت کلادفلر خود کاربر (فقط TCP)، و Psiphon یا Tor پشت WARP (هسته دارد).
- 2026-11-07 — نسخه‌ی 0.1.1: صاحب پروژه روی گوشی: WireGuard وصل شد ولی خیلی دیر، قطع هم دیر، «ساختن اکانت تازه» چیزی نمی‌ساخت.
  علت‌ها (از کد): ساخت اکانت داخل وقت کوتاه اتصال بود (API کلادفلر از ایران کند است، هسته وسط کار کشته و با پروتکل بعدی از صفر)؛
  `System.getenv()` در جاوا عکس لحظه‌ی شروع است و `AETHER_*` هسته پاک نمی‌شد؛ تست اینترنت قبل از آماده شدن تونل تا ۱۸ ثانیه گیر؛
  قطع منتظر خاموش شدن هسته. رفع: `Engine.register` (`--register`) جدا و ۴ دقیقه، `remakeAccount`، `CORE_ENV`، `tunnelReady` از لاگ هسته،
  `--quick-reconnect`، اسکن پیش‌فرض turbo، `shutdown` اول ترافیک بعد هسته. تست: کامپایل و تست‌ها؛ روی گوشی هنوز نه.
  **مانده:** اگر باز کند بود، متن صفحه‌ی «گزارش» (دکمه‌ی کپی) زمان هر مرحله را نشان می‌دهد.
- 2026-11-07 — نسخه‌ی 0.1.0: کل برنامه نوشته شد (هسته‌ی Aether و hev در CI، پل C، سرویس VPN با پروتکل جایگزین، تأیید واقعی، ظاهر شرابی و طلایی).
  تست: کامپایل و ۴ تست منطق و عکس ۶ صفحه روی سرور ابری؛ اولین ساخت CI (#1) سبز: هسته ۲ دقیقه، APK ‏۱۲ مگ با هر سه کتابخانه،
  در Releases (`build-main` ← `KankiWarp-0.1.0-arm64.apk`). روی گوشی هنوز تست نشده.
  تلگرام نرفت: Secretهای `TG_BOT_TOKEN` و `TG_CHAT_ID` در این ریپو نیستند (Secretها مال هر ریپو جداست؛ مال kanki-app اینجا نمی‌آید).
  صاحب پروژه فعلاً گفت ولش کن؛ اگر خواست: یا همان دو Secret در testWarp، یا یک کار دستی در kanki-app که APK را از اینجا بفرستد.
