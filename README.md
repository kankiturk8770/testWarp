# Kanki Warp

کلاینت شخصی اندروید برای **Cloudflare WARP**. این برنامه سرور خودش را ندارد: یک اکانت رایگان WARP می‌سازد و از
دروازه‌های کلادفلر بیرون می‌رود. هسته‌ی خود ما (`core/`، Go ← `libkanki.so`) همه‌ی پروتکل‌ها را می‌برد؛ از 0.17.0 هیچ هسته‌ی دیگری
(Aether، Psiphon) در برنامه نیست. ایده‌ی مسیر اتصال از پروژه‌ی [RIX-AETHER](https://github.com/RIX-REZA/RIX-AETHER) گرفته شده؛ کد مال خود ماست.

## مسیر اتصال، از ۰ تا ۱۰۰
```
برنامه‌های گوشی → TUN اندروید (آدرس خود اکانت) → هسته‌ی کانکی (libkanki.so، TCP/IP داخل خودش)
  → تونل WireGuard/Amnezia یا MASQUE (H2/H3، Gool، MIM) → دروازه‌ی کلادفلر → اینترنت
```
1. **زنجیره‌ی پروتکل** (`Options.chain`): انتخاب تو، بعد پروتکلی که دفعه‌ی قبل کار کرد، بعد بقیه (حداکثر ۳ تا).
2. **اکانت** (`Kanki.ensure`): یک بار با API کلادفلر؛ در `files/kanki/` گوشی می‌ماند.
3. **دروازه** (`Kanki.peers`): آی‌پی انتخابی، بعد ۵۰ برتر و مخزن ذخیره‌ی همین شبکه با یک تست زنده (`Failover`)؛ اسکن سریع فقط وقتی هر دو خالی‌اند.
4. **TUN** (`WarpService.openKankiTun`): همه‌ی ترافیک گوشی؛ خود برنامه بیرون می‌ماند. هسته TUN را مستقیم می‌گیرد (بی SOCKS و hev).
5. **تأیید واقعی** (`Probe.traceOnce`): یک درخواست HTTPS از داخل تونل؛ فقط این‌جا «وصل هستی».
6. **وقتی وصلی:** ترافیک هر ثانیه، سلامت تونل در خود هسته؛ پینگ نوار آمار (`StatsBar`) با هر بررسی سلامت هسته تازه می‌شود؛ عوض شدن وای‌فای ↔ همراه دوباره وصل می‌کند.
   دروازه‌ای که تونل را بالا می‌آورد ولی ترافیک ندارد در کمتر از ۶ ثانیه کنار می‌رود (`hopTrace` در `core/session.go`).
7. **تست پینگ** (`core/LivePing.kt`، دکمه‌اش در شیت سرورها): پینگ تازه‌ی یک لیست با دست‌دادن واقعی هسته، دسته‌های ۱۰تایی، بی اسکن.

## فایل‌ها
| کار | فایل |
|---|---|
| مراحل اتصال (سرویس VPN) | `app/src/main/java/cafe/kankipro/warp/service/WarpService.kt` |
| وضعیت، اکانت‌ها، گزارش | `core/Engine.kt` |
| هسته‌ی کانکی (پیکربندی، دروازه‌ها) | `core/Kanki.kt`، `core/Failover.kt`، `core/EndpointStore.kt` |
| تأیید واقعی تونل | `core/Probe.kt` |
| پروتکل‌ها و تنظیمات | `core/Options.kt`، `core/Prefs.kt` |
| پل C (بارگذاری `libkanki.so`، گزارش) | `app/src/main/cpp/bridge.c` |
| صفحه‌ی اتصال (پنج دکمه، نوار آمار، کشورها، شیت سرورها) | `ui/Home.kt`، `ui/Screens.kt` (`StatsBar`)، `ui/ServerSheet.kt` |
| اسکن دروازه‌ها (پروب‌ها فقط در هسته‌ی Go) | `core/Scanner.kt`، `core/EndpointPools.kt`، `core/WgScan.kt` |
| تست پینگ زنده | `core/LivePing.kt` |
| صفحه‌ی «تست آی‌پی» (اسکن، ۵۰ برتر و مخزن، رنج‌ها) | `core/IpTest.kt`، `ui/IpTestScreen.kt` |
| شهر و کشور دیتاسنترها | `core/Colos.kt` |
| ظاهر (Kanki Glass: `GlassCard`، `glass()`، `Ambient`) | `ui/Theme.kt`، `ui/Icons.kt`، `ui/Portal.kt` (دکمه‌ی اتصال)، `ui/Screens.kt` |
| ساخت (هسته‌ی کانکی، APK، تلگرام) | `.github/workflows/build.yml` |

## ساخت
همه چیز در گیت‌هاب ساخته می‌شود (`build.yml`): هسته‌ی Go و APK، چند دقیقه. فایل نصبی در Releases و روی main در تلگرام.
برای تلگرام دو Secret در همین ریپو لازم است: `TG_BOT_TOKEN` و `TG_CHAT_ID`.

فقط برای استفاده‌ی شخصی. مجوز: AGPL-3.0، جزئیات در `NOTICE`.
