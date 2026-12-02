# نقشه‌ی هسته‌ی مستقل کانکی (kanki-core)

هدف: Aether و hev کامل کنار بروند و همه‌ی کارهای فعلی برنامه با هسته‌ی خودمان انجام شود؛ مجوز آزاد، بی‌کپی از Aether یا RIX.

## قانون کار تمیز
- از سورس Aether و RIX **هیچ** خط کدی کپی یا ترجمه نمی‌شود. مرجع فقط استانداردها (RFC 9298/9484 MASQUE، WireGuard، HTTP/2، QUIC) و رفتار عمومی API کلادفلر.
- فقط کتابخانه‌های MIT / Apache / BSD، هر کدام با اسم و مجوز در `NOTICE`.
- هر مرحله کنار Aether ساخته می‌شود؛ Aether فقط وقتی برداشته می‌شود که همان پروتکل با هسته‌ی ما روی گوشی تأیید شد. برنامه هیچ‌وقت خراب نمی‌ماند.

## ساختار (همان که ساخته شد)
همه در Go، یک کتابخانه: `core/` ← `libkanki.so` (`core/lib/main.go`: `kanki_start/status/stop/register/log`، جواب JSON).
- **اکانت** (`account.go`): WARP شخصی، کلید MASQUE (P-256)، Zero Trust با توکن تیم. فایل JSON با مجوز 0600 در `files/kanki`.
- **WireGuard / Amnezia** (`wg.go`): `amneziawg-go` (MIT)؛ پوشش Jc/Jmin/Jmax + I1..I4، H1..H4 همان ۱..۴ (کلادفلر می‌خواند). اگر نشد: فقط آشغال، بعد ساده.
- **MASQUE** (`masque.go`): HTTP/3 با `quic-go` + `connect-ip-go`، HTTP/2 با `x/net/http2`. کلید دروازه با PEM اکانت چک می‌شود.
- **ضد فیلتر:** تکه کردن ClientHello (`frag.go`)، ECH (`ech.go`)، SNI، بسته‌ی آشغال قبل از QUIC، QUIC v2.
- **دو لایه:** Gool = WireGuard روی پشته‌ی MASQUE؛ MIM = MASQUE داخل MASQUE (بسته‌ی بیرونی ۱۳۵۰).
- **حالت مستقیم** (`device.go`, `netstack.go`): `fd` تونل گوشی مستقیم به تونل؛ پشته‌ی gVisor با همان آدرس برای SOCKS (پروب)، پورت‌های 10240–12287 مال خود هسته.
- **Kotlin:** `Kanki.kt` (اکانت، پیکربندی، اسکن سریع دروازه)، `WarpService.tryKanki` (TUN با آدرس خود اکانت، MTU 1280). Aether فقط برای Psiphon یا وقتی `libkanki.so` نباشد.

## مرحله‌ها
1. اکانت — انجام شد (روی API واقعی کلادفلر تست شد).
2. WireGuard و Amnezia — انجام شد (تست سرتاسری با سرور WireGuard محلی).
3. MASQUE HTTP/3 و HTTP/2 + ضد فیلتر — انجام شد (تست سرتاسری با دروازه‌ی محلی؛ کلادفلر واقعی فقط روی گوشی).
4. Gool و MIM — انجام شد (هر دو با H3 و H2).
5. Psiphon: GPL ← برنامه‌ی جدا یا حذف (تصمیم صاحب پروژه). فعلاً با Aether.
6. وقتی روی گوشی تأیید شد: برداشتن Aether و hev از CI و `bridge.c`؛ مجوز کد خودمان آزاد (MIT).

## وضعیت
- نسخه‌ی 0.14.0: مرحله‌های ۱ تا ۴ در برنامه؛ روی گوشی هنوز نه.
