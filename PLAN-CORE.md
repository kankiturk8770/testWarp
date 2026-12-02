# نقشه‌ی هسته‌ی مستقل کانکی (kanki-core)

هدف: Aether و hev کامل کنار بروند و همه‌ی کارهای فعلی برنامه با هسته‌ی خودمان انجام شود؛ مجوز آزاد، بی‌کپی از Aether یا RIX.

## قانون کار تمیز
- از سورس Aether و RIX **هیچ** خط کدی کپی یا ترجمه نمی‌شود. مرجع فقط استانداردها (RFC 9298/9484 MASQUE، WireGuard، HTTP/2، QUIC) و رفتار عمومی API کلادفلر.
- فقط کتابخانه‌های MIT / Apache / BSD، هر کدام با اسم و مجوز در `NOTICE`.
- هر مرحله کنار Aether ساخته می‌شود؛ Aether فقط وقتی برداشته می‌شود که همان پروتکل با هسته‌ی ما روی گوشی تأیید شد. برنامه هیچ‌وقت خراب نمی‌ماند.

## ساختار
- **ثبت اکانت (Kotlin):** WARP شخصی، کلید MASQUE، Zero Trust، مستقیم با API کلادفلر.
- **WireGuard / Amnezia (Kotlin + `amneziawg-android`، Apache):** همین حالا در گیمر کار می‌کند؛ حالت عادی هم روی همین می‌رود.
- **MASQUE (Go، `libkanki.so`):** HTTP/3 با `quic-go` (MIT)، HTTP/2 با `golang.org/x/net/http2` (BSD). بسته‌های IP مستقیم از `fd` تونل (بی hev، پینگ کمتر).
  `usque` (MIT) فقط برای فهم رفتار کلادفلر خوانده می‌شود و هر چه از آن برداشته شود در `NOTICE` می‌آید.
- **ضد فیلتر:** تکه کردن TLS، SNI، ECH، بسته‌ی آشغال، QUIC v2.

## مرحله‌ها
1. ثبت اکانت در Kotlin (جای `--register`).
2. WireGuard و Amnezia حالت عادی با `amneziawg-android` (جای `--wg`، `--noize`).
3. `libkanki.so`: MASQUE HTTP/3 و HTTP/2 + ضد فیلتر (جای `--masque`، `--h2`).
4. Gool (WireGuard داخل MASQUE) و MIM (MASQUE داخل MASQUE).
5. Psiphon: مجوزش GPL است ← یا برنامه‌ی جدا با لینک سورس، یا حذف (تصمیم صاحب پروژه).
6. برداشتن Aether و hev از CI و `bridge.c`؛ مجوز کد خودمان آزاد (MIT).

## وضعیت
- مرحله ۰ (این فایل، پاک کردن اطلاعات شخصی از `CLAUDE.md`): انجام شد.
