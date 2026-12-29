package core

import "strings"

// Persian says an error the way the user reads it: short, in Persian. The English text stays
// for the log.
func Persian(msg string) string {
	m := strings.ToLower(msg)
	switch {
	case msg == "":
		return ""
	case strings.HasPrefix(m, "helper config:"):
		return "این کانفیگ خوانده نشد"
	case strings.HasPrefix(m, "helper ") && strings.Contains(m, "carries no udp"):
		return "این کانفیگ UDP رد نمی‌کند و AWG و WG از آن رد نمی‌شوند؛ با M-H3 وصل شو"
	case strings.Contains(m, "which cannot leave the config"):
		return "M-H2 از کانفیگ جدا نمی‌شود (TCP است)؛ با M-H3 وصل شو یا روش «خودکار» را بزن"
	case strings.Contains(m, "a worker config?"):
		return "سرور این کانفیگ به کلادفلر راه ندارد (کانفیگ Worker به درد این کار نمی‌خورد)"
	case strings.HasPrefix(m, "helper "):
		return "کانفیگ کشور خروج جواب نداد"
	case strings.HasPrefix(m, "handoff: "):
		return "اتصال به خط خودت منتقل نشد؛ کانفیگ کشور نزدیک‌تر یا حالت «خودکار» را بزن"
	case strings.HasPrefix(m, "nat64: "):
		return "دروازه‌ی این کشور برای Gool الان جواب نمی‌دهد؛ کشور دیگر یا «خودکار» را بزن"
	case strings.Contains(m, "not a cloudflare gateway"):
		return "این آی‌پی دروازه‌ی کلادفلر نیست (کلید جور نیست)"
	case strings.Contains(m, "does not know this device"):
		return "کلادفلر این دستگاه را نمی‌شناسد؛ اکانت را تازه بساز"
	case strings.Contains(m, "exit location"):
		return "خروج در کشور یا شهر مجاز نبود"
	case strings.Contains(m, "no answer through the tunnel"), strings.Contains(m, "stopped answering"):
		return "تونل وصل شد ولی اینترنت از آن رد نشد"
	case strings.Contains(m, "no masque gateway answered"):
		return "هیچ دروازه‌ی MASQUE جواب نداد"
	case strings.Contains(m, "no wireguard gateway answered"):
		return "هیچ دروازه‌ی WireGuard جواب نداد"
	case strings.Contains(m, "no handshake answer"):
		return "دروازه به دست‌دادن جواب نداد"
	case strings.Contains(m, "cloudflare api unreachable"):
		return "به سرور اکانت کلادفلر نرسیدیم"
	case strings.Contains(m, "cloudflare api 429"):
		return "کلادفلر گفت زیادی درخواست شده؛ کمی بعد"
	case strings.Contains(m, "cloudflare api 4"), strings.Contains(m, "cloudflare api 5"):
		return "کلادفلر درخواست اکانت را رد کرد"
	case strings.Contains(m, "account") && (strings.Contains(m, "no such file") || strings.Contains(m, "incomplete")):
		return "اکانت این پروتکل نیست یا ناقص است"
	case isProxyErr(m):
		return "پروکسی بالادستی جواب نداد"
	case strings.Contains(m, "allowed family"):
		return "دروازه‌ای از نوع آی‌پی انتخابی (v4/v6) نیست"
	case strings.Contains(m, "deadline exceeded"), strings.Contains(m, "timeout"), strings.Contains(m, "i/o timeout"):
		return "وقت تمام شد؛ جوابی نیامد"
	case strings.Contains(m, "connection refused"):
		return "اتصال رد شد"
	case strings.Contains(m, "connection reset"), strings.Contains(m, "eof"):
		return "اتصال وسط راه قطع شد (احتمالاً فیلتر)"
	case strings.Contains(m, "network is unreachable"), strings.Contains(m, "no route"):
		return "شبکه در دسترس نیست"
	case strings.Contains(m, "unknown transport"), strings.Contains(m, "config"):
		return "تنظیمات هسته نادرست است"
	case strings.Contains(m, "team"):
		return "ورود به تیم Zero Trust نشد"
	}
	return "خطای هسته: " + firstLine(msg, 80)
}

func firstLine(s string, n int) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return clip(s, n)
}
