//! Persian (Farsi) localization helpers.
//!
//! The UI language code lives in `settings.json` (`"en"` or `"fa"`). Static labels and
//! view-derived strings are selected in `main.rs`; this module holds the country-name table and
//! phrases controller notices into Persian while keeping technical/dynamic details intact.

/// Returns the localized display name of a Psiphon region code, or `None` when unknown.
pub fn country_name(code: &str, fa: bool) -> Option<&'static str> {
    if !fa {
        return crate::settings::country_name(code);
    }
    Some(match code {
        "US" => "آمریکا",
        "GB" => "بریتانیا",
        "CA" => "کانادا",
        "DE" => "آلمان",
        "NL" => "هلند",
        "FR" => "فرانسه",
        "SE" => "سوئد",
        "CH" => "سوئیس",
        "AT" => "اتریش",
        "AU" => "استرالیا",
        "JP" => "ژاپن",
        "SG" => "سنگاپور",
        "IN" => "هند",
        "AE" => "امارات",
        "TR" => "ترکیه",
        "PL" => "لهستان",
        "FI" => "فنلاند",
        "NO" => "نروژ",
        "DK" => "دانمارک",
        "BE" => "بلژیک",
        "ES" => "اسپانیا",
        "IT" => "ایتالیا",
        "BR" => "برزیل",
        "ZA" => "آفریقای جنوبی",
        "KR" => "کره جنوبی",
        "TW" => "تایوان",
        "HK" => "هنگ‌کنگ",
        "IL" => "اسرائیل",
        "RO" => "رومانی",
        "CZ" => "چک",
        "HU" => "مجارستان",
        "UA" => "اوکراین",
        "AR" => "آرژانتین",
        "MX" => "مکزیک",
        "ID" => "اندونزی",
        "MY" => "مالزی",
        "TH" => "تایلند",
        "PH" => "فیلیپین",
        "VN" => "ویتنام",
        "NZ" => "نیوزیلند",
        "IE" => "ایرلند",
        "PT" => "پرتغال",
        "GR" => "یونان",
        "BG" => "بلغارستان",
        "RS" => "صربستان",
        "LT" => "لیتوانی",
        "LV" => "لتونی",
        "EE" => "استونی",
        "SK" => "اسلواکی",
        "SI" => "اسلوونی",
        _ => return None,
    })
}

/// Best-effort Persian rendering of controller notice messages. Unknown or dynamic error bodies
/// stay in English so diagnostics remain exact.
pub fn localize_notice(text: &str, fa: bool) -> String {
    if !fa {
        return text.to_string();
    }
    let mut out = text.to_string();
    let pairs: &[(&str, &str)] = &[
        (
            "Tunnel is ON: Mihomo TUN active, egress Psiphon (",
            "تونل روشن است: TUN میهومو فعال، خروجی سایفون (",
        ),
        (
            ") over Tor; fail-closed kill switch armed.",
            ") روی تور؛ کلید قطع (kill switch) بسته مسلح شد.",
        ),
        (
            "Tunnel is ON: Mihomo TUN active, egress Tor; fail-closed kill switch armed.",
            "تونل روشن است: TUN میهومو فعال، خروجی تور؛ کلید قطع (kill switch) بسته مسلح شد.",
        ),
        (
            "Tunnel is ON (Tor egress): starting Psiphon over Tor… traffic keeps using Tor until Psiphon is ready.",
            "تونل روشن است (خروجی تور): در حال اجرای سایفون روی تور… ترافیک تا آماده شدن سایفون از تور استفاده می‌کند.",
        ),
        (
            "Tunnel is ON (Tor egress), but Psiphon could not start: ",
            "تونل روشن است (خروجی تور)، اما سایفون شروع نشد: ",
        ),
        (
            ". Staying on Tor; UDP is rejected.",
            ". روی تور می‌مانیم؛ UDP رد می‌شود.",
        ),
        (
            "Psiphon is on: traffic now exits through Psiphon (",
            "سایفون روشن شد: ترافیک اکنون از سایفون (",
        ),
        (
            ") over Tor; egress switched after readiness confirmation.",
            ") روی تور خارج می‌شود؛ خروجی پس از تأیید آمادگی تغییر کرد.",
        ),
        (
            "Tunnel turned off: Mihomo TUN stopped, kill switch removed, direct network restored.",
            "تونل خاموش شد: TUN میهومو متوقف، کلید قطع برداشته و شبکه مستقیم بازگردانده شد.",
        ),
        (
            "Settings saved and applied to the running Mihomo engine.",
            "تنظیمات ذخیره و روی موتور در حال اجرای میهومو اعمال شد.",
        ),
        (
            "Starting Psiphon over Tor… traffic keeps using the Tor egress until it is ready.",
            "در حال اجرای سایفون روی تور… ترافیک تا آماده شدن آن از خروجی تور استفاده می‌کند.",
        ),
        (
            "Psiphon turned off: egress switched to Tor; UDP is rejected in Tor-only mode.",
            "سایفون خاموش شد: خروجی به تور تغییر کرد؛ در حالت تور تنها UDP رد می‌شود.",
        ),
        (
            "Tor must be connected before Psiphon can be turned on.",
            "برای روشن کردن سایفون ابتدا تور باید متصل باشد.",
        ),
        (
            "Tor must be connected before the Psiphon country can be changed.",
            "برای تغییر کشور سایفون ابتدا تور باید متصل باشد.",
        ),
        (
            "Psiphon stopped unexpectedly; proxied traffic fails closed while it is restarted.",
            "سایفون به‌طور غیرمنتظره متوقف شد؛ ترافیک پروکسی تا راه‌اندازی مجدد بسته می‌ماند.",
        ),
        (
            "Psiphon stopped. Restarting it over Tor… traffic fails closed until it is ready.",
            "سایفون متوقف شد. در حال راه‌اندازی مجدد روی تور… ترافیک تا آمادگی بسته می‌ماند.",
        ),
        (
            "Psiphon is waiting for Tor to reconnect… egress remains fail-closed.",
            "سایفون در انتظار اتصال مجدد تور است… خروجی بسته می‌ماند.",
        ),
        (
            "Psiphon did not reconnect over Tor in time; proxied traffic stays fail-closed.",
            "سایفون در زمان مقرر روی تور دوباره وصل نشد؛ ترافیک پروکسی بسته می‌ماند.",
        ),
        (
            "Psiphon is connected through Tor again; egress Psiphon (",
            "سایفون دوباره از طریق تور متصل شد؛ خروجی سایفون (",
        ),
        (
            "Tor is no longer running. The tunnel stays ON and fail-closed: proxied connections fail until Tor is started again.",
            "تور دیگر در حال اجرا نیست. تونل روشن و بسته می‌ماند: اتصال‌های پروکسی تا روشن شدن مجدد تور ناموفق می‌مانند.",
        ),
        (
            "Mihomo engine restarted; tunnel active again (Tor egress, kill switch armed).",
            "موتور میهومو دوباره راه‌اندازی شد؛ تونل مجدداً فعال است (خروجی تور، کلید قطع مسلح).",
        ),
        (
            "Mihomo engine restarted on the Tor egress; restarting Psiphon over Tor… traffic keeps using Tor until Psiphon is ready.",
            "موتور میهومو روی خروجی تور راه‌اندازی شد؛ در حال راه‌اندازی مجدد سایفون روی تور… ترافیک تا آماده شدن سایفون از تور استفاده می‌کند.",
        ),
        (
            "Mihomo engine restarted on the Tor egress. Psiphon client not found (",
            "موتور میهومو روی خروجی تور راه‌اندازی شد. کلاینت سایفون پیدا نشد (",
        ),
        (
            "), so the tunnel stays on Tor.",
            ")، بنابراین تونل روی تور می‌ماند.",
        ),
        (
            "Mihomo engine stopped unexpectedly: ",
            "موتور میهومو به‌طور غیرمنتظره متوقف شد: ",
        ),
        (
            "The fail-closed kill switch remains armed; restarting engine…",
            "کلید قطع بسته مسلح می‌ماند؛ در حال راه‌اندازی مجدد موتور…",
        ),
        (
            "The fail-closed kill switch remains armed; restarting engine",
            "کلید قطع بسته مسلح می‌ماند؛ در حال راه‌اندازی مجدد موتور",
        ),
        (
            "Tunnel is ON: Mihomo TUN active, egress Tor; fail-closed kill switch armed.",
            "تونل روشن است: TUN میهومو فعال، خروجی تور؛ کلید قطع بسته مسلح شد.",
        ),
        (
            "Start Tor and wait until it is connected before enabling the tunnel.",
            "ابتدا تور را روشن کنید و تا متصل شدن آن صبر کنید، سپس تونل را فعال کنید.",
        ),
        (
            "Tor's SOCKS port is not reachable right now. Try again once Tor is connected.",
            "پورت SOCKS تور اکنون در دسترس نیست. پس از اتصال تور دوباره تلاش کنید.",
        ),
        (
            "Could not start the Mihomo TUN engine: ",
            "راه‌اندازی موتور TUN میهومو ممکن نشد: ",
        ),
        (
            ". Network was left direct.",
            ". شبکه مستقیم باقی ماند.",
        ),
        (
            "Could not arm the fail-closed kill switch: ",
            "مسلح‌سازی کلید قطع بسته ممکن نشد: ",
        ),
        (
            "Could not arm the TUN interface permit in the kill switch: ",
            "ثبت مجوز اینترفیس TUN در کلید قطع ممکن نشد: ",
        ),
        (
            "Mihomo started but egress selection failed: ",
            "میهومو اجرا شد اما انتخاب خروجی ناموفق بود: ",
        ),
        (
            "Psiphon client not found: ",
            "کلاینت سایفون پیدا نشد: ",
        ),
        (
            "Could not start Psiphon: ",
            "شروع سایفون ممکن نشد: ",
        ),
        (
            "Could not restart Psiphon: ",
            "راه‌اندازی مجدد سایفون ممکن نشد: ",
        ),
        (
            "Tunnel start cancelled; Psiphon was stopped and direct networking was kept.",
            "شروع تونل لغو شد؛ سایفون متوقف و شبکه مستقیم حفظ شد.",
        ),
        (
            "Tunnel engine from the previous session is still active; fail-closed kill switch re-armed.",
            "موتور تونل از نشست قبلی هنوز فعال است؛ کلید قطع بسته دوباره مسلح شد.",
        ),
        (
            "The engine from the previous session was stopped because fail-closed protection could not be restored (",
            "موتور نشست قبلی متوقف شد چون حفاظت بسته بازگردانده نشد (",
        ),
        (
            "). Network is direct; turn the tunnel on again.",
            "). شبکه مستقیم است؛ تونل را دوباره روشن کنید.",
        ),
        (
            "External Tor could not be verified as the configured Tor on the SOCKS port; nothing was stopped.",
            "تأیید نشد که تور خارجی همان تور پیکربندی‌شده روی پورت SOCKS است؛ هیچ چیز متوقف نشد.",
        ),
        (
            "Mihomo engine is not running",
            "موتور میهومو در حال اجرا نیست",
        ),
        (
            "Settings saved, but applying them to Mihomo failed: ",
            "تنظیمات ذخیره شد، اما اعمال آن روی میهومو ناموفق بود: ",
        ),
        (
            "Another Tor instance",
            "نمونه دیگری از تور",
        ),
        (
            " is already running on 127.0.0.1:",
            " از قبل روی 127.0.0.1:",
        ),
        (
            ". Use the circle or tray 'Stop Tor' first; Tor is never duplicated.",
            ". ابتدا با دایره یا گزینه «توقف تور» در ترِی آن را ببندید؛ تور هرگز تکراری اجرا نمی‌شود.",
        ),
        (
            "Psiphon exited before connecting (",
            "سایفون پیش از اتصال خارج شد (",
        ),
        (
            "Psiphon is not running.",
            "سایفون در حال اجرا نیست.",
        ),
        (
            "Psiphon did not connect through Tor in time.",
            "سایفون در زمان مقرر از طریق تور متصل نشد.",
        ),
        (
            "Could not save settings: ",
            "ذخیره تنظیمات ممکن نشد: ",
        ),
        (
            "Warning: could not save app state: ",
            "هشدار: ذخیره وضعیت برنامه ممکن نشد: ",
        ),
        (
            "Sharing is ON: devices on the network can use ",
            "اشتراک روشن شد: دستگاه‌های شبکه می‌توانند از ",
        ),
        (
            " as an HTTP proxy with username/password.",
            " به‌عنوان پروکسی HTTP با نام کاربری و رمز استفاده کنند.",
        ),
        (
            " as an HTTP proxy (no credentials).",
            " به‌عنوان پروکسی HTTP (بدون نام کاربری و رمز) استفاده کنند.",
        ),
        (
            "Sharing is ON, but the firewall rule for port ",
            "اشتراک روشن شد، اما ساخت قانون فایروال برای پورت ",
        ),
        (
            " could not be created (",
            " ممکن نشد (",
        ),
        (
            "). Run as administrator so other devices can connect.",
            "). برای اتصال دستگاه‌های دیگر، برنامه را با دسترسی مدیر اجرا کنید یا پورت را دستی در فایروال باز کنید.",
        ),
        (
            "Sharing is OFF, but the Windows Firewall rule could not be removed (",
            "اشتراک خاموش شد، اما حذف قانون فایروال ویندوز ممکن نشد (",
        ),
        (
            "The sharing firewall rule could not be updated (",
            "به‌روزرسانی قانون فایروال اشتراک ممکن نشد (",
        ),
        (
            "Sharing is OFF.",
            "اشتراک خاموش شد.",
        ),
    ];
    for (en, fa_text) in pairs {
        if out.contains(en) {
            out = out.replace(en, fa_text);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn localizes_country_and_notices() {
        assert_eq!(country_name("US", true), Some("آمریکا"));
        assert_eq!(country_name("AT", true), Some("اتریش"));
        assert_eq!(country_name("ZZ", true), None);
        let out = localize_notice(
            "Tunnel turned off: Mihomo TUN stopped, kill switch removed, direct network restored.",
            true,
        );
        assert!(out.contains("تونل خاموش شد"), "unexpected: {out}");
        let unchanged = "Some dynamic engine error 42";
        assert_eq!(localize_notice(unchanged, true), unchanged);
        assert_eq!(localize_notice(unchanged, false), unchanged);

        // Sharing notices keep the dynamic IP/port and error body intact while localizing.
        let share = localize_notice(
            "Sharing is ON: devices on the network can use 192.168.1.2:19075 as an HTTP proxy (no credentials).",
            true,
        );
        assert!(share.contains("اشتراک روشن شد"), "unexpected: {share}");
        assert!(share.contains("192.168.1.2:19075"), "unexpected: {share}");
        assert!(share.contains("پروکسی HTTP"), "unexpected: {share}");
        assert_eq!(
            localize_notice("Sharing is OFF.", true),
            "اشتراک خاموش شد."
        );
        let failed = localize_notice(
            "Sharing is ON, but the firewall rule for port 19075 could not be created (Access is denied.). Run as administrator so other devices can connect.",
            true,
        );
        assert!(failed.contains("اشتراک روشن شد"), "unexpected: {failed}");
        assert!(!failed.contains("Run as administrator"), "unexpected: {failed}");
        assert!(!failed.contains("could not be created"), "unexpected: {failed}");
        assert!(failed.contains("Access is denied."), "unexpected: {failed}");
        // English stays untouched.
        assert_eq!(
            localize_notice("Sharing is OFF.", false),
            "Sharing is OFF."
        );
    }
}
