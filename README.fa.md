<p align="center">
  <img src="art/banner-fa.png" alt="اسکنر امنیتی لاراول" width="100%">
</p>

<p align="center">
  <a href="https://github.com/hoseininjast/laravel-security-scan/actions/workflows/tests.yml"><img src="https://img.shields.io/github/actions/workflow/status/hoseininjast/laravel-security-scan/tests.yml?branch=main&label=tests&logo=github&style=flat-square" alt="Tests"></a>
  <a href="https://packagist.org/packages/hoseininjast/laravel-security-scan"><img src="https://img.shields.io/packagist/v/hoseininjast/laravel-security-scan?style=flat-square&logo=packagist&logoColor=white&color=FF2D20" alt="Latest version"></a>
  <a href="https://packagist.org/packages/hoseininjast/laravel-security-scan"><img src="https://img.shields.io/packagist/dt/hoseininjast/laravel-security-scan?style=flat-square&color=blue" alt="Total downloads"></a>
  <a href="https://packagist.org/packages/hoseininjast/laravel-security-scan"><img src="https://img.shields.io/packagist/dependency-v/hoseininjast/laravel-security-scan/php?style=flat-square&logo=php&logoColor=white&color=777BB4" alt="PHP version"></a>
  <img src="https://img.shields.io/badge/Laravel-10%20%7C%2011%20%7C%2012%20%7C%2013-FF2D20?style=flat-square&logo=laravel&logoColor=white" alt="Laravel 10 | 11 | 12 | 13">
  <img src="https://img.shields.io/badge/PHPStan-level%208-2A5EA7?style=flat-square" alt="PHPStan level 8">
  <a href="LICENSE.md"><img src="https://img.shields.io/badge/license-MIT-green?style=flat-square" alt="MIT License"></a>
</p>

<p align="center" dir="rtl">
  <a href="#نصب">نصب</a> ·
  <a href="#استفاده">استفاده</a> ·
  <a href="#داشبورد">داشبورد</a> ·
  <a href="#بررسیها">بررسی‌ها</a> ·
  <a href="#استفاده-در-ci">CI</a> ·
  <a href="#baseline">Baseline</a> ·
  <a href="README.md">English</a>
</p>

---

<div dir="rtl">

**Laravel Security Scan** یک اسکنر امنیتی **فقط‌خواندنی** برای پیکربندی برنامه‌های لاراول است.
با یک دستور، اشتباهاتی را پیدا می‌کند که بیشتر از همه به رخداد امنیتی واقعی ختم می‌شوند: روشن ماندن حالت دیباگ در
production، `APP_KEY` ضعیف، فایل `.env` داخل پوشه‌ی `public/`، داشبورد Telescope بدون محدودیت، CORS با `*` همراه
credentials، مسیرهای ورود بدون محدودیت تعداد درخواست، مدل‌های بدون محافظت mass assignment که `$request->all()` به آن‌ها می‌رسد،
داشبوردهای Horizon و Pulse بدون محدودیت و وابستگی‌هایی که آسیب‌پذیری شناخته‌شده دارند. می‌توانید آن را از خط فرمان و در
CI اجرا کنید، یا [داشبورد](#داشبورد) داخلی را روشن کنید و نتایج، تاریخچه و راه‌حل‌ها را در مرورگر ببینید.

</div>

```bash
composer require hoseininjast/laravel-security-scan
php artisan security:scan
```

<p align="center">
  <img src="art/terminal.png" alt="نمونه‌ی خروجی دستور security:scan" width="92%">
</p>

<div dir="rtl">

## چرا این اسکنر؟

- **بررسی‌های کم ولی دقیق.** ۲۳ بررسی که بیشتر وقت‌ها درست می‌گویند، به جای صدها بررسی پر از هشدار اشتباه.
- **صادق درباره‌ی محدودیت‌هایش.** هر بررسی توضیح می‌دهد در چه شرایطی ممکن است اشتباه هشدار بدهد. موارد حدسی با برچسب
  **review** (بازبینی) مشخص می‌شوند و هیچ‌وقت «آسیب‌پذیر» نامیده نمی‌شوند.
- **قابل اقدام.** هر یافته با زبان ساده خطر را توضیح می‌دهد، راه‌حل را می‌گوید و به مستندات لینک می‌دهد.
- **اجرای بی‌خطر.** هیچ فایلی را تغییر نمی‌دهد و هیچ کدی از برنامه‌ی شما را اجرا نمی‌کند. [جزئیات](#فقطخواندنی-یعنی-چه)
- **آماده برای CI.** خروجی جدول، JSON، SARIF، Markdown و HTML، آستانه‌ی شدت، کد خروج معنادار، و baseline و
  کامنت‌های چشم‌پوشی برای یافته‌های پذیرفته‌شده.
- **داشبورد، هر وقت بخواهید.** به صورت پیش‌فرض خاموش است، پشت یک گیت قرار دارد و به فارسی و انگلیسی است. [جزئیات](#داشبورد)
- **آزموده روی برنامه‌ی واقعی.** CI آن را روی یک پروژه‌ی تازه‌ی لاراول ۱۰، ۱۱، ۱۲ و ۱۳ نصب می‌کند و انتظار دارد هیچ یافته‌ای نباشد.

## نصب

نیازمندی‌ها: **PHP 8.2 یا بالاتر** و **لاراول ۱۰، ۱۱، ۱۲ یا ۱۳**.

</div>

```bash
composer require hoseininjast/laravel-security-scan
```

<div dir="rtl">

اگر [داشبورد](#داشبورد) یا اسکن زمان‌بندی‌شده روی سرور را می‌خواهید، پکیج را به عنوان وابستگی معمولی نصب کنید. اگر فقط
در CI یا روی سیستم خودتان اسکن می‌کنید، `--dev` کافی است. تا داشبورد را روشن نکنید چیزی در دسترس قرار نمی‌گیرد.

سرویس‌پروایدر به صورت خودکار شناسایی می‌شود. در صورت نیاز فایل تنظیمات را منتشر کنید:

</div>

```bash
php artisan vendor:publish --tag=security-scan-config
```

<div dir="rtl">

## استفاده

</div>

```bash
php artisan security:scan                               # جدول خوانا برای انسان
php artisan security:scan --severity=medium             # پنهان کردن یافته‌های کم‌اهمیت
php artisan security:scan --format=json                 # برای اسکریپت‌ها
php artisan security:scan --format=sarif > scan.sarif   # برای GitHub code scanning
php artisan security:scan --ci --severity=high          # کد خروج ۱ در صورت یافته‌ی high
php artisan security:scan --baseline                    # نادیده گرفتن یافته‌های پذیرفته‌شده
php artisan security:scan --only=LSS001,LSS030          # فقط همین بررسی‌ها
php artisan security:scan --skip=LSS110                 # همه به جز این‌ها
php artisan security:scan --format=markdown             # برای کامنت pull request یا خلاصه‌ی job
php artisan security:scan --format=html > report.html   # گزارش مستقل برای آرتیفکت CI
php artisan security:scan --save                        # ذخیره‌ی نتیجه برای داشبورد
```

<div dir="rtl">

| گزینه | توضیح |
|-------|-------|
| `--format=table\|json\|sarif\|markdown\|html` | قالب خروجی. پیش‌فرض `table`. همه‌ی قالب‌ها به جز جدول در stdout و خطاها در stderr چاپ می‌شوند. |
| `--severity=low\|medium\|high` | حداقل شدتی که گزارش می‌شود. همراه با `--ci` آستانه‌ی شکست هم هست. پیش‌فرض `low`. |
| `--ci` | اگر یافته‌ای هم‌شدت یا شدیدتر از `--severity` باشد، با کد `1` خارج می‌شود. |
| `--baseline[=path]` | یافته‌های ثبت‌شده در فایل baseline را نادیده می‌گیرد. مسیر پیش‌فرض: `security-scan-baseline.json` |
| `--generate-baseline` | فایل baseline یافته‌های فعلی را در stdout چاپ می‌کند. |
| `--only=ID,...` | فقط همین بررسی‌ها اجرا می‌شوند. |
| `--skip=ID,...` | این بررسی‌ها رد می‌شوند (علاوه بر `security-scan.disabled`). |
| `--no-composer-audit` | اجرای `composer audit` را رد می‌کند (مثلاً وقتی به شبکه دسترسی ندارید). |
| `--save` | نتیجه را در تاریخچه‌ی اسکن‌ها برای داشبورد ذخیره می‌کند. |
| `--trigger=cli\|schedule` | برچسب اسکن ذخیره‌شده در تاریخچه. پیش‌فرض `cli`. |

| کد خروج | معنی |
|---------|------|
| `0` | یافته‌ای در حد آستانه نیست، یا `--ci` داده نشده است. |
| `1` | `--ci` داده شده و دست‌کم یک یافته هم‌شدت یا شدیدتر از `--severity` است. |
| `2` | استفاده‌ی نادرست: قالب، شدت یا شناسه‌ی بررسی ناشناخته، یا فایل baseline نامعتبر یا ناموجود. |

اگر یک بررسی در حین اجرا خطا بدهد، به عنوان خطا گزارش می‌شود ولی کد خروج را تغییر نمی‌دهد؛ بنابراین قطعی شبکه هنگام
`composer audit` باعث شکست build نمی‌شود.

### بررسی‌های مخصوص production

بعضی بررسی‌ها فقط در production معنی دارند: حالت دیباگ، پرچم‌های کوکی، ابزارهای دیباگ و هزینه‌ی هش رمز عبور. این‌ها فقط
وقتی اجرا می‌شوند که `APP_ENV` در `security-scan.production_environments` باشد (پیش‌فرض `production` و `prod`).
در غیر این صورت رد می‌شوند و خروجی جدول تعدادشان را نشان می‌دهد. برای بررسی تنظیمات production در CI، مقادیر production
را به دستور بدهید:

</div>

```bash
APP_ENV=production APP_DEBUG=false SESSION_SECURE_COOKIE=true php artisan security:scan --ci
```

<div dir="rtl">

### زمان‌بندی

هر روز یک اسکن ذخیره کنید تا داشبورد روند را نشان بدهد و اگر تغییری در تنظیمات از بازبینی رد شد، به شکل یافته‌ی جدید
دیده شود:

</div>

```php
// routes/console.php (Laravel 11+) or app/Console/Kernel.php
use Illuminate\Support\Facades\Schedule;

Schedule::command('security:scan --save --trigger=schedule')->daily();
```

<div dir="rtl">

## داشبورد

</div>

<p align="center">
  <img src="art/dashboard-fa.png" alt="داشبورد اسکنر امنیتی به فارسی: تعداد یافته‌ها بر اساس شدت، روند اسکن‌های اخیر، آخرین اسکن و مهم‌ترین یافته‌ها" width="100%">
</p>

<div dir="rtl">

این پکیج یک داشبورد کوچک به سبک Horizon و Telescope دارد: نمای کلی با روند اسکن‌های اخیر، فهرست یافته‌ها با فیلتر، صفحه‌ی
جزئیات هر یافته همراه با خطوط کد، دلیل اهمیت، راه‌حل و حالت‌هایی که ممکن است هشدار اشتباه باشد، فهرست بررسی‌ها و
تاریخچه‌ی اسکن‌ها. داشبورد به فارسی (راست‌به‌چپ) و انگلیسی، با تم روشن و تیره است و هیچ درخواست بیرونی نمی‌فرستد: نه CDN،
نه فونت، نه مرحله‌ی build.

**به صورت پیش‌فرض خاموش است.** مثل ابزارهای خود لاراول، آن را برای هر محیط جداگانه روشن کنید:

</div>

```dotenv
SECURITY_SCAN_DASHBOARD=true
# SECURITY_SCAN_PATH=security-scan      # URL path, default /security-scan
# SECURITY_SCAN_DOMAIN=admin.example.com
# SECURITY_SCAN_LOCALE=fa               # default language; users can switch
```

<div dir="rtl">

**تا خودتان باز نکنید، دسترسی بسته است.** بدون گیت فقط محیط `local` داشبورد را می‌بیند. گیت `viewSecurityScan` را
تعریف کنید؛ معمولاً در `AppServiceProvider::boot()`:

</div>

```php
use Illuminate\Support\Facades\Gate;

Gate::define('viewSecurityScan', function ($user) {
    return in_array($user->email, ['you@example.com'], true);
});
```

<div dir="rtl">

خود اسکنر هم این گیت را بررسی می‌کند: اگر در production همه‌ی بازدیدکننده‌ها یا هر کاربر واردشده‌ای را راه بدهد،
[LSS054](docs/checks.md#lss054) آن را گزارش می‌کند.

- **اسکن کن** یک اسکن اجرا و ذخیره می‌کند و محدودیت نرخ دارد (۳ بار در دقیقه برای هر کاربر). با تنظیم
  `SECURITY_SCAN_QUEUE_CONNECTION` اسکن به جای داخل درخواست، در صف اجرا می‌شود.
- **خطوط کد** بیرون از production کنار یافته نمایش داده می‌شوند. در production پنهان‌اند مگر
  `SECURITY_SCAN_SHOW_CODE=true` باشد. فایل‌های `.env` و مسیرهای بیرون از پروژه هیچ‌وقت نمایش داده نمی‌شوند.
- **تاریخچه** به شکل فایل‌های JSON در `storage/app/security-scan` ذخیره می‌شود (قابل تنظیم، ۵۰ اسکن آخر نگه داشته
  می‌شود). فقط `--save` و **اسکن کن** در آن می‌نویسند.
- همه‌ی پاسخ‌ها هدرهای `X-Frame-Options: DENY`، `nosniff`، `no-referrer`، `no-store` و `noindex` دارند. اگر برنامه‌ی
  شما Content Security Policy با `Vite::useCspNonce()` دارد، استایل و اسکریپت داخلی داشبورد nonce را می‌گیرند.
- داشبورد هیچ‌وقت baseline یا کد شما را ویرایش نمی‌کند؛ فقط ورودی baseline و کامنت چشم‌پوشی را برای کپی نشان می‌دهد.
- برای شخصی‌سازی، viewها یا ترجمه‌ها را منتشر کنید: `--tag=security-scan-views` و `--tag=security-scan-lang`.

## چطور کار می‌کند

</div>

<p align="center">
  <img src="art/how-it-works-fa.png" alt="ورودی‌ها (پیکربندی، مسیرها، کد منبع، نام فایل‌های public و composer.lock) به security:scan می‌رسند و خروجی جدول، JSON، SARIF و کد خروج است" width="92%">
</p>

<div dir="rtl">

## بررسی‌ها

</div>

<p align="center">
  <img src="art/checks-fa.png" alt="نمای کلی ۲۳ بررسی بر اساس دسته و شدت" width="100%">
</p>

<div dir="rtl">

| شناسه | بررسی | شدت | فقط production |
|-------|-------|:---:|:--------------:|
| [LSS001](docs/checks.md#lss001) | روشن بودن `APP_DEBUG` در production | 🔴 بالا | ✓ |
| [LSS002](docs/checks.md#lss002) | `APP_KEY` خالی، با طول نادرست یا کم‌آنتروپی | 🔴 بالا | |
| [LSS003](docs/checks.md#lss003) | `APP_ENV` مشکوک (محیط local با آدرس https عمومی، یا نام غلط) | 🟠 متوسط | |
| [LSS010](docs/checks.md#lss010) | فایل‌های حساس در `public/` (`.env`، دامپ دیتابیس، کلید، بکاپ، لاگ، `.git`، لینک `storage` نادرست) | 🔴 بالا | |
| [LSS011](docs/checks.md#lss011) | دیسک پیش‌فرض filesystem عمومی است | 🟠 متوسط | |
| [LSS020](docs/checks.md#lss020) | پرچم‌های کوکی session (`secure`، `http_only`، `same_site`) | 🟠 متوسط | ✓ |
| [LSS021](docs/checks.md#lss021) | درایور session پرخطر (`cookie`، `array`) | 🔵 کم | ✓ |
| [LSS030](docs/checks.md#lss030) | CORS با origin برابر `*` همراه `supports_credentials` | 🔴 بالا | |
| [LSS031](docs/checks.md#lss031) | استثناهای CSRF: `*`، مسیرهای حساس، گروه `web` بدون CSRF، مسیرهای مستثنا | 🔴 بالا | |
| [LSS040](docs/checks.md#lss040) | اعتماد به همه‌ی پراکسی‌ها (`*`) | 🟠 متوسط | |
| [LSS050](docs/checks.md#lss050) | Telescope با گیت باز یا بدون middleware ‏`Authorize` | 🔴 بالا | ✓ |
| [LSS051](docs/checks.md#lss051) | روشن بودن Laravel Debugbar | 🔴 بالا | ✓ |
| [LSS052](docs/checks.md#lss052) | فعال بودن runnable solutions در Ignition | 🔴 بالا | ✓ |
| [LSS053](docs/checks.md#lss053) | Horizon، Pulse یا Log Viewer باز برای همه یا هر کاربر واردشده | 🔴 بالا | ✓ |
| [LSS054](docs/checks.md#lss054) | داشبورد همین پکیج با گیت باز | 🔴 بالا | ✓ |
| [LSS060](docs/checks.md#lss060) | مدل‌ها (و traitها) با `$guarded = []` و `Model::unguard()` سراسری؛ اگر `$request->all()` به آن برسد شدت بالا | 🟠 متوسط | |
| [LSS061](docs/checks.md#lss061) | مدل‌های بدون `$fillable` و `$guarded` · *بازبینی* | 🔵 کم | |
| [LSS070](docs/checks.md#lss070) | ساخت SQL خام با درون‌یابی متغیر · *بازبینی* | 🟠 متوسط | |
| [LSS080](docs/checks.md#lss080) | مسیرهای ورود، ثبت‌نام و بازیابی رمز بدون محدودیت نرخ درخواست | 🟠 متوسط | |
| [LSS090](docs/checks.md#lss090) | مسیرهایی که `phpinfo()` صدا می‌زنند، endpointهای در دسترس Ignition و مسیرهای تست جامانده | 🔴 بالا | |
| [LSS100](docs/checks.md#lss100) | تنظیمات ضعیف bcrypt یا Argon2 | 🟠 متوسط | ✓ |
| [LSS101](docs/checks.md#lss101) | دامنه‌های stateful با `*` در Sanctum و توکن‌های بدون انقضا | 🟠 متوسط | |
| [LSS110](docs/checks.md#lss110) | هشدارهای `composer audit` و پکیج‌های رهاشده | 🔴 بالا | |
| [LSS120](docs/checks.md#lss120) | متغیرهای env با پیشوند فرانت‌اند (`VITE_`/`MIX_`) و نام حساس | 🔴 بالا | |
| [LSS121](docs/checks.md#lss121) | Source map در production در دسترس است · *بازبینی* | 🟠 متوسط | ✓ |
| [LSS122](docs/checks.md#lss122) | آدرس dev server وایت (`public/hot`) در production · *بازبینی* | 🔴 بالا | ✓ |
| [LSS123](docs/checks.md#lss123) | به اشتراک‌گذاری مدل‌ها، collectionها، config یا env کامل با Inertia · *بازبینی* | 🟠 متوسط | |
| [LSS124](docs/checks.md#lss124) | دریافت مدل یا collection کامل توسط `Inertia::render()` · *بازبینی* | 🟠 متوسط | |
| [LSS125](docs/checks.md#lss125) | نمایش همه‌ی مسیرها (شامل admin و داخلی) توسط Ziggy · *بازبینی* | 🟠 متوسط | |
| [LSS126](docs/checks.md#lss126) | XSS sinkها (`v-html`، `dangerouslySetInnerHTML`، `{!! !!}`) با داده‌ی پویا · *بازبینی* | 🟠 متوسط | |

[مرجع کامل بررسی‌ها](docs/checks.md) (به انگلیسی) خطر هر مورد، راه‌حل و **همه‌ی حالت‌هایی که ممکن است بررسی اشتباه کند**
را توضیح می‌دهد.

## «فقط‌خواندنی» یعنی چه؟

اسکنر **کد و تنظیمات شما را تغییر نمی‌دهد** و جز بالا آوردن فریم‌ورک (همان کاری که هر دستور `artisan` می‌کند) **هیچ
کدی از برنامه‌ی شما را اجرا نمی‌کند**. تنها چیزی که می‌نویسد تاریخچه‌ی اسکن‌های خودش است، آن هم فقط وقتی با `--save` یا
دکمه‌ی **اسکن کن** داشبورد بخواهید.

- پیکربندی از config بارگذاری‌شده خوانده می‌شود.
- مسیرها از router خوانده می‌شوند، حتی اگر cache شده باشند. closureهای cache‌شده به صورت متن از `bootstrap/cache`
  خوانده می‌شوند و cache هیچ‌وقت unserialize نمی‌شود. HTTP kernel ساخته می‌شود تا گروه‌های middleware و پراکسی‌های مورد اعتماد اعمال شوند،
  ولی هیچ درخواستی پردازش نمی‌شود و هیچ middleware، کنترلر یا closureای اجرا نمی‌شود.
- کنترلرها، مدل‌ها، form requestها و سرویس‌پروایدرها با [nikic/php-parser](https://github.com/nikic/PHP-Parser)
  **تحلیل** می‌شوند و بدون بارگذاری کلاس، از طریق class map کامپوزر پیدا می‌شوند. گیت‌هایی مثل `viewTelescope` تحلیل
  می‌شوند و هیچ‌وقت صدا زده نمی‌شوند.
- فایل‌های داخل `public/` فقط با نامشان بررسی می‌شوند و محتوایشان خوانده نمی‌شود.
- خطوط کد منبع برای اعمال [کامنت‌های چشم‌پوشی](#کامنت-چشمپوشی) و، در داشبورد، برای نمایش خطوط اطراف یافته خوانده
  می‌شوند.
- تنها پردازه‌ی بیرونی `composer audit --locked --no-plugins --no-scripts` است که `composer.lock` را می‌خواند و به
  شبکه نیاز دارد. با `--no-composer-audit` خاموش می‌شود.
- `--generate-baseline` خروجی را چاپ می‌کند و فایلی نمی‌نویسد.

## استفاده در CI

### GitHub Actions همراه با code scanning

یافته‌ها در تب **Security → Code scanning** مخزن و به صورت annotation روی pull requestها نمایش داده می‌شوند.

</div>

```yaml
name: security-scan

on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    env:
      APP_ENV: production
      APP_DEBUG: 'false'
    steps:
      - uses: actions/checkout@v4
      - uses: shivammathur/setup-php@v2
        with:
          php-version: '8.4'
      - run: composer install --no-interaction --prefer-dist
      - run: cp .env.example .env && php artisan key:generate

      - name: Scan (SARIF)
        run: php artisan security:scan --format=sarif --baseline > security-scan.sarif

      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: security-scan.sarif
          category: laravel-security-scan

      - name: Fail on high findings
        run: php artisan security:scan --ci --severity=high --baseline
```

<div dir="rtl">

> [!NOTE]
> اجرای `php artisan key:generate` در CI یک `APP_KEY` تصادفی تازه می‌سازد، پس LSS002 فقط قالب کلید را بررسی می‌کند.
> برای بررسی کلید واقعی، اسکن را جایی اجرا کنید که کلید واقعی وجود دارد (مثلاً در مرحله‌ی deploy).

## Baseline

فایل baseline فهرست یافته‌هایی است که بررسی و پذیرفته‌اید، تا `--ci` فقط روی مشکلات **جدید** شکست بخورد. وقتی یک
یافته‌ی baseline‌شده رفع شود، اسکن ورودی آن را **کهنه** (stale) گزارش می‌کند تا حذفش کنید.

</div>

```bash
php artisan security:scan --generate-baseline > security-scan-baseline.json
php artisan security:scan --ci --baseline
```

<div dir="rtl">

اثر انگشت هر یافته از شناسه‌ی بررسی و یک کلید پایدار ساخته می‌شود (نام کلاس مدل، فایل و متد، یا کلید config) و
**شماره‌ی خط در آن نیست**؛ پس جابه‌جا کردن کد، baseline را بی‌اعتبار نمی‌کند. فیلد `reason` را پر کنید تا بازبین‌ها بدانند
چرا یک یافته پذیرفته شده، فایل را commit کنید و تغییراتش را مثل کد بازبینی کنید.

## کامنت چشم‌پوشی

اگر یک یافته عمدی است، همان کنار کد بنویسید. کامنت را روی خط گزارش‌شده یا خط بالای آن بگذارید. نوشتن دلیل الزامی است
تا خواننده‌ی بعدی بداند چرا:

</div>

```php
// security-scan-ignore LSS070: the column comes from a fixed allow-list above
$query->orderByRaw("{$column} {$direction}");
```

<div dir="rtl">

می‌توانید چند شناسه بنویسید: `// security-scan-ignore LSS060, LSS061: reason`. خروجی جدول تعداد یافته‌های نادیده‌گرفته‌شده
را نشان می‌دهد. برای یافته‌هایی که خط ندارند (مثل تنظیمات) از [baseline](#baseline) استفاده کنید.

## تنظیمات

</div>

<details>
<summary dir="rtl">گزینه‌های <code>config/security-scan.php</code></summary>

<div dir="rtl">

| کلید | پیش‌فرض | توضیح |
|------|---------|-------|
| `production_environments` | `['production', 'prod']` | مقادیری از `APP_ENV` که بررسی‌های مخصوص production را فعال می‌کنند. |
| `code_paths` | `['app', 'routes']` | پوشه‌هایی که برای SQL خام و `Model::unguard()` بررسی می‌شوند. |
| `model_paths` | `['app']` | پوشه‌هایی که برای پیدا کردن مدل‌های Eloquent بررسی می‌شوند. |
| `frontend_paths` | `['resources/js', 'resources/views']` | پوشه‌هایی که برای XSS sinkهای Vue/JSX/Blade بررسی می‌شوند. تشخیص stack (Inertia، Ziggy، Livewire، Vite) خودکار است. |
| `baseline` | `security-scan-baseline.json` | مسیر پیش‌فرض baseline برای `--baseline`. |
| `disabled` | `[]` | شناسه‌ی بررسی‌هایی که باید رد شوند، مثلاً `['LSS061']`. |
| `checks` | `[]` | کلاس‌های بررسی خودتان که `Hoseininjast\SecurityScan\Contracts\Check` را پیاده می‌کنند. |
| `composer_audit.enabled` | `true` | اجرای `composer audit`. |
| `composer_audit.binary` | `null` | مسیر Composer یا `composer.phar`؛ `null` یعنی جستجو در `PATH`. |
| `composer_audit.timeout` | `120` | ثانیه. |
| `history.path` | `storage/app/security-scan` | محل ذخیره‌ی نتایج `--save` و **اسکن کن**. متغیر `SECURITY_SCAN_HISTORY_PATH`. |
| `history.keep` | `50` | تعداد اسکن‌های ذخیره‌شده‌ای که نگه داشته می‌شوند. |
| `dashboard.enabled` | `false` | متغیر `SECURITY_SCAN_DASHBOARD`. |
| `dashboard.path` / `dashboard.domain` | `security-scan` / `null` | متغیرهای `SECURITY_SCAN_PATH` و `SECURITY_SCAN_DOMAIN`. |
| `dashboard.middleware` | `['web']` | `auth` یا middleware خودتان را اینجا اضافه کنید. |
| `dashboard.locale` | `null` | `en` یا `fa`؛ `null` یعنی زبان برنامه. متغیر `SECURITY_SCAN_LOCALE`. |
| `dashboard.show_code` | `null` | نمایش خطوط کد؛ `null` یعنی همه جا به جز production. متغیر `SECURITY_SCAN_SHOW_CODE`. |
| `dashboard.queue_connection` / `dashboard.queue` | `null` | اجرای **اسکن کن** در صف. |
| `dashboard.scan_rate_limit` | `3` | تعداد اجرای **اسکن کن** برای هر کاربر در دقیقه. |

</div>
</details>

<div dir="rtl">

### نوشتن بررسی اختصاصی

کلاسی بسازید که `Hoseininjast\SecurityScan\Contracts\Check` را پیاده کند (یا از `Checks\AbstractCheck` ارث ببرد) و
آن را در `security-scan.checks` ثبت کنید. [CONTRIBUTING.md](CONTRIBUTING.md#how-to-add-a-check) یک مثال کامل همراه
با تست دارد.

## محدودیت‌ها

این ابزار یک اسکنر پیکربندی و تحلیل ایستا است، نه تست نفوذ. وب‌سرور، WAF و تنظیمات شبکه‌ی شما را نمی‌بیند و مسیر داده
را دنبال نمی‌کند. اسکن تمیز به معنی امن بودن برنامه نیست. در کنار آن از بازبینی کد، به‌روزرسانی منظم وابستگی‌ها و برای
پروژه‌های مهم، ارزیابی حرفه‌ای استفاده کنید.

## مشارکت

گزارش باگ، گزارش هشدار اشتباه (false positive) و بررسی‌های جدید را با کمال میل می‌پذیریم.
راهنما در [CONTRIBUTING.md](CONTRIBUTING.md) است.

## امنیت

لطفاً آسیب‌پذیری‌ها را به صورت خصوصی گزارش کنید. جزئیات در [SECURITY.md](SECURITY.md).

## سازنده

- [Hosein Normohamadi](https://github.com/hoseininjast)
- [همه‌ی مشارکت‌کنندگان](https://github.com/hoseininjast/laravel-security-scan/graphs/contributors)

## مجوز

این پروژه تحت مجوز MIT منتشر شده است. متن کامل در [LICENSE.md](LICENSE.md).

</div>
