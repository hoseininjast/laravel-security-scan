<?php

/*
| Persian text for the dashboard and HTML report. Code, config keys and commands stay in Latin
| script. A check missing here falls back to the English text from its class.
*/

return [
    'LSS001' => [
        'title' => 'APP_DEBUG در production روشن است',
        'description' => 'وقتی حالت debug روشن باشد، هر خطای مدیریت‌نشده یک صفحه‌ی خطای کامل نشان می‌دهد که ممکن است stack trace، کد منبع، کوئری‌های SQL و متغیرهای محیطی مثل رمز دیتابیس و کلیدهای API را فاش کند.',
        'remediation' => 'در فایل .env سرور production مقدار APP_DEBUG=false را بگذارید و دوباره `php artisan config:cache` را اجرا کنید.',
        'false_positives' => [
            'اسکن با APP_ENV=production اجرا شده، ولی با یک .env محلی یا config cache‌ای که با نسخه‌ی واقعی روی سرور یکی نیست.',
        ],
    ],
    'LSS002' => [
        'title' => 'APP_KEY وجود ندارد یا ضعیف است',
        'description' => 'APP_KEY کوکی‌ها، سشن‌ها و هر چیزی را که با Crypt رمز می‌شود رمزنگاری می‌کند و URLها را امضا می‌کند. کلید خالی، کوتاه یا قابل حدس به مهاجم اجازه می‌دهد این مقادیر را جعل یا رمزگشایی کند و در بعضی تنظیمات سشن حتی به اجرای کد برسد.',
        'remediation' => 'با `php artisan key:generate --show` یک کلید بسازید و آن را به‌عنوان APP_KEY در محل نگهداری secretها ذخیره کنید. اگر کلید قبلاً commit یا جایی منتشر شده، عوضش کنید (در زمان تعویض، کلید قبلی را در APP_PREVIOUS_KEYS نگه دارید).',
        'false_positives' => [
            'کلید در زمان اجرا تزریق می‌شود (مثلاً از secret manager) و اسکن بدون آن اجرا شده است.',
        ],
    ],
    'LSS003' => [
        'title' => 'مقدار APP_ENV درست به نظر نمی‌رسد',
        'description' => 'لاراول و بسیاری از پکیج‌ها وقتی APP_ENV برابر local است سخت‌گیری امنیتی را کم می‌کنند (مثلاً Telescope در محیط local برای همه باز است و محافظت‌های مخصوص production اجرا نمی‌شوند). سایتی که با APP_ENV غیر production یا اشتباه تایپی اجرا شود، هیچ‌کدام از این محافظت‌ها را ندارد.',
        'remediation' => 'روی سرورهای production مقدار APP_ENV=production را بگذارید. از نام‌های رایج (production، staging، local، testing) استفاده کنید و اگر نام سفارشی شبیه production دارید، آن را به security-scan.production_environments اضافه کنید.',
        'false_positives' => [
            'محیط محلی یا توسعه‌ای که عمداً از یک دامنه‌ی واقعی https استفاده می‌کند (مثلاً از طریق tunnel).',
            'یک نام محیط سفارشی و آگاهانه؛ آن را به production_environments اضافه کنید یا یافته را در baseline بپذیرید.',
        ],
    ],
    'LSS010' => [
        'title' => 'فایل‌های حساس داخل public/',
        'description' => 'هر چیزی که در public/ باشد را هر کسی که آدرسش را حدس بزند می‌تواند دانلود کند. فایل‌های env، دامپ دیتابیس، کلیدهای خصوصی، بکاپ‌ها، لاگ‌ها یا پوشه‌ی .git در آنجا رمزها و کد منبع را لو می‌دهند.',
        'remediation' => 'فایل را از public/ بیرون ببرید (یا پاک کنید) و هر secretی که داخلش بوده را عوض کنید. مطمئن شوید document root وب‌سرور پوشه‌ی public/ است، نه ریشه‌ی پروژه. لینک public/storage فقط باید به storage/app/public اشاره کند.',
        'false_positives' => [
            'وب‌سرور صراحتاً دسترسی به فایل را بسته است (مثلاً قانون deny در nginx). فایل همچنان با یک اشتباه در تنظیمات در معرض دید قرار می‌گیرد.',
            'یک فایل آرشیو یا .sql که عمداً عمومی است (مثلاً یک دیتاست منتشرشده).',
            'پوشه‌ی public/ اصلاً document root نیست.',
        ],
    ],
    'LSS011' => [
        'title' => 'دیسک پیش‌فرض فایل‌ها عمومی است',
        'description' => 'فایل‌هایی که بدون نام بردن از دیسک ذخیره می‌شوند (Storage::put()، $request->file(\'x\')->store()) روی دیسک پیش‌فرض می‌روند. وقتی آن دیسک عمومی باشد، مدارک، فاکتورها و خروجی‌های آپلودشده برای هر کسی که آدرسشان را حدس بزند یا پیدا کند قابل دسترسی‌اند.',
        'remediation' => 'یک دیسک خصوصی را پیش‌فرض کنید (FILESYSTEM_DISK=local، یا دیسک S3 بدون "visibility" => "public") و هر جا فایل واقعاً عمومی است، دیسک public را صریحاً نام ببرید: $file->store(\'avatars\', \'public\').',
        'false_positives' => [
            'برنامه فقط فایل‌های عمومی (آواتار، عکس محصول) ذخیره می‌کند و هیچ‌وقت فایل خصوصی کاربران را نگه نمی‌دارد.',
        ],
    ],
    'LSS020' => [
        'title' => 'تنظیمات ناامن کوکی سشن',
        'description' => 'کوکی سشن همان ورود کاربر است. بدون Secure ممکن است روی http ساده ارسال و شنود شود؛ بدون HttpOnly هر XSS می‌تواند آن را بدزدد؛ و با SameSite=None (یا بدون مقدار) در درخواست‌های بین‌سایتی هم ارسال می‌شود که محافظت CSRF را ضعیف می‌کند.',
        'remediation' => 'در production مقدار SESSION_SECURE_COOKIE=true را بگذارید، session.http_only را true نگه دارید و از SESSION_SAME_SITE=lax (یا strict) استفاده کنید.',
        'false_positives' => [
            'session.secure خاموش است ولی TLS در proxy خاتمه می‌یابد و برنامه هیچ‌وقت روی http در دسترس نیست. با این حال اگر یک بار آدرس http باز شود، مرورگر کوکی را روی http هم می‌فرستد.',
            'SameSite=None عمداً لازم است (مثلاً برنامه در iframe سایت دیگری نمایش داده می‌شود) و Secure هم تنظیم شده است.',
        ],
    ],
    'LSS021' => [
        'title' => 'درایور سشن پرخطر در production',
        'description' => 'با درایور cookie تمام داده‌ی سشن در مرورگر نگه داشته می‌شود و سرور نمی‌تواند سشن را باطل کند: کوکی دزدیده‌شده یا کپی‌شده حتی بعد از خروج کاربر تا زمان انقضا کار می‌کند. درایور array هم چیزی را بین درخواست‌ها نگه نمی‌دارد، که معمولاً یعنی تنظیمات production آن چیزی نیست که فکر می‌کنید.',
        'remediation' => 'از یک درایور سمت سرور (database، redis، یا file روی یک سرور) استفاده کنید تا بتوان سشن‌ها را باطل کرد. اگر درایور cookie را نگه می‌دارید، عمر سشن را کوتاه نگه دارید.',
        'false_positives' => [
            'یک برنامه‌ی بدون state (API فقط با توکن) که هیچ‌وقت برای احراز هویت به سشن تکیه نمی‌کند.',
        ],
    ],
    'LSS030' => [
        'title' => 'CORS به هر originی همراه با credentials اجازه می‌دهد',
        'description' => 'وقتی allowed_origins برابر "*" و supports_credentials برابر true باشد، middleware مربوط به CORS در لاراول هدر Origin درخواست‌دهنده را برمی‌گرداند. در نتیجه هر سایتی که کاربرِ واردشده باز کند می‌تواند به نام او به برنامه‌ی شما درخواست بفرستد و پاسخ را بخواند.',
        'remediation' => 'در config/cors.php فقط originهای دقیق front-end را در allowed_origins بنویسید (مثلاً https://app.example.com)، یا اگر کوکی بین originها لازم نیست، supports_credentials را false کنید.',
        'false_positives' => [
            'مسیرهای CORS فقط endpointهایی را پوشش می‌دهند که عمداً عمومی‌اند و از کوکی یا سشن استفاده نمی‌کنند.',
            'یک regex در allowed_origins_patterns که گسترده به نظر می‌رسد ولی به شکلی به دامنه‌ی شما محدود شده که این بررسی تشخیص نمی‌دهد.',
        ],
    ],
    'LSS031' => [
        'title' => 'محافظت CSRF بیش از حد غیرفعال شده',
        'description' => 'محافظت CSRF جلوی سایت‌های دیگر را می‌گیرد که با کوکی سشن کاربران شما فرم به برنامه‌تان بفرستند. مستثنا کردن همه‌ی مسیرها، یا مسیرهایی که حساب کاربری را تغییر می‌دهند (ورود، رمز عبور، پروفایل، ادمین)، به هر سایتی که کاربرِ واردشده باز کند اجازه می‌دهد به نام او کار انجام دهد.',
        'remediation' => 'فقط مسیرهای دقیقی را مستثنا کنید که callback سرویس‌های خارجی را دریافت می‌کنند (مثلاً webhooks/stripe) و آن callbackها را با امضا اعتبارسنجی کنید. بررسی CSRF را در گروه middleware به نام web نگه دارید. endpointهای API که با توکن احراز هویت می‌شوند را به routes/api.php منتقل کنید، نه اینکه از CSRF مستثنا کنید.',
        'false_positives' => [
            'مسیر مستثناشده‌ای که با یک کلمه‌ی حساس (مثلاً "user") مطابقت دارد ولی فقط callbackهای امضاشده‌ی سرویس خارجی را دریافت می‌کند.',
            'مسیرهایی در فایل web که فقط با توکن API (هرگز با کوکی سشن) احراز هویت می‌شوند.',
            'یک middleware سفارشی CSRF که در نام کلاسش نه "Csrf" هست نه "RequestForgery"، در گروه web تشخیص داده نمی‌شود.',
        ],
    ],
    'LSS040' => [
        'title' => 'همه‌ی proxyها مورد اعتمادند',
        'description' => 'اعتماد به همه‌ی proxyها باعث می‌شود لاراول هدرهای X-Forwarded-For/-Host/-Proto را از هر کسی باور کند. اگر برنامه بدون عبور از load balancer قابل دسترسی باشد (یا load balancer این هدرها را عبور دهد)، کاربر می‌تواند IP خودش (و در نتیجه محدودیت‌های مبتنی بر IP)، پروتکل و hostی را که در لینک‌هایی مثل لینک بازیابی رمز ساخته می‌شود جعل کند.',
        'remediation' => 'فقط به آدرس load balancer یا CDN خودتان اعتماد کنید، مثلاً $middleware->trustProxies(at: [\'10.0.0.0/8\']). از "*" فقط وقتی استفاده کنید که برنامه جز از طریق proxyای که هدرهای X-Forwarded-* را بازنویسی (نه اضافه) می‌کند در دسترس نباشد.',
        'false_positives' => [
            'برنامه روی پلتفرمی اجرا می‌شود (Heroku، Laravel Cloud/Vapor، AWS ELB، ingress کوبرنتیز) که فقط از طریق proxyای با IP نامعلوم در دسترس است و آن proxy هدرهای X-Forwarded-* را پاک‌سازی می‌کند. این کاربرد مستند "*" است؛ بازبینی کنید و در baseline بپذیرید.',
        ],
    ],
    'LSS050' => [
        'title' => 'Telescope در production در دسترس است',
        'description' => 'Telescope درخواست‌ها (همراه با کوکی، هدر و بدنه)، کوئری‌های SQL، ایمیل‌ها، jobها و خطاها را ذخیره و نمایش می‌دهد. اگر داشبورد آن برای کسی غیر از تیم شما باز باشد، کوکی سشن، رمزهای ارسال‌شده در فرم‌ها و اطلاعات شخصی لو می‌رود.',
        'remediation' => 'gate به نام viewTelescope را در App\Providers\TelescopeServiceProvider به افراد مشخص (با ایمیل یا نقش) محدود کنید، Authorize را در telescope.middleware نگه دارید، یا Telescope را در production ثبت نکنید (TELESCOPE_ENABLED=false، یا provider آن را فقط در محیط local ثبت و پکیج را با --dev نصب کنید).',
        'false_positives' => [
            'gate به متد یا policyای ارجاع می‌دهد که این بررسی ایستا نمی‌تواند دنبال کند؛ در این حالت فقط یک مورد «بازبینی» با شدت پایین گزارش می‌شود.',
            'مسیر Telescope علاوه بر این در سطح وب‌سرور یا شبکه (VPN، فهرست مجاز IP) محافظت شده است.',
        ],
    ],
    'LSS051' => [
        'title' => 'Laravel Debugbar در production فعال است',
        'description' => 'Debugbar به همه‌ی صفحه‌ها یک نوار ابزار اضافه می‌کند که کوئری‌های SQL با مقادیرشان، داده‌ی سشن، داده‌ی درخواست و تنظیمات را نشان می‌دهد. درخواست‌های قبلی، از جمله درخواست‌های کاربران دیگر، هم ذخیره و از مسیرهای آن قابل مرورند.',
        'remediation' => 'Debugbar را با `composer require --dev` نصب کنید، با `composer install --no-dev` deploy کنید و در production مقدار DEBUGBAR_ENABLED=false بگذارید (یا خالی بگذارید و APP_DEBUG=false را نگه دارید).',
        'false_positives' => [
            'Debugbar فقط برای IPها یا کاربران خاص و با کد سفارشی فعال می‌شود که این بررسی نمی‌بیند.',
        ],
    ],
    'LSS052' => [
        'title' => 'قابلیت‌های صفحه‌ی خطای Ignition در production فعال است',
        'description' => 'Ignition (spatie/laravel-ignition، facade/ignition) می‌تواند از صفحه‌ی خطا «راه‌حل» اجرا کند که روی سرور فایل می‌نویسد و دستور اجرا می‌کند. همراه با حالت debug، از این قابلیت برای اجرای کد از راه دور سوءاستفاده شده است.',
        'remediation' => 'مقدار IGNITION_ENABLE_RUNNABLE_SOLUTIONS=false (و APP_DEBUG=false) را بگذارید، Ignition را فقط به‌عنوان وابستگی dev نصب کنید و به‌روزش کنید: facade/ignition نسخه‌ی کمتر از 2.5.2 به CVE-2021-3129 آسیب‌پذیر است.',
        'false_positives' => [
            'راه‌حل‌های قابل اجرا فعال‌اند ولی APP_DEBUG خاموش است، پس مسیرهای آن ثبت نمی‌شوند. در این حالت با شدت پایین گزارش می‌شود.',
        ],
    ],
    'LSS053' => [
        'title' => 'Horizon، Pulse یا Log Viewer در production در دسترس است',
        'description' => 'Horizon، Pulse و Log Viewer داده‌های داخلی (محتوای jobها، کوئری‌ها، لاگ‌ها) را نشان می‌دهند و Horizon می‌تواند jobها را دوباره اجرا یا حذف کند. بیرون از محیط local، هر کدام فقط با gate خودشان محافظت می‌شوند؛ gateی که true برمی‌گرداند یا فقط وارد شدن کاربر را بررسی می‌کند، آن را برای همه‌ی بازدیدکنندگان یا همه‌ی کاربران ثبت‌نام‌کرده باز می‌کند.',
        'remediation' => 'gate مربوط (viewHorizon، viewPulse، viewLogViewer) را در یک service provider به افراد مشخص، با ایمیل یا نقش، محدود کنید. اگر در production از داشبورد استفاده نمی‌کنید، آنجا غیرفعالش کنید.',
        'false_positives' => [
            'gate به متد یا policyای ارجاع می‌دهد که این بررسی ایستا نمی‌تواند دنبال کند؛ در این حالت فقط یک مورد «بازبینی» با شدت پایین گزارش می‌شود.',
            'مسیر داشبورد علاوه بر این در سطح وب‌سرور یا شبکه (VPN، فهرست مجاز IP) محافظت شده است.',
            'ثبت‌نام بسته است و همه‌ی حساب‌ها متعلق به کارکنان‌اند، پس «هر کاربر واردشده» قابل قبول است.',
        ],
    ],
    'LSS054' => [
        'title' => 'داشبورد Security Scan در production در دسترس است',
        'description' => 'داشبورد Security Scan ضعف‌های امنیتی همین برنامه را با نام فایل و خطوط کد فهرست می‌کند. هر کسی که بتواند بازش کند، نقشه‌ی حمله را در دست دارد و می‌تواند اسکن هم اجرا کند.',
        'remediation' => 'gate به نام viewSecurityScan را فقط برای افراد مشخص (با ایمیل یا نقش) تعریف کنید. اگر در production به داشبورد نیاز ندارید، آنجا SECURITY_SCAN_DASHBOARD=false بگذارید.',
        'false_positives' => [
            'gate به متد یا policyای ارجاع می‌دهد که این بررسی ایستا نمی‌تواند دنبال کند؛ در این حالت فقط یک مورد «بازبینی» با شدت پایین گزارش می‌شود.',
            'مسیر داشبورد علاوه بر این در سطح وب‌سرور یا شبکه (VPN، فهرست مجاز IP) محافظت شده است.',
        ],
    ],
    'LSS060' => [
        'title' => 'محافظت mass assignment غیرفعال است',
        'description' => 'با $guarded = [] هر ستونی از طریق create()، fill() یا update() قابل مقداردهی است. اگر داده‌ی درخواست بدون فیلتر به این متدها برسد (مثلاً $request->all())، کاربر می‌تواند ستون‌هایی مثل is_admin، role یا user_id را تغییر دهد.',
        'remediation' => 'یک فهرست صریح $fillable از ستون‌هایی که کاربر مجاز به تغییرشان است تعریف کنید، یا دست‌کم ستون‌های حساس را guard کنید. به create()/update() به جای $request->all() مقدار $request->validated() را بدهید.',
        'false_positives' => [
            'مدل همیشه فقط با آرایه‌های اعتبارسنجی‌شده یا فیلترشده ($request->validated()، $request->only()) پر می‌شود. این یک سبک معتبر و آگاهانه است؛ یافته را در baseline بپذیرید.',
            'Model::unguard() در کدی که فقط در seeder یا دستورهای کنسول اجرا می‌شود.',
            'حالت شدت بالا، $request->all() را از روی نام تشخیص می‌دهد: متغیری به نام $request که آرایه‌ی فیلترشده دارد هم گزارش می‌شود.',
        ],
    ],
    'LSS061' => [
        'title' => 'مدل نه $fillable دارد نه $guarded',
        'description' => 'مدل به پیش‌فرض لاراول، یعنی guard کردن همه‌ی ستون‌ها، تکیه می‌کند. این پیش‌فرض امن است، ولی ستون‌هایی که قرار است قابل mass assignment باشند مستند نشده‌اند و «راه‌حل» رایج برای MassAssignmentException همان $guarded = [] است که همه‌ی ستون‌ها را باز می‌کند.',
        'remediation' => 'یک فهرست صریح $fillable (یا $guarded با ستون‌های حساس) اضافه کنید تا هدف مدل دیده و بازبینی شود.',
        'false_positives' => [
            'مدل‌های فقط‌خواندنی یا مدل‌هایی که هیچ‌وقت mass assign نمی‌شوند. اینجا چیزی قابل سوءاستفاده نیست؛ اگر پیش‌فرض را ترجیح می‌دهید LSS061 را غیرفعال کنید.',
            'قوانین mass assignment که در زمان اجرا تعیین می‌شوند (مثلاً در constructor یا با mergeFillable())، که این بررسی ایستا دنبال نمی‌کند.',
        ],
    ],
    'LSS070' => [
        'title' => 'SQL خام که با جاگذاری متغیر ساخته شده',
        'description' => 'متدهای کوئری خام (DB::raw، whereRaw، selectRaw، orderByRaw و…) رشته‌ی SQL را همان‌طور که هست به دیتابیس می‌فرستند. اگر کاربر بتواند روی متغیری که داخل آن رشته است اثر بگذارد، SQL injection رخ می‌دهد. این یک تشخیص ایستاست: جاگذاری و الحاق رشته را برای بازبینی انسانی علامت می‌زند و آسیب‌پذیر بودن کد را ثابت نمی‌کند.',
        'remediation' => 'از binding استفاده کنید: ->whereRaw(\'price > ?\', [$price]). برای نام ستون‌ها و جهت مرتب‌سازی که binding نمی‌پذیرند، اول با یک فهرست مجاز بررسی کنید، مثلاً in_array($column, [\'name\', \'created_at\'], true).',
        'false_positives' => [
            'مقدار جاگذاری‌شده یک ثابت، یک مقدار config، نام ستونی از فهرست مجاز یا به هر دلیل دیگری هرگز در کنترل کاربر نیست.',
            'مقدار قبلاً در همان متد cast یا اعتبارسنجی شده است (castهای داخل خود رشته‌ی SQL، مثل (int) $id، از قبل نادیده گرفته می‌شوند).',
        ],
    ],
    'LSS080' => [
        'title' => 'مسیر احراز هویت بدون محدودیت تعداد درخواست',
        'description' => 'بدون rate limiting، مهاجم می‌تواند بی‌نهایت رمز را روی فرم ورود امتحان کند (brute force یا credential stuffing)، فرم بازیابی رمز را برای پر کردن صندوق ایمیل کاربران بمباران کند، یا به‌صورت انبوه حساب بسازد.',
        'remediation' => 'middleware مربوط به throttle را اضافه کنید، مثلاً ->middleware(\'throttle:6,1\')، یا یک limiter نام‌دار با RateLimiter::for(\'login\', ...) که بر اساس ایمیل و IP کلید می‌خورد. اگر از Fortify استفاده می‌کنید، fortify.limiters.login را تنظیم‌شده نگه دارید.',
        'false_positives' => [
            'محدودیت درخواست بیرون از لاراول اعمال می‌شود (WAF، API gateway، قوانین Cloudflare، limit_req در nginx).',
            'محدودیت در یک کلاس سرویس یا middleware با نام غیرمعمول اعمال می‌شود که controller به‌طور غیرمستقیم صدا می‌زند.',
        ],
    ],
    'LSS090' => [
        'title' => 'مسیر phpinfo یا مسیر تست/دیباگ در دسترس است',
        'description' => 'phpinfo() همه‌ی متغیرهای محیطی (رمز دیتابیس، APP_KEY، توکن‌های API) و جزئیات سرور را چاپ می‌کند. مسیرهای تست یا دیباگِ جامانده معمولاً بدون بررسی مجوزند و اطلاعات داخلی را نشان می‌دهند یا به هر کسی اجازه‌ی انجام کاری را می‌دهند.',
        'remediation' => 'مسیر را حذف کنید، یا فقط در محیط توسعه‌ی محلی ثبتش کنید: if (app()->environment(\'local\')) { Route::get(...); }',
        'false_positives' => [
            'مسیری با نامی مثل /test یا /debug که یک قابلیت واقعی و عمدی است (مثلاً endpoint «تست اتصال» پشت احراز هویت). به‌صورت «بازبینی» با شدت پایین گزارش می‌شود.',
            'phpinfo() پشت مجوز قوی برای مدیران. باز هم توصیه نمی‌شود.',
        ],
    ],
    'LSS100' => [
        'title' => 'تنظیمات ضعیف هش کردن رمز عبور',
        'description' => 'اگر دیتابیس شما لو برود، هزینه‌ی هش کردن تعیین می‌کند مهاجم با چه سرعتی می‌تواند رمزها را آفلاین حدس بزند. تعداد round کم در bcrypt یا حافظه و زمان کم در Argon2 شکستن رمزها را بسیار ارزان‌تر می‌کند. مجموعه‌های تست معمولاً این مقادیر را پایین می‌آورند (BCRYPT_ROUNDS=4) که در تست مشکلی ندارد ولی در production خطرناک است.',
        'remediation' => 'از bcrypt با 12 round (پیش‌فرض لاراول) یا Argon2id با حداقل 19 MiB حافظه و time cost برابر 2 استفاده کنید (پیش‌فرض لاراول 64 MiB و time برابر 4 است). مقدار BCRYPT_ROUNDS را از محیط production حذف کنید.',
        'false_positives' => [
            'برنامه هیچ رمز عبوری از کاربران ذخیره نمی‌کند (مثلاً فقط SSO دارد)، پس hasher برای رمزها استفاده نمی‌شود.',
        ],
    ],
    'LSS101' => [
        'title' => 'دامنه‌های stateful یا انقضای توکن در Sanctum بیش از حد باز است',
        'description' => 'درخواست‌هایی که از دامنه‌های sanctum.stateful می‌آیند با کوکی سشن احراز هویت می‌شوند. مدخل "*" هر سایتی را front-end خود شما حساب می‌کند. جدا از این، با sanctum.expiration = null توکن‌های دسترسی شخصی هرگز منقضی نمی‌شوند، پس توکنی که یک بار لو برود (در لاگ، افزونه‌ی مرورگر، مخزن کد) تا وقتی کسی باطلش نکند کار می‌کند.',
        'remediation' => 'در SANCTUM_STATEFUL_DOMAINS فقط hostهای front-end خودتان را بنویسید. sanctum.expiration (به دقیقه) را متناسب با کلاینت‌هایتان تنظیم کنید، یا هنگام ساخت توکن expires_at بدهید، و توکن‌های منقضی را با sanctum:prune-expired پاک کنید.',
        'false_positives' => [
            'برنامه از Sanctum فقط برای احراز هویت SPA با کوکی استفاده می‌کند و هیچ‌وقت توکن API صادر نمی‌کند؛ در این حالت تنظیم انقضا بی‌اثر است.',
            'توکن‌ها با expires_at صریح ساخته می‌شوند که این بررسی نمی‌بیند.',
        ],
    ],
    'LSS110' => [
        'title' => 'وابستگی آسیب‌پذیر یا رهاشده (composer audit)',
        'description' => 'یکی از پکیج‌های composer.lock برای نسخه‌ی قفل‌شده یک هشدار امنیتی منتشرشده دارد. آسیب‌پذیری‌های شناخته‌شده در وابستگی‌ها از پرکاربردترین راه‌های نفوذند.',
        'remediation' => 'پکیج را به‌روز کنید: `composer update vendor/package --with-dependencies` و دوباره `composer audit` را اجرا کنید. اگر نسخه‌ی اصلاح‌شده وجود ندارد، هشدار را بخوانید تا ببینید آیا از قابلیت آسیب‌پذیر استفاده می‌کنید و جایگزین را بررسی کنید.',
        'false_positives' => [
            'هشدار مربوط به قابلیت یا مسیری از کد است که برنامه‌ی شما استفاده نمی‌کند.',
            'پکیج فقط وابستگی dev است و در production نصب نمی‌شود (composer install --no-dev).',
        ],
    ],
    'LSS120' => [
        'title' => 'متغیرهای env با پیشوند فرانت‌اند و نام حساس',
        'description' => 'متغیرهای با پیشوند VITE_ یا MIX_ در زمان build در bundle جاوااسکریپت عمومی جایگذاری می‌شوند. اگر نام آن‌ها حساس باشد (SECRET، PRIVATE، PASSWORD، DB_، AWS_SECRET، STRIPE_SECRET، TOKEN، KEY و...)، این اسرار برای هر کسی که فایل‌های فرانت‌اند را بارگذاری کند قابل مشاهده می‌شوند. این بررسی فقط نام متغیر را گزارش می‌دهد، هرگز مقدار آن را نشان نمی‌دهد.',
        'remediation' => 'اسرار واقعی را به متغیرهای بدون پیشوند منتقل کنید (مثلاً STRIPE_SECRET_KEY به جای VITE_STRIPE_SECRET_KEY) و فقط از کد سمت سرور (کنترلرها، jobها، دستورات) به آن‌ها دسترسی داشته باشید. از VITE_* فقط برای تنظیمات واقعاً عمومی مثل آدرس API، feature flagها، یا کلیدهای عمومی استفاده کنید.',
        'false_positives' => [
            'نام متغیر با الگو مطابقت دارد اما مقدارش حساس نیست (مثلاً VITE_APP_NAME، VITE_PUBLIC_KEY).',
            'متغیر به‌طور پیش‌فرض عمومی است و رد می‌شود (مثلاً VITE_PUSHER_APP_KEY، VITE_STRIPE_PUBLISHABLE_KEY).',
            'فایل .env.example یک placeholder دارد اما .env واقعی از نام دیگری (بدون پیشوند) استفاده می‌کند.',
            'متغیر با وجود پیشوند فقط در کد سمت سرور استفاده می‌شود (نادر اما ممکن).',
        ],
    ],
    'LSS121' => [
        'title' => 'Source map در production در دسترس است',
        'description' => 'فایل‌های source map (.map) به هر کسی اجازه می‌دهند کد اصلی TypeScript، Vue یا React را از bundle minified شده بازیابی کند. این منطق داخلی، endpointهای API، نام متغیرها و کامنت‌ها را فاش می‌کند که می‌تواند مهاجم را یاری دهد. آن‌ها هرگز نباید در production deploy شوند.',
        'remediation' => 'ابزار build خود را (Vite، Mix، Webpack) طوری تنظیم کنید که در production source map تولید نکند. برای Vite: build.sourcemap: false در vite.config.js برای حالت production. برای Laravel Mix: از mix.sourceMaps() استفاده نکنید یا فقط در development فعال کنید. اگر برای error tracking (Sentry و...) لازم است، مستقیماً به آن سرویس upload کنید به جای serve کردن عمومی.',
        'false_positives' => [
            'Source map عمداً برای debugging منتشر شده (ندیر؛ توصیه نمی‌شود).',
            'دایرکتوری خروجی build به جای دیگری symlink شده؛ فایل‌های .map وجود دارند اما وب‌سرور آن‌ها را serve نمی‌کند.',
            'Source map در محیط non-production وجود دارد که اسکن با APP_ENV=production در برابر آن اجرا شده.',
        ],
    ],
    'LSS122' => [
        'title' => 'URL سرور dev وایت (public/hot) در production در دسترس است',
        'description' => 'فایل public/hot توسط سرور توسعه Vite ساخته شده و شامل URL سرور dev است (مثلاً http://localhost:5173). وقتی در production وجود داشته باشد، پلاگین Vite لاراول سعی می‌کند assetها را از سرور dev بارگذاری کند به جای فایل‌های build شده، که باعث assetهای شکسته و لو رفتن URLهای داخلی dev می‌شود. همچنین نشان می‌دهد build production اجرا نشده یا ناقص بوده.',
        'remediation' => 'مطمئن شوید در deployment دستور `npm run build` (یا `vite build`) اجرا می‌شود تا assetهای production تولید شوند. فایل public/hot هرگز نباید commit شود؛ آن را به .gitignore اضافه کنید. اگر از Laravel Forge یا مشابه استفاده می‌کنید، مرحله build را در اسکریپت deployment بررسی کنید.',
        'false_positives' => [
            'فایل به اشتباه commit شده اما Vite در production استفاده نمی‌شود (assetها از public/build serve می‌شوند).',
            'public/hot یک symlink به یک مکان dev-only است که در production 404 می‌دهد.',
            'اسکن در برابر محیط non-production اجرا شده با APP_ENV=production.',
        ],
    ],
    'LSS123' => [
        'title' => 'Inertia کل مدل یا config/env را share می‌کند',
        'description' => 'متد share() در Inertia داده‌ها را به صورت JSON مستقیماً به فرانت‌اند می‌فرستد. اشتراک‌گذاری کل مدل Eloquent (مثلاً $request->user() بدون ->only()) تمام attributeهای مدل شامل موارد حساس (هش رمز، توکن‌ها، flagهای داخلی) را expose می‌کند. به اشتراک‌گذاری config() یا env() هم می‌تواند اسرار را لو بدهد. این یک heuristic استاتیک است: الگوهای مشکوک را برای بازبینی انسانی علامت می‌زند. برای Inertia::render() بررسی LSS124 را ببینید.',
        'remediation' => 'در HandleInertiaRequests::share() از ->only() برای انتخاب attributeهای خاص استفاده کنید: $request->user()->only(\'id\', \'name\', \'email\'). از اشتراک‌گذاری مستقیم config() یا env() خودداری کنید؛ فقط مقادیر غیرحساس مورد نیاز را استخراج کنید.',
        'false_positives' => [
            'مدل هیچ attribute حساسی ندارد (مثلاً یک lookup table ساده).',
            'config()/env() فقط مقادیر غیرحساس برمی‌گرداند (مثلاً config("app.name")، env("APP_ENV")).',
            'داده‌های share شده فقط در کامپوننت‌هایی استفاده می‌شوند که آن‌ها را render نمی‌کنند (احتمال کم اما ممکن).',
            'مدل از $hidden/$visible برای محافظت از فیلدهای حساس استفاده می‌کند (این بررسی نمی‌تواند آن را تایید کند).',
        ],
    ],
    'LSS124' => [
        'title' => 'Inertia::render() مدل یا collection کامل می‌گیرد',
        'description' => 'پاس دادن کل مدل Eloquent یا collectionهای ->get() مستقیماً به Inertia::render() تمام attributeهای مدل را به عنوان JSON در اختیار فرانت‌اند قرار می‌دهد. این شامل کل مدل کاربر احراز هویت‌شده هم می‌شود ($request->user()، auth()->user()) که هش رمز و remember token را حمل می‌کند. این بررسی چنین الگوهایی را برای بازبینی علامت می‌زند.',
        'remediation' => 'داده‌ها را قبل از پاس دادن به Inertia::render() transform کنید: از API Resources استفاده کنید (ModelResource::collection())، یا ->only() برای انتخاب attributeهای خاص، یا آرایه‌های سفارشی. مدل کاربر را محدود کنید، مثلاً $request->user()->only(\'id\', \'name\', \'email\'). مثال: $users = User::all()->map(fn ($u) => [\'id\' => $u->id, \'name\' => $u->name]);',
        'false_positives' => [
            '$hidden/$visible مدل فیلدهای حساس را محافظت می‌کند (این بررسی نمی‌تواند تایید کند).',
            'کل مدل کاربر عمداً با کامپوننتی share می‌شود که هیچ فیلد حساسی را render نمی‌کند.',
            'Collection قبلاً از طریق API Resources transform شده (بررسی نمی‌تواند استفاده از resource را تشخیص دهد).',
            'داده فقط در کامپوننت‌های غير-render شده یا برای منطق client-side که نمایش نمی‌دهد استفاده می‌شود.',
            'مدل واقعاً هیچ attribute حساسی ندارد (مثلاً یک lookup table مثل Category).',
        ],
    ],
    'LSS125' => [
        'title' => 'Ziggy تمام مسیرها را شامل admin/internal expose می‌کند',
        'description' => 'Ziggy مسیرهای لاراول را به جاوااسکریپت expose می‌کند. به صورت پیش‌فرض، تمام مسیرها شامل admin، internal، و debug export می‌شوند. این ساختار URL، نام پارامترها، و endpointهای потенسیالاً حساس را به هر کسی که فرانت‌اند را بارگذاری کند نشان می‌دهد. از "only"، "except"، یا "groups" برای محدود کردن مسیرهای expose شده استفاده کنید.',
        'remediation' => 'در config/ziggy.php (یا ZiggyServiceProvider) مسیرهای expose شده را محدود کنید: \'only\' => [\'frontend.*\', \'api.public.*\'], \'except\' => [\'admin.*\', \'telescope.*\', \'horizon.*\', \'_ignition/*\'], یا \'groups\' => [\'web\', \'api\'] (گروه admin را مستثنی کنید). یا config Ziggy را publish کنید و مسیرها را صریحاً تنظیم کنید.',
        'false_positives' => [
            'تمام مسیرها عمداً عمومی هستند (هیچ ناحیه admin/internal وجود ندارد).',
            'مسیرهای admin پشت middleware auth هستند؛ expose شدن نام/پارامتر مسیر قابل قبول است.',
            'الگوی "except" در config توسط این بررسی استاتیک تشخیص داده نمی‌شود (مثلاً regex patterns).',
            'Ziggy فقط در contextی استفاده می‌شود که expose شدن مسیرها نگرانی نیست.',
        ],
    ],
    'LSS126' => [
        'title' => 'Sinkهای XSS با داده پویا در قالب‌های فرانت‌اند',
        'description' => 'الگوهای خاص فرانت‌اند HTML خام را بدون escaping render می‌کنند که اگر داده قابل کنترل کاربر باشد، ریسک XSS ایجاد می‌کنند. این بررسی موارد زیر را علامت می‌زند: v-html در Vue (.vue)، dangerouslySetInnerHTML در React (.jsx/.tsx)، و {!! $var !!} در Blade. از helperهای شناخته‌شده‌ی امن و literalها صرف‌نظر می‌کند. یافتن‌ها به عنوان "بازبینی" علامت‌گذاری می‌شوند چون تحلیل استاتیک نمی‌تواند منبع داده را تایید کند.',
        'remediation' => 'Vue: از v-html پرهیز کنید؛ از v-text یا interpolation ({{ }}) که escape می‌کنند استفاده کنید. اگر HTML الزامی است، server-side (مثلاً HTMLPurifier) یا client-side (DOMPurify) sanitize کنید. React: از dangerouslySetInnerHTML پرهیز کنید؛ از گزینه‌های امن استفاده کنید. اگر الزامی است، با DOMPurify sanitize کنید. Blade: از {{ }} (پیش‌فرض escape) به جای {!! !!} استفاده کنید. اگر HTML خام لازم است، اول sanitize کنید.',
        'false_positives' => [
            'محتوا قبل از پاس دادن به قالب server-side sanitize شده (مثلاً HTMLPurifier).',
            'متغیر از CMS قابل اعتماد admin-only می‌آید، نه از ورودی کاربر.',
            'v-html/dangerouslySetInnerHTML با یک string constant/literal استفاده شده.',
            'Blade {!! !!} یک helper شناخته‌شده‌ی امن مثل e()، __()، یا یک component قابل اعتماد را wrap می‌کند.',
            'مقدار markup تولیدشده توسط سرور است، مثل prop qrCodeSvg در راه‌اندازی two-factor فورتیفای.',
            'داده از یک utility sanitization می‌گذرد که این بررسی استاتیک نمی‌تواند رد یابی کند.',
        ],
    ],
];
