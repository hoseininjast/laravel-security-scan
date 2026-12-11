#!/usr/bin/env python3
"""Builds the diagram and checks-overview HTML sources (en + fa). Render with render.sh."""
import os
HERE = os.path.dirname(os.path.abspath(__file__))

BASE_CSS = """
html,body{margin:0;background:#FF00FF}
.c{display:inline-block;box-sizing:border-box;padding:48px 56px 52px;color:#E6EDF3;
 background:radial-gradient(800px 420px at 0% 0%,rgba(255,45,32,.28),transparent 60%),radial-gradient(800px 460px at 100% 100%,rgba(88,101,242,.30),transparent 60%),#0B1020;
 font-family:%(font)s}
h2{margin:0 0 6px;font-size:30px;font-weight:800;color:#F0F6FC}
.sub{margin:0 0 32px;color:#8B949E;font-size:17px}
.mono{font-family:"SF Mono",Menlo,monospace}
"""

DIAGRAM = {
 'en': dict(dir='ltr', font='-apple-system,system-ui,sans-serif', title='How it works', sub='Everything is read. Nothing in your application is executed or modified.',
   inputs=[('Config','config/*.php, .env values'),('Routes','route table & middleware'),('Source code','parsed with php-parser, never run'),('public/','file names only'),('composer.lock','composer audit --locked')],
   core=('security:scan','23 focused checks','Read-only'),
   outputs=[('Table · Dashboard','for humans'),('JSON · Markdown','scripts and PR comments'),('SARIF · HTML','code scanning, CI artifacts'),('Exit code','fail CI at a threshold')],
   lin='Inputs', lout='Outputs'),
 'fa': dict(dir='rtl', font='Vazirmatn,-apple-system,system-ui,sans-serif', title='چطور کار می‌کند', sub='همه چیز فقط خوانده می‌شود. هیچ کدی از برنامه‌ی شما اجرا یا تغییر داده نمی‌شود.',
   inputs=[('پیکربندی','<bdi dir="ltr">config/*.php</bdi> و مقادیر <bdi dir="ltr">.env</bdi>'),('مسیرها','جدول route و middleware'),('کد منبع','با php-parser تحلیل می‌شود، اجرا نمی‌شود'),('<bdi dir="ltr">public/</bdi>','فقط نام فایل‌ها'),('composer.lock','<bdi dir="ltr">composer audit --locked</bdi>')],
   core=('security:scan','۲۳ بررسی دقیق','فقط‌خواندنی'),
   outputs=[('جدول · داشبورد','برای انسان'),('JSON · Markdown','اسکریپت‌ها و کامنت PR'),('SARIF · HTML','code scanning و آرتیفکت CI'),('کد خروج','شکست CI از یک آستانه')],
   lin='ورودی‌ها', lout='خروجی‌ها'),
}

def diagram(lang):
    d = DIAGRAM[lang]
    def items(rows, cls):
        return ''.join(f'<div class="item {cls}"><b>{a}</b><span>{b}</span></div>' for a, b in rows)
    arrow = '→' if d['dir'] == 'ltr' else '←'
    css = BASE_CSS.replace('%(font)s', d['font']) + """
.row{display:flex;align-items:center;gap:26px}
.col{display:flex;flex-direction:column;gap:12px;width:300px}
.lbl{font-size:13px;letter-spacing:1.5px;text-transform:uppercase;color:#6E7681;font-weight:700;margin-bottom:2px}
.item{background:rgba(22,27,34,.9);border:1px solid rgba(255,255,255,.09);border-radius:12px;padding:12px 16px;display:flex;flex-direction:column;gap:3px}
.item b{font-size:17px;color:#F0F6FC}.item span{font-size:14px;color:#8B949E}
.out b{color:#7EE787}
.arrow{font-size:40px;color:#FF6A4D;font-weight:300}
.core{width:280px;height:300px;border-radius:22px;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:10px;
 background:linear-gradient(160deg,rgba(255,90,60,.22),rgba(224,22,27,.10));border:1.5px solid rgba(255,106,77,.55);box-shadow:0 20px 60px rgba(255,45,32,.25)}
.core img{width:96px;height:96px}
.core .t{font-size:22px;font-weight:700;color:#F0F6FC}
.core .s{font-size:15px;color:#C9D1D9}
.core .ro{font-size:13px;font-weight:700;color:#3FB950;border:1px solid rgba(63,185,80,.5);border-radius:999px;padding:4px 12px}
"""
    return f"""<!doctype html><html lang="{lang}" dir="{d['dir']}"><head><meta charset="utf-8"><style>{css}</style></head><body>
<div class="c"><h2>{d['title']}</h2><p class="sub">{d['sub']}</p>
<div class="row">
 <div class="col"><div class="lbl">{d['lin']}</div>{items(d['inputs'], 'in')}</div>
 <div class="arrow">{arrow}</div>
 <div class="core"><img src="../logo.svg"><div class="t mono" dir="ltr">{d['core'][0]}</div><div class="s">{d['core'][1]}</div><div class="ro">{d['core'][2]}</div></div>
 <div class="arrow">{arrow}</div>
 <div class="col"><div class="lbl">{d['lout']}</div>{items(d['outputs'], 'out')}</div>
</div></div></body></html>"""

GROUPS = {
 'en': [
  ('Application', [('LSS001','APP_DEBUG in production','high'),('LSS002','Missing or weak APP_KEY','high'),('LSS003','Wrong APP_ENV','medium')]),
  ('Files', [('LSS010','Sensitive files in public/','high'),('LSS011','Public default disk','medium')]),
  ('Sessions', [('LSS020','Cookie flags','medium'),('LSS021','Session driver','low')]),
  ('HTTP', [('LSS030','CORS * with credentials','high'),('LSS031','CSRF exceptions','high'),('LSS040','Trusted proxies *','medium')]),
  ('Debug tools', [('LSS050','Telescope gate','high'),('LSS051','Debugbar','high'),('LSS052','Ignition solutions','high'),('LSS053','Horizon, Pulse, Log Viewer','high'),('LSS054','This dashboard','high')]),
  ('Code', [('LSS060','$guarded = [] / unguard()','medium'),('LSS061','No $fillable/$guarded','low'),('LSS070','Raw SQL interpolation','medium')]),
  ('Routes', [('LSS080','Auth routes w/o throttle','medium'),('LSS090','phpinfo & test routes','high')]),
  ('Crypto & deps', [('LSS100','Weak password hashing','medium'),('LSS101','Sanctum domains & expiry','medium'),('LSS110','composer audit','high')]),
  ('Front-end', [('LSS120','VITE_/MIX_* env vars with secret-like names','high'),('LSS121','Source maps in production','medium'),('LSS122','Vite dev server URL (public/hot) in production','high'),('LSS123','Inertia sharing entire models or config/env','medium'),('LSS124','Inertia::render() receiving whole models/collections','medium'),('LSS125','Ziggy exposing all routes including admin','medium'),('LSS126','XSS sinks (v-html, dangerouslySetInnerHTML, {!! !!})','medium')]),
 ],
 'fa': [
  ('برنامه', [('LSS001','APP_DEBUG در production','high'),('LSS002','APP_KEY خالی یا ضعیف','high'),('LSS003','APP_ENV نادرست','medium')]),
  ('فایل‌ها', [('LSS010','فایل حساس در <bdi dir="ltr">public/</bdi>','high'),('LSS011','دیسک پیش‌فرض عمومی','medium')]),
  ('نشست‌ها', [('LSS020','پرچم‌های کوکی','medium'),('LSS021','درایور session','low')]),
  ('HTTP', [('LSS030','<bdi dir="ltr">CORS *</bdi> همراه credentials','high'),('LSS031','استثناهای CSRF','high'),('LSS040','اعتماد به همه‌ی پراکسی‌ها','medium')]),
  ('ابزار دیباگ', [('LSS050','گیت Telescope','high'),('LSS051','Debugbar','high'),('LSS052','Ignition solutions','high'),('LSS053','Horizon، Pulse و Log Viewer','high'),('LSS054','همین داشبورد','high')]),
  ('کد', [('LSS060','<bdi dir="ltr">$guarded = []</bdi> و <bdi dir="ltr">unguard()</bdi>','medium'),('LSS061','بدون <bdi dir="ltr">$fillable</bdi> و <bdi dir="ltr">$guarded</bdi>','low'),('LSS070','درون‌یابی در SQL خام','medium')]),
  ('مسیرها', [('LSS080','مسیر ورود بدون throttle','medium'),('LSS090','phpinfo و مسیرهای تست','high')]),
  ('رمزنگاری و وابستگی', [('LSS100','هش ضعیف رمز عبور','medium'),('LSS101','دامنه‌ها و انقضای Sanctum','medium'),('LSS110','composer audit','high')]),
  ('فرانت‌اند', [('LSS120','متغیرهای VITE_/MIX_* با نام حساس','high'),('LSS121','Source map در production','medium'),('LSS122','URL سرور dev Vite (public/hot) در production','high'),('LSS123','Inertia اشتراک‌گذاری کل مدل یا config/env','medium'),('LSS124','Inertia::render() دریافت مدل/collection کامل','medium'),('LSS125','Ziggy expose تمام مسیرها شامل admin','medium'),('LSS126','Sinkهای XSS (v-html، dangerouslySetInnerHTML، {!! !!})','medium')]),
 ],
}
SEV = {'en': {'high':'HIGH','medium':'MEDIUM','low':'LOW'}, 'fa': {'high':'بالا','medium':'متوسط','low':'کم'}}
CHECK_TEXT = {
 'en': ('30 checks, each with a fix and a docs link', 'Every check also documents how it can false-positive. Heuristics are labelled “review”.', 'review'),
 'fa': ('۳۰ بررسی، هر کدام با راه‌حل و لینک مستندات', 'هر بررسی توضیح می‌دهد کجا ممکن است اشتباه هشدار بدهد. موارد حدسی با برچسب «بازبینی» مشخص می‌شوند.', 'بازبینی'),
}

def checks(lang):
    d = DIAGRAM[lang]
    title, sub, review = CHECK_TEXT[lang]
    css = BASE_CSS.replace('%(font)s', d['font']) + """
.grid{display:grid;grid-template-columns:repeat(4,320px);gap:16px}
.g{background:rgba(22,27,34,.88);border:1px solid rgba(255,255,255,.09);border-radius:14px;padding:16px 16px 12px}
.gt{font-size:13px;letter-spacing:1.2px;text-transform:uppercase;color:#8B949E;font-weight:700;margin-bottom:10px}
.k{display:flex;align-items:center;gap:10px;padding:7px 0;border-top:1px solid rgba(255,255,255,.06);font-size:15px}
.k:first-of-type{border-top:0}
.id{font:12px "SF Mono",Menlo,monospace;color:#8B949E;flex:none}
.n{flex:1;color:#E6EDF3}
.s{font-size:11px;font-weight:800;padding:3px 8px;border-radius:6px;flex:none}
.high{background:rgba(255,107,91,.16);color:#FF8A7A}.medium{background:rgba(227,179,65,.16);color:#E3B341}.low{background:rgba(57,197,207,.16);color:#39C5CF}
.rv{font-size:11px;color:#8B949E;border:1px solid rgba(255,255,255,.15);border-radius:6px;padding:2px 6px;flex:none}
"""
    cards = []
    for name, rows in GROUPS[lang]:
        ks = ''.join(
            f'<div class="k"><span class="id" dir="ltr">{i}</span><span class="n">{n}</span>'
            + (f'<span class="rv">{review}</span>' if i in ('LSS061','LSS070') else '')
            + f'<span class="s {s}">{SEV[lang][s]}</span></div>' for i, n, s in rows)
        cards.append(f'<div class="g"><div class="gt">{name}</div>{ks}</div>')
    return f"""<!doctype html><html lang="{lang}" dir="{d['dir']}"><head><meta charset="utf-8"><style>{css}</style></head><body>
<div class="c"><h2>{title}</h2><p class="sub">{sub}</p><div class="grid">{''.join(cards)}</div></div></body></html>"""

for lang in ('en', 'fa'):
    sfx = '' if lang == 'en' else '-fa'
    open(f'{HERE}/how-it-works{sfx}.html', 'w').write(diagram(lang))
    open(f'{HERE}/checks{sfx}.html', 'w').write(checks(lang))
print('ok')
