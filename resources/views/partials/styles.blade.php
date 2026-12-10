<style @if($nonce) nonce="{{ $nonce }}" @endif>
:root {
    --bg: #f6f7fb; --surface: #ffffff; --surface-2: #f1f3f8; --border: #e3e6ee; --text: #121826; --muted: #5d6476;
    --brand: #e0161b; --brand-2: #ff5a3c; --navy: #0b1020;
    --high: #d92d3a; --high-bg: #fde8ea; --medium: #b45309; --medium-bg: #fef3e2; --low: #1d6fe0; --low-bg: #e6f0ff;
    --ok: #1a7f4b; --ok-bg: #e3f5ec; --code-bg: #0d1222; --code-text: #e6e9f2; --code-hl: rgba(255, 90, 60, .18);
    --radius: 12px; --shadow: 0 1px 2px rgba(16, 24, 40, .05), 0 1px 3px rgba(16, 24, 40, .06);
    --font: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
    --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace;
    color-scheme: light;
}
[data-theme="dark"] {
    --bg: #0a0e1a; --surface: #111729; --surface-2: #182036; --border: #232c45; --text: #e7eaf3; --muted: #9aa3b8;
    --high: #ff6b74; --high-bg: rgba(255, 107, 116, .13); --medium: #f5b14a; --medium-bg: rgba(245, 177, 74, .13);
    --low: #6aa8ff; --low-bg: rgba(106, 168, 255, .13); --ok: #4cc38a; --ok-bg: rgba(76, 195, 138, .13);
    --shadow: none; color-scheme: dark;
}
html[lang="fa"] { --font: "Vazirmatn", "Vazir", Tahoma, ui-sans-serif, system-ui, sans-serif; }
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--text); font: 14px/1.6 var(--font); -webkit-font-smoothing: antialiased; }
a { color: inherit; text-decoration: none; }
a.link { color: var(--low); } a.link:hover { text-decoration: underline; }
a.link svg { width: 15px; height: 15px; vertical-align: -3px; }
code, pre, .mono { font-family: var(--mono); font-size: 12.5px; }
code.inline { background: var(--surface-2); border: 1px solid var(--border); border-radius: 6px; padding: 1px 6px; }
h1 { font-size: 22px; line-height: 1.3; margin: 0; letter-spacing: -.01em; }
h2 { font-size: 15px; margin: 0 0 12px; }
.muted { color: var(--muted); }
.small { font-size: 12.5px; }

.shell { display: grid; grid-template-columns: 236px 1fr; min-height: 100vh; }
.sidebar { background: var(--navy); color: #cdd3e3; padding: 20px 14px; position: sticky; top: 0; height: 100vh; display: flex; flex-direction: column; gap: 4px; }
.brand { display: flex; align-items: center; gap: 10px; padding: 4px 8px 18px; color: #fff; font-weight: 650; font-size: 15px; }
.brand svg { width: 30px; height: 30px; flex: none; }
.brand small { display: block; font-weight: 400; color: #8f98b3; font-size: 11.5px; }
.nav a { display: flex; align-items: center; gap: 10px; padding: 8px 10px; border-radius: 8px; color: #b8c0d6; font-weight: 500; }
.nav a:hover { background: rgba(255, 255, 255, .06); color: #fff; }
.nav a.active { background: linear-gradient(90deg, rgba(255, 90, 60, .22), rgba(224, 22, 27, .08)); color: #fff; box-shadow: inset 3px 0 0 var(--brand-2); }
[dir="rtl"] .nav a.active { background: linear-gradient(270deg, rgba(255, 90, 60, .22), rgba(224, 22, 27, .08)); box-shadow: inset -3px 0 0 var(--brand-2); }
.nav svg { width: 17px; height: 17px; opacity: .85; }
.sidebar .spacer { flex: 1; }
.sidebar .env { margin: 0 8px; padding: 10px 12px; border-radius: 10px; background: rgba(255, 255, 255, .05); font-size: 12px; color: #8f98b3; }
.sidebar .env b { color: #fff; font-weight: 600; }

.main { min-width: 0; }
.topbar { display: flex; align-items: center; justify-content: space-between; gap: 16px; padding: 18px 32px; border-bottom: 1px solid var(--border); background: var(--surface); position: sticky; top: 0; z-index: 5; }
.topbar .actions { display: flex; align-items: center; gap: 8px; }
.content { padding: 28px 32px 48px; max-width: 1240px; }

.btn { display: inline-flex; align-items: center; gap: 8px; height: 36px; padding: 0 14px; border-radius: 9px; border: 1px solid var(--border); background: var(--surface); color: var(--text); font: inherit; font-weight: 550; cursor: pointer; white-space: nowrap; }
.btn:hover { background: var(--surface-2); }
.btn svg { width: 16px; height: 16px; }
.btn-primary { background: linear-gradient(135deg, var(--brand-2), var(--brand)); border-color: transparent; color: #fff; box-shadow: 0 1px 2px rgba(224, 22, 27, .3); }
.btn-primary:hover { filter: brightness(1.05); background: linear-gradient(135deg, var(--brand-2), var(--brand)); }
.btn-primary[disabled] { opacity: .7; cursor: progress; }
.btn-ghost { border-color: transparent; background: transparent; }
.btn-sm { height: 30px; padding: 0 10px; font-size: 12.5px; }

.card { background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); box-shadow: var(--shadow); }
.card-body { padding: 18px 20px; }
.card-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 14px 20px; border-bottom: 1px solid var(--border); }
.card-head h2 { margin: 0; }
.grid { display: grid; gap: 16px; }
.grid-4 { grid-template-columns: repeat(4, minmax(0, 1fr)); }
.grid-2 { grid-template-columns: minmax(0, 1.6fr) minmax(0, 1fr); }
.stack { display: grid; gap: 16px; grid-template-columns: minmax(0, 1fr); align-content: start; }
.grid > *, .stack > * { min-width: 0; }

.stat { padding: 16px 18px; position: relative; overflow: hidden; }
.stat .label { display: flex; align-items: center; gap: 8px; color: var(--muted); font-weight: 550; font-size: 12.5px; }
.stat .value { font-size: 30px; font-weight: 700; letter-spacing: -.02em; margin-top: 4px; }
.stat::after { content: ""; position: absolute; inset-inline-start: 0; top: 0; bottom: 0; width: 3px; background: var(--accent, var(--border)); }
.dot { width: 8px; height: 8px; border-radius: 50%; background: var(--accent, var(--muted)); display: inline-block; }

.badge { display: inline-flex; align-items: center; gap: 6px; height: 22px; padding: 0 9px; border-radius: 999px; font-size: 11.5px; font-weight: 650; white-space: nowrap; }
.sev-high { --accent: var(--high); } .sev-medium { --accent: var(--medium); } .sev-low { --accent: var(--low); }
.badge.sev-high { color: var(--high); background: var(--high-bg); }
.badge.sev-medium { color: var(--medium); background: var(--medium-bg); }
.badge.sev-low { color: var(--low); background: var(--low-bg); }
.badge.kind { color: var(--muted); background: var(--surface-2); border: 1px solid var(--border); }
.badge.ok { color: var(--ok); background: var(--ok-bg); }
.badge.prod { color: #8a5cf6; background: rgba(138, 92, 246, .12); }
.id { font-family: var(--mono); font-size: 12px; font-weight: 600; color: var(--muted); }

.flash { padding: 12px 16px; border-radius: 10px; margin-bottom: 18px; font-weight: 550; border: 1px solid; }
.flash.status { background: var(--ok-bg); color: var(--ok); border-color: transparent; }
.flash.error { background: var(--high-bg); color: var(--high); border-color: transparent; }
.notice { padding: 12px 16px; border-radius: 10px; background: var(--surface-2); border: 1px solid var(--border); color: var(--muted); font-size: 13px; }
.notice.warn { background: var(--medium-bg); color: var(--medium); border-color: transparent; }

.list { list-style: none; margin: 0; padding: 0; }
.list > li + li { border-top: 1px solid var(--border); }
.row-link { display: grid; grid-template-columns: auto 1fr auto; gap: 14px; align-items: center; padding: 13px 20px; }
.row-link:hover { background: var(--surface-2); }
.row-link .title { font-weight: 600; }
.row-link .msg { color: var(--muted); font-size: 13px; overflow: hidden; text-overflow: ellipsis; display: -webkit-box; -webkit-line-clamp: 2; -webkit-box-orient: vertical; }
.loc { font-family: var(--mono); font-size: 12px; color: var(--muted); direction: ltr; unicode-bidi: isolate; overflow-wrap: anywhere; }
.row-link .loc { max-width: 260px; text-align: end; }

table.table { width: 100%; border-collapse: collapse; }
.table th { text-align: start; font-size: 12px; font-weight: 600; color: var(--muted); padding: 10px 16px; border-bottom: 1px solid var(--border); background: var(--surface-2); }
.table td { padding: 12px 16px; border-bottom: 1px solid var(--border); vertical-align: top; }
.table tr:last-child td { border-bottom: 0; }
.table tr.clickable:hover td { background: var(--surface-2); cursor: pointer; }

.filters { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; padding: 14px 16px; }
.input, select.input { height: 36px; border: 1px solid var(--border); background: var(--surface); color: var(--text); border-radius: 9px; padding: 0 12px; font: inherit; }
.input.grow { flex: 1; min-width: 220px; }
.chip { display: inline-flex; align-items: center; gap: 6px; height: 32px; padding: 0 12px; border-radius: 999px; border: 1px solid var(--border); cursor: pointer; user-select: none; font-weight: 550; font-size: 12.5px; }
.chip input { display: none; }
.chip:has(input:checked) { border-color: var(--accent); background: var(--surface-2); box-shadow: inset 0 0 0 1px var(--accent); }

.chart { width: 100%; height: 190px; display: block; }
.legend { display: flex; gap: 14px; font-size: 12px; color: var(--muted); }
.legend span { display: inline-flex; align-items: center; gap: 6px; }

.code { background: var(--code-bg); color: var(--code-text); border-radius: 10px; overflow: auto; direction: ltr; text-align: left; }
.code table { border-collapse: collapse; width: 100%; }
.code td { padding: 0 14px; white-space: pre; font-family: var(--mono); font-size: 12.5px; line-height: 1.7; }
.code td.n { width: 1%; color: #5f6987; text-align: right; user-select: none; padding-inline-end: 8px; }
.code tr.hl td { background: var(--code-hl); } .code tr.hl td.n { color: #ffb4a6; box-shadow: inset 3px 0 0 var(--brand-2); }
pre.copyable { margin: 0; padding: 14px 16px; background: var(--surface-2); border: 1px solid var(--border); border-radius: 10px; overflow: auto; direction: ltr; text-align: left; }
.copy-wrap { position: relative; }
.copy-wrap .btn { position: absolute; top: 8px; right: 8px; }
.copy-wrap pre.copyable { padding-right: 76px; }
bdi[dir="ltr"] { unicode-bidi: isolate; }

.section-title { font-size: 12px; text-transform: uppercase; letter-spacing: .06em; color: var(--muted); font-weight: 650; margin: 0 0 8px; }
html[lang="fa"] .section-title { text-transform: none; letter-spacing: 0; font-size: 13px; }
.prose p { margin: 0 0 10px; } .prose ul { margin: 0; padding-inline-start: 18px; } .prose li + li { margin-top: 6px; }
.ltr { direction: ltr; unicode-bidi: isolate; }
.empty { text-align: center; padding: 56px 24px; }
.empty svg { width: 56px; height: 56px; margin-bottom: 8px; }
.footer { margin-top: 36px; color: var(--muted); font-size: 12px; }
.check-card { padding: 18px 20px; }
.check-card h3 { margin: 6px 0 6px; font-size: 15px; }
.check-meta { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
details summary { cursor: pointer; color: var(--muted); font-weight: 550; font-size: 13px; }
details[open] summary { margin-bottom: 8px; }

.grid-checks { grid-template-columns: repeat(auto-fill, minmax(340px, 1fr)); }
.mt-10 { margin-top: 10px; } .mt-12 { margin-top: 12px; } .mt-14 { margin-top: 14px; } .mt-16 { margin-top: 16px; }
.big { font-size: 18px; font-weight: 650; } .min-0 { min-width: 0; } .stack.tight { gap: 10px; }
.empty.compact { padding: 32px; } .error-list { margin: 6px 0 0; padding-inline-start: 18px; }
.flip-rtl { } [dir="rtl"] .flip-rtl { transform: scaleX(-1); }

@media (max-width: 1000px) {
    .shell { grid-template-columns: 1fr; }
    .sidebar { position: static; height: auto; flex-direction: row; flex-wrap: wrap; align-items: center; }
    .sidebar .spacer, .sidebar .env { display: none; }
    .nav { display: flex; gap: 4px; }
    .brand { padding: 4px 8px; }
    .grid-4 { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    .grid-2 { grid-template-columns: minmax(0, 1fr); }
    .row-link { grid-template-columns: auto minmax(0, 1fr); }
    .row-link .loc { grid-column: 2; text-align: start; max-width: none; }
    .content, .topbar { padding-inline: 18px; }
}
</style>
