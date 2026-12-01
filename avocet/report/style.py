"""CSS for the self-contained HTML report (no external assets)."""

CSS = """
:root{--bg:#0b1116;--panel:#111a21;--panel2:#17242d;--text:#e4edf2;--muted:#8ea3ae;--accent:#1fb6a6;--line:#1f2d37;
--critical:#ff4d5e;--high:#ff6b6b;--medium:#f5b942;--low:#4fc3f7;--info:#8ea3ae;--ink:#06100f}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);
font:14px/1.5 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:1240px;margin:0 auto;padding:32px 24px 64px}
header h1{margin:0 0 4px;font-size:26px;letter-spacing:.2px}
header h1 span{color:var(--accent)}
.sub{color:var(--muted)}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin:24px 0}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:14px 16px}
.card .n{font-size:28px;font-weight:700}
.card .l{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.08em}
h2{margin:40px 0 12px;font-size:18px;border-bottom:1px solid var(--line);padding-bottom:8px}
h3{margin:24px 0 8px;font-size:13px;color:var(--muted);text-transform:uppercase;letter-spacing:.08em}
table{width:100%;border-collapse:collapse}
th,td{text-align:left;padding:7px 10px;border-bottom:1px solid var(--line);vertical-align:top;font-size:13px}
th{font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted)}
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}
code{background:var(--panel2);padding:1px 5px;border-radius:5px;font-size:12px;word-break:break-all}
.mono{font-family:ui-monospace,Consolas,"Cascadia Mono",monospace;font-size:12.5px}
.badge{display:inline-block;padding:2px 9px;border-radius:999px;font-size:11px;font-weight:700;
text-transform:uppercase;letter-spacing:.06em;color:var(--ink);white-space:nowrap}
.alert{background:var(--panel);border:1px solid var(--line);border-left:4px solid var(--info);border-radius:10px;
padding:12px 16px;margin:10px 0}
.alert h4{margin:0 0 4px;font-size:15px}
.alert .meta{color:var(--muted);font-size:13px}
.alert ul{padding-left:18px;margin:8px 0 4px}
.alert .rule{color:var(--accent);font-weight:700;margin-right:8px}
.alert .advice{color:var(--text);margin-top:8px}
details{margin-top:6px}
summary{cursor:pointer;color:var(--muted);font-size:13px}
details div{margin-top:6px;color:var(--text)}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:16px}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:14px 16px}
.note{color:var(--muted);font-size:12px}
.s-critical{border-left-color:var(--critical)} .s-high{border-left-color:var(--high)}
.s-medium{border-left-color:var(--medium)}
.s-low{border-left-color:var(--low)} .s-info{border-left-color:var(--info)}
.b-critical{background:var(--critical)} .b-high{background:var(--high)} .b-medium{background:var(--medium)}
.b-low{background:var(--low)} .b-info{background:var(--info)}
.t-critical{color:var(--critical)} .t-high{color:var(--high)} .t-medium{color:var(--medium)}
.t-low{color:var(--low)} .t-info{color:var(--info)}
footer{margin-top:48px;color:var(--muted);font-size:12px;border-top:1px solid var(--line);padding-top:16px}
a{color:var(--accent);text-decoration:none}
@media (max-width:900px){.grid{grid-template-columns:1fr}}
"""
