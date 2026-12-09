CSS = """
:root{--bg:#0d1117;--card:#151b23;--line:#242c37;--text:#e6edf3;--mut:#8b96a5;--acc:#4f8cff}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--text);font:14px/1.55 Inter,system-ui,-apple-system,sans-serif}
a{color:var(--acc);text-decoration:none}a:hover{text-decoration:underline}
nav{position:sticky;top:0;z-index:5;background:#0d1117ee;backdrop-filter:blur(8px);border-bottom:1px solid var(--line)}
nav div{max-width:1100px;margin:0 auto;padding:0 20px;display:flex;gap:4px;align-items:center;overflow-x:auto}
nav b{margin-right:18px;letter-spacing:-.02em;white-space:nowrap}
nav a{color:var(--mut);padding:14px 12px;border-bottom:2px solid transparent;white-space:nowrap}
nav a.on{color:var(--text);border-color:var(--acc)}nav a:hover{text-decoration:none;color:var(--text)}
main{max-width:1100px;margin:0 auto;padding:30px 20px 70px}
h1{margin:0;font-size:28px;letter-spacing:-.025em}h2{margin:0 0 14px;font-size:15px}h3{margin:18px 0 8px;font-size:13px;color:var(--mut)}
.sub{color:var(--mut);margin:4px 0 22px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-bottom:16px}
.card,section{background:var(--card);border:1px solid var(--line);border-radius:12px}
.card{padding:16px}.card b{display:block;font-size:30px;letter-spacing:-.03em;line-height:1.15}
.card span{color:var(--mut);font-size:11px;text-transform:uppercase;letter-spacing:.07em}
.card small{display:block;color:var(--mut);margin-top:4px;font-size:12px}
section{padding:20px;margin-bottom:16px}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:16px}.grid2>section{margin:0}
.hero{display:flex;gap:24px;align-items:center}
.grade{width:96px;height:96px;border-radius:20px;display:grid;place-items:center;font-size:52px;font-weight:700;flex:none}
table{width:100%;border-collapse:collapse}
th{text-align:left;color:var(--mut);font-weight:500;font-size:12px;padding:8px;border-bottom:1px solid var(--line)}
td{padding:9px 8px;border-bottom:1px solid var(--line);vertical-align:top}tr:last-child td{border-bottom:0}
code{background:#222b38;padding:1px 6px;border-radius:5px;font-size:12px;margin-right:3px;display:inline-block}
pre{background:#0d1117;border:1px solid var(--line);border-radius:8px;padding:10px;overflow:auto;font-size:12px;white-space:pre-wrap;margin:6px 0}
details{margin:6px 0}summary{cursor:pointer;color:var(--mut)}
.sev{padding:2px 9px;border-radius:99px;font-size:11px;font-weight:600;white-space:nowrap}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:8px}
.muted{color:var(--mut)}.ref{color:var(--mut);font-size:12px}.adv{color:#aab4c2;font-size:12.5px}
.tag{font-size:11px;padding:2px 7px;border-radius:5px;margin-right:8px;font-weight:600}
.tag.add{background:#3ecf8e22;color:#3ecf8e}.tag.del{background:#ff4d6d22;color:#ff4d6d}.tag.warn{background:#f2b13b22;color:#f2b13b}.tag.ok{background:#5aa9f622;color:#5aa9f6}
ul.ch{list-style:none;margin:0;padding:0}ul.ch li{padding:5px 0}
.map,.chart{width:100%;height:auto}
.core{fill:var(--acc)}.core-t{fill:#fff;font-size:11px;text-anchor:middle}
.subnet{fill:#1d2531;stroke:var(--acc);stroke-width:1.5}.subnet-t{fill:var(--text);font-size:11px;text-anchor:middle}
.edge{stroke:#2f3a49;stroke-width:1.5}.edge.thin{stroke-width:1}
.node{stroke:#0d1117;stroke-width:2.5}.map a:hover .node{stroke:#fff}.label{fill:var(--mut);font-size:10px;text-anchor:middle}
.grid{stroke:#242c37}.ax{fill:var(--mut);font-size:10px}
.donut{width:150px;height:150px;flex:none}.donut-t{fill:var(--text);font-size:22px;font-weight:700}
.legend{display:flex;flex-wrap:wrap;gap:6px 16px;color:var(--mut);font-size:12px;margin-top:8px}.legend i{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:6px}.legend b{color:var(--text)}
.row{display:flex;gap:20px;align-items:center}
.bar{display:flex;align-items:center;gap:10px;margin:7px 0}.bn{width:130px;color:var(--mut);font-size:12.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.bc{width:60px;text-align:right;font-variant-numeric:tabular-nums}
.track{flex:1;height:8px;background:#222b38;border-radius:4px;overflow:hidden}.fill{height:100%;background:linear-gradient(90deg,#4f8cff,#7aa7ff);border-radius:4px}
.stk{display:flex;align-items:center;gap:10px;margin:6px 0}.stk a{width:130px;font-size:12.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.stkbar{flex:1;display:flex;height:10px;background:#1b222c;border-radius:5px;overflow:hidden}.stkbar span{display:block;height:100%}.stk b{width:28px;text-align:right}
.filters{display:flex;gap:8px;margin-bottom:12px;flex-wrap:wrap}
.filters button{background:#1b222c;color:var(--text);border:1px solid var(--line);border-radius:99px;padding:5px 13px;cursor:pointer;font:inherit;font-size:12px}
.filters button.on{background:var(--acc);border-color:var(--acc)}
.pill{display:inline-block;background:#222b38;border-radius:99px;padding:1px 9px;font-size:11px;color:var(--mut)}
.pill.kev{background:#ff4d6d33;color:#ff4d6d;font-weight:700}
.matrix{display:grid;grid-template-columns:repeat(6,minmax(150px,1fr));gap:10px;overflow-x:auto}
.tcol h3{margin:0 0 8px;color:var(--text)}.tech{background:#1b222c;border:1px solid var(--line);border-radius:8px;padding:8px;margin-bottom:6px;font-size:12px}
.tech b{color:var(--acc);margin-right:4px}.tech .pill{float:right}
footer{color:var(--mut);font-size:12px;text-align:center;margin-top:30px}
@media(max-width:760px){.grid2{grid-template-columns:1fr}.hero{flex-direction:column;align-items:flex-start}}
@media print{nav,.filters{display:none}body{background:#fff;color:#111}.card,section{border-color:#ccc;background:#fff;break-inside:avoid}.muted,.ref,.adv,th{color:#555}
.track,.stkbar{background:#e6e9ee}code,.pill,.tech{background:#eef1f5;color:#222}.donut-t,.legend b,.subnet-t{fill:#111;color:#111}.subnet{fill:#fff}.grid{stroke:#ddd}.ax,.label{fill:#555}.edge{stroke:#b9c0cb}.node{stroke:#fff}pre{background:#f6f8fa;border-color:#ddd}h1,h2,h3{color:#111}td,th{border-color:#e3e6eb}a{color:#1f5fd1}}
"""
