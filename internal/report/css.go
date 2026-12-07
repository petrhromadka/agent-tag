package report

// css is the stylesheet of the HTML report. Colors are custom properties,
// so the charts (whose shapes use the same classes) follow the light and
// dark schemes together; printing always uses the light scheme.
const css = `
:root{--bg:#f4f6f8;--card:#fff;--text:#1a2027;--muted:#56616e;--line:#d8dee5;--soft:#eef1f4;
--on-bar:#fff;--on-bar-dk:#000;--shadow:0 1px 2px rgba(20,30,40,.06);
--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace;
--sans:system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;` + tokensLight + `}
@media (prefers-color-scheme:dark){:root{--bg:#0f1318;--card:#171c23;--text:#e7eaee;--muted:#9ba6b2;--line:#2c343e;--soft:#1e252d;
--on-bar:#0f1318;--shadow:none;` + tokensDark + `}}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 var(--sans);-webkit-font-smoothing:antialiased}
.skip{position:absolute;left:-999px;top:0;background:var(--card);color:var(--text);padding:8px 12px;z-index:9}
.skip:focus{left:8px;top:8px}
.page{max-width:980px;margin:0 auto;padding:28px 20px 56px}
.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
header.top{margin-bottom:22px}
.brand{display:flex;align-items:center;gap:7px;font:600 13px/1 var(--mono);color:var(--muted);letter-spacing:.02em;margin-bottom:14px}
.title-row{display:flex;flex-wrap:wrap;align-items:center;gap:10px 14px}
h1{font-size:30px;line-height:1.15;margin:0;letter-spacing:-.015em}
.status{font-size:13px;font-weight:600;padding:4px 11px;border-radius:99px;border:1px solid transparent}
.status.warn{background:var(--invalid-t);color:var(--invalid);border-color:currentColor}
.status.ok{background:var(--verified-t);color:var(--verified);border-color:currentColor}
.status.idle{background:var(--soft);color:var(--muted);border-color:var(--line)}
.meta{margin:8px 0 0;color:var(--muted);font-size:14px}
nav{display:flex;flex-wrap:wrap;gap:4px 18px;margin-top:16px;font-size:14px}
nav a{color:var(--muted);text-decoration:none;padding:2px 0;border-bottom:1px solid transparent}
nav a:hover,nav a:focus-visible{color:var(--text);border-bottom-color:currentColor}
section{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:20px 22px 22px;margin:0 0 18px;box-shadow:var(--shadow)}
h2{font-size:18px;line-height:1.25;margin:0 0 4px;letter-spacing:-.005em}
h3{font-size:15px;margin:22px 0 8px}
.sub{margin:0 0 14px;color:var(--muted);font-size:14px}
.lead{font-size:18px;line-height:1.4;margin:0 0 16px}
.empty-note{color:var(--muted);margin:8px 0 0}
.tiles{list-style:none;margin:0 0 14px;padding:0;display:grid;grid-template-columns:repeat(4,1fr);gap:10px}
.tile{border:1px solid var(--line);border-left-width:4px;border-radius:8px;padding:10px 12px 9px;display:flex;flex-direction:column;background:var(--card)}
.tile .n{font-size:30px;font-weight:700;line-height:1.1;font-variant-numeric:tabular-nums}
.tile .l{font-weight:600;font-size:14px;margin-top:2px}
.tile .note{font-size:12.5px;color:var(--muted)}
.tile.g-invalid{border-left-color:var(--invalid-f)}.tile.g-invalid .n{color:var(--invalid)}
.tile.g-untagged{border-left-color:var(--untagged-f)}.tile.g-untagged .n{color:var(--untagged)}
.tile.g-other{border-left-color:var(--other-f)}.tile.g-other .n{color:var(--other)}
.tile.g-verified{border-left-color:var(--verified-f)}.tile.g-verified .n{color:var(--verified)}
.tile.zero .n{color:var(--muted)}
.summary-bar{display:flex;gap:2px;height:30px}
.summary-bar span{min-width:20px;border-radius:3px;color:var(--on-bar);font:700 13px/30px var(--sans);text-align:center;overflow:hidden;background:var(--verified-f)}
.summary-bar .g-invalid{background:var(--invalid-f)}.summary-bar .g-untagged{background:var(--untagged-f);color:var(--on-bar-dk)}.summary-bar .g-other{background:var(--other-f)}
.g-invalid rect,rect.g-invalid{fill:var(--invalid-f)}
.g-untagged rect,rect.g-untagged{fill:var(--untagged-f)}
.g-other rect,rect.g-other{fill:var(--other-f)}
.g-verified rect,rect.g-verified{fill:var(--verified-f)}
.cards{list-style:none;margin:0;padding:0;display:grid;grid-template-columns:minmax(0,1fr);gap:10px}
.card{border:1px solid var(--line);border-left-width:4px;border-radius:8px;padding:12px 14px;background:var(--card)}
.card.g-invalid{border-left-color:var(--invalid-f)}.card.g-untagged{border-left-color:var(--untagged-f)}.card.g-other{border-left-color:var(--other-f)}
.card-head{display:flex;flex-wrap:wrap;align-items:baseline;gap:4px 10px}
.who{font-size:16px;overflow-wrap:anywhere}
.where,time{color:var(--muted);font-size:13.5px}
time{margin-left:auto;font-variant-numeric:tabular-nums}
.badge{display:inline-block;font-size:12px;font-weight:600;line-height:1.5;padding:1px 8px;border-radius:5px;overflow-wrap:anywhere}
td .badge{white-space:nowrap}
.badge.g-invalid{background:var(--invalid-t);color:var(--invalid)}
.badge.g-untagged{background:var(--untagged-t);color:var(--untagged)}
.badge.g-other{background:var(--other-t);color:var(--other)}
.badge.g-verified{background:var(--verified-t);color:var(--verified)}
.card,.actions li,.findings li,.problems li,.lead{overflow-wrap:anywhere}
.detail{margin:8px 0 0;font-size:14px}
.finding{margin:8px 0 0;font-size:14px}
.finding .badge{background:var(--untagged-t);color:var(--untagged)}
.finding.allowed .badge{background:var(--soft);color:var(--muted)}
.fw{margin:8px 0 0;font-size:13px}
.fw-label{color:var(--muted);margin-right:2px}
.fw-id{display:inline-block;margin:0 2px 2px 0;padding:0 6px;border-radius:4px;background:var(--soft);color:var(--text);text-decoration:none}
.findings .fw{margin:0}
.fw-groups h3{margin:14px 0 6px;font-size:13px;font-weight:600;color:var(--muted)}
.fw-groups h3:first-child{margin-top:4px}
.fw-chips{list-style:none;margin:0;padding:0;display:flex;flex-wrap:wrap;gap:6px 8px}
.fw-chips li{border:1px solid var(--line);border-radius:6px;background:var(--soft);padding:3px 9px;font-size:13px;overflow-wrap:anywhere}
.fw-chips code{font-weight:600}
.fw-chips .n{color:var(--muted);font-size:12px;margin-left:4px}
.facts{display:flex;flex-wrap:wrap;gap:4px 22px;margin:10px 0 0;font-size:13px}
.facts>div{display:flex;gap:6px;min-width:0}
.facts .wide{flex-basis:100%}
dt{color:var(--muted);flex:none}dd{margin:0;min-width:0;overflow-wrap:anywhere}
code,pre{font-family:var(--mono);font-size:12.5px}
code{overflow-wrap:anywhere}
.actions{margin:12px 0 0;padding:0;list-style:none;counter-reset:a;display:grid;grid-template-columns:minmax(0,1fr);gap:12px}
.actions li{counter-increment:a;position:relative;padding:0 0 0 38px}
.actions li:before{content:counter(a);position:absolute;left:0;top:0;width:26px;height:26px;border-radius:50%;background:var(--soft);color:var(--text);font-weight:700;font-size:13px;display:flex;align-items:center;justify-content:center}
.actions .sev1:before,.actions .sev2:before{background:var(--invalid-t);color:var(--invalid)}
.actions .sev3:before,.actions .sev4:before{background:var(--untagged-t);color:var(--untagged)}
.actions .sev5:before{background:var(--other-t);color:var(--other)}
.actions .sev7:before{background:var(--verified-t);color:var(--verified)}
.a-title{font-weight:600}
.actions p{margin:2px 0 0;color:var(--muted);font-size:14px}
pre{margin:7px 0 0;padding:7px 10px;background:var(--soft);border-radius:6px;overflow-x:auto}
.scroll{overflow-x:auto;margin:0 -4px;padding:0 4px}
table{border-collapse:collapse;width:100%;font-size:14px}
th,td{padding:7px 10px 7px 0;text-align:left;vertical-align:middle;border-bottom:1px solid var(--line)}
thead th{font-size:12.5px;font-weight:600;color:var(--muted);white-space:nowrap}
tbody th{font-weight:600}
tbody tr:last-child th,tbody tr:last-child td{border-bottom:0}
.num{text-align:right;font-variant-numeric:tabular-nums;padding-right:14px}
.dim{color:var(--muted)}
.nowrap{white-space:nowrap}
.mixcol{width:130px}
.mix{display:block}
.others{display:block;color:var(--muted);font-size:12.5px;font-weight:400;margin-top:1px}
td.g-invalid-c{color:var(--invalid);font-weight:700}td.g-untagged-c{color:var(--untagged);font-weight:700}td.g-other-c{color:var(--other);font-weight:700}td.g-verified-c{color:var(--verified)}
.g-invalid-h{color:var(--invalid)!important}.g-untagged-h{color:var(--untagged)!important}.g-other-h{color:var(--other)!important}.g-verified-h{color:var(--verified)!important}
.compact td,.compact th{padding-top:6px;padding-bottom:6px}
.cfg td{overflow-wrap:anywhere;vertical-align:top}.cfg td:first-child{white-space:nowrap}
.cloud td{vertical-align:top}.cloud tbody tr:not(.t-detail) td{border-bottom:0;padding-bottom:2px}.cloud .t-detail td{padding:0 0 9px;color:var(--muted);font-size:13px}.cloud .t-detail .fw{margin-left:6px}.cloud .t-agent{font-weight:600}.cloud .reason{display:block;margin-top:2px;color:var(--muted);font-size:12.5px;overflow-wrap:anywhere}.cloud-repos td{vertical-align:top}.cloud-commits td{vertical-align:top;overflow-wrap:anywhere}
.mine{font-size:11.5px;font-weight:600;color:var(--mine);background:var(--mine-t);border-radius:4px;padding:0 5px;margin-left:4px}
.more{color:var(--muted);font-size:13px;list-style:none}
.chart{margin:0}
.chg-bad{color:var(--invalid)}.chg-warn{color:var(--untagged)}.chg-info{color:var(--other)}.chg-good{color:var(--verified)}
.chg-n{font:600 12.5px var(--sans);color:var(--muted);border:1px solid var(--line);border-radius:99px;padding:1px 8px;margin-left:6px;vertical-align:middle}
.chg th[scope=row]{font-weight:600}
.timeline{display:block;width:100%;height:auto}
.timeline.narrow{display:none}
.timeline .grid{stroke:var(--line);stroke-width:1}
.timeline .axis{fill:var(--muted);font:12px var(--sans)}
.timeline .empty{fill:var(--line)}
.timeline .bar:hover rect{opacity:.82}
.tl-cards{list-style:none;margin:0;padding:0;display:grid;gap:12px}
.tl-card{padding:12px 14px 10px}
.tl-head{display:flex;flex-wrap:wrap;align-items:baseline;gap:4px 10px;margin-bottom:6px}
.tl-meta{color:var(--muted);font-size:13px}
.tl-facts{margin:2px 0 0;color:var(--muted);font-size:13px}
.agent-tl{display:block;width:100%;height:auto;max-width:720px}
.agent-tl.narrow{display:none}
.agent-tl .axis{fill:var(--muted);font:12px var(--sans)}
.agent-tl .axis.dim{font-style:italic}
.agent-tl .axis.on{fill:var(--on-bar);font-weight:600}
.agent-tl .axis.on.dk{fill:var(--on-bar-dk)}
.agent-tl .tl-launch{fill:var(--other-f)}
.agent-tl .tl-calls{fill:var(--other-f)}
.agent-tl .tl-gw{fill:var(--traffic-through-f)}
.agent-tl .tl-bad{fill:var(--traffic-refused-f);stroke:var(--traffic-refused-f);stroke-width:1}
.legend{display:flex;flex-wrap:wrap;gap:4px 16px;margin-top:6px;font-size:13px;color:var(--muted)}
.legend span{display:inline-flex;align-items:center;gap:6px}
.sw{width:11px;height:11px;border-radius:2px;display:inline-block}
.sw{color:var(--on-bar);font:700 9px/11px var(--sans);text-align:center}
.sw.g-invalid{background:var(--invalid-f)}.sw.g-untagged{background:var(--untagged-f);color:var(--on-bar-dk)}.sw.g-other{background:var(--other-f)}.sw.g-verified{background:var(--verified-f)}
.stats{list-style:none;margin:0 0 12px;padding:0;display:flex;flex-wrap:wrap;gap:8px 26px}
.stats li{display:flex;flex-direction:column}
.stats .n{font-size:22px;font-weight:700;font-variant-numeric:tabular-nums}
.stats .l{font-size:12.5px;color:var(--muted)}
.verdict-line{margin:0 0 12px;font-size:14px}
.findings,.problems{margin:0;padding-left:20px;font-size:14px}
.findings{list-style:none;padding-left:0}
.findings li{margin:0 0 6px}
.card .findings{margin-top:8px}
.facts code{word-break:break-all}
details>summary{cursor:pointer;list-style:none}
details>summary::-webkit-details-marker{display:none}
details>summary h2{display:inline-block}
details>summary:before{content:"\25B8";display:inline-block;width:1.1em;color:var(--muted);transition:transform .12s}
details[open]>summary:before{transform:rotate(90deg)}
details>summary:focus-visible{outline:2px solid var(--other-f);outline-offset:3px;border-radius:4px}
.count{font-weight:500;color:var(--muted);font-size:15px;margin-left:4px}
details>.scroll,details>.empty-note{margin-top:10px}
footer{color:var(--muted);font-size:13px;padding:4px 4px 0}
footer .fine{margin-top:10px}
a:focus-visible{outline:2px solid var(--other-f);outline-offset:2px}
` + tokensGlyphs + `@media screen and (min-width:721px){
.where b,.c-host,.nm{white-space:nowrap}
}
@media screen and (max-width:720px){
.page{padding:18px 12px 40px}
h1{font-size:25px}
section{padding:16px 14px 18px;border-radius:8px}
.tiles{grid-template-columns:repeat(2,1fr)}
.lead{font-size:16.5px}
time{margin-left:0;flex-basis:100%}
.timeline.wide{display:none}.timeline.narrow{display:block}
.agent-tl.wide{display:none}.agent-tl.narrow{display:block;max-width:340px}
.facts{flex-direction:column}
.num{padding-right:10px}
.stack thead{display:none}
.stack,.stack tbody{display:block}
.stack tr{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:1px 10px;padding:9px 0;border-bottom:1px solid var(--line)}
.stack tbody tr:last-child{border-bottom:0}
.stack td{display:block;border:0;padding:0}
.stack td.opt{display:none}
.stack .c-time{grid-column:1;grid-row:1;color:var(--muted);font-size:12.5px}
.stack .c-verdict,.stack .c-owner{grid-column:2;grid-row:1;text-align:right;font-size:13px}
.stack .c-agent{grid-column:1/-1;grid-row:2;font-weight:600}
.stack .c-host{grid-column:1/-1;grid-row:3;color:var(--muted);font-size:13px;overflow-wrap:anywhere}
.tcalls thead{display:none}
.tcalls,.tcalls tbody{display:block}
.tcalls tr{display:flex;flex-wrap:wrap;align-items:baseline;gap:2px 16px;padding:10px 0;border-bottom:1px solid var(--line)}
.tcalls tbody tr:last-child{border-bottom:0}
.tcalls td{display:block;border:0;padding:0;text-align:left}
.tcalls .t-agent{flex:1 1 0;min-width:0;font-weight:600}
.tcalls .t-verdict{flex:none;text-align:right}
.tcalls .t-host{flex:0 0 100%;order:1;color:var(--muted);font-size:13px;overflow-wrap:anywhere}
.tcalls .t-n{order:2;font-size:14px}
.tcalls .t-n:before{content:attr(data-label) " ";color:var(--muted);font-size:12.5px;font-weight:400}
.tcalls .t-tools{flex:0 0 100%;order:3;font-size:13px;overflow-wrap:anywhere}
.tcalls .t-time{flex:0 0 100%;order:4;color:var(--muted);font-size:12.5px}
.cloud tr.t-detail{border-bottom:1px solid var(--line);padding:0 0 9px;margin-top:-6px}.cloud tr:not(.t-detail){border-bottom:0;padding-bottom:4px}.cloud tbody tr:last-child{border-bottom:0}.cloud .t-req,.cloud .t-ev,.cloud .t-owner{flex:0 1 auto;order:2;font-size:13px;color:var(--muted)}.cloud .t-req:before{content:"by ";}.cloud .t-detail td{font-size:13px}
.entity thead{display:none}
.entity,.entity tbody{display:block}
.entity tr{display:flex;flex-wrap:wrap;align-items:baseline;gap:3px 18px;padding:10px 0;border-bottom:1px solid var(--line)}
.entity tbody tr:last-child{border-bottom:0}
.entity th,.entity td{display:block;border:0;padding:0;text-align:left}
.entity .row-name{flex:1 1 0;min-width:0}
.entity .e-total{flex:none;text-align:right}
.entity .e-total:after{content:" " attr(data-unit);color:var(--muted);font-size:12.5px}
.entity .mixcol{flex:0 0 100%;order:1;width:auto;padding:3px 0}
.entity .mixcol .mix{width:100%;height:10px}
.entity .dim{display:none}
.entity .e-g{order:2}
.entity .e-g:before{content:attr(data-label) " ";color:var(--muted);font-size:12.5px;font-weight:400}
.entity .e-g{font-size:14px}
}
@media print{
:root{--bg:#fff;--card:#fff;--text:#111;--muted:#444;--line:#bbb;--soft:#f0f0f0;--shadow:none;--on-bar:#fff;` + tokensLight + `}
*{-webkit-print-color-adjust:exact;print-color-adjust:exact}
body{font-size:11.5pt}
.page{max-width:none;padding:0}
nav,.skip{display:none}
section{box-shadow:none;break-inside:auto;border-radius:0;padding:10px 0 12px;border-width:0 0 1px;margin:0 0 6px}
.card,tr,figure,.actions li,.tile,.finding,.findings li,.problems li,.verdict-line,.stats,.legend,.summary-bar,.fw-chips li,pre,svg{break-inside:avoid}
.card .findings,.card .finding{break-before:avoid}
h2,h3{break-after:avoid}
.scroll{overflow:visible}
.timeline.wide,.agent-tl.wide{display:block!important}.timeline.narrow,.agent-tl.narrow{display:none!important}

details>summary:before{display:none}
a{color:inherit;text-decoration:none}
}
`
