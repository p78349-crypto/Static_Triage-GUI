"""Offline full-text search & line-anchor helpers for split HTML reports."""

from __future__ import annotations

import html
import json
from typing import Any


def add_line_anchors(text: str) -> tuple[str, list[tuple[int, str]]]:
    """Render plain text with #line-N spans and return (html, lines)."""
    esc = html.escape
    out: list[str] = []
    indexed: list[tuple[int, str]] = []
    for idx, raw_line in enumerate(text.splitlines(), start=1):
        out.append(
            f"<span id='line-{idx}' class='ln'>{esc(raw_line)}</span>"
        )
        stripped = raw_line.strip()
        if stripped:
            indexed.append((idx, stripped))
    return "\n".join(out), indexed


def extract_part_search_entries(
    part_filename: str,
    raw_lines: list[tuple[int, str]],
) -> list[dict[str, Any]]:
    """Build compact search index rows pointing to part_filename#line-N."""
    entries: list[dict[str, Any]] = []
    for line_no, text in raw_lines:
        clean = text.strip()
        if not clean:
            continue
        entries.append(
            {
                "p": part_filename,
                "l": line_no,
                "t": clean,
            }
        )
    return entries


def build_index_search_section(
    entries: list[dict[str, Any]],
) -> str:
    """Return offline HTML+JS global search box for split index pages."""
    payload = json.dumps(entries, ensure_ascii=False)
    payload = payload.replace("</", "<\\/")
    return (
        "<div class='search-box'>"
        "<h2>전체 검색 (모든 분할 파트)</h2>"
        "<div class='search-row'>"
        "<input id='gSearch' type='search' "
        "placeholder='파일명, SHA-256, URL, CAPA 룰, 문자열 검색...'>"
        "<span id='gCount' class='muted'></span>"
        "</div>"
        "<div id='gResults' class='search-results'></div>"
        "<div class='search-row'>"
        "<button id='gPrev' type='button' disabled>이전</button>"
        "<span id='gPage'></span>"
        "<button id='gNext' type='button' disabled>다음</button>"
        "</div>"
        "</div>"
        f"<script>const _IDX={payload};"
        "const _inp=document.getElementById('gSearch');"
        "const _res=document.getElementById('gResults');"
        "const _cnt=document.getElementById('gCount');"
        "const _prev=document.getElementById('gPrev');"
        "const _next=document.getElementById('gNext');"
        "const _page=document.getElementById('gPage');"
        "let _hits=[],_offset=0,_query='';"
        "function _esc(s){return s.replace(/[&<>\"']/g,"
        "c=>({'&':'&amp;','<':'&lt;','>':'&gt;',"
        "'\"':'&quot;',\"'\":'&#39;'}[c]));}"
        "function _render(){"
        "_cnt.textContent=_query?_hits.length+'건 일치':'';"
        "_prev.disabled=_offset===0;"
        "_next.disabled=_offset+200>=_hits.length;"
        "_page.textContent=_hits.length?"
        "(_offset+1)+'-'+Math.min(_offset+200,_hits.length):'';"
        "const html=[];"
        "for(const h of _hits.slice(_offset,_offset+200)){"
        "const href=_esc(encodeURIComponent(h.p))+'#line-'+h.l;"
        "const pos=h.t.toLowerCase().indexOf(_query);"
        "const snippet=h.t.slice(Math.max(0,pos-60),pos+_query.length+160);"
        "html.push('<a class=\"s-hit\" href=\"'+href+'\">'"
        "+'<b>'+_esc(h.p)+' : L'+h.l+'</b> '"
        "+_esc(snippet)+'</a>');}"
        "_res.innerHTML=html.join('')||(_query?"
        "'<div class=\"muted\">결과 없음</div>':'');}"
        "_inp.addEventListener('input',function(){"
        "_query=this.value.trim().toLowerCase();_offset=0;"
        "_hits=_query?_IDX.filter(h=>h.t.toLowerCase().includes(_query)):[];"
        "_render();});"
        "_prev.addEventListener('click',()=>{_offset=Math.max(0,_offset-200);_render();});"
        "_next.addEventListener('click',()=>{_offset+=200;_render();});"
        "</script>"
    )


def search_css_and_highlight_js() -> tuple[str, str]:
    """Return extra CSS and part-page hash-line highlight script."""
    css = (
        ".ln{display:block;scroll-margin-top:24px}"
        ".ln-hl{background:#fef08a;color:#111;border-radius:3px}"
        ".search-box{margin:16px 0;padding:12px;border:1px solid #cbd5e1;"
        "border-radius:8px;background:#f8fafc}"
        ".search-row{display:flex;gap:10px;align-items:center}"
        "#gSearch{flex:1;padding:7px 10px;border:1px solid #94a3b8;"
        "border-radius:6px;font-size:13px}"
        ".search-results{max-height:320px;overflow:auto;margin-top:8px;"
        "display:flex;flex-direction:column;gap:4px}"
        ".s-hit{display:block;padding:5px 8px;border:1px solid #e2e8f0;"
        "border-radius:6px;background:#fff;color:#0f172a;"
        "text-decoration:none;font-size:12px;word-break:break-all}"
        ".s-hit:hover{background:#eff6ff;border-color:#2563eb}"
    )
    js = (
        "<script>function _hlLine(){"
        "const h=location.hash||'';"
        "if(!h.startsWith('#line-'))return;"
        "document.querySelectorAll('.ln-hl').forEach("
        "e=>e.classList.remove('ln-hl'));"
        "const el=document.getElementById(h.slice(1));"
        "if(el){el.classList.add('ln-hl');"
        "el.scrollIntoView({block:'center'});}}"
        "window.addEventListener('hashchange',_hlLine);"
        "window.addEventListener('DOMContentLoaded',_hlLine);</script>"
    )
    return css, js
