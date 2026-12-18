"""Terminal, JSON, CSV and HTML output."""
from __future__ import annotations

import csv
import io
import json
from html import escape


def to_text(forward, reverse) -> str:
    lines = []
    for f in forward:
        lines.append(f"\n{f.domain}" + ("" if f.exists else "  (does not exist)"))
        for r in f.records:
            lines.append(f"  {r.name:<38} {r.ttl:>7}  {r.type:<10} {r.value}")
        if f.reverse:
            lines.append("\n  Reverse")
            lines += [_reverse_line(r) for r in f.reverse]
        if f.findings:
            lines.append("\n  Findings")
            lines += [f"    [{x['level']}] {x['message']}" for x in f.findings]
        if f.errors:
            lines.append(f"\n  {len(f.errors)} lookup(s) failed, so results may be incomplete")
            lines += [f"    {k}: {v}" for k, v in list(f.errors.items())[:10]]
    if reverse:
        lines.append("\nReverse lookups")
        lines += [_reverse_line(r) for r in reverse]
    return "\n".join(lines).lstrip("\n")


def _reverse_line(r) -> str:
    if r.error:
        return f"    {r.ip:<39} error: {r.error}"
    if not r.hostnames:
        return f"    {r.ip:<39} no PTR"
    names = ", ".join(h + (" (confirmed)" if h in r.confirmed else " (unconfirmed)")
                      for h in r.hostnames)
    return f"    {r.ip:<39} {names}"


def _rows(forward, reverse):
    for f in forward:
        for r in f.records:
            yield [f.domain, r.name, r.type, r.ttl, r.value]
    for r in [x for f in forward for x in f.reverse] + reverse:
        for host in r.hostnames:
            yield [r.ip, r.ptr_name, "PTR", "", host]


def to_json(forward, reverse) -> str:
    return json.dumps({"forward": [f.to_dict() for f in forward],
                       "reverse": [r.to_dict() for r in reverse]}, indent=2)


def to_csv(forward, reverse) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["target", "name", "type", "ttl", "value"])
    for row in _rows(forward, reverse):
        # Neutralise spreadsheet formula injection from DNS data.
        writer.writerow(["'" + c if isinstance(c, str) and c.startswith(("=", "+", "-", "@")) else c for c in row])
    return buf.getvalue()


def _table(head, rows):
    cells = lambda tag, row: "".join(f"<{tag}>{escape(str(c))}</{tag}>" for c in row)
    body = "".join(f"<tr>{cells('td', r)}</tr>" for r in rows)
    return f"<div class=w><table><tr>{cells('th', head)}</tr>{body}</table></div>"


CSS = """:root{color-scheme:light dark}body{font:15px/1.5 system-ui,sans-serif;max-width:70rem;
margin:2rem auto;padding:0 1rem}.w{overflow-x:auto}table{border-collapse:collapse;width:100%}
td,th{text-align:left;vertical-align:top;padding:.3rem .8rem .3rem 0;border-bottom:1px solid #8884;
overflow-wrap:anywhere}td{font-family:ui-monospace,monospace;font-size:13px}
input{font:inherit;padding:.4rem;width:100%;box-sizing:border-box}"""
JS = """q.oninput=()=>document.querySelectorAll('tr').forEach(r=>{
if(r.querySelector('td'))r.hidden=!r.textContent.toLowerCase().includes(q.value.toLowerCase())})"""


def to_html(forward, reverse) -> str:
    rev_rows = lambda items: [[r.ip, ", ".join(r.hostnames) or r.error or "no PTR",
                               ", ".join(r.confirmed) or "-"] for r in items]
    head = ["Address", "PTR", "Forward-confirmed"]
    parts = []
    for f in forward:
        parts.append(f"<h2>{escape(f.domain)}</h2>")
        if f.findings:
            parts.append(_table(["Level", "Finding"], [[x["level"], x["message"]] for x in f.findings]))
        parts.append("<h3>Records</h3>" + _table(
            ["Name", "TTL", "Type", "Value"], [[r.name, r.ttl, r.type, r.value] for r in f.records]))
        if f.reverse:
            parts.append("<h3>Reverse</h3>" + _table(head, rev_rows(f.reverse)))
        if f.errors:
            parts.append("<h3>Failed lookups</h3>" + _table(["Query", "Error"], f.errors.items()))
    if reverse:
        parts.append("<h2>Reverse lookups</h2>" + _table(head, rev_rows(reverse)))
    return ("<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width'>"
            f"<title>DNS report</title><style>{CSS}</style><h1>DNS report</h1>"
            f"<input id=q placeholder='Filter rows' aria-label='Filter rows'>{''.join(parts)}"
            f"<script>{JS}</script>")


FORMATS = {"text": to_text, "json": to_json, "csv": to_csv, "html": to_html}
