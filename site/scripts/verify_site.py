#!/usr/bin/env python3
"""Verify Starlight build output, EN/ES parity, SVGs, TerminalCasts, style, and repo hygiene."""
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / "site/src/content/docs"
DIST = ROOT / "site/dist"
PUBLIC = ROOT / "site/public"
LOCKFILE = ROOT / "site/package-lock.json"

errors = []
warnings = []


def check_parity():
    en_files = sorted(
        str(p.relative_to(DOCS))
        for p in DOCS.rglob("*.md*")
        if not str(p.relative_to(DOCS)).startswith("es/")
    )
    es_files = sorted(
        str(p.relative_to(DOCS / "es")) for p in (DOCS / "es").rglob("*.md*")
    )
    en_set, es_set = set(en_files), set(es_files)
    for f in sorted(en_set - es_set):
        errors.append(f"[PARITY] Missing ES mirror for {f}")
    for f in sorted(es_set - en_set):
        errors.append(f"[PARITY] Missing EN mirror for es/{f}")
    print(f"[PARITY] EN={len(en_files)}, ES={len(es_files)}")


def check_casts():
    cast_re = re.compile(r"<TerminalCast\b([^>]+)/?>")
    attr_re = re.compile(r'(\w+)=(?:"([^"]*)"|\{([^}]*)\})')
    checked = 0
    for mdx in sorted(DOCS.rglob("*.mdx")):
        text = mdx.read_text()
        for m in cast_re.finditer(text):
            attrs = {}
            for am in attr_re.finditer(m.group(1)):
                attrs[am.group(1)] = am.group(2) if am.group(2) is not None else am.group(3)
            src = attrs.get("src", "")
            poster = float(attrs.get("posterSec", "0"))
            title = attrs.get("title", "")
            if ":" in title:
                warnings.append(f"[CAST-TITLE] Colon in TerminalCast title in {mdx.relative_to(DOCS)}: {title!r}")
            cast_path = PUBLIC / src.lstrip("/")
            if not cast_path.exists():
                errors.append(f"[CAST] Missing cast file {src} referenced in {mdx.relative_to(DOCS)}")
                continue
            lines = [ln for ln in cast_path.read_text().splitlines() if ln.strip()]
            dur = 0.0
            for ln in lines[1:]:
                ev = json.loads(ln)
                if isinstance(ev, list) and ev:
                    dur = max(dur, float(ev[0]))
            if poster <= 0 or poster >= dur:
                errors.append(
                    f"[CAST] posterSec={poster} out of (0, {dur:.2f}) in {mdx.relative_to(DOCS)} ({src})"
                )
            checked += 1
    print(f"[CAST] Checked {checked} TerminalCast usages")


def check_html_links_and_ssr():
    if not DIST.is_dir():
        errors.append("[HTML] site/dist does not exist; run 'npm run build' in site/ first")
        return

    html_files = sorted(DIST.rglob("*.html"))
    href_re = re.compile(r'href="([^"]+)"')
    id_re = re.compile(r'\bid="([^"]+)"')
    tcast_screen_re = re.compile(
        r'<pre[^>]*class="[^"]*tcast-screen[^"]*"[^>]*><code[^>]*>(.*?)</code></pre>', re.S
    )

    page_ids = {hf: set(id_re.findall(hf.read_text())) for hf in html_files}

    tcast_count = 0
    for hf in html_files:
        rel = str(hf.relative_to(DIST))
        html = hf.read_text()

        for sm in tcast_screen_re.finditer(html):
            tcast_count += 1
            raw_inner = re.sub(r"<[^>]+>", "", sm.group(1)).strip()
            if not raw_inner:
                errors.append(f"[SSR] Empty TerminalCast pre screen in {rel}")
            else:
                last_line = raw_inner.splitlines()[-1].strip()
                if last_line == "$" or re.match(r"^\$\s+\S", last_line):
                    errors.append(
                        f"[SSR-POSTER] TerminalCast in {rel} ends on bare/partial prompt: {last_line!r}"
                    )
                elif re.match(r"^=== .+ ===$", last_line):
                    errors.append(
                        f"[SSR-POSTER] TerminalCast in {rel} ends on bare section header: {last_line!r}"
                    )

        main_m = re.search(r"<main\b[^>]*>(.*?)</main>", html, re.S)
        main_html = main_m.group(1) if main_m else html
        is_es = rel.startswith("es/")

        for hm in href_re.finditer(html):
            href = hm.group(1)
            if not href.startswith("/agents.net"):
                continue
            path_part, _, frag = href.partition("#")
            sub = path_part[len("/agents.net"):].lstrip("/")
            cand = DIST / sub
            target_html = None
            if cand.is_file():
                target_html = cand if cand.suffix == ".html" else None
            elif (cand / "index.html").is_file():
                target_html = cand / "index.html"
            elif sub == "" and (DIST / "index.html").is_file():
                target_html = DIST / "index.html"
            else:
                errors.append(f"[LINK] Broken internal link {href} in {rel}")
                continue
            if frag and target_html is not None:
                ids = page_ids.get(target_html, set())
                if frag not in ids and unquote(frag) not in ids:
                    errors.append(
                        f"[ANCHOR] Missing #{frag} on {target_html.relative_to(DIST)} (linked from {rel})"
                    )

        for hm in href_re.finditer(main_html):
            href = hm.group(1)
            if not href.startswith("/agents.net/"):
                continue
            sub = href[len("/agents.net/"):].split("#")[0]
            if any(
                sub.startswith(p)
                for p in (
                    "_astro/",
                    "casts/",
                    "favicon",
                    "pagefind/",
                    "llms.txt",
                    "llms-full.txt",
                    "og-card.png",
                    "robots.txt",
                )
            ):
                continue
            if rel in ("404.html", "es/404/index.html"):
                continue
            if is_es and not sub.startswith("es/"):
                errors.append(f"[LOCALE] ES page {rel} links to EN path {href}")
            elif not is_es and sub.startswith("es/"):
                errors.append(f"[LOCALE] EN page {rel} links to ES path {href}")

        if 'class="tcast ' in html or "tcast-header" in html:
            if 'class="tcast-header"' in html and 'tcast-header" data-pagefind-ignore' not in html and 'data-pagefind-ignore' not in html:
                errors.append(f"[PAGEFIND] Missing data-pagefind-ignore on TerminalCast chrome in {rel}")

    print(f"[HTML] Checked {len(html_files)} pages, {tcast_count} SSR TerminalCasts")


def check_discoverability():
    if not DIST.is_dir():
        return
    required = [
        ("og-card.png", 5000),
        ("robots.txt", 20),
        ("llms.txt", 500),
        ("llms-full.txt", 20000),
    ]
    for name, min_bytes in required:
        p = DIST / name
        if not p.is_file():
            errors.append(f"[DISCOVER] Missing site/dist/{name}")
        elif p.stat().st_size < min_bytes:
            errors.append(f"[DISCOVER] site/dist/{name} too small ({p.stat().st_size} < {min_bytes} bytes)")

    for idx in ("index.html", "es/index.html"):
        p = DIST / idx
        if p.is_file():
            html = p.read_text()
            if 'property="og:image"' not in html:
                errors.append(f"[DISCOVER] Missing og:image meta tag in {idx}")
            if "og-card.png" not in html:
                errors.append(f"[DISCOVER] Missing og-card.png reference in {idx}")

    for f404 in ("404.html", "es/404/index.html"):
        p = DIST / f404
        if not p.is_file():
            errors.append(f"[DISCOVER] Missing 404 page {f404}")
        elif "noindex" not in p.read_text():
            errors.append(f"[DISCOVER] Missing noindex meta tag in {f404}")

    es_sample = DIST / "es/stack/overview/index.html"
    if es_sample.is_file():
        es_html = es_sample.read_text()
        if "Empieza aquí" not in es_html or "Sin root" not in es_html:
            errors.append("[I18N] Spanish sidebar labels missing in es/stack/overview/index.html")
        if ">Start Here<" in es_html:
            errors.append("[I18N] English 'Start Here' leaked into Spanish sidebar")

    llms_full = DIST / "llms-full.txt"
    if llms_full.is_file():
        lf = llms_full.read_text()
        for bad in ("<a href=", "<details", "<LinkCard", "&amp;"):
            if bad in lf:
                errors.append(f"[LLMS] Raw markup {bad!r} leaked into site/dist/llms-full.txt")

    print("[DISCOVER] Verified og-card.png, robots.txt, llms.txt, llms-full.txt, OG meta, ES sidebar, and 404 noindex")


def check_svgs():
    if not DIST.is_dir():
        return
    fig_re = re.compile(r'<figure class="diagram-figure"[^>]*>(.*?)</figure>', re.S)
    svg_re = re.compile(r"(<svg\b[^>]*>.*?</svg>)", re.S)
    tr_re = re.compile(r"translate\(\s*([+-]?[0-9.]+)(?:[\s,]+([+-]?[0-9.]+))?\s*\)")
    total_svgs = 0
    seen_issues = set()

    for hf in sorted(DIST.rglob("*.html")):
        rel = str(hf.relative_to(DIST))
        html = hf.read_text()
        for fm in fig_re.finditer(html):
            sm = svg_re.search(fm.group(1))
            if not sm:
                errors.append(f"[SVG] diagram-figure without <svg> in {rel}")
                continue
            total_svgs += 1
            try:
                root = ET.fromstring(sm.group(1))
            except ET.ParseError as e:
                errors.append(f"[SVG] XML parse error in {rel}: {e}")
                continue

            vb = root.attrib.get("viewBox", "")
            parts = [float(p) for p in vb.split()] if vb else []
            if len(parts) != 4:
                errors.append(f"[SVG] Missing/invalid viewBox in {rel}")
                continue
            vx, vy, vw, vh = parts

            has_title = any(el.tag.endswith("title") and (el.text or "").strip() for el in root)
            if not has_title and not root.attrib.get("aria-label"):
                warnings.append(f"[SVG] Missing <title> or aria-label in {rel}")

            rects = []
            texts = []

            def walk(el, ox, oy):
                tr = el.attrib.get("transform", "")
                for tm in tr_re.finditer(tr):
                    ox += float(tm.group(1))
                    oy += float(tm.group(2) or "0")
                tag = el.tag.split("}")[-1]
                if tag == "rect":
                    try:
                        rx = ox + float(el.attrib.get("x", "0"))
                        ry = oy + float(el.attrib.get("y", "0"))
                        rw = float(el.attrib.get("width", "0"))
                        rh = float(el.attrib.get("height", "0"))
                        if rw > 10 and rh > 10:
                            rects.append((rx, ry, rx + rw, ry + rh))
                    except ValueError:
                        pass
                elif tag == "text":
                    texts.append((el, ox, oy))
                for child in el:
                    walk(child, ox, oy)

            walk(root, 0.0, 0.0)

            for el, ox, oy in texts:
                txt = "".join(el.itertext()).strip()
                if not txt:
                    continue
                if "&amp;" in txt or "&lt;" in txt or "&gt;" in txt:
                    key = (rel, "ENTITY", txt)
                    if key not in seen_issues:
                        seen_issues.add(key)
                        errors.append(f"[SVG-ENTITY] Double-escaped XML entity in {rel}: {txt!r}")
                try:
                    tx = ox + float(el.attrib.get("x", "0"))
                    ty = oy + float(el.attrib.get("y", "0"))
                except ValueError:
                    continue
                fs = float(re.sub(r"[^0-9.]", "", el.attrib.get("font-size", "12")) or "12")
                cls = el.attrib.get("class", "")
                ff = el.attrib.get("font-family", "")
                is_mono = ("mono" in cls) or ("mono" in ff.lower()) or ("code" in cls)
                char_w = fs * (0.61 if is_mono else 0.54)
                est_w = len(txt) * char_w
                anchor = el.attrib.get("text-anchor", "start")
                if anchor == "middle":
                    x0, x1 = tx - est_w / 2, tx + est_w / 2
                elif anchor == "end":
                    x0, x1 = tx - est_w, tx
                else:
                    x0, x1 = tx, tx + est_w

                if x0 < vx - 2 or x1 > vx + vw + 2:
                    key = (rel, txt)
                    if key not in seen_issues:
                        seen_issues.add(key)
                        errors.append(
                            f"[SVG-OVERFLOW-VB] {rel}: {txt!r} est=[{x0:.1f},{x1:.1f}] outside [0,{vw:.1f}] (fs={fs})"
                        )
                else:
                    cy = ty - fs * 0.3
                    cands = [
                        r for r in rects
                        if r[0] <= tx <= r[2] and r[1] <= cy <= r[3] and (r[2] - r[0]) < vw * 0.92
                    ]
                    if cands:
                        box = min(cands, key=lambda r: (r[2] - r[0]) * (r[3] - r[1]))
                        if x0 < box[0] - 4 or x1 > box[2] + 4:
                            key = (rel, txt)
                            if key not in seen_issues:
                                seen_issues.add(key)
                                warnings.append(
                                    f"[SVG-BOX-TIGHT] {rel}: {txt!r} est=[{x0:.1f},{x1:.1f}] vs rect=[{box[0]:.1f},{box[2]:.1f}] (fs={fs})"
                                )

    print(f"[SVG] Validated {total_svgs} rendered diagram SVGs")


def check_prose_and_style():
    bold_bullet_re = re.compile(r"^\s*[-*]\s+\*\*[^*]+\*\*\s*:|^\s*[-*]\s+\*\*[^*]+:\*\*", re.M)
    heading_colon_re = re.compile(r"^(#{1,3})\s+(.+:.+)$", re.M)
    title_colon_re = re.compile(r"^title:\s*(.+:.+)$", re.M)
    escaped_dollar_re = re.compile(r"\\\$")

    for mdx in sorted(DOCS.rglob("*.mdx")):
        rel = str(mdx.relative_to(DOCS))
        raw = mdx.read_text()
        is_es = rel.startswith("es/")
        no_code = re.sub(r"```.*?```", "", raw, flags=re.S)

        if "\u2014" in no_code or "\u2013" in no_code:
            for i, ln in enumerate(raw.splitlines(), 1):
                if "\u2014" in ln or "\u2013" in ln:
                    errors.append(f"[DASH] Em/en dash in {rel}:{i}: {ln.strip()[:90]}")

        if escaped_dollar_re.search(no_code):
            for i, ln in enumerate(raw.splitlines(), 1):
                if "\\$" in ln:
                    errors.append(f"[DOLLAR] Escaped \\$ in {rel}:{i}: {ln.strip()[:90]}")

        for m in title_colon_re.finditer(raw):
            warnings.append(f"[TITLE-COLON] {rel}: {m.group(1)}")

        for m in heading_colon_re.finditer(no_code):
            if "http://" not in m.group(2) and "https://" not in m.group(2) and "`" not in m.group(2):
                warnings.append(f"[HEADING-COLON] {rel}: {m.group(0)}")

        for i, ln in enumerate(raw.splitlines(), 1):
            if bold_bullet_re.match(ln):
                warnings.append(f"[BOLD-BULLET] {rel}:{i}: {ln.strip()[:90]}")

        if is_es:
            if re.search(r"\bEtapa\s+[12]\b", no_code):
                errors.append(f"[ES-TERM] Found 'Etapa 1/2' (use Fase) in {rel}")
            stripped_inline = re.sub(r"`[^`]+`", "", no_code)
            if re.search(r"\bStage\s+[12]\b", stripped_inline):
                warnings.append(f"[ES-TERM] Found English 'Stage 1/2' in {rel}")

    print("[STYLE] Prose checks complete")


def check_hygiene_and_secrets():
    patterns = [
        ("Google API key", re.compile(r"AIza[0-9A-Za-z_-]{20,}")),
        ("Anthropic key", re.compile(r"sk-ant-[A-Za-z0-9_-]{10,}")),
        ("OpenAI proj key", re.compile(r"sk-proj-[A-Za-z0-9_-]{10,}")),
        ("GitHub token", re.compile(r"gh[po]_[A-Za-z0-9]{20,}")),
    ]
    extra_deny = os.environ.get("VERIFY_SITE_EXTRA_DENY_REGEXES", "")
    for idx, raw in enumerate(re.split(r"[\n;]+", extra_deny)):
        raw = raw.strip()
        if raw:
            patterns.append((f"Extra deny pattern #{idx + 1}", re.compile(raw)))
    demo_allowlist = {"AIza-gateway-injected-demo", "sk-ant-gateway-injected-demo"}

    scan_roots = [
        ROOT / "site/src",
        ROOT / "site/astro.config.mjs",
        ROOT / "probes",
        ROOT / "site/public/casts",
        LOCKFILE,
    ]
    files = []
    for sr in scan_roots:
        if sr.is_file():
            files.append(sr)
        elif sr.is_dir():
            files.extend(p for p in sr.rglob("*") if p.is_file())

    for f in files:
        if f.suffix in (".png", ".jpg", ".woff2", ".bin"):
            continue
        try:
            txt = f.read_text(errors="ignore")
        except Exception:
            continue
        for label, rx in patterns:
            for m in rx.finditer(txt):
                val = m.group(0)
                if val in demo_allowlist:
                    continue
                errors.append(f"[HYGIENE] {label} found in {f.relative_to(ROOT)}: {val[:40]}")
    print(f"[HYGIENE] Scanned {len(files)} source/probe/cast/lockfile files")


if __name__ == "__main__":
    check_parity()
    check_casts()
    check_html_links_and_ssr()
    check_discoverability()
    check_svgs()
    check_prose_and_style()
    check_hygiene_and_secrets()

    print("\n=== SUMMARY ===")
    print(f"Errors:   {len(errors)}")
    print(f"Warnings: {len(warnings)}")
    if errors:
        print("\n--- ERRORS ---")
        for e in errors:
            print("  ERROR:", e)
    if warnings:
        print("\n--- WARNINGS ---")
        for w in warnings:
            print("  WARN: ", w)
    sys.exit(1 if errors else 0)
