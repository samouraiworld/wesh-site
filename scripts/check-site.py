#!/usr/bin/env python3
"""Static integrity and security checks for the Wesh public site."""

from __future__ import annotations

import pathlib
import re
import sys
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from urllib.parse import unquote, urlsplit

ROOT = pathlib.Path(__file__).resolve().parent.parent
EXPECTED_CSP = (
    "default-src 'none'; style-src 'self'; img-src 'self'; "
    "base-uri 'none'; form-action 'none'"
)


HEAD_CHILD_TAGS = frozenset(
    {"head", "meta", "title", "base", "link", "style", "script", "noscript", "template"}
)
RAW_TEXT_TAGS = frozenset({"title", "style", "script", "textarea"})


class PageValidator(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.has_csp = False
        self.has_referrer = False
        self.links: list[str] = []
        self.errors: list[str] = []
        self._in_head = False
        self._head_closed = False
        self._template_depth = 0
        self._foreign_depth = 0
        self._raw_tag: str | None = None

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        # Browsers ignore HTML self-closing '/' on non-void elements such as
        # <template/> or <title/>; do not synthesize an immediate end tag.
        self._handle_start(tag, attrs, self_closing=True)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._handle_start(tag, attrs, self_closing=False)

    def _handle_start(
        self,
        tag: str,
        attrs: list[tuple[str, str | None]],
        *,
        self_closing: bool,
    ) -> None:
        tag_l = tag.lower()
        if tag_l in ("script", "noscript"):
            self.errors.append(f"<{tag_l}> tag forbidden on static site")
        if self._raw_tag is not None:
            return
        if tag_l in ("svg", "math") and not self_closing and self._template_depth == 0:
            self._foreign_depth += 1
        if (
            not self._in_head
            and not self._head_closed
            and self._template_depth == 0
        ):
            if tag_l == "head":
                self._in_head = True
            elif tag_l in HEAD_CHILD_TAGS:
                self._in_head = True
            elif tag_l != "html":
                self._head_closed = True
        elif tag_l == "body" and self._template_depth == 0:
            self._in_head = False
            self._head_closed = True
        elif self._in_head and self._template_depth == 0 and tag_l not in HEAD_CHILD_TAGS:
            # Any non-head-content start tag implicitly closes <head> in HTML5.
            self._in_head = False
            self._head_closed = True

        if tag_l == "template":
            self._template_depth += 1

        attr_map: dict[str, str] = {}
        for k, v in attrs:
            kl = k.lower()
            if kl in attr_map:
                self.errors.append(f"duplicate attribute {kl!r} on <{tag_l}>")
                continue
            attr_map[kl] = v or ""

        if self._in_head and self._template_depth == 0:
            is_refresh = tag_l == "meta" and attr_map.get("http-equiv", "").lower() == "refresh"
            if (tag_l in ("link", "base", "style") or is_refresh) and (
                not self.has_csp or not self.has_referrer
            ):
                self.errors.append(f"<{tag_l}> precedes CSP or referrer meta")

        if tag_l == "meta" and self._in_head and self._template_depth == 0:
            http_equiv = attr_map.get("http-equiv", "").lower()
            name = attr_map.get("name", "").lower()
            content = attr_map.get("content", "")
            if http_equiv == "content-security-policy" and content.strip() == EXPECTED_CSP:
                self.has_csp = True
            if name == "referrer" and content.strip() == "no-referrer":
                self.has_referrer = True
            if http_equiv == "refresh":
                m = re.search(r"url=(.+)", content, flags=re.IGNORECASE)
                if m:
                    url_val = m.group(1).strip()
                    if len(url_val) >= 2 and url_val[0] == url_val[-1] and url_val[0] in ("'", '"'):
                        url_val = url_val[1:-1]
                    if url_val:
                        self.links.append(url_val)
        for key in ("href", "src", "poster"):
            val = attr_map.get(key)
            if val is not None:
                self.links.append(val)

        if tag_l in RAW_TEXT_TAGS and not (tag_l == "title" and self._foreign_depth > 0):
            self._raw_tag = tag_l

    def handle_data(self, data: str) -> None:
        if (
            not self._head_closed
            and self._template_depth == 0
            and self._raw_tag is None
            and data.strip(" \t\n\f\r")
        ):
            self._in_head = False
            self._head_closed = True

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if self._raw_tag is not None:
            if tag_l == self._raw_tag:
                self._raw_tag = None
            return
        if tag_l in ("svg", "math") and self._template_depth == 0 and self._foreign_depth > 0:
            self._foreign_depth -= 1
        if (
            not self._head_closed
            and self._template_depth == 0
            and tag_l in ("head", "body", "html", "br")
        ):
            self._in_head = False
            self._head_closed = True
        elif tag_l == "template" and self._template_depth > 0:
            self._template_depth -= 1


def load_site_host() -> str | None:
    cname = ROOT / "CNAME"
    if not cname.is_file():
        return None
    for line in cname.read_text(encoding="utf-8").splitlines():
        host = line.strip().lower()
        if host:
            return host
    return None


def resolve_local_target(
    page: pathlib.Path,
    target: str,
    site_host: str | None = None,
) -> tuple[pathlib.Path, bool] | None:
    stripped = target.strip()
    if not stripped or stripped.startswith("#") or stripped.startswith("mailto:"):
        return None
    # Strip ASCII control chars/tabs/newlines (WHATWG URL preprocessing) while
    # preserving interior spaces so broken paths like "sup port.html" fail.
    normalized = re.sub(r"[\x00-\x1f]+", "", stripped)
    if "\\" in normalized or normalized.startswith("//"):
        raise ValueError(f"{page.relative_to(ROOT)}: protocol-relative or backslash URL forbidden: {target!r}")
    parsed = urlsplit(normalized)
    if parsed.scheme in ("http", "https"):
        hostname = parsed.hostname.rstrip(".") if parsed.hostname else None
        try:
            port = parsed.port
        except ValueError as exc:
            raise ValueError(f"{page.relative_to(ROOT)}: invalid port in {target!r}") from exc
        if (
            parsed.scheme == "https"
            and site_host is not None
            and hostname == site_host
            and port in (None, 443)
        ):
            path_str = unquote(parsed.path) or "/"
        else:
            return None
    elif parsed.scheme:
        raise ValueError(f"{page.relative_to(ROOT)}: unexpected URI scheme in {target!r}")
    elif parsed.netloc:
        raise ValueError(f"{page.relative_to(ROOT)}: network-path URL forbidden: {target!r}")
    else:
        path_str = unquote(parsed.path)
    if not path_str:
        return None
    is_dir_link = path_str.endswith("/")
    if path_str.startswith("/"):
        candidate = (ROOT / path_str.lstrip("/")).resolve()
    else:
        candidate = (page.parent / path_str).resolve()
    return candidate, is_dir_link


def main() -> int:
    errors: list[str] = []

    robots = ROOT / "robots.txt"
    robots_text = robots.read_text(encoding="utf-8") if robots.is_file() else ""
    if not robots.is_file() or "Disallow: /review/" not in robots_text:
        errors.append("robots.txt must exist and include 'Disallow: /review/'")
    if site_host_hint := load_site_host():
        expected_sitemap = f"Sitemap: https://{site_host_hint}/sitemap.xml"
        if expected_sitemap not in robots_text:
            errors.append(f"robots.txt must include '{expected_sitemap}'")

    sectxt = ROOT / ".well-known" / "security.txt"
    if not sectxt.is_file() or "mailto:security@samourai.coop" not in sectxt.read_text(encoding="utf-8"):
        errors.append(".well-known/security.txt must include 'mailto:security@samourai.coop'")

    license_file = ROOT / "LICENSE"
    if not license_file.is_file() or not license_file.read_text(encoding="utf-8").strip():
        errors.append("LICENSE must exist and be non-empty")

    security_md = ROOT / "SECURITY.md"
    if not security_md.is_file() or "security@samourai.coop" not in security_md.read_text(encoding="utf-8"):
        errors.append("SECURITY.md must exist and reference 'security@samourai.coop'")

    llms_txt = ROOT / "llms.txt"
    if not llms_txt.is_file():
        errors.append("llms.txt must exist")
    else:
        llms_text = llms_txt.read_text(encoding="utf-8")
        if not llms_text.strip():
            errors.append("llms.txt must be non-empty")
        for forbidden_pat in (r"\banonymes?\b", r"\bintraçables?\b", r"\bsécuris[ée]e?s?\b", r"\banonymous\b", r"\buntraceable\b"):
            if re.search(forbidden_pat, llms_text, flags=re.IGNORECASE):
                errors.append(f"llms.txt matches forbidden overclaim pattern: {forbidden_pat!r}")

    site_host = load_site_host()
    sitemap_file = ROOT / "sitemap.xml"
    if not sitemap_file.is_file():
        errors.append("sitemap.xml must exist")
    else:
        try:
            tree = ET.parse(sitemap_file)
            root_el = tree.getroot()
        except ET.ParseError as exc:
            errors.append(f"sitemap.xml invalid XML: {exc}")
            root_el = None
        if root_el is not None:
            ns = {
                "sm": "http://www.sitemaps.org/schemas/sitemap/0.9",
                "xhtml": "http://www.w3.org/1999/xhtml",
            }
            locs: set[pathlib.Path] = set()
            url_nodes = root_el.findall("sm:url", ns)
            if not url_nodes:
                errors.append("sitemap.xml must declare at least one <url>")
            for url_el in url_nodes:
                loc_el = url_el.find("sm:loc", ns)
                if loc_el is None or not (loc_el.text and loc_el.text.strip()):
                    errors.append("sitemap.xml <url> missing <loc>")
                    continue
                candidates = [loc_el.text.strip()]
                for alt in url_el.findall("xhtml:link", ns):
                    href = alt.attrib.get("href", "").strip()
                    if href:
                        candidates.append(href)
                for idx, raw_url in enumerate(candidates):
                    parsed_u = urlsplit(raw_url)
                    if parsed_u.scheme != "https" or (site_host and parsed_u.hostname != site_host):
                        errors.append(f"sitemap.xml URL must target https://{site_host}: {raw_url!r}")
                        continue
                    if "/review/" in parsed_u.path or parsed_u.path.rstrip("/") == "/review":
                        errors.append(f"sitemap.xml must not expose /review/: {raw_url!r}")
                        continue
                    target_pair = resolve_local_target(sitemap_file, raw_url, site_host=site_host)
                    if target_pair is None:
                        errors.append(f"sitemap.xml URL failed to resolve: {raw_url!r}")
                        continue
                    resolved, is_dir_link = target_pair
                    if is_dir_link:
                        target_html = resolved / "index.html"
                    elif resolved.is_file():
                        target_html = resolved
                    else:
                        target_html = resolved.with_suffix(".html")
                    if not target_html.is_file():
                        errors.append(f"sitemap.xml URL target missing: {raw_url!r} -> {target_html}")
                        continue
                    if idx == 0:
                        locs.add(target_html.resolve())
            expected_pages = {
                p.resolve()
                for p in ROOT.rglob("*.html")
                if not ({"worktrees", "review"} & set(p.relative_to(ROOT).parts))
                and p.relative_to(ROOT).as_posix() not in {"404.html", "privacy.html", "terms.html"}
            }
            missing_in_sitemap = sorted(p.relative_to(ROOT).as_posix() for p in (expected_pages - locs))
            if missing_in_sitemap:
                errors.append(f"sitemap.xml missing HTML pages: {missing_in_sitemap}")
    html_files = sorted(ROOT.rglob("*.html"))
    if not html_files:
        errors.append("no HTML files found")

    verified_count = 0
    for page in html_files:
        rel = page.relative_to(ROOT)
        if "worktrees" in rel.parts:
            continue
        verified_count += 1
        html_text = page.read_text(encoding="utf-8")
        starts = html_text.count("<!-- INTERNET:START -->")
        ends = html_text.count("<!-- INTERNET:END -->")
        if starts != ends:
            errors.append(f"{rel}: mismatched INTERNET markers (START={starts}, END={ends})")
        if re.search(r"<\s*script\b", html_text, flags=re.IGNORECASE):
            errors.append(f"{rel}: <script> tag forbidden on static site")
        parser = PageValidator()
        parser.feed(html_text)
        parser.close()
        for err in parser.errors:
            errors.append(f"{rel}: {err}")
        if not parser.has_csp:
            errors.append(f"{rel}: missing exact strict Content-Security-Policy <meta>")
        if not parser.has_referrer:
            errors.append(f"{rel}: missing no-referrer <meta>")
        for link in parser.links:
            try:
                resolved_pair = resolve_local_target(page, link, site_host=site_host)
            except ValueError as exc:
                errors.append(str(exc))
                continue
            if resolved_pair is None:
                continue
            resolved, is_dir_link = resolved_pair
            try:
                resolved.relative_to(ROOT)
            except ValueError:
                errors.append(f"{rel}: link {link!r} escapes site root")
                continue
            if is_dir_link:
                if not (resolved.is_dir() and (resolved / "index.html").is_file()):
                    errors.append(f"{rel}: broken directory link {link!r} -> {resolved}")
            elif resolved.is_file():
                continue
            elif not resolved.suffix and resolved.with_suffix(".html").is_file():
                # GitHub Pages serves extensionless routes (e.g. /support -> support.html)
                continue
            else:
                errors.append(f"{rel}: broken local link {link!r} -> {resolved}")

    if verified_count == 0:
        errors.append("no HTML files verified")

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print(f"check-site: OK ({verified_count} HTML files verified)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
