"""The small files every site is expected to have, and the page a person sees on a
wrong address. All self-contained: nothing here loads anything from elsewhere.
"""
from __future__ import annotations

import datetime as dt
from html import escape
from collections.abc import Iterable

from . import routes

# The sidebar's mark (layout.mark), on a dark tile so it reads on a light tab bar too: a doorway,
# the door swung inward, the room behind it lit red and the light spilling over the threshold.
# Same shapes and colours as layout.mark; the spill is cut at the tile's edge.
FAVICON_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
    '<defs><linearGradient id="r" x1="0" y1="0" x2="1" y2="0">'
    '<stop offset="0" stop-color="#f87171"/><stop offset=".45" stop-color="#dc2626"/>'
    '<stop offset="1" stop-color="#991b1b"/></linearGradient>'
    '<linearGradient id="s" x1="0" y1="0" x2="0" y2="1">'
    '<stop offset="0" stop-color="#dc2626" stop-opacity=".6"/>'
    '<stop offset="1" stop-color="#dc2626" stop-opacity="0"/></linearGradient>'
    '<clipPath id="c"><rect width="32" height="32" rx="6"/></clipPath></defs>'
    '<rect width="32" height="32" rx="6" fill="#0b0b0c"/>'
    '<g clip-path="url(#c)"><g transform="translate(4.6 3.4) scale(1.25)">'
    '<rect x="8.6" y="2.7" width="8.5" height="15.9" fill="url(#r)"/>'
    '<path d="M8.6 18.6H17.1L19.6 21H5.2Z" fill="url(#s)"/>'
    '<path d="M2 18.6V1.7H18V18.6" fill="none" stroke="#f4f4f5" stroke-width="1.9"/>'
    '<path d="M2.95 2.65L8.6 4.5V16.7L2.95 17.7Z" fill="#18181c"/>'
    '<path d="M8.6 4.5V16.7" stroke="#fca5a5" stroke-width=".7"/>'
    '<circle cx="7.4" cy="10.8" r=".6" fill="#8a8a93"/></g></g></svg>'
)
# Bumped when the icon changes: browsers keep a site's icon for a long time, so the pages ask for
# /favicon.svg?v=<this> and a changed icon is fetched again.
FAVICON_VERSION = "2"


def robots_txt(site: str) -> str:
    # The API is rate limited and not for crawlers. The feeds are public and fine.
    return ("User-agent: *\n"
            "Allow: /\n"
            "Disallow: /api/\n"
            "Disallow: /case/\n"
            f"Sitemap: https://{site}/sitemap.xml\n")


# Public addresses that are not pages in the route table.
SITEMAP_EXTRA = ("/feed/index.json",)


def sitemap_paths() -> list[str]:
    """Every built, indexable page without a parameter (routes.py), then the feed index."""
    pages = [r.path for r in routes.ROUTES if r.built and r.index and "{" not in r.path]
    return pages + [p for p in SITEMAP_EXTRA if p not in pages]


def sitemap_xml(site: str, extra: Iterable[str] = ()) -> str:
    """The sitemap: sitemap_paths(), then `extra` (detail pages the app knows are indexable), each once.
    Every path is escaped: a campaign id or slug is checked by routes.url_for, but the XML stays well formed
    whatever it is given."""
    paths = list(dict.fromkeys([*sitemap_paths(), *(p for p in extra if isinstance(p, str) and p.startswith("/"))]))
    urls = "".join(f"  <url><loc>https://{site}{escape(p)}</loc></url>\n" for p in paths)
    return ('<?xml version="1.0" encoding="UTF-8"?>\n'
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
            f"{urls}"
            "</urlset>\n")


def security_txt(site: str, contact: str | None, now: dt.datetime | None = None) -> str | None:
    """RFC 9116. Only served when a contact is configured: the owner decides what
    address to publish, and an empty or invented one would be worse than none."""
    contact = (contact or "").strip()
    if not contact:
        return None
    now = now or dt.datetime.now(dt.UTC)
    expires = (now + dt.timedelta(days=365)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return (f"Contact: {contact}\n"
            f"Expires: {expires}\n"
            "Preferred-Languages: en\n"
            f"Canonical: https://{site}/.well-known/security.txt\n")
