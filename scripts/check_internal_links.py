#!/usr/bin/env python3
"""Check repository-local documentation links without making network requests."""

from collections import Counter
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path, PurePosixPath
import posixpath
import re
import subprocess
from urllib.parse import unquote, urlsplit

from markdown_it import MarkdownIt


ROOT = Path(__file__).resolve().parents[1]
MARKDOWN = MarkdownIt("commonmark", {"html": True}).enable("table")
DIRECTIVE = re.compile(r"{%\s*(?:content-ref|file|embed)\b[^{}\n]*?\burl\s*=\s*(['\"])(.*?)\1")
TAB_TITLE = re.compile(r"{%\s*tab\s+title\s*=\s*(['\"])(.*?)\1\s*%}")


@dataclass
class Document:
    links: list[tuple[int, str]] = field(default_factory=list)
    anchors: set[str] = field(default_factory=set)


class HtmlReferences(HTMLParser):
    def __init__(self, document: Document, line: int):
        super().__init__()
        self.document = document
        self.line = line

    def handle_starttag(self, tag, attrs):
        for key, value in attrs:
            if not value:
                continue
            if key in {"href", "src"}:
                self.document.links.append((self.line + self.getpos()[0] - 1, value))
            elif key == "id" or (key == "name" and tag == "a"):
                self.document.anchors.add(value)


def anchor_slug(title: str) -> str:
    title = re.sub(r"[^\w\s-]", "", title.lower().replace("&", " and "))
    return re.sub(r"\s+", "-", title.strip())


def parse_document(path: Path) -> Document:
    document = Document()
    source = path.read_text(encoding="utf-8")
    if path.suffix.lower() in {".htm", ".html"}:
        HtmlReferences(document, 1).feed(source)
        return document

    # Keep source line numbers after removing GitBook's YAML metadata.
    front_matter = re.match(r"\A---\n.*?\n---(?:\n|\Z)", source, re.S)
    if front_matter:
        source = "\n" * front_matter[0].count("\n") + source[front_matter.end():]

    headings = Counter()
    tokens = MARKDOWN.parse(source)
    for index, token in enumerate(tokens):
        if token.type == "heading_open":
            children = tokens[index + 1].children or []
            title = "".join(child.content for child in children if child.type in {"text", "code_inline", "image"})
            slug = anchor_slug(title)
            if slug:
                count = headings[slug]
                document.anchors.add(f"{slug}-{count}" if count else slug)
                headings[slug] += 1
        if not token.map:
            continue
        line = token.map[0] + 1
        if token.type == "html_block":
            HtmlReferences(document, line).feed(token.content)
        for child in token.children or []:
            if child.type in {"link_open", "image"}:
                href = child.attrGet("href" if child.type == "link_open" else "src")
                if href:
                    document.links.append((line, href))
            elif child.type == "html_inline":
                HtmlReferences(document, line).feed(child.content)
        # Read GitBook directives from source and ignore code examples.
        if token.type in {"inline", "html_block"} and "{%" in token.content:
            content = re.sub(r"(`+).*?\1", lambda match: "\n" * match[0].count("\n"), token.content, flags=re.S)
            for match in DIRECTIVE.finditer(content):
                document.links.append((line + content.count("\n", 0, match.start()), match[2]))
            for match in TAB_TITLE.finditer(content):
                slug = anchor_slug(match[2])
                if slug:
                    document.anchors.update((slug, f"tab-{slug}"))
    return document


def main() -> int:
    listing = subprocess.check_output(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=ROOT, text=True,
    )
    files = {PurePosixPath(name) for name in listing.split("\0") if name and (ROOT / name).is_file()}
    markdown = sorted(path for path in files if path.suffix.lower() == ".md")
    documents = {path: parse_document(ROOT / path) for path in markdown}
    reference_count = fragment_count = 0
    problems = set()

    for source in markdown:
        for line, href in documents[source].links:
            parts = urlsplit(href.strip().removeprefix("<").removesuffix(">"))
            if parts.scheme or parts.netloc:
                continue
            path = unquote(parts.path)
            anchor = unquote(parts.fragment)
            if not path and not anchor:
                continue

            reference_count += 1
            target = source
            if path:
                destination = path.lstrip("/") if path.startswith("/") else str(source.parent / path)
                target = PurePosixPath(posixpath.normpath(destination))
                if target not in files and target / "README.md" in files:
                    target /= "README.md"
            if target not in files:
                problems.add((source, line, href, f"missing path {target}"))
                continue
            if anchor and anchor.lower() != "top" and target.suffix.lower() in {".md", ".html", ".htm"}:
                fragment_count += 1
                if target not in documents:
                    documents[target] = parse_document(ROOT / target)
                if anchor not in documents[target].anchors:
                    problems.add((source, line, href, f"missing anchor #{anchor} in {target}"))

    for source, line, href, problem in sorted(problems):
        print(f"{source}:{line}: {problem} ({href})")
    print(f"Checked {reference_count} local references, including {fragment_count} Markdown/HTML anchors, "
          f"across {len(markdown)} Markdown files. Found {len(problems)} broken references.")
    return int(bool(problems))


if __name__ == "__main__":
    raise SystemExit(main())
