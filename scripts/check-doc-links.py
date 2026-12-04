"""Check local Markdown links in AXIOS's public guides without network access."""

from functools import cache
from pathlib import Path
from urllib.parse import unquote, urlsplit
import re
import sys

from markdown_it import MarkdownIt

ROOT = Path(__file__).resolve().parents[1]
GUIDES = (
    "README.md", "Commands.md", "Windows.md", "Architecture.md",
    "Changelog.md", "Contributing.md", "SECURITY.md",
)
MARKDOWN = MarkdownIt().enable("table")


@cache
def parse(path):
    return MARKDOWN.parse(path.read_text(encoding="utf-8"))


@cache
def anchors(path):
    used = set()
    tokens = parse(path)
    for index, token in enumerate(tokens):
        if token.type != "heading_open":
            continue
        children = tokens[index + 1].children
        heading = "".join(child.content for child in children if child.type in {
            "text", "code_inline",
        })
        # Keep underscores and hyphens, and drop punctuation such as a release
        # number's periods. Duplicate GitHub heading IDs get numeric suffixes.
        slug = re.sub(r"[^\w -]", "", heading.lower()).replace(" ", "-")
        anchor = slug
        suffix = 1
        while anchor in used:
            anchor = f"{slug}-{suffix}"
            suffix += 1
        used.add(anchor)
    return used


def check(source):
    for token in parse(source):
        for child in token.children or ():
            if child.type not in {"link_open", "image"}:
                continue
            target = child.attrGet("href" if child.type == "link_open" else "src")
            url = urlsplit(target)
            if url.scheme or url.netloc:
                continue
            path = unquote(url.path)
            if not path:
                destination = source
            elif path.startswith("/"):
                destination = ROOT / path.lstrip("/")
            else:
                destination = source.parent / path
            destination = destination.resolve()

            reason = None
            if not destination.is_relative_to(ROOT) or not destination.exists():
                reason = "missing local target"
            elif url.fragment and destination.is_file() and destination.suffix.lower() == ".md":
                if unquote(url.fragment) not in anchors(destination):
                    reason = "missing heading fragment"
            if reason:
                yield f"{source.relative_to(ROOT)}:{token.map[0] + 1}: {target}: {reason}"


def main():
    errors = []
    for guide in GUIDES:
        source = ROOT / guide
        if source.is_file():
            errors.extend(check(source))
        else:
            errors.append(f"{guide}: missing guide")
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print(f"Checked local links in {len(GUIDES)} guides.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
