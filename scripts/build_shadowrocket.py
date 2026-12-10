#!/usr/bin/env python3
"""Build ShadowCat-WL.conf from the template and the published Clash rules."""

import argparse
import ipaddress
import re
from html.parser import HTMLParser
from pathlib import Path
from tempfile import NamedTemporaryFile
from urllib.request import urlopen


ROOT = Path(__file__).resolve().parents[1]
SOURCE_URL = "https://vahellame.github.io/russia-whitelist-routing/3x-ui/"
TEMPLATE = ROOT / "shadowrocket" / "ShadowCat-WL.template.conf"
OUTPUT = ROOT / "ShadowCat-WL.conf"
HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.IGNORECASE | re.ASCII)


class ClashSection(HTMLParser):
    def __init__(self):
        super().__init__()
        self.in_section = False
        self.current_block = None
        self.blocks = []

    def handle_starttag(self, tag, attrs):
        if tag in {"h1", "h2", "h3", "h4", "h5", "h6"}:
            self.in_section = dict(attrs).get("id") == "clash"
        elif tag == "pre" and self.in_section:
            self.current_block = []

    def handle_data(self, data):
        if self.current_block is not None:
            self.current_block.append(data)

    def handle_endtag(self, tag):
        if tag == "pre" and self.current_block is not None:
            self.blocks.append("".join(self.current_block))
            self.current_block = None


def load_rules(html):
    page = ClashSection()
    page.feed(html)
    page.close()
    if len(page.blocks) != 1 or page.current_block is not None:
        raise ValueError("expected one complete Clash / Mihomo rule block")

    rules = {"REJECT": [], "DIRECT": []}
    for number, line in enumerate(page.blocks[0].splitlines(), start=1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            kind, value, policy, *flags = (field.strip() for field in line.split(","))
            if policy not in rules:
                raise ValueError(f"unsupported policy {policy!r}")
            if kind in {"DOMAIN", "DOMAIN-SUFFIX"}:
                if flags or len(value) > 253 or not all(
                    HOST_LABEL.fullmatch(label) for label in value.split(".")
                ):
                    raise ValueError("invalid domain rule")
                value = value.lower()
            elif kind in {"IP-CIDR", "IP-CIDR6"}:
                version = 4 if kind == "IP-CIDR" else 6
                if (
                    flags not in ([], ["no-resolve"])
                    or "/" not in value
                    or ipaddress.ip_network(value).version != version
                ):
                    raise ValueError("invalid IP rule")
            else:
                raise ValueError(f"unsupported rule type {kind!r}")
        except ValueError as error:
            raise ValueError(f"Clash / Mihomo line {number}: {error}") from error
        rules[policy].append(",".join((kind, value, policy, *flags)))

    if not all(rules.values()):
        raise ValueError("Clash / Mihomo must contain both REJECT and DIRECT rules")
    return rules


def render_config(template, rules):
    section = re.search(r"^\[Rule\]\n(.*?)(?=^\[|\Z)", template, re.MULTILINE | re.DOTALL)
    if section is None:
        raise ValueError("template is missing [Rule]")
    parts = re.split(r"^#(REJECT|DIRECT|PROXY)[ \t]*$\n", section[1], flags=re.MULTILINE)
    if parts[1::2] != ["REJECT", "DIRECT", "PROXY"]:
        raise ValueError("template must list #REJECT, #DIRECT and #PROXY in that order")

    for index in (2, 4):
        policy = parts[index - 1]
        manual_rules = parts[index].rstrip()
        seen = {line.strip().lower() for line in manual_rules.splitlines()}
        imported = []
        for rule in rules[policy]:
            if rule.lower() not in seen:
                imported.append(rule)
                seen.add(rule.lower())
        if imported:
            label = f"# Clash / Mihomo: {SOURCE_URL}#clash"
            parts[index] = "\n\n".join(filter(None, (manual_rules, "\n".join([label, *imported])))) + "\n\n"

    for index in (1, 3, 5):
        parts[index] = f"#{parts[index]}\n"
    return template[:section.start(1)] + "".join(parts) + template[section.end(1):]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-file", type=Path, help="use a saved copy of the source HTML")
    args = parser.parse_args()

    try:
        if args.source_file is None:
            with urlopen(SOURCE_URL, timeout=30) as response:
                html = response.read().decode("utf-8-sig")
        else:
            html = args.source_file.read_text(encoding="utf-8-sig")
        rules = load_rules(html)
        template = TEMPLATE.read_text(encoding="utf-8-sig")
        config = render_config(template, rules).encode("utf-8")

        if OUTPUT.exists() and OUTPUT.read_bytes() == config:
            print(f"{OUTPUT.name}: no changes")
            return

        temporary_path = None
        try:
            with NamedTemporaryFile(dir=OUTPUT.parent, delete=False) as pending:
                temporary_path = Path(pending.name)
                pending.write(config)
            temporary_path.replace(OUTPUT)
        finally:
            if temporary_path is not None:
                temporary_path.unlink(missing_ok=True)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Shadowrocket build failed: {error}\n")

    print(f"{OUTPUT.name}: source has {len(rules['REJECT'])} REJECT and {len(rules['DIRECT'])} DIRECT rules")


if __name__ == "__main__":
    main()
