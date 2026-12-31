#!/usr/bin/env python3
"""Собирает автономную читательскую копию Markdown. См. ../SKILL.md."""
import argparse
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from hashlib import sha256
from html import escape
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import stat
import subprocess
import sys
from urllib.parse import unquote, urlsplit

try:
    from lxml import html
except ImportError:
    sys.exit("Для сборки установите lxml в окружение Python (см. SKILL.md).")


@contextmanager
def directory(path, root=None):
    """Каждый компонент открывается отдельно, без перехода по ссылкам."""
    fd = os.open(".", os.O_RDONLY | os.O_DIRECTORY, dir_fd=root)
    try:
        for part in path.parts:
            new = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = new
        yield fd
    finally:
        os.close(fd)


def regular(info):
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("нужен обычный файл без символических и жёстких ссылок")


def read(path, root=None):
    with directory(path.parent, root) as folder:
        regular(os.stat(path.name, dir_fd=folder, follow_symlinks=False))
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(fd)
            regular(info)
            raw = stream.read()
            data = raw.decode("utf-8-sig")
            if "\0" in data:
                raise ValueError("в тексте есть нулевой байт")
            return data, (info.st_dev, info.st_ino), sha256(raw).hexdigest()


GENERATOR = b'<meta name="generator" content="SkillPack docs-snapshot">'


def check_previous(folder, name, old):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        regular(info)
        if not os.path.samestat(info, old):
            raise ValueError("изменился файл результата")
        # Проверяем сигнатуру выпуска до первого поля с пользовательским текстом.
        prefix = stream.read(1024)
        if (not prefix.startswith(b'<!doctype html>\n<html lang="ru"><head>\n')
                or GENERATOR not in prefix.split(b"<title>")[0].split(b"</head>")[0].splitlines()):
            raise ValueError("--replace разрешён только для сборника docs-snapshot")


def publish(path, data, replace, sources):
    if path.suffix.lower() not in {".html", ".htm"}:
        raise ValueError("укажите результат с расширением .html или .htm")
    with directory(path.parent) as folder:
        try:
            old = os.stat(path.name, dir_fd=folder, follow_symlinks=False)
        except FileNotFoundError:
            old = None
        if old is not None:
            regular(old)
            if (old.st_dev, old.st_ino) in sources:
                raise ValueError("нельзя заменить исходник или шаблон")
            if not replace:
                raise ValueError("файл уже есть, для замены требуется --replace")
            check_previous(folder, path.name, old)

        temp = f".docs-{secrets.token_hex(12)}.tmp"
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=folder)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            if old is None:
                # Создание без замены, даже если конкурирующая сборка уже закончилась.
                os.link(temp, path.name, src_dir_fd=folder, dst_dir_fd=folder)
            else:
                current = os.stat(path.name, dir_fd=folder, follow_symlinks=False)
                if not os.path.samestat(old, current) or current.st_ctime_ns != old.st_ctime_ns:
                    raise ValueError("результат изменился за время записи")
                os.replace(temp, path.name, src_dir_fd=folder, dst_dir_fd=folder)
        finally:
            with suppress(FileNotFoundError):
                os.unlink(temp, dir_fd=folder)


CONTROL = re.compile(r"[\x00-\x1f\x7f\ud800-\udfff]")


def text(value, field):
    if not isinstance(value, str) or not value.strip() or CONTROL.search(value):
        raise ValueError(f"{field}: нужна непустая строка без управляющих символов")
    return value


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"повторное поле JSON: {key!r}")
        result[key] = value
    return result


def manifest(data):
    book = json.loads(data, object_pairs_hook=unique)
    if not isinstance(book, dict):
        raise ValueError("ожидается объект JSON")
    unknown = book.keys() - {"title", "version", "files", "labels", "approval"}
    if unknown:
        raise ValueError(f"неизвестные поля: {sorted(unknown)}")
    for key in ("title", "version"):
        text(book.get(key), key)
    files = book.get("files")
    if not isinstance(files, list) or not files:
        raise ValueError("files: нужен непустой список файлов Markdown")
    seen = set()
    for name in files:
        text(name, "files")
        path = PurePosixPath(name)
        if (path.is_absolute() or "\\" in name or ":" in name or ".." in path.parts
                or str(path) != name or path.suffix.lower() not in {".md", ".markdown"}):
            raise ValueError(f"{name!r}: нужен прямой относительный путь к Markdown")
        if name in seen:
            raise ValueError(f"{name}: документ повторяется в files")
        seen.add(name)
    if not isinstance(book.get("labels", {}), dict):
        raise ValueError("labels: ожидается словарь")
    for name, label in book.get("labels", {}).items():
        if name not in seen:
            raise ValueError(f"labels: {name!r} отсутствует в files")
        text(label, f"labels[{name}]")
    if "approval" in book:
        approval = book["approval"]
        if not isinstance(approval, dict) or set(approval) != {"version", "basis", "source_sha256"}:
            raise ValueError("approval: требуются version, basis и source_sha256")
        text(approval["basis"], "approval.basis")
        if approval["version"] != book["version"]:
            raise ValueError("approval.version: основание относится к другой редакции")
        if not re.fullmatch(r"[a-f0-9]{64}", text(approval["source_sha256"], "approval.source_sha256")):
            raise ValueError("approval.source_sha256: нужен SHA-256 исходников из отчёта сборки")
    return book


def pandoc(data, reader, writer):
    command = ["pandoc", "--sandbox", "--preserve-tabs", "--wrap=preserve",
               "--no-highlight", "--from", reader, "--to", writer]
    if writer == "json":
        command.append("--fail-if-warnings")
    proc = subprocess.run(command, input=data, capture_output=True, encoding="utf-8",
                          timeout=60, check=False)
    if proc.returncode:
        raise ValueError("Pandoc: " + proc.stderr.strip())
    return proc.stdout


BREAK = re.compile(r"<br\s*/?>", re.I)
ANCHOR = re.compile(r"""<a\s+id\s*=\s*(["'])([^\s"'<>]+)\1\s*>""", re.I)
NODES = set("""Header Str Plain Para Space SoftBreak LineBreak Emph Strong Strikeout
    Link Code CodeBlock BlockQuote HorizontalRule OrderedList BulletList Decimal
    Period OneParen Table AlignDefault AlignLeft AlignCenter AlignRight ColWidthDefault
    RawInline RawBlock""".split())


def inspect(node, code):
    """Обходим также вложенные списки и ячейки. Произвольный HTML не передаём."""
    if isinstance(node, list):
        i = 0
        while i < len(node):
            item = node[i]
            if isinstance(item, dict) and item.get("t") == "RawInline":
                raw = item["c"][1]
                if (ANCHOR.fullmatch(raw) and i + 1 < len(node)
                        and node[i + 1].get("t") == "RawInline"
                        and node[i + 1]["c"][1].lower() == "</a>"):
                    i += 2
                    continue
            inspect(item, code)
            i += 1
    elif isinstance(node, dict):
        kind, value = node["t"], node.get("c")
        if kind == "Image":
            raise ValueError(f"{value[-1][0]!r}: изображения не поддерживаются")
        if kind not in NODES:
            raise ValueError(f"неподдерживаемый элемент Markdown: {kind}")
        if kind.startswith("Raw") and not BREAK.fullmatch(value[1].strip()):
            raise ValueError(f"неподдерживаемый HTML: {value[1][:140]!r}")
        if kind == "CodeBlock":
            for language in value[0][1]:
                if language.lower() in {"mermaid", "plantuml", "graphviz", "dot", "math"}:
                    raise ValueError(f"неподдерживаемый тип блока: {language}")
            code.append(value[1])
        inspect(value, code)


HEADINGS = {f"h{n}" for n in range(1, 7)}


def check_tables(source):
    """GFM отбрасывает лишние ячейки. Границы самих таблиц определяет Pandoc."""
    lines = source.replace("\r\n", "\n").replace("\r", "\n").split("\n")

    def check(node):
        if node.get("t") != "Table":
            return node
        attrs, _, columns, _, bodies, _ = node["c"]
        positions = dict(attrs[2]).get("data-pos", "")
        starts = {}
        for a, col, b in re.findall(r"(\d+):(\d+)-(\d+):1\b", positions):
            for number in range(int(a), int(b)):
                starts[number] = int(col) if number == int(a) else 1
        if len(starts) != 2 + sum(len(body[3]) for body in bodies):
            raise ValueError(f"не удалось проверить ширину таблицы ({positions})")
        for number, col in sorted(starts.items()):
            line = lines[number - 1].expandtabs(4)[col - 1:].strip()
            # Учитываем экранированные черты и пары обратных косых черт.
            row = re.sub(r"\\.", "x", line).removeprefix("|").removesuffix("|")
            if row.count("|") + 1 > len(columns):
                raise ValueError(f"строка {number}: лишняя ячейка таблицы, "
                                 f"число столбцов по заголовку — {len(columns)}")
        return node

    json.loads(pandoc(source, "gfm-emoji+sourcepos", "json"), object_hook=check)


@dataclass
class Chapter:
    name: str
    label: str
    article: html.HtmlElement
    targets: dict[str, dict[str, str]]

    def destination(self, fragment):
        if not fragment:
            return self.article.get("id")
        candidates = self.targets.get(fragment)
        if not candidates:
            raise ValueError(f"в {self.name} нет цели #{fragment}")
        if len(candidates) > 1:
            detail = " и ".join(candidates.values())
            raise ValueError(f"неоднозначный адрес {self.name}#{fragment}: {detail}")
        return next(iter(candidates))


def chapter(name, source, index, label):
    ast = pandoc(source, "gfm-emoji", "json")
    parsed = json.loads(ast)
    if parsed["meta"]:
        raise ValueError("метаданные YAML в Markdown не поддерживаются")
    code = []
    inspect(parsed["blocks"], code)
    rendered = pandoc(ast, "json", "html5")
    article = html.fragment_fromstring(rendered, create_parent="article")
    if article.find(".//table") is not None:
        check_tables(source)
    article.set("id", f"doc-{index}")
    if [el.text_content() for el in article.xpath(".//pre/code")] != code:
        raise ValueError("при преобразовании изменилось содержимое блока кода")
    for box in article.iter("input"):
        box.set("disabled", "disabled")

    first = article.find("h1")
    if first is None:
        first = html.Element("h1")
        first.text = label or PurePosixPath(name).stem
        article.insert(0, first)
    label = label or first.text_content().strip() or PurePosixPath(name).stem
    targets = {}

    def add(alias, element):
        if not alias:
            return
        target = element.get("id")
        context = element.getparent() if element.tag == "a" else element
        title = context.text_content().strip()[:100]
        detail = f" «{title}»" if title else ""
        targets.setdefault(alias, {})[target] = f"{name}#{target}{detail}"

    for number, heading in enumerate(article.iter(*HEADINGS), 1):
        alias = heading.get("id")
        heading.set("id", f"doc-{index}-{number}")
        add(alias, heading)
    for number, anchor in enumerate(article.xpath(".//a[@id]"), 1):
        alias = anchor.get("id")
        wrapper = anchor.getparent()
        following = wrapper.getnext()
        if (wrapper.tag == "p" and len(wrapper) == 1 and not wrapper.text_content().strip()
                and following is not None and following.tag in HEADINGS):
            add(alias, following)
            wrapper.getparent().remove(wrapper)
        else:
            anchor.set("id", f"doc-{index}-a{number}")
            add(alias, anchor)
    return Chapter(name, label, article, targets)


def resolve(chapters, origin, address):
    if CONTROL.search(address) or "\\" in address or address != address.strip():
        raise ValueError("недопустимые символы в адресе")
    parts = urlsplit(address)
    if parts.scheme in {"http", "https"} and parts.hostname:
        if parts.username is not None or any(c.isspace() for c in parts.netloc):
            raise ValueError("недопустимый адрес сайта")
        try:
            _ = parts.port
        except ValueError as exc:
            raise ValueError("недопустимый порт сайта") from exc
        return None
    if parts.scheme or parts.netloc or "?" in address.partition("#")[0]:
        raise ValueError("нужна внутренняя ссылка или адрес сайта HTTP(S)")
    if re.search(r"%(?![a-fA-F0-9]{2})", address):
        raise ValueError("неверное кодирование адреса")
    path = unquote(parts.path, errors="strict")
    fragment = unquote(parts.fragment, errors="strict")
    if path.startswith("/") or "\\" in path or ":" in path or CONTROL.search(path):
        raise ValueError("нужен относительный путь внутри корня")
    destination = origin
    if path:
        if path.split("/")[-1] in {"", ".", ".."}:
            raise ValueError("ссылка ведёт на каталог вместо документа")
        names = list(PurePosixPath(origin).parent.parts)
        for part in path.split("/"):
            if part == "..":
                if not names:
                    raise ValueError("путь выходит за пределы корня")
                names.pop()
            elif part not in {"", "."}:
                names.append(part)
        destination = "/".join(names)
    if destination not in chapters:
        raise ValueError(f"документа {destination!r} нет в files")
    return chapters[destination].destination(fragment)


def relink(chapters):
    for name, doc in chapters.items():
        for link in doc.article.xpath(".//a[@href]"):
            address = link.get("href")
            try:
                target = resolve(chapters, name, address)
            except ValueError as exc:
                raise ValueError(f"{name}: {address!r}: {exc}") from exc
            if target:
                link.set("href", "#" + target)
            else:
                link.set("class", "external")
                link.set("rel", "noopener noreferrer")
                link.set("target", "_blank")
                link.set("aria-label", link.text_content().strip() + " (внешний сайт)")
    # Вторым проходом выявляем также совпадения, на которые ещё никто не ссылается.
    for doc in chapters.values():
        for alias in doc.targets:
            doc.destination(alias)


def render(template, book, chapters):
    toc, articles = [], []
    for doc in chapters.values():
        toc.append(f'<a href="#{doc.article.get("id")}">{escape(doc.label)}</a>')
        articles.append(html.tostring(doc.article, encoding="unicode"))
    approval = ""
    if "approval" in book:
        approval = '<span class="approval">Согласовано · ' + escape(book["approval"]["basis"]) + '</span>'
    values = {"TITLE": escape(book["title"]), "NAME": escape(book["title"]),
              "VERSION": escape(book["version"]), "APPROVAL": approval,
              "TOC": "\n".join(toc), "ARTICLES": "\n".join(articles)}
    pattern = r"@@([A-Z]+)@@"
    if sorted(re.findall(pattern, template)) != sorted(values):
        raise ValueError("reader.html: пропущенное, повторное или неизвестное поле")
    page = re.sub(pattern, lambda match: values[match[1]], template)
    tree = html.document_fromstring(page)
    expected = [doc.article.get("id") for doc in chapters.values()]
    if tree.xpath("//article/@id") != expected:
        raise ValueError("нарушен состав или порядок глав")
    ids = tree.xpath("//*[@id]/@id")
    known = set(ids)
    if len(known) != len(ids):
        raise ValueError("повторный id в HTML")
    for href in tree.xpath("//a/@href"):
        if href.startswith("#") and href[1:] not in known:
            raise ValueError(f"отсутствует цель {href} в HTML")
    return page.encode("utf-8")


def source_digest(book, chapters, hashes):
    # Длина и порядок полей однозначно задаются JSON. Абсолютных путей здесь нет.
    inputs = {"title": book["title"], "version": book["version"],
              "files": [[name, doc.label, hashes[name]] for name, doc in chapters.items()]}
    data = json.dumps(inputs, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return sha256(data.encode("utf-8")).hexdigest()


def build(args):
    if os.name != "posix":
        raise ValueError("эта версия требует окружение POSIX")
    template, template_id, _ = read(Path(__file__).with_name("reader.html"))
    with directory(args.input.parent) as root:
        data, manifest_id, _ = read(Path(args.input.name), root)
        book = manifest(data)
        sources = {template_id, manifest_id}
        chapters, hashes = {}, {}
        for index, name in enumerate(book["files"], 1):
            try:
                source, identity, hashes[name] = read(Path(name), root)
                if identity in sources:
                    raise ValueError("другое имя уже выбранного файла")
                sources.add(identity)
                chapters[name] = chapter(name, source, index, book.get("labels", {}).get(name))
            except (ValueError, OSError, subprocess.SubprocessError) as exc:
                raise ValueError(f"{name}: {exc}") from exc
    relink(chapters)
    digest = source_digest(book, chapters, hashes)
    if "approval" in book and book["approval"]["source_sha256"] != digest:
        raise ValueError("approval.source_sha256: состав или текст изменился. "
                         "Подготовьте новую сборку без отметки согласования.")
    result = render(template, book, chapters)
    try:
        publish(args.output, result, args.replace, sources)
    except (OSError, ValueError) as exc:
        raise ValueError(f"{args.output}: {exc}") from exc
    return {"status": "PASS", "output": str(args.output), "documents": len(chapters),
            "sha256": sha256(result).hexdigest(), "source_sha256": digest}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--input", type=Path, required=True, help="описание состава в JSON")
    parser.add_argument("--output", type=Path, required=True, help="результат HTML")
    parser.add_argument("--replace", action="store_true", help="разрешить замену результата")
    args = parser.parse_args()
    try:
        result = build(args)
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError) as exc:
        print(json.dumps({"status": "FAIL", "error": f"{args.input}: {exc}"},
                         ensure_ascii=False), file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
