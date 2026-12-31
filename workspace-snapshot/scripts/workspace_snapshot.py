#!/usr/bin/env python3
"""Полный снимок рабочего каталога. Требуется Python 3.12, без зависимостей."""

import argparse
import contextlib
import gzip
import hashlib
import io
import json
import lzma
import os
from pathlib import Path, PureWindowsPath
import re
import stat
import sys
import tarfile
import tempfile
import zlib
from collections import deque
from dataclasses import dataclass

SCHEMA = "bytepress.workspace-snapshot.v1"
WINDOWS = os.name == "nt"
CHUNK = 256 * 1024
ZERO = bytes(512)
KINDS = {b"0": "file", b"\0": "file", b"1": "hardlink", b"2": "symlink", b"5": "directory"}


class Failure(Exception):
    def __init__(self, code, message):
        self.code = code
        super().__init__(message)


def require(ok, message, code="INVALID_ARCHIVE"):
    if not ok:
        raise Failure(code, message)


def suffix_codec(path):
    if path.name.endswith(".tar.gz"):
        return "gzip"
    if path.name.endswith(".tar.xz"):
        return "xz"
    return None


def reparse(st):
    return bool(getattr(st, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def directory(path):
    st = path.lstat()
    require(stat.S_ISDIR(st.st_mode) and not reparse(st), f"Нужен обычный каталог: {path}", "UNSAFE_PATH")
    return path.resolve(strict=True)


def safe_path(name, relative_link=False):
    try:
        name.encode("utf-8")
    except UnicodeError as exc:
        raise Failure("USTAR_LIMIT", f"Имя не записывается в UTF-8: {name!r}") from exc
    require(name and not name.startswith("/") and "\\" not in name and "\0" not in name,
            f"Недопустимый путь: {name!r}", "UNSAFE_PATH")
    for part in name.split("/"):
        if relative_link and part in ("", ".", ".."):
            continue
        ok = part not in ("", ".", "..") and not PureWindowsPath(part).drive
        if WINDOWS:
            ok = ok and not (part.endswith((" ", ".")) or PureWindowsPath(part).is_reserved()
                             or re.search(r'[\x00-\x1f<>:"|?*]', part))
        require(ok, f"Небезопасный компонент пути: {part!r}", "UNSAFE_PATH")


@dataclass
class Entry:
    kind: str
    mode: int
    mtime: int
    size: int = 0
    link: str = ""
    digest: str = ""
    stamp: tuple = ()
    payload: Path | None = None


def validate(tree):
    roots = [n for n in tree if "/" not in n]
    require(len(roots) == 1 and tree[roots[0]].kind == "directory",
            "Архив должен содержать один корневой каталог")
    for name, e in tree.items():
        parent = name.rpartition("/")[0]
        if parent:
            require(parent in tree and tree[parent].kind == "directory",
                    f"Отсутствует обычный родительский каталог: {parent!r}", "UNSAFE_PATH")
        if e.kind == "hardlink":
            target = tree.get(e.link)
            require(target and target.kind == "file" and
                    (e.mode, e.mtime) == (target.mode, target.mtime),
                    f"Некорректная жёсткая ссылка: {name!r}", "UNSAFE_PATH")
        if e.kind != "symlink":
            continue
        # Разрешаем цепочку по дереву архива. «..» после ссылки зависит от её цели.
        parts = parent.split("/")
        todo = deque(e.link.split("/"))
        hops = 0
        while todo:
            part = todo.popleft()
            if part in ("", "."):
                continue
            if part == "..":
                require(len(parts) > 1, f"Ссылка выходит за корень: {name!r}", "UNSAFE_PATH")
                parts.pop()
                continue
            parts.append(part)
            target = tree.get("/".join(parts))
            if target and target.kind == "symlink":
                hops += 1
                require(hops <= 40, f"Цикл или длинная цепочка ссылок: {name!r}", "UNSAFE_PATH")
                parts.pop()
                todo.extendleft(reversed(target.link.split("/")))
    return roots[0]


def stamp(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_nlink)


def unchanged(ok, name):
    require(ok, f"Рабочее дерево изменилось: {name!r}", "SOURCE_CHANGED")


def scan(root):
    """На POSIX каждый каталог открывается без перехода по ссылкам."""
    tree = {}

    def visit(name, location, parent=None):
        safe_path(name)
        st = os.stat(location, dir_fd=parent, follow_symlinks=False)
        require(not reparse(st), f"Точка повторной обработки Windows: {name!r}", "UNSUPPORTED")
        mode = st.st_mode
        e = tree[name] = Entry("", stat.S_IMODE(mode), int(st.st_mtime), stamp=stamp(st))
        if stat.S_ISDIR(mode):
            e.kind = "directory"
            if WINDOWS:
                for child in sorted(os.listdir(location)):
                    visit(f"{name}/{child}", location / child)
                return
            fd = os.open(location, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            try:
                unchanged(stamp(os.fstat(fd)) == e.stamp, name)
                for child in sorted(os.listdir(fd)):
                    visit(f"{name}/{child}", child, fd)
            finally:
                os.close(fd)
        elif stat.S_ISREG(mode):
            require(not (WINDOWS and st.st_nlink > 1), f"Жёсткая ссылка Windows: {name!r}", "UNSUPPORTED")
            e.kind, e.size = "file", st.st_size
        elif stat.S_ISLNK(mode) and not WINDOWS:
            e.kind = "symlink"
            e.link = os.readlink(location, dir_fd=parent)
            safe_path(e.link, relative_link=True)
        else:
            raise Failure("UNSUPPORTED", f"Тип объекта не поддерживается: {name!r}")

    visit(root.name, root)
    # Первой идёт кратчайшая копия имени. Поле linkname в USTAR ограничено 100 байтами.
    tree = {n: tree[n] for n in sorted(tree, key=lambda n: (len(n.encode()), n))}
    files = {}
    for name, e in tree.items():
        if e.kind == "file" and e.stamp[-1] > 1:
            first = files.setdefault(e.stamp[:2], name)
            if first != name:
                e.kind, e.size, e.link = "hardlink", 0, first
    validate(tree)
    return tree


def stable(root, tree):
    after = scan(root)
    unchanged(tree.keys() == after.keys(), root.name)
    for n, e in tree.items():
        unchanged(e.stamp == after[n].stamp and e.link == after[n].link, n)


def source_file(root, name):
    if WINDOWS:
        path = root.parent / name
        require(not reparse(path.lstat()), f"Недопустимая ссылка: {name!r}", "UNSAFE_PATH")
        return path.open("rb")
    *dirs, leaf = name.split("/")
    flags = os.O_RDONLY | os.O_NOFOLLOW
    fd = os.open(root, flags | os.O_DIRECTORY)
    try:
        for part in dirs[1:]:
            child = os.open(part, flags | os.O_DIRECTORY, dir_fd=fd)
            os.close(fd)
            fd = child
        return os.fdopen(os.open(leaf, flags | os.O_NONBLOCK, dir_fd=fd), "rb")
    finally:
        os.close(fd)


def transfer(src, dest, length):
    digest = hashlib.sha256()
    while length:
        chunk = src.read(min(length, CHUNK))
        require(chunk, "Неожиданный конец данных", "TRUNCATED")
        if dest is not None:
            dest.write(chunk)
        digest.update(chunk)
        length -= len(chunk)
    return digest.hexdigest()


def header(name, e):
    h = tarfile.TarInfo(name)
    h.type = {"directory": b"5", "file": b"0", "symlink": b"2", "hardlink": b"1"}[e.kind]
    h.mode, h.mtime, h.size, h.linkname = e.mode, e.mtime, e.size, e.link
    try:
        return h.tobuf(tarfile.USTAR_FORMAT, "utf-8", "strict")
    except (ValueError, OverflowError) as exc:
        raise Failure("USTAR_LIMIT", f"Запись не представима в USTAR: {name!r} ({exc})") from exc


def read_source(root, tree, out=None):
    total = 0
    for name, e in tree.items():
        if out is not None:
            out.write(header(name, e))
            total += 512
        if e.kind == "file":
            with source_file(root, name) as src:
                unchanged(stamp(os.fstat(src.fileno())) == e.stamp, name)
                e.digest = transfer(src, out, e.size)
                unchanged(not src.read(1) and stamp(os.fstat(src.fileno())) == e.stamp, name)
            if out is not None:
                pad = -e.size % 512
                out.write(bytes(pad))
                total += e.size + pad
    if out is not None:
        out.write(bytes(1024 + (-(total + 1024) % 10240)))


class Decoder(io.RawIOBase):
    """Один завершённый поток нужного формата. Без склеек и непроверенного хвоста."""
    def __init__(self, src, codec):
        self.src, self.codec = src, codec
        self.sha = hashlib.sha256()
        self.dec = (zlib.decompressobj(31) if codec == "gzip" else
                    lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=256 << 20))

    def readable(self):
        return True

    def readinto(self, buf):
        d = self.dec
        while not d.eof:
            data = d.unconsumed_tail if self.codec == "gzip" else b""
            if not data and (self.codec == "gzip" or d.needs_input):
                data = self.src.read(CHUNK)
                require(data, "Оборван сжатый поток", "TRUNCATED")
                self.sha.update(data)
            chunk = d.decompress(data, len(buf))
            if chunk:
                buf[:len(chunk)] = chunk
                return len(chunk)
        require(not d.unused_data and not self.src.read(1), "Лишние байты после сжатого потока")
        return 0


def text_field(field):
    value, _, tail = field.partition(b"\0")
    require(not any(tail), "Скрытые байты в текстовом поле USTAR")
    return value.decode("utf-8", "strict")


def parse_header(block):
    # У старого GNU tar за полем имени группы располагаются иные поля,
    # чем у POSIX. Читаем только простой вариант, без расширенных полей.
    legacy = block[257:265] == tarfile.GNU_MAGIC
    require(legacy or block[257:265] == tarfile.POSIX_MAGIC, "Неизвестный заголовок tar")
    require(not any(block[345 if legacy else 500:]), "Неподдерживаемые расширения tar")
    kind = KINDS.get(block[156:157])
    require(kind, f"Недопустимый тип или расширение USTAR: {block[156:157]!r}")
    require(not (WINDOWS and kind in ("symlink", "hardlink")), "Ссылки на Windows запрещены", "UNSUPPORTED")
    for start, end in [(100, 108), (108, 116), (116, 124), (124, 136), (136, 148),
                       (148, 156), (329, 337), (337, 345)]:
        require(re.fullmatch(rb" *[0-7]*[ \0]*", block[start:end]), "Нечитаемое числовое поле USTAR")
    h = tarfile.TarInfo.frombuf(block, "utf-8", "strict")
    leaf, prefix = text_field(block[:100]), text_field(block[345:500])
    name = f"{prefix}/{leaf}" if prefix else leaf
    if kind == "directory":
        name = name.removesuffix("/")
    safe_path(name)
    decoded = h.name.removesuffix("/") if kind == "directory" else h.name
    require(name == decoded and h.mode <= 0o7777, f"Некорректный заголовок: {name!r}")
    link = text_field(block[157:257])
    if kind in ("symlink", "hardlink"):
        safe_path(link, relative_link=kind == "symlink")
    else:
        require(not link, f"Лишнее поле ссылки: {name!r}")
    require(kind == "file" or h.size == 0, f"Лишние данные: {name!r}")
    return name, Entry(kind, h.mode, h.mtime, h.size, link)


def unpack_stream(src, codec, scratch=None):
    tree = {}
    flavor = None
    decoder = Decoder(src, codec)
    with io.BufferedReader(decoder, CHUNK) as stream:
        while True:
            block = stream.read(512)
            require(len(block) == 512, "Отсутствует конец USTAR", "TRUNCATED")
            if block == ZERO:
                require(stream.read(512) == ZERO, "Нет второго нулевого блока USTAR")
                while tail := stream.read(CHUNK):
                    require(len(tail) % 512 == 0 and not any(tail), "Лишние данные после конца USTAR")
                break
            name, e = parse_header(block)
            current = "GNU" if block[257:265] == tarfile.GNU_MAGIC else "USTAR"
            require(flavor in (None, current), "Смешаны заголовки разных форматов tar")
            flavor = current
            require(name not in tree, f"Повтор имени: {name!r}")
            tree[name] = e
            if e.kind == "file":
                if scratch is not None:
                    e.payload = scratch / str(len(tree))
                with e.payload.open("xb") if e.payload else contextlib.nullcontext() as out:
                    e.digest = transfer(stream, out, e.size)
                pad = -e.size % 512
                require(stream.read(pad) == bytes(pad), f"Нарушено выравнивание: {name!r}")
    validate(tree)
    return tree, decoder.sha.hexdigest(), flavor


def comparable(tree):
    groups = {}
    for name in sorted(tree):
        e = tree[name]
        mode = e.mode & 0o200 if WINDOWS else e.mode
        if e.kind in ("file", "hardlink"):
            base = e.link or name
            data = tree[base]
            yield name, ("file", mode, e.mtime, groups.setdefault(base, name), data.size, data.digest)
        else:
            yield name, (e.kind, mode, e.mtime, e.link)


def compare(tree, archive):
    left, right = dict(comparable(tree)), dict(comparable(archive))
    for name in sorted(left.keys() | right.keys()):
        require(left.get(name) == right.get(name), f"Расхождение с рабочим деревом: {name!r}", "MISMATCH")


def archive_input(path, scratch=None):
    st = path.lstat()
    require(stat.S_ISREG(st.st_mode) and not reparse(st), "Архив должен быть обычным файлом", "UNSAFE_PATH")
    src = path.open("rb") if WINDOWS else os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb")
    with src:
        unchanged(stamp(st) == stamp(os.fstat(src.fileno())), path)
        magic = src.read(6)
        src.seek(0)
        if magic.startswith(b"\x1f\x8b"):
            codec = "gzip"
        elif magic == b"\xfd7zXZ\x00":
            codec = "xz"
        else:
            raise Failure("INVALID_ARCHIVE", "Не найдена сигнатура gzip или xz")
        require(suffix_codec(path) in (None, codec), "Сжатие архива расходится с расширением")
        tree, digest, flavor = unpack_stream(src, codec, scratch)
        unchanged(stamp(st) == stamp(os.fstat(src.fileno())) == stamp(path.lstat()), path)
        return tree, digest, codec, flavor


def snapshot(action, workspace, output):
    root, codec = directory(workspace), suffix_codec(output)
    require(root.name, "Нельзя упаковать корень файловой системы", "UNSAFE_PATH")
    target = directory(output.parent) / output.name
    require(not target.is_relative_to(root), "Архив должен находиться вне рабочего дерева", "UNSAFE_PATH")
    if action == "create":
        require(codec, "Нужен файл .tar.gz или .tar.xz", "BAD_SUFFIX")
        require(not os.path.lexists(target), f"Файл уже существует: {target}", "CONFLICT")
    tree = scan(root)
    if action == "verify":
        archive, digest, codec, flavor = archive_input(target)
        read_source(root, tree)
        stable(root, tree)
        compare(tree, archive)
        return archive, digest, codec, flavor
    tmp = tempfile.NamedTemporaryFile(dir=target.parent, delete=False)
    temp = Path(tmp.name)
    identity = os.fstat(tmp.fileno())
    try:
        with tmp as raw:
            writer = (gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) if codec == "gzip"
                      else lzma.LZMAFile(raw, "wb", format=lzma.FORMAT_XZ))
            with writer:
                read_source(root, tree, writer)
            raw.seek(0)
            saved = os.fstat(raw.fileno())
            archive, digest, flavor = unpack_stream(raw, codec)
            require(flavor == "USTAR", "Ошибка формата создаваемого архива")
            compare(tree, archive)
            stable(root, tree)
            if WINDOWS:
                raw.close()
            current = temp.lstat()
            require(os.path.samestat(saved, current) and saved.st_size == current.st_size
                    and (WINDOWS or stamp(saved) == stamp(current)),
                    "Временный архив изменился до публикации", "CONFLICT")
            if WINDOWS:
                os.rename(temp, target)
            else:
                os.link(temp, target, follow_symlinks=False)
            require(os.path.samestat(saved, target.lstat()), "Архив подменён при публикации", "CONFLICT")
        return archive, digest, codec, flavor
    finally:
        with contextlib.suppress(FileNotFoundError):
            if os.path.samestat(identity, temp.lstat()):
                temp.unlink()


def materialize(tree, base):
    base.mkdir(mode=0o700)
    if any(e.kind in ("hardlink", "symlink") for e in tree.values()):
        require(not os.path.lexists(base.with_name(base.name.swapcase())),
                "Для ссылок нужна файловая система с учётом регистра", "UNSUPPORTED")
    for kind in ("directory", "file", "hardlink", "symlink"):
        for name in sorted(tree):
            e = tree[name]
            if e.kind != kind:
                continue
            dest = base / name
            require(not os.path.lexists(dest), f"Конфликт имён: {name!r}", "CONFLICT")
            if kind == "directory":
                dest.mkdir(mode=0o700)
            elif kind == "file":
                e.payload.rename(dest)
            elif kind == "hardlink":
                os.link(base / e.link, dest)
            else:
                os.symlink(e.link, dest)
    for name in sorted(tree, reverse=True):
        e, dest = tree[name], base / name
        if e.kind == "symlink":
            os.utime(dest, times=(e.mtime, e.mtime), follow_symlinks=False)
        else:
            os.utime(dest, times=(e.mtime, e.mtime))
            dest.chmod(e.mode)
        st = dest.lstat()
        mask = 0o200 if WINDOWS else 0o7777
        require((st.st_mode & mask, int(st.st_mtime)) == (e.mode & mask, e.mtime),
                f"Невозможно восстановить атрибуты: {name!r}", "METADATA")


def restore(archive, destination, expected):
    dest = directory(destination)
    require(not any(dest.iterdir()), f"Каталог назначения не пуст: {dest}", "CONFLICT")
    with tempfile.TemporaryDirectory(dir=dest) as tmp:
        scratch = Path(tmp)
        tree, digest, codec, flavor = archive_input(archive, scratch)
        require(expected is None or digest == expected.lower(), "Не совпадает SHA-256 архива", "HASH_MISMATCH")
        root = validate(tree)
        materialize(tree, scratch / "tree")
        require(list(dest.iterdir()) == [scratch] and not os.path.lexists(dest / root),
                f"Конфликт при восстановлении: {dest / root}", "CONFLICT")
        (scratch / "tree" / root).rename(dest / root)
        return tree, digest, codec, flavor


def counts(tree):
    dirs = sum(e.kind == "directory" for e in tree.values())
    syms = sum(e.kind == "symlink" for e in tree.values())
    hard = sum(e.kind == "hardlink" for e in tree.values())
    return dict(including_root=len(tree), below_root=len(tree) - 1, directories_including_root=dirs,
                directories_below_root=dirs - 1, files=len(tree) - dirs - syms, symlinks=syms, hardlinks=hard)


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise Failure("USAGE", f"Ошибка параметров: {message}")


def main(argv=None):
    result = dict(schema=SCHEMA, status="FAIL", archive=None, sha256=None, format=None,
                  raw_members=None, counts=None)
    try:
        p = Parser(description=__doc__, allow_abbrev=False)
        commands = p.add_subparsers(dest="action", required=True)
        for action in ("create", "verify"):
            sub = commands.add_parser(action, allow_abbrev=False)
            sub.add_argument("--workspace", type=Path, required=True)
            sub.add_argument("--output", type=Path, required=True)
        sub = commands.add_parser("restore", allow_abbrev=False)
        sub.add_argument("--archive", type=Path, required=True)
        sub.add_argument("--destination", type=Path, required=True)
        sub.add_argument("--sha256")
        args = p.parse_args(argv)
        path = args.archive if args.action == "restore" else args.output
        result.update(archive=str(path.absolute()), command=args.action)
        if args.action == "restore":
            require(args.sha256 is None or re.fullmatch(r"[a-fA-F0-9]{64}", args.sha256),
                    "Для SHA-256 нужны 64 шестнадцатеричные цифры", "USAGE")
            tree, digest, codec, flavor = restore(path, args.destination, args.sha256)
        else:
            tree, digest, codec, flavor = snapshot(args.action, args.workspace, path)
        result.update(status="PASS", format=flavor, compression=codec, sha256=digest, raw_members=len(tree), counts=counts(tree))
    except Failure as exc:
        result.update(error=exc.code, diagnostic=str(exc))
    except (zlib.error, lzma.LZMAError, tarfile.TarError, UnicodeError) as exc:
        result.update(error="INVALID_ARCHIVE", diagnostic=f"Ошибка формата или целостности: {exc}")
    except (OSError, ValueError, OverflowError, RuntimeError) as exc:
        result.update(error="IO_ERROR", diagnostic=f"Операция недоступна: {exc}")
    print(json.dumps(result, ensure_ascii=True))
    return 0 if result["status"] == "PASS" else (2 if result["error"] == "USAGE" else 1)


if __name__ == "__main__":
    sys.exit(main())
