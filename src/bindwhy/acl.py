"""Linux POSIX access ACLs. Default ACLs are inheritance rules."""

import struct

from .models import ACLEntry, FileMetadata, ProcessIdentity

OWNER, USER, GROUP_OBJ, GROUP, MASK, OTHER = 1, 2, 4, 8, 16, 32
ACL = tuple[ACLEntry, ...]


def validate(entries: ACL) -> ACL:
    tags = [e.tag for e in entries]
    for tag in (OWNER, GROUP_OBJ, OTHER):
        if tags.count(tag) != 1:
            raise ValueError("Missing or duplicate ACL object")
    if (
        tags != sorted(tags)
        or tags.count(MASK) > 1
        or ((USER in tags or GROUP in tags) and MASK not in tags)
    ):
        raise ValueError("Invalid ACL order or mask")
    previous = {USER: -1, GROUP: -1}
    for e in entries:
        if (
            e.tag not in (OWNER, USER, GROUP_OBJ, GROUP, MASK, OTHER)
            or not 0 <= e.perm <= 7
        ):
            raise ValueError("Invalid ACL tag or permission")
        if e.tag in previous:
            if not previous[e.tag] < e.id < 0xFFFFFFFF:
                raise ValueError("Invalid named ACL ID")
            previous[e.tag] = e.id
        elif e.id != 0xFFFFFFFF:
            raise ValueError("Unexpected ACL ID")
    return entries


def parse(raw: bytes) -> ACL:
    if raw[:4] != b"\x02\0\0\0" or len(raw) % 8 != 4:
        raise ValueError("Invalid ACL header")
    return validate(
        tuple(ACLEntry(*item) for item in struct.iter_unpack("<HHI", raw[4:]))
    )


def parse_text(data: str) -> ACL:
    entries = []
    for line in data.splitlines():
        if not line:
            continue
        kind, ident, rights = line.split(":")
        if len(rights) != 3 or any(c not in ("-", p) for c, p in zip(rights, "rwx")):
            raise ValueError("Invalid ACL permissions")
        tag = {
            "user": USER if ident else OWNER,
            "group": GROUP if ident else GROUP_OBJ,
            "mask": MASK,
            "other": OTHER,
        }.get(kind)
        if tag is None or (ident and not ident.isdecimal()):
            raise ValueError("Invalid ACL field")
        entries.append(
            ACLEntry(
                tag,
                sum(bit for bit, c in zip((4, 2, 1), rights) if c != "-"),
                int(ident) if ident else 0xFFFFFFFF,
            )
        )
    return validate(tuple(entries))


def bits(value: int) -> str:
    return "".join(c if value & bit else "-" for c, bit in zip("rwx", (4, 2, 1)))


def access(file: FileMetadata, who: ProcessIdentity, need: int) -> tuple[str, int, int]:
    if file.acl is None:
        raise ValueError("Access ACL unavailable")
    if who.uid == file.uid:
        return "OWNER", file.mode >> 6 & 7, 7
    mask = next((e.perm for e in file.acl if e.tag == MASK), 7)
    for entry in file.acl:
        if entry.tag == USER and entry.id == who.uid:
            return "NAMED_USER", entry.perm, mask
    gids = {who.gid, *who.groups}
    matches = [e.perm for e in file.acl if e.tag == GROUP and e.id in gids]
    if file.gid in gids:
        matches.append(
            next((e.perm for e in file.acl if e.tag == GROUP_OBJ), file.mode >> 3 & 7)
        )
    if matches:
        # Linux requires a single matching entry to cover the whole request.
        return (
            "GROUP",
            max(matches, key=lambda p: (p & need == need, (p & need).bit_count(), p)),
            mask,
        )
    return "OTHER", file.mode & 7, 7
