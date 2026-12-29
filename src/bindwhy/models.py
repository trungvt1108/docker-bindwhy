from dataclasses import dataclass, field
from enum import Enum


class Verdict(str, Enum):
    PASS = "PASS"
    DENIED = "DENIED"
    INCONCLUSIVE = "INCONCLUSIVE"


@dataclass(frozen=True)
class AccessRequest:
    container: str
    path: str
    operation: str = "read"
    pid: int | None = None
    user: str | None = None


@dataclass(frozen=True)
class ProcessIdentity:
    uid: int
    gid: int
    groups: tuple[int, ...]
    caps: int
    pid: int = 0
    uids: tuple[int, ...] = ()
    gids: tuple[int, ...] = ()
    start_ticks: int = field(default=0, repr=False)


@dataclass(frozen=True)
class MountInfo:
    destination: str
    source: str
    kind: str = "bind"
    rw: bool = True
    flags: tuple[str, ...] = ()
    filesystem: str = ""
    mount_id: int = 0


@dataclass(frozen=True)
class ACLEntry:
    tag: int
    perm: int
    id: int = 0xFFFFFFFF


@dataclass(frozen=True)
class FileMetadata:
    path: str
    uid: int
    gid: int
    mode: int
    acl: tuple[ACLEntry, ...] | None = None
    flags: int | None = None
    mount: MountInfo | None = None
    host: str | None = None
    flag_error: str = ""
    links: int = 1


@dataclass(frozen=True)
class Evidence:
    path: str
    status: str
    detail: str
    provenance: str = "observed"


@dataclass(frozen=True)
class Finding:
    code: str
    path: str
    detail: str


@dataclass(frozen=True)
class Remediation:
    explanation: str
    command: str = ""


@dataclass
class Diagnosis:
    request: AccessRequest
    verdict: Verdict = Verdict.INCONCLUSIVE
    identity: ProcessIdentity | None = None
    mount: MountInfo | None = None
    evidence: list[Evidence] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    blockers: list[Finding] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    recommendations: list[Remediation] = field(default_factory=list)
    container_id: str = ""
    state: str = ""
    assumed: str = ""
    operation: str = ""

    def unknown(self, code: str, detail: str, path: str = "") -> None:
        self.verdict = Verdict.INCONCLUSIVE
        self.blockers.clear()
        self.recommendations.clear()
        self.findings.append(Finding(code, path or self.request.path, detail))
        self.limitations.append(detail)


class InspectionError(Exception):
    def __init__(self, code: str, detail: str):
        self.code = code
        super().__init__(detail)
